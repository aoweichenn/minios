#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <proc/container.hpp>
#include <proc/seccomp.hpp>
#include <proc/syscall.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace proc::seccomp {
namespace {
constexpr i64 MINIOS_PROC_SECCOMP_NOTIFY_EBADF_CODE = -9;
constexpr i64 MINIOS_PROC_SECCOMP_NOTIFY_ENOENT_CODE = -2;
constexpr i64 MINIOS_PROC_SECCOMP_NOTIFY_EINTR_CODE = -4;
constexpr i64 MINIOS_PROC_SECCOMP_NOTIFY_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_SECCOMP_NOTIFY_EMFILE_CODE = -24;
constexpr i64 MINIOS_PROC_SECCOMP_NOTIFY_EFAULT_CODE = -14;
constexpr i64 MINIOS_PROC_SECCOMP_NOTIFY_EINPROGRESS_CODE = -115;
constexpr i64 MINIOS_PROC_SECCOMP_NOTIFY_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_SECCOMP_NOTIFY_ENOSYS_CODE = -38;
constexpr u32 MINIOS_PROC_SECCOMP_NOTIFY_MAX_SIGNAL_NUMBER = 64;
constexpr u8 MINIOS_PROC_SECCOMP_NOTIFY_STATE_FREE = 0;
constexpr u8 MINIOS_PROC_SECCOMP_NOTIFY_STATE_INIT = 1;
constexpr u8 MINIOS_PROC_SECCOMP_NOTIFY_STATE_SENT = 2;
constexpr u8 MINIOS_PROC_SECCOMP_NOTIFY_STATE_REPLIED = 3;
constexpr u32 MINIOS_PROC_SECCOMP_NOTIFY_SIGCHLD_NUMBER = 17;
constexpr u32 MINIOS_PROC_SECCOMP_NOTIFY_SIGCONT_NUMBER = 18;
constexpr u32 MINIOS_PROC_SECCOMP_NOTIFY_SIGSTOP_NUMBER = 19;
constexpr u32 MINIOS_PROC_SECCOMP_NOTIFY_SIGTTOU_NUMBER = 22;
constexpr u32 MINIOS_PROC_SECCOMP_NOTIFY_SIGURG_NUMBER = 23;
constexpr u32 MINIOS_PROC_SECCOMP_NOTIFY_SIGWINCH_NUMBER = 28;

struct PendingNotification {
    u8 state = MINIOS_PROC_SECCOMP_NOTIFY_STATE_FREE;
    u64 id = 0;
    sched::Task* task = nullptr;
    SeccompData data{};
    i64 response_error = 0;
    i64 response_value = 0;
    u32 response_flags = 0;
};

}  // namespace

struct Notify {
    sync::IrqSpinLock lock;
    sched::WaitQueueHead wait_queue;
    lib::Atomic<bool> closed{false};
    u64 next_id = 1;
    u64 init_generation = 0;
    u32 flags = 0;
    PendingNotification pending[MINIOS_PROC_SECCOMP_MAX_NOTIFICATIONS]{};

    Notify() { this->wait_queue.init("seccomp_notify"); }
    Notify(const Notify&) = delete;
    Notify& operator=(const Notify&) = delete;
};

namespace {

struct UserNotification {
    u64 id = 0;
    u32 pid = 0;
    u32 flags = 0;
    SeccompData data{};
};
static_assert(sizeof(UserNotification) == MINIOS_PROC_SECCOMP_NOTIF_BYTES);

struct UserNotificationResponse {
    u64 id = 0;
    i64 value = 0;
    i32 error = 0;
    u32 flags = 0;
};
static_assert(sizeof(UserNotificationResponse) == MINIOS_PROC_SECCOMP_NOTIF_RESP_BYTES);

struct UserNotificationAddFd {
    u64 id = 0;
    u32 flags = 0;
    u32 srcfd = 0;
    u32 newfd = 0;
    u32 newfd_flags = 0;
};
static_assert(sizeof(UserNotificationAddFd) == MINIOS_PROC_SECCOMP_NOTIF_ADDFD_BYTES);

struct Listener {
    Filter* filter = nullptr;
    Notify* notify = nullptr;
};

bool has_unblocked_signal(const sched::Task& task) {
    const auto masked = task.signals->signal_mask.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    return (sched::pending_signals() & ~masked) != 0;
}

bool default_nonfatal_signal(u32 number) {
    switch (number) {
        case MINIOS_PROC_SECCOMP_NOTIFY_SIGCHLD_NUMBER:
        case MINIOS_PROC_SECCOMP_NOTIFY_SIGCONT_NUMBER:
        case MINIOS_PROC_SECCOMP_NOTIFY_SIGURG_NUMBER:
        case MINIOS_PROC_SECCOMP_NOTIFY_SIGWINCH_NUMBER: {
            return true;
        }
        default: {
            break;
        }
    }
    return number >= MINIOS_PROC_SECCOMP_NOTIFY_SIGSTOP_NUMBER && number <= MINIOS_PROC_SECCOMP_NOTIFY_SIGTTOU_NUMBER;
}

bool fatal_signal_pending(const sched::Task& task) {
    if (!task.process) {
        return false;
    }
    const auto masked = task.signals->signal_mask.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    const auto pending = sched::pending_signals() & ~masked;
    if (!pending) {
        return false;
    }
    if ((pending & sched::signal_bit(sched::MINIOS_SCHED_SIGNAL_KILL_NUMBER)) != 0) {
        return true;
    }
    for (u32 number = 1; number <= MINIOS_PROC_SECCOMP_NOTIFY_MAX_SIGNAL_NUMBER; ++number) {
        if ((pending & sched::signal_bit(number)) == 0) {
            continue;
        }
        const auto& action = task.process->handlers->actions[number - 1];
        if (action.handler == sched::MINIOS_SCHED_SIGNAL_IGNORE_HANDLER) {
            continue;
        }
        if (action.handler != 0) {
            continue;
        }
        if (default_nonfatal_signal(number)) {
            continue;
        }
        return true;
    }
    return false;
}

bool notification_canceled(const sched::Task& task, const Filter* filter, u8 state) {
    if (task.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return true;
    }
    if (!filter) {
        return has_unblocked_signal(task);
    }
    if (!filter->wait_killable_recv) {
        return has_unblocked_signal(task);
    }
    if (state != MINIOS_PROC_SECCOMP_NOTIFY_STATE_SENT) {
        return has_unblocked_signal(task);
    }
    return fatal_signal_pending(task);
}

PendingNotification* find_pending(Notify& notify, u64 id) {
    for (auto& pending : notify.pending) {
        if (pending.state != MINIOS_PROC_SECCOMP_NOTIFY_STATE_FREE && pending.id == id) {
            return &pending;
        }
    }
    return nullptr;
}

PendingNotification* find_free_pending(Notify& notify) {
    for (auto& pending : notify.pending) {
        if (pending.state == MINIOS_PROC_SECCOMP_NOTIFY_STATE_FREE) {
            return &pending;
        }
    }
    return nullptr;
}

bool has_pending_state(Notify& notify, u8 state) {
    for (const auto& pending : notify.pending) {
        if (pending.state == state) {
            return true;
        }
    }
    return false;
}

void clear_pending(PendingNotification& pending) {
    pending = {};
    pending.state = MINIOS_PROC_SECCOMP_NOTIFY_STATE_FREE;
}

void wake_all_locked(Notify& notify, bool sync_wakeup = false) {
    if (sync_wakeup && (notify.flags & MINIOS_PROC_SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP) != 0) {
        notify.wait_queue.wake_all_on_current_cpu();
        return;
    }
    notify.wait_queue.wake_all();
}

i64 listener_recv(Notify& notify, vaddr_t address, sched::Task& task) {
    UserNotification zero{};
    if (!syscall::copy_from_user(&zero, address, sizeof(zero))) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EFAULT_CODE;
    }
    const auto* const bytes = reinterpret_cast<const u8*>(&zero);
    for (usize i = 0; i < sizeof(zero); ++i) {
        if (bytes[i]) {
            return MINIOS_PROC_SECCOMP_NOTIFY_EINVAL_CODE;
        }
    }
    u64 observed_generation = 0;
    {
        sync::IrqLockGuard guard(notify.lock);
        observed_generation = notify.init_generation;
    }
    for (;;) {
        PendingNotification* pending = nullptr;
        UserNotification result{};
        auto stale_wakeup = false;
        {
            sync::IrqLockGuard guard(notify.lock);
            if (notify.closed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
                return MINIOS_PROC_SECCOMP_NOTIFY_ENOENT_CODE;
            }
            for (auto& candidate : notify.pending) {
                if (candidate.state != MINIOS_PROC_SECCOMP_NOTIFY_STATE_INIT) {
                    continue;
                }
                pending = &candidate;
                pending->state = MINIOS_PROC_SECCOMP_NOTIFY_STATE_SENT;
                result.id = pending->id;
                result.pid = proc::container::pid_in_namespace(*pending->task, task.pid_ns);
                result.data = pending->data;
                wake_all_locked(notify);
                break;
            }
            if (!pending && notify.init_generation != observed_generation) {
                stale_wakeup = true;
            }
        }
        if (pending) {
            if (!syscall::copy_to_user(address, &result, sizeof(result))) {
                sync::IrqLockGuard guard(notify.lock);
                auto* const still = find_pending(notify, result.id);
                if (still && still->state == MINIOS_PROC_SECCOMP_NOTIFY_STATE_SENT) {
                    still->state = MINIOS_PROC_SECCOMP_NOTIFY_STATE_INIT;
                    wake_all_locked(notify);
                }
                return MINIOS_PROC_SECCOMP_NOTIFY_EFAULT_CODE;
            }
            return 0;
        }
        if (stale_wakeup) {
            return MINIOS_PROC_SECCOMP_NOTIFY_ENOENT_CODE;
        }
        if (task.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return MINIOS_PROC_SECCOMP_NOTIFY_EINTR_CODE;
        }
        if (has_unblocked_signal(task)) {
            return MINIOS_PROC_SECCOMP_NOTIFY_EINTR_CODE;
        }
        sched::sleep_freezable_until(notify.wait_queue, [&]() {
            if (task.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
                return true;
            }
            if (has_unblocked_signal(task)) {
                return true;
            }
            sync::IrqLockGuard guard(notify.lock);
            if (notify.closed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
                return true;
            }
            if (notify.init_generation != observed_generation) {
                return true;
            }
            return has_pending_state(notify, MINIOS_PROC_SECCOMP_NOTIFY_STATE_INIT);
        });
    }
}

i64 listener_send(Notify& notify, vaddr_t address) {
    UserNotificationResponse response{};
    if (!syscall::copy_from_user(&response, address, sizeof(response))) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EFAULT_CODE;
    }
    if ((response.flags & ~MINIOS_PROC_SECCOMP_USER_NOTIF_FLAG_CONTINUE) != 0) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EINVAL_CODE;
    }
    if ((response.flags & MINIOS_PROC_SECCOMP_USER_NOTIF_FLAG_CONTINUE) != 0) {
        if (response.error != 0 || response.value != 0) {
            return MINIOS_PROC_SECCOMP_NOTIFY_EINVAL_CODE;
        }
    }
    sync::IrqLockGuard guard(notify.lock);
    auto* const pending = find_pending(notify, response.id);
    if (!pending) {
        return MINIOS_PROC_SECCOMP_NOTIFY_ENOENT_CODE;
    }
    if (pending->state != MINIOS_PROC_SECCOMP_NOTIFY_STATE_SENT) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EINPROGRESS_CODE;
    }
    pending->response_error = response.error;
    pending->response_value = response.value;
    pending->response_flags = response.flags;
    pending->state = MINIOS_PROC_SECCOMP_NOTIFY_STATE_REPLIED;
    wake_all_locked(notify, true);
    return 0;
}

i64 listener_id_valid(Notify& notify, vaddr_t address) {
    u64 id = 0;
    if (!syscall::copy_from_user(&id, address, sizeof(id))) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EFAULT_CODE;
    }
    sync::IrqLockGuard guard(notify.lock);
    const auto* const pending = find_pending(notify, id);
    if (pending && pending->state == MINIOS_PROC_SECCOMP_NOTIFY_STATE_SENT) {
        return 0;
    }
    return MINIOS_PROC_SECCOMP_NOTIFY_ENOENT_CODE;
}

i64 listener_set_flags(Notify& notify, u64 flags) {
    if ((flags & ~static_cast<u64>(MINIOS_PROC_SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP)) != 0) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EINVAL_CODE;
    }
    sync::IrqLockGuard guard(notify.lock);
    notify.flags = static_cast<u32>(flags);
    return 0;
}

i64 listener_addfd(Notify& notify, vaddr_t address, sched::Task& listener_task) {
    UserNotificationAddFd addfd{};
    if (!syscall::copy_from_user(&addfd, address, sizeof(addfd))) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EFAULT_CODE;
    }
    const auto flags = addfd.flags;
    const auto allowed_flags = MINIOS_PROC_SECCOMP_ADDFD_FLAG_SETFD | MINIOS_PROC_SECCOMP_ADDFD_FLAG_SEND;
    if ((flags & ~allowed_flags) != 0) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EINVAL_CODE;
    }
    if ((addfd.newfd_flags & ~MINIOS_PROC_SECCOMP_ADDFD_O_CLOEXEC) != 0) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EINVAL_CODE;
    }
    if ((flags & MINIOS_PROC_SECCOMP_ADDFD_FLAG_SETFD) == 0 && addfd.newfd != 0) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EINVAL_CODE;
    }
    if (!listener_task.fd_table) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EBADF_CODE;
    }
    lib::ScopedOwner<fs::File, fs::file_put> source(listener_task.fd_table->acquire(static_cast<i32>(addfd.srcfd)));
    if (!source) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EBADF_CODE;
    }
    const auto close_exec = (addfd.newfd_flags & MINIOS_PROC_SECCOMP_ADDFD_O_CLOEXEC) != 0;
    fs::File* replaced = nullptr;
    i64 installed = 0;
    {
        sync::IrqLockGuard guard(notify.lock);
        auto* const pending = find_pending(notify, addfd.id);
        if (!pending) {
            return MINIOS_PROC_SECCOMP_NOTIFY_ENOENT_CODE;
        }
        if (pending->state != MINIOS_PROC_SECCOMP_NOTIFY_STATE_SENT) {
            return MINIOS_PROC_SECCOMP_NOTIFY_EINPROGRESS_CODE;
        }
        if (!pending->task || !pending->task->fd_table) {
            return MINIOS_PROC_SECCOMP_NOTIFY_ENOENT_CODE;
        }
        if ((flags & MINIOS_PROC_SECCOMP_ADDFD_FLAG_SETFD) != 0) {
            const auto fixed = static_cast<u64>(addfd.newfd);
            const auto limit = pending->task->fd_table->limit();
            if (fixed >= limit) {
                return MINIOS_PROC_SECCOMP_NOTIFY_EBADF_CODE;
            }
            if (fixed >= fs::FdTable::MINIOS_FS_FD_HARD_LIMIT) {
                return MINIOS_PROC_SECCOMP_NOTIFY_EMFILE_CODE;
            }
            const auto fixed_fd = static_cast<i32>(fixed);
            const auto status = pending->task->fd_table->install_fixed(source.get(), fixed_fd, close_exec, replaced);
            if (status == static_cast<i32>(fs::FileError::MINIOS_FS_ERROR_FD_LIMIT_CODE)) {
                return MINIOS_PROC_SECCOMP_NOTIFY_EBADF_CODE;
            }
            if (status < 0) {
                return status;
            }
            installed = fixed_fd;
        } else {
            const auto allocated = pending->task->fd_table->alloc_fd_from(source.get(), 0, close_exec);
            if (allocated == static_cast<i32>(fs::FileError::MINIOS_FS_ERROR_FD_LIMIT_CODE)) {
                return MINIOS_PROC_SECCOMP_NOTIFY_EBADF_CODE;
            }
            if (allocated < 0) {
                return allocated;
            }
            // alloc_fd_from 接管 source 持有的引用，避免 ScopedOwner 再次释放。
            (void)source.release();
            installed = allocated;
        }
        if ((flags & MINIOS_PROC_SECCOMP_ADDFD_FLAG_SEND) != 0) {
            pending->response_error = 0;
            pending->response_value = installed;
            pending->response_flags = 0;
            pending->state = MINIOS_PROC_SECCOMP_NOTIFY_STATE_REPLIED;
            wake_all_locked(notify);
        }
    }
    if (replaced) {
        fs::file_put(replaced);
    }
    return installed;
}

i64 listener_ioctl_inner(Listener& listener, u64 request, u64 argument) {
    if (request == MINIOS_PROC_SECCOMP_IOCTL_NOTIF_RECV) {
        return listener_recv(*listener.notify, argument, *sched::current());
    }
    if (request == MINIOS_PROC_SECCOMP_IOCTL_NOTIF_SEND) {
        return listener_send(*listener.notify, argument);
    }
    if (request == MINIOS_PROC_SECCOMP_IOCTL_NOTIF_ID_VALID ||
        request == MINIOS_PROC_SECCOMP_IOCTL_NOTIF_ID_VALID_WRONG_DIR) {
        return listener_id_valid(*listener.notify, argument);
    }
    if (request == MINIOS_PROC_SECCOMP_IOCTL_NOTIF_SET_FLAGS) {
        return listener_set_flags(*listener.notify, argument);
    }
    if (request == MINIOS_PROC_SECCOMP_IOCTL_NOTIF_ADDFD) {
        return listener_addfd(*listener.notify, argument, *sched::current());
    }
    return MINIOS_PROC_SECCOMP_NOTIFY_EINVAL_CODE;
}

i64 listener_ioctl(fs::File* file, u64 request, u64 argument) {
    if (!file || !file->priv) {
        return MINIOS_PROC_SECCOMP_NOTIFY_ENOENT_CODE;
    }
    auto& listener = *static_cast<Listener*>(file->priv);
    return listener_ioctl_inner(listener, request, argument);
}

u32 listener_poll(fs::File* file, sched::WaitQueueHead** out_wq) {
    if (!file || !file->priv) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    auto& listener = *static_cast<Listener*>(file->priv);
    Notify& notify = *listener.notify;
    if (out_wq) {
        *out_wq = &notify.wait_queue;
    }
    sync::IrqLockGuard guard(notify.lock);
    if (notify.closed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return fs::MINIOS_FS_POLL_HUP_MASK;
    }
    if (has_pending_state(notify, MINIOS_PROC_SECCOMP_NOTIFY_STATE_INIT)) {
        return fs::MINIOS_FS_POLL_IN_MASK;
    }
    return 0;
}

void listener_close(fs::File* file) {
    if (!file || !file->priv) {
        return;
    }
    auto* const listener = static_cast<Listener*>(file->priv);
    file->priv = nullptr;
    auto* const filter = listener->filter;
    notify_close(listener->notify);
    delete listener;
    if (filter) {
        put(filter);
    }
}

const fs::FileOps MINIOS_PROC_SECCOMP_NOTIFY_FILE_OPS = {
    .read = nullptr,
    .write = nullptr,
    .poll = listener_poll,
    .sync = nullptr,
    .close = listener_close,
    .open = nullptr,
    .ioctl = listener_ioctl,
    .write_returns_errno = false,
};
}  // namespace

Notify* notify_create() {
    auto* const notify = new Notify();
    return notify;
}

void notify_destroy(Notify* notify) {
    if (!notify) {
        return;
    }
    notify_close(notify);
    delete notify;
}

void notify_close(Notify* notify) {
    if (!notify) {
        return;
    }
    sync::IrqLockGuard guard(notify->lock);
    notify->closed.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    notify->wait_queue.wake_all();
}

bool notify_active(const Notify* notify) {
    if (!notify) {
        return false;
    }
    return !notify->closed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

i64 install_listener(sched::Task& task, Filter* filter) {
    if (!filter || !filter->notify) {
        return MINIOS_PROC_SECCOMP_NOTIFY_EINVAL_CODE;
    }
    if (!task.fd_table) {
        return MINIOS_PROC_SECCOMP_NOTIFY_ENOMEM_CODE;
    }
    auto* const listener = new Listener();
    if (!listener) {
        return MINIOS_PROC_SECCOMP_NOTIFY_ENOMEM_CODE;
    }
    listener->filter = filter;
    listener->notify = filter->notify;
    get(filter);
    auto* const file = fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE,
                                            &MINIOS_PROC_SECCOMP_NOTIFY_FILE_OPS, listener);
    if (!file) {
        put(filter);
        delete listener;
        return MINIOS_PROC_SECCOMP_NOTIFY_ENOMEM_CODE;
    }
    lib::ScopedOwner<fs::File, fs::file_put> owned(file);
    const auto fd = task.fd_table->alloc_fd_from(file, 0, true);
    if (fd < 0) {
        return fd;
    }
    (void)owned.release();
    return fd;
}

NotificationOutcome handle_notification(sched::Task& task, Filter* filter, const SeccompData& data) {
    NotificationOutcome outcome{};
    outcome.value = MINIOS_PROC_SECCOMP_NOTIFY_ENOSYS_CODE;
    if (!filter || !filter->notify) {
        return outcome;
    }
    auto* const notify = filter->notify;
    PendingNotification* pending = nullptr;
    {
        sync::IrqLockGuard guard(notify->lock);
        if (notify->closed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return outcome;
        }
        pending = find_free_pending(*notify);
        if (!pending) {
            outcome.value = MINIOS_PROC_SECCOMP_NOTIFY_ENOSYS_CODE;
            return outcome;
        }
        if (notify->next_id == 0) {
            notify->next_id = 1;
        }
        pending->state = MINIOS_PROC_SECCOMP_NOTIFY_STATE_INIT;
        pending->id = notify->next_id++;
        pending->task = &task;
        pending->data = data;
        pending->response_error = 0;
        pending->response_value = 0;
        pending->response_flags = 0;
        ++notify->init_generation;
        wake_all_locked(*notify, true);
    }
    for (;;) {
        {
            sync::IrqLockGuard guard(notify->lock);
            if (pending->state == MINIOS_PROC_SECCOMP_NOTIFY_STATE_REPLIED) {
                outcome.continue_syscall =
                    (pending->response_flags & MINIOS_PROC_SECCOMP_USER_NOTIF_FLAG_CONTINUE) != 0;
                if (outcome.continue_syscall) {
                    outcome.value = 0;
                } else if (pending->response_error != 0) {
                    outcome.value = pending->response_error;
                } else {
                    outcome.value = pending->response_value;
                }
                clear_pending(*pending);
                return outcome;
            }
            if (notify->closed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
                clear_pending(*pending);
                outcome.value = MINIOS_PROC_SECCOMP_NOTIFY_ENOSYS_CODE;
                return outcome;
            }
            if (notification_canceled(task, filter, pending->state)) {
                const auto state = pending->state;
                const auto canceled = task.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
                const auto restart_before_receive = !canceled && filter->restart_before_recv;
                clear_pending(*pending);
                outcome.value = MINIOS_PROC_SECCOMP_NOTIFY_EINTR_CODE;
                if (restart_before_receive && state == MINIOS_PROC_SECCOMP_NOTIFY_STATE_INIT) {
                    outcome.restart_syscall = true;
                }
                return outcome;
            }
        }
        sched::sleep_freezable_until(notify->wait_queue, [&]() {
            sync::IrqLockGuard guard(notify->lock);
            if (pending->state == MINIOS_PROC_SECCOMP_NOTIFY_STATE_REPLIED) {
                return true;
            }
            if (notify->closed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
                return true;
            }
            return notification_canceled(task, filter, pending->state);
        });
    }
}

}  // namespace proc::seccomp
