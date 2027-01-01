#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <proc/container.hpp>
#include <proc/pidfd.hpp>
#include <proc/ptrace.hpp>
#include <proc/syscall.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace proc::pidfd {
namespace {

constexpr i64 MINIOS_PROC_PIDFD_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_PIDFD_ESRCH_CODE = -3;
constexpr i64 MINIOS_PROC_PIDFD_EBADF_CODE = -9;
constexpr i64 MINIOS_PROC_PIDFD_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_PIDFD_ENOTTY_CODE = -25;
constexpr i64 MINIOS_PROC_PIDFD_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_PIDFD_EFAULT_CODE = -14;
constexpr u32 MINIOS_PROC_PIDFD_SIGNAL_LIMIT = 64;
constexpr u64 MINIOS_PROC_PIDFD_NONBLOCK_FLAG = 0x800;
constexpr u64 MINIOS_PROC_PIDFD_THREAD_FLAG = 0x80;
constexpr u64 MINIOS_PROC_PIDFD_SIGNAL_THREAD_FLAG = 1ULL << 0;
constexpr u64 MINIOS_PROC_PIDFD_SIGNAL_THREAD_GROUP_FLAG = 1ULL << 1;
constexpr u64 MINIOS_PROC_PIDFD_SIGNAL_PROCESS_GROUP_FLAG = 1ULL << 2;
constexpr u64 MINIOS_PROC_PIDFD_SIGNAL_FLAGS_MASK = MINIOS_PROC_PIDFD_SIGNAL_THREAD_FLAG |
                                                    MINIOS_PROC_PIDFD_SIGNAL_THREAD_GROUP_FLAG |
                                                    MINIOS_PROC_PIDFD_SIGNAL_PROCESS_GROUP_FLAG;
constexpr i32 MINIOS_PROC_PIDFD_SI_TKILL_CODE = -6;
constexpr i32 MINIOS_PROC_PIDFD_SI_USER_CODE = 0;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_MAGIC = 0xFF;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_CGROUP_NAMESPACE = (MINIOS_PROC_PIDFD_IOCTL_MAGIC << 8) | 1ULL;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_IPC_NAMESPACE = (MINIOS_PROC_PIDFD_IOCTL_MAGIC << 8) | 2ULL;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_MNT_NAMESPACE = (MINIOS_PROC_PIDFD_IOCTL_MAGIC << 8) | 3ULL;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_NET_NAMESPACE = (MINIOS_PROC_PIDFD_IOCTL_MAGIC << 8) | 4ULL;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_PID_NAMESPACE = (MINIOS_PROC_PIDFD_IOCTL_MAGIC << 8) | 5ULL;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_PID_FOR_CHILDREN_NAMESPACE = (MINIOS_PROC_PIDFD_IOCTL_MAGIC << 8) | 6ULL;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_TIME_NAMESPACE = (MINIOS_PROC_PIDFD_IOCTL_MAGIC << 8) | 7ULL;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_TIME_FOR_CHILDREN_NAMESPACE = (MINIOS_PROC_PIDFD_IOCTL_MAGIC << 8) | 8ULL;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_USER_NAMESPACE = (MINIOS_PROC_PIDFD_IOCTL_MAGIC << 8) | 9ULL;
constexpr u64 MINIOS_PROC_PIDFD_IOCTL_UTS_NAMESPACE = (MINIOS_PROC_PIDFD_IOCTL_MAGIC << 8) | 10ULL;

enum class PollState : u8 {
    MINIOS_PROC_PIDFD_POLL_ALIVE,
    MINIOS_PROC_PIDFD_POLL_EXITED,
    MINIOS_PROC_PIDFD_POLL_GONE,
};

struct PidFdState {
    lib::ScopedOwner<sched::PidIdentity, sched::PidIdentity::put> target{new sched::PidIdentity()};
    bool thread = false;
};

struct OpenSearch {
    u32 pid;
    PidFdState& binding;
    i64 error = MINIOS_PROC_PIDFD_ESRCH_CODE;
};

void scan_open(sched::Task* task, void* raw) {
    auto& search = *static_cast<OpenSearch*>(raw);
    if (search.error != MINIOS_PROC_PIDFD_ESRCH_CODE || !task->process) {
        return;
    }
    const auto visible = proc::container::pid_in_namespace(*task, sched::current()->pid_ns);
    if (visible != search.pid) {
        return;
    }
    if (task->leader && !search.binding.thread) {
        search.error = MINIOS_PROC_PIDFD_EINVAL_CODE;
        return;
    }
    // A zombie still has a PID until reaped. All open descriptions of
    // this PID share the queue, including the initial CLONE_PIDFD.
    if (!task->pid_identity) {
        task->pid_identity = search.binding.target->retain();
    } else {
        search.binding.target.reset(task->pid_identity->retain());
    }
    search.error = 0;
}

struct PollSearch {
    const PidFdState& binding;
    PollState state = PollState::MINIOS_PROC_PIDFD_POLL_GONE;
};

void scan_poll(sched::Task* task, void* raw) {
    auto& search = *static_cast<PollSearch*>(raw);
    if (task->pid_identity != search.binding.target.get()) {
        return;
    }
    auto exited = task->reap_ready;
    if (search.binding.thread) {
        sync::IrqLockGuard guard(task->state_lock);
        exited = task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE;
    }
    search.state = exited ? PollState::MINIOS_PROC_PIDFD_POLL_EXITED : PollState::MINIOS_PROC_PIDFD_POLL_ALIVE;
}

u32 poll(fs::File* file, sched::WaitQueueHead** out_wq) {
    if (out_wq) {
        *out_wq = nullptr;
    }
    if (!file || !file->priv) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    const auto* const state = static_cast<PidFdState*>(file->priv);
    PollSearch search{*state};
    sched::for_each_task(scan_poll, &search);
    if (out_wq) {
        *out_wq = &state->target->changes;
    }
    if (search.state == PollState::MINIOS_PROC_PIDFD_POLL_ALIVE) {
        return 0;
    }
    if (search.state == PollState::MINIOS_PROC_PIDFD_POLL_EXITED) {
        return fs::MINIOS_FS_POLL_IN_MASK;
    }
    return fs::MINIOS_FS_POLL_IN_MASK | fs::MINIOS_FS_POLL_HUP_MASK;
}

void close(fs::File* file) {
    if (!file) {
        return;
    }
    delete static_cast<PidFdState*>(file->priv);
    file->priv = nullptr;
}

i64 ioctl(fs::File* file, u64 request, u64 argument) {
    if (!file || !file->priv) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    fs::NamespaceFileKind kind{};
    switch (request) {
        case MINIOS_PROC_PIDFD_IOCTL_CGROUP_NAMESPACE: {
            kind = fs::NamespaceFileKind::MINIOS_FS_NAMESPACE_CGROUP_KIND;
            break;
        }
        case MINIOS_PROC_PIDFD_IOCTL_IPC_NAMESPACE: {
            kind = fs::NamespaceFileKind::MINIOS_FS_NAMESPACE_IPC_KIND;
            break;
        }
        case MINIOS_PROC_PIDFD_IOCTL_MNT_NAMESPACE: {
            kind = fs::NamespaceFileKind::MINIOS_FS_NAMESPACE_MNT_KIND;
            break;
        }
        case MINIOS_PROC_PIDFD_IOCTL_NET_NAMESPACE: {
            kind = fs::NamespaceFileKind::MINIOS_FS_NAMESPACE_NET_KIND;
            break;
        }
        case MINIOS_PROC_PIDFD_IOCTL_PID_NAMESPACE: {
            kind = fs::NamespaceFileKind::MINIOS_FS_NAMESPACE_PID_KIND;
            break;
        }
        case MINIOS_PROC_PIDFD_IOCTL_PID_FOR_CHILDREN_NAMESPACE: {
            kind = fs::NamespaceFileKind::MINIOS_FS_NAMESPACE_PID_FOR_CHILDREN_KIND;
            break;
        }
        case MINIOS_PROC_PIDFD_IOCTL_TIME_NAMESPACE: {
            kind = fs::NamespaceFileKind::MINIOS_FS_NAMESPACE_TIME_KIND;
            break;
        }
        case MINIOS_PROC_PIDFD_IOCTL_TIME_FOR_CHILDREN_NAMESPACE: {
            kind = fs::NamespaceFileKind::MINIOS_FS_NAMESPACE_TIME_FOR_CHILDREN_KIND;
            break;
        }
        case MINIOS_PROC_PIDFD_IOCTL_USER_NAMESPACE: {
            kind = fs::NamespaceFileKind::MINIOS_FS_NAMESPACE_USER_KIND;
            break;
        }
        case MINIOS_PROC_PIDFD_IOCTL_UTS_NAMESPACE: {
            kind = fs::NamespaceFileKind::MINIOS_FS_NAMESPACE_UTS_KIND;
            break;
        }
        default: {
            return MINIOS_PROC_PIDFD_ENOTTY_CODE;
        }
    }
    if (argument != 0) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    auto* const caller = sched::current();
    if (!caller || !caller->process) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    if (!caller->fd_table) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    i64 error = 0;
    auto* const ns_file = fs::create_pidfd_namespace_file(*file, kind, error);
    if (!ns_file) {
        return error;
    }
    const auto fd = caller->fd_table->alloc_fd_from(ns_file, 0, true);
    if (fd < 0) {
        fs::file_put(ns_file);
        return fd;
    }
    return fd;
}

const fs::FileOps MINIOS_PROC_PIDFD_FILE_OPS = {
    .read = nullptr,
    .write = nullptr,
    .poll = poll,
    .sync = nullptr,
    .close = close,
    .ioctl = ioctl,
};

sched::PidSignalScope resolve_scope(const PidFdState& state, u64 flags) {
    using enum sched::PidSignalScope;
    if (flags == MINIOS_PROC_PIDFD_SIGNAL_THREAD_FLAG) {
        return MINIOS_SCHED_PID_SIGNAL_THREAD;
    }
    if (flags == MINIOS_PROC_PIDFD_SIGNAL_THREAD_GROUP_FLAG) {
        return MINIOS_SCHED_PID_SIGNAL_THREAD_GROUP;
    }
    if (flags == MINIOS_PROC_PIDFD_SIGNAL_PROCESS_GROUP_FLAG) {
        return MINIOS_SCHED_PID_SIGNAL_PROCESS_GROUP;
    }
    return state.thread ? MINIOS_SCHED_PID_SIGNAL_THREAD : MINIOS_SCHED_PID_SIGNAL_THREAD_GROUP;
}

bool single_scope_flag(u64 flags) {
    if (flags & ~MINIOS_PROC_PIDFD_SIGNAL_FLAGS_MASK) {
        return false;
    }
    return flags == 0 || flags == MINIOS_PROC_PIDFD_SIGNAL_THREAD_FLAG ||
           flags == MINIOS_PROC_PIDFD_SIGNAL_THREAD_GROUP_FLAG || flags == MINIOS_PROC_PIDFD_SIGNAL_PROCESS_GROUP_FLAG;
}

}  // namespace

fs::File* create() {
    lib::ScopedOwner<PidFdState> state(new PidFdState());
    if (!state || !state->target) {
        return nullptr;
    }
    auto* const file =
        fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_PIDFD_TYPE, &MINIOS_PROC_PIDFD_FILE_OPS, state.get());
    if (file) {
        (void)state.release();
    }
    return file;
}

bool is_pidfd(const fs::File& file) {
    return file.inode && file.inode->type == fs::InodeType::MINIOS_FS_INODE_PIDFD_TYPE;
}

sched::PidIdentity* identity(const fs::File& file) {
    if (!is_pidfd(file) || !file.priv) {
        return nullptr;
    }
    return static_cast<const PidFdState*>(file.priv)->target.get();
}

i64 open_call(i32 pid, u64 flags) {
    if ((flags & ~(MINIOS_PROC_PIDFD_NONBLOCK_FLAG | MINIOS_PROC_PIDFD_THREAD_FLAG)) != 0) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    if (pid <= 0) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    auto* const task = sched::current();
    if (!task || !task->fd_table) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    lib::ScopedOwner<fs::File, fs::file_put> file(create());
    if (!file) {
        return MINIOS_PROC_PIDFD_ENOMEM_CODE;
    }
    auto& state = *static_cast<PidFdState*>(file->priv);
    state.thread = (flags & MINIOS_PROC_PIDFD_THREAD_FLAG) != 0;
    OpenSearch search{static_cast<u32>(pid), state};
    sched::for_each_task(scan_open, &search);
    if (search.error) {
        return search.error;
    }
    if (state.thread) {
        file->flags |= fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK;
    }
    if (flags & MINIOS_PROC_PIDFD_NONBLOCK_FLAG) {
        file->flags |= fs::MINIOS_FS_PIPE_NONBLOCK_MASK;
    }
    const auto fd = task->fd_table->alloc_fd_from(file.get(), 0, true);
    if (fd < 0) {
        return fd;
    }
    (void)file.release();
    return fd;
}

i64 send_signal_call(fs::File& file, i32 signal, vaddr_t info, u64 flags) {
    if (!is_pidfd(file) || !file.priv) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    if (!single_scope_flag(flags)) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    if (signal < 0 || static_cast<u32>(signal) > MINIOS_PROC_PIDFD_SIGNAL_LIMIT) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    auto* const state = static_cast<PidFdState*>(file.priv);
    sched::SignalInfo payload{};
    const auto has_info = info != 0;
    if (has_info) {
        if (!syscall::copy_from_user(&payload, info, sizeof(payload))) {
            return MINIOS_PROC_PIDFD_EFAULT_CODE;
        }
        if (payload.number != signal) {
            return MINIOS_PROC_PIDFD_EINVAL_CODE;
        }
    }
    const auto scope = resolve_scope(*state, flags);
    auto* const caller = sched::current();
    const auto restricted = payload.code >= 0 || payload.code == MINIOS_PROC_PIDFD_SI_TKILL_CODE;
    if (!has_info) {
        payload.number = signal;
        payload.code = scope == sched::PidSignalScope::MINIOS_SCHED_PID_SIGNAL_THREAD ? MINIOS_PROC_PIDFD_SI_TKILL_CODE
                                                                                      : MINIOS_PROC_PIDFD_SI_USER_CODE;
        const auto tgid = caller ? proc::container::pid_in_namespace(caller->group_leader(), caller->pid_ns) : 0;
        const auto uid = caller && caller->process ? caller->process->uid : 0;
        payload.payload[0] = static_cast<u64>(tgid) | (static_cast<u64>(uid) << 32);
    }
    return sched::signal_pidfd(*state->target, scope, payload, has_info && restricted);
}

i64 getfd_call(fs::File& file, i32 target_fd, u64 flags) {
    if (!is_pidfd(file) || !file.priv) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    if (flags != 0) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    if (target_fd < 0) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    auto* const caller = sched::current();
    if (!caller) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    if (!caller->process || !caller->fd_table) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    const auto* const state = static_cast<PidFdState*>(file.priv);
    struct Search {
        const sched::Task& caller;
        const sched::PidIdentity* target;
        fs::FdTable* files = nullptr;
        i64 error = MINIOS_PROC_PIDFD_ESRCH_CODE;
    } search{*caller, state->target.get()};
    sched::for_each_task(
        [](sched::Task* task, void* raw) {
            auto& query = *static_cast<Search*>(raw);
            if (task->pid_identity != query.target || task->reap_ready) {
                return;
            }
            if (!proc::container::pid_in_namespace(*task, query.caller.pid_ns)) {
                return;
            }
            if (!proc::ptrace::ptrace_may_access(query.caller, *task, true, false)) {
                query.error = MINIOS_PROC_PIDFD_EPERM_CODE;
                return;
            }
            auto& leader = task->group_leader();
            sync::IrqLockGuard guard(leader.state_lock);
            query.files = leader.fd_table;
            if (query.files) {
                fs::fd_table_get(query.files);
                query.error = 0;
            }
        },
        &search);
    if (search.error != 0) {
        return search.error;
    }
    lib::ScopedOwner<fs::FdTable, fs::fd_table_put> table(search.files);
    auto* const duplicate = table->acquire(target_fd);
    if (!duplicate) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    const auto fd = caller->fd_table->alloc_fd_from(duplicate, 0, true);
    if (fd < 0) {
        fs::file_put(duplicate);
        return fd;
    }
    return fd;
}

}  // namespace proc::pidfd
