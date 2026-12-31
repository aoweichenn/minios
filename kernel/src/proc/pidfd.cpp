#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <proc/container.hpp>
#include <proc/pidfd.hpp>
#include <proc/syscall.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace proc::pidfd {
namespace {

constexpr i64 MINIOS_PROC_PIDFD_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_PIDFD_ESRCH_CODE = -3;
constexpr i64 MINIOS_PROC_PIDFD_EBADF_CODE = -9;
constexpr i64 MINIOS_PROC_PIDFD_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_PIDFD_EACCES_CODE = -13;
constexpr i64 MINIOS_PROC_PIDFD_ENOTTY_CODE = -25;
constexpr i64 MINIOS_PROC_PIDFD_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_PIDFD_EMFILE_CODE = -24;
constexpr i64 MINIOS_PROC_PIDFD_EFAULT_CODE = -14;
constexpr u32 MINIOS_PROC_PIDFD_SIGNAL_LIMIT = 64;
constexpr u64 MINIOS_PROC_PIDFD_CAP_SYS_PTRACE_BIT = 1ULL << 19;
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

enum class SignalScope : u8 {
    MINIOS_PROC_PIDFD_SCOPE_THREAD,
    MINIOS_PROC_PIDFD_SCOPE_THREAD_GROUP,
    MINIOS_PROC_PIDFD_SCOPE_PROCESS_GROUP,
};

enum class PollState : u8 {
    MINIOS_PROC_PIDFD_POLL_ALIVE,
    MINIOS_PROC_PIDFD_POLL_EXITED,
    MINIOS_PROC_PIDFD_POLL_GONE,
};

struct PidFdState {
    u32 pid = 0;
    bool thread = false;
};

struct OpenSearch {
    u32 pid = 0;
    bool found_any = false;
    bool found_leader = false;
};

void scan_open(sched::Task* task, void* raw) {
    auto& search = *static_cast<OpenSearch*>(raw);
    if (!task || !task->process) {
        return;
    }
    if (task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE || task->reap_ready) {
        return;
    }
    const auto* const caller = sched::current();
    if (!caller) {
        return;
    }
    const auto visible = proc::container::pid_in_namespace(*task, caller->pid_ns);
    if (visible != search.pid) {
        return;
    }
    search.found_any = true;
    if (!task->leader) {
        search.found_leader = true;
    }
}

struct PollSearch {
    u32 pid = 0;
    bool thread = false;
    PollState state = PollState::MINIOS_PROC_PIDFD_POLL_GONE;
    sched::Process* process = nullptr;
};

void scan_poll(sched::Task* task, void* raw) {
    auto& search = *static_cast<PollSearch*>(raw);
    if (!task || !task->process) {
        return;
    }
    if (search.state != PollState::MINIOS_PROC_PIDFD_POLL_GONE) {
        return;
    }
    const auto* const caller = sched::current();
    if (!caller) {
        return;
    }
    if (proc::container::pid_in_namespace(*task, caller->pid_ns) != search.pid) {
        return;
    }
    if (search.thread) {
        search.process = task->process;
        if (task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE || task->reap_ready) {
            search.state = PollState::MINIOS_PROC_PIDFD_POLL_EXITED;
            return;
        }
        search.state = PollState::MINIOS_PROC_PIDFD_POLL_ALIVE;
        return;
    }
    if (task->leader) {
        return;
    }
    search.process = task->process;
    if (task->active_members.load() > 0) {
        search.state = PollState::MINIOS_PROC_PIDFD_POLL_ALIVE;
        return;
    }
    search.state = PollState::MINIOS_PROC_PIDFD_POLL_EXITED;
}

u32 poll(fs::File* file, sched::WaitQueueHead** out_wq) {
    if (out_wq) {
        *out_wq = nullptr;
    }
    if (!file || !file->priv) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    const auto* const state = static_cast<PidFdState*>(file->priv);
    PollSearch search{state->pid, state->thread, PollState::MINIOS_PROC_PIDFD_POLL_GONE, nullptr};
    sched::for_each_task(scan_poll, &search);
    if (out_wq && search.process) {
        *out_wq = &search.process->changes;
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

struct TargetSearch {
    u32 pid = 0;
    bool found = false;
    u32 tgid = 0;
    u32 pgid = 0;
    sched::Task* task = nullptr;
};

void scan_target(sched::Task* task, void* raw) {
    auto& search = *static_cast<TargetSearch*>(raw);
    if (!task || !task->process) {
        return;
    }
    if (search.found) {
        return;
    }
    if (task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE || task->reap_ready) {
        return;
    }
    const auto* const caller = sched::current();
    if (!caller) {
        return;
    }
    if (proc::container::pid_in_namespace(*task, caller->pid_ns) != search.pid) {
        return;
    }
    search.found = true;
    search.tgid = proc::container::pid_in_namespace(task->group_leader(), caller->pid_ns);
    search.pgid = task->process->pgid;
    search.task = task;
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
    const auto* const state = static_cast<PidFdState*>(file->priv);
    TargetSearch target{state->pid, false, 0, 0, nullptr};
    sched::for_each_task(scan_target, &target);
    if (!target.found || !target.task) {
        return MINIOS_PROC_PIDFD_ESRCH_CODE;
    }
    if (!target.task->process) {
        return MINIOS_PROC_PIDFD_ESRCH_CODE;
    }
    auto* const caller = sched::current();
    if (!caller || !caller->process) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    if (!caller->fd_table) {
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    const auto* const caller_process = caller->process;
    const auto permitted = caller_process->uid == 0 || target.task->process->uid == caller_process->uid ||
                           (caller_process->cap_effective & MINIOS_PROC_PIDFD_CAP_SYS_PTRACE_BIT) != 0;
    if (!permitted) {
        return MINIOS_PROC_PIDFD_EACCES_CODE;
    }
    auto* const ns_file = fs::create_task_namespace_file(*target.task, kind);
    if (!ns_file) {
        return MINIOS_PROC_PIDFD_ENOMEM_CODE;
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

SignalScope resolve_scope(const PidFdState& state, u64 flags) {
    if (flags == MINIOS_PROC_PIDFD_SIGNAL_THREAD_FLAG) {
        return SignalScope::MINIOS_PROC_PIDFD_SCOPE_THREAD;
    }
    if (flags == MINIOS_PROC_PIDFD_SIGNAL_THREAD_GROUP_FLAG) {
        return SignalScope::MINIOS_PROC_PIDFD_SCOPE_THREAD_GROUP;
    }
    if (flags == MINIOS_PROC_PIDFD_SIGNAL_PROCESS_GROUP_FLAG) {
        return SignalScope::MINIOS_PROC_PIDFD_SCOPE_PROCESS_GROUP;
    }
    return state.thread ? SignalScope::MINIOS_PROC_PIDFD_SCOPE_THREAD
                        : SignalScope::MINIOS_PROC_PIDFD_SCOPE_THREAD_GROUP;
}

bool single_scope_flag(u64 flags) {
    if (flags & ~MINIOS_PROC_PIDFD_SIGNAL_FLAGS_MASK) {
        return false;
    }
    return flags == 0 || flags == MINIOS_PROC_PIDFD_SIGNAL_THREAD_FLAG ||
           flags == MINIOS_PROC_PIDFD_SIGNAL_THREAD_GROUP_FLAG || flags == MINIOS_PROC_PIDFD_SIGNAL_PROCESS_GROUP_FLAG;
}

}  // namespace

fs::File* create(u32 visible_pid, bool thread, bool nonblocking) {
    auto* const state = new PidFdState{visible_pid, thread};
    if (!state) {
        return nullptr;
    }
    auto* const file =
        fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_PIDFD_TYPE, &MINIOS_PROC_PIDFD_FILE_OPS, state);
    if (!file) {
        delete state;
        return nullptr;
    }
    if (thread) {
        file->flags |= fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK;
    }
    if (nonblocking) {
        file->flags |= fs::MINIOS_FS_PIPE_NONBLOCK_MASK;
    }
    return file;
}

void set_pid(fs::File& file, u32 visible_pid) {
    if (!file.inode || file.inode->type != fs::InodeType::MINIOS_FS_INODE_PIDFD_TYPE) {
        return;
    }
    if (file.priv) {
        static_cast<PidFdState*>(file.priv)->pid = visible_pid;
    }
}

bool is_pidfd(const fs::File& file) {
    return file.inode && file.inode->type == fs::InodeType::MINIOS_FS_INODE_PIDFD_TYPE;
}

bool describe(const fs::File& file, u32& visible_pid, bool& thread) {
    if (!is_pidfd(file) || !file.priv) {
        return false;
    }
    const auto* const state = static_cast<const PidFdState*>(file.priv);
    visible_pid = state->pid;
    thread = state->thread;
    return true;
}

i64 open_call(i32 pid, u64 flags) {
    if ((flags & ~(MINIOS_PROC_PIDFD_NONBLOCK_FLAG | MINIOS_PROC_PIDFD_THREAD_FLAG)) != 0) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    if (pid <= 0) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    const auto thread = (flags & MINIOS_PROC_PIDFD_THREAD_FLAG) != 0;
    OpenSearch search{static_cast<u32>(pid), false, false};
    sched::for_each_task(scan_open, &search);
    if (!search.found_any) {
        return MINIOS_PROC_PIDFD_ESRCH_CODE;
    }
    if (!thread && !search.found_leader) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    auto* const file = create(static_cast<u32>(pid), thread, (flags & MINIOS_PROC_PIDFD_NONBLOCK_FLAG) != 0);
    if (!file) {
        return MINIOS_PROC_PIDFD_ENOMEM_CODE;
    }
    auto* const task = sched::current();
    if (!task || !task->fd_table) {
        fs::file_put(file);
        return MINIOS_PROC_PIDFD_EBADF_CODE;
    }
    const auto fd = task->fd_table->alloc_fd_from(file, 0, true);
    if (fd < 0) {
        fs::file_put(file);
        return MINIOS_PROC_PIDFD_EMFILE_CODE;
    }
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
    TargetSearch target{state->pid, false, 0, 0, nullptr};
    sched::for_each_task(scan_target, &target);
    if (!target.found) {
        return MINIOS_PROC_PIDFD_ESRCH_CODE;
    }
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
    const auto caller_pid = caller ? caller->visible_pid() : 0;
    const auto forbidden_code = payload.code >= 0 || payload.code == MINIOS_PROC_PIDFD_SI_TKILL_CODE;
    if (has_info && forbidden_code) {
        const auto self = caller_pid == state->pid;
        if (!self) {
            return MINIOS_PROC_PIDFD_EPERM_CODE;
        }
        if (scope == SignalScope::MINIOS_PROC_PIDFD_SCOPE_PROCESS_GROUP) {
            return MINIOS_PROC_PIDFD_EPERM_CODE;
        }
    }
    if (signal == 0) {
        return 0;
    }
    if (!has_info) {
        payload.number = signal;
        payload.code = scope == SignalScope::MINIOS_PROC_PIDFD_SCOPE_THREAD ? MINIOS_PROC_PIDFD_SI_TKILL_CODE
                                                                            : MINIOS_PROC_PIDFD_SI_USER_CODE;
        const auto tgid = caller ? proc::container::pid_in_namespace(caller->group_leader(), caller->pid_ns) : 0;
        const auto uid = caller && caller->process ? caller->process->uid : 0;
        payload.payload[0] = static_cast<u64>(tgid) | (static_cast<u64>(uid) << 32);
    }
    i64 result = 0;
    if (scope == SignalScope::MINIOS_PROC_PIDFD_SCOPE_THREAD) {
        result = sched::send_signal_siginfo(static_cast<i32>(target.tgid), static_cast<u32>(signal),
                                            static_cast<i32>(state->pid), payload);
    } else if (scope == SignalScope::MINIOS_PROC_PIDFD_SCOPE_THREAD_GROUP) {
        result = sched::send_signal_siginfo(static_cast<i32>(target.tgid), static_cast<u32>(signal), 0, payload);
    } else {
        result = sched::send_signal_siginfo(-static_cast<i32>(target.pgid), static_cast<u32>(signal), 0, payload);
    }
    return result < 0 ? result : 0;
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
        const sched::Task* caller = nullptr;
        u32 pid = 0;
        bool thread = false;
        i32 target_fd = 0;
        fs::File* file = nullptr;
        i64 error = MINIOS_PROC_PIDFD_ESRCH_CODE;
    } search{caller, state->pid, state->thread, target_fd, nullptr, MINIOS_PROC_PIDFD_ESRCH_CODE};
    sched::for_each_task(
        [](sched::Task* task, void* raw) {
            auto& state = *static_cast<Search*>(raw);
            if (state.file) {
                return;
            }
            if (state.error != MINIOS_PROC_PIDFD_ESRCH_CODE || !task) {
                return;
            }
            if (!state.caller || !state.caller->process) {
                state.error = MINIOS_PROC_PIDFD_EBADF_CODE;
                return;
            }
            if (!task->process) {
                return;
            }
            if (!state.thread && task->leader) {
                return;
            }
            if (task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE || task->reap_ready) {
                return;
            }
            const auto visible = proc::container::pid_in_namespace(*task, state.caller->pid_ns);
            if (visible != state.pid) {
                return;
            }
            const auto* const caller_process = state.caller->process;
            const auto permitted = caller_process->uid == 0 || task->process->uid == caller_process->uid ||
                                   (caller_process->cap_effective & MINIOS_PROC_PIDFD_CAP_SYS_PTRACE_BIT) != 0;
            if (!permitted) {
                state.error = MINIOS_PROC_PIDFD_EPERM_CODE;
                return;
            }
            if (!task->fd_table) {
                state.error = MINIOS_PROC_PIDFD_EBADF_CODE;
                return;
            }
            state.file = task->fd_table->acquire(state.target_fd);
            state.error = state.file ? 0 : MINIOS_PROC_PIDFD_EBADF_CODE;
        },
        &search);
    if (search.error != 0) {
        return search.error;
    }
    const auto fd = caller->fd_table->alloc_fd_from(search.file, 0, true);
    if (fd < 0) {
        fs::file_put(search.file);
        return fd;
    }
    return fd;
}

}  // namespace proc::pidfd
