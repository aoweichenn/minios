#include <fs/vfs.hpp>
#include <proc/container.hpp>
#include <proc/pidfd.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace proc::pidfd {
namespace {

constexpr i64 MINIOS_PROC_PIDFD_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_PIDFD_ESRCH_CODE = -3;
constexpr i64 MINIOS_PROC_PIDFD_EBADF_CODE = -9;
constexpr i64 MINIOS_PROC_PIDFD_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_PIDFD_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_PIDFD_EMFILE_CODE = -24;
constexpr u32 MINIOS_PROC_PIDFD_SIGNAL_LIMIT = 64;
constexpr u64 MINIOS_PROC_PIDFD_CAP_SYS_PTRACE_BIT = 1ULL << 19;

struct PidFdState {
    u32 pid = 0;
};

struct Search {
    u32 pid = 0;
    bool found = false;
};

void find_task(sched::Task* task, void* raw) {
    auto& search = *static_cast<Search*>(raw);
    if (search.found || !task) {
        return;
    }
    if (!task->process) {
        return;
    }
    if (task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE || task->reap_ready) {
        return;
    }
    if (task->leader) {
        return;
    }
    const auto* const caller = sched::current();
    const auto visible = proc::container::pid_in_namespace(*task, caller ? caller->pid_ns : nullptr);
    if (visible == search.pid) {
        search.found = true;
    }
}

bool task_exists(u32 pid) {
    if (!pid) {
        return false;
    }
    Search search{pid, false};
    sched::for_each_task(find_task, &search);
    return search.found;
}

u32 poll(fs::File* file, sched::WaitQueueHead** out_wq) {
    if (out_wq) {
        *out_wq = nullptr;
    }
    if (!file || !file->priv) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    const auto* const state = static_cast<PidFdState*>(file->priv);
    if (!task_exists(state->pid)) {
        return fs::MINIOS_FS_POLL_IN_MASK | fs::MINIOS_FS_POLL_HUP_MASK;
    }
    return 0;
}

void close(fs::File* file) {
    if (!file) {
        return;
    }
    delete static_cast<PidFdState*>(file->priv);
    file->priv = nullptr;
}

const fs::FileOps MINIOS_PROC_PIDFD_FILE_OPS = {
    .read = nullptr,
    .write = nullptr,
    .poll = poll,
    .sync = nullptr,
    .close = close,
};

}  // namespace

fs::File* create(u32 visible_pid) {
    auto* const state = new PidFdState{visible_pid};
    if (!state) {
        return nullptr;
    }
    auto* const file =
        fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_PIDFD_TYPE, &MINIOS_PROC_PIDFD_FILE_OPS, state);
    if (!file) {
        delete state;
        return nullptr;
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

i64 open_call(u32 pid, u64 flags) {
    if (flags != 0 || pid == 0) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    if (!task_exists(pid)) {
        return MINIOS_PROC_PIDFD_ESRCH_CODE;
    }
    auto* const file = create(pid);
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
    if (flags != 0 || info != 0) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    if (signal < 0) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    if (static_cast<u32>(signal) > MINIOS_PROC_PIDFD_SIGNAL_LIMIT) {
        return MINIOS_PROC_PIDFD_EINVAL_CODE;
    }
    const auto* const state = static_cast<PidFdState*>(file.priv);
    if (!task_exists(state->pid)) {
        return MINIOS_PROC_PIDFD_ESRCH_CODE;
    }
    if (signal == 0) {
        return 0;
    }
    const auto result = sched::send_signal(static_cast<i32>(state->pid), static_cast<u32>(signal));
    return result < 0 ? MINIOS_PROC_PIDFD_ESRCH_CODE : 0;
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
    struct Search {
        const sched::Task* caller = nullptr;
        u32 pid = 0;
        i32 target_fd = 0;
        fs::File* file = nullptr;
        i64 error = MINIOS_PROC_PIDFD_ESRCH_CODE;
    } search{caller, static_cast<PidFdState*>(file.priv)->pid, target_fd, nullptr, MINIOS_PROC_PIDFD_ESRCH_CODE};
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
            if (!task->process || task->leader) {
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
