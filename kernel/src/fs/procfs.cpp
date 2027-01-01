#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <fs/detail/nsfs.hpp>
#include <fs/detail/proc_maps.hpp>
#include <fs/page_cache.hpp>
#include <fs/verity.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/kasan.hpp>
#include <mm/slub.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <net/ipsec.hpp>
#include <proc/container.hpp>
#include <proc/coredump.hpp>
#include <proc/detail/linux_lock.hpp>
#include <proc/ipc.hpp>
#include <proc/pidfd.hpp>
#include <proc/ptrace.hpp>
#include <proc/seccomp.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace fs {

namespace {

enum class ProcEntryKind : u8 {
    MINIOS_FS_PROCFS_ROOT_KIND = 0,
    MINIOS_FS_PROCFS_MEM_INFO_KIND = 1,
    MINIOS_FS_PROCFS_STAT_KIND = 2,
    MINIOS_FS_PROCFS_MOUNTS_KIND = 3,
    MINIOS_FS_PROCFS_VM_STAT_KIND = 4,
    MINIOS_FS_PROCFS_CGROUPS_KIND = 5,
    MINIOS_FS_PROCFS_STATUS_KIND = 6,
    MINIOS_FS_PROCFS_PID_DIR_KIND = 7,
    MINIOS_FS_PROCFS_MAPS_KIND = 8,
    MINIOS_FS_PROCFS_LIMITS_KIND = 9,
    MINIOS_FS_PROCFS_FD_DIR_KIND = 10,
    MINIOS_FS_PROCFS_FD_LINK_KIND = 11,
    MINIOS_FS_PROCFS_UID_MAP_KIND = 12,
    MINIOS_FS_PROCFS_GID_MAP_KIND = 13,
    MINIOS_FS_PROCFS_SETGROUPS_KIND = 14,
    MINIOS_FS_PROCFS_CMDLINE_KIND = 15,
    MINIOS_FS_PROCFS_STAT_KIND_PID = 16,
    MINIOS_FS_PROCFS_FDINFO_DIR_KIND = 17,
    MINIOS_FS_PROCFS_FDINFO_FILE_KIND = 18,
    MINIOS_FS_PROCFS_COMM_KIND = 19,
    MINIOS_FS_PROCFS_ENVIRON_KIND = 20,
    MINIOS_FS_PROCFS_NS_DIR_KIND = 21,
    MINIOS_FS_PROCFS_NS_LINK_KIND = 22,
    MINIOS_FS_PROCFS_OOM_SCORE_ADJ_KIND = 23,
    MINIOS_FS_PROCFS_TIMER_SLACK_NS_KIND = 24,
    MINIOS_FS_PROCFS_STATM_KIND = 25,
    MINIOS_FS_PROCFS_OOM_SCORE_KIND = 26,
    MINIOS_FS_PROCFS_COREDUMP_FILTER_KIND = 27,
    MINIOS_FS_PROCFS_WCHAN_KIND = 31,
    MINIOS_FS_PROCFS_AUXV_KIND = 34,
    MINIOS_FS_PROCFS_CWD_KIND = 35,
    MINIOS_FS_PROCFS_ROOT_LINK_KIND = 36,
    MINIOS_FS_PROCFS_EXE_KIND = 37,
    MINIOS_FS_PROCFS_UPTIME_KIND = 38,
    MINIOS_FS_PROCFS_VERSION_KIND = 39,
    MINIOS_FS_PROCFS_FILESYSTEMS_KIND = 40,
    MINIOS_FS_PROCFS_SYS_DIR_KIND = 41,
    MINIOS_FS_PROCFS_SYS_KERNEL_DIR_KIND = 42,
    MINIOS_FS_PROCFS_HOSTNAME_KIND = 43,
    MINIOS_FS_PROCFS_DOMAINNAME_KIND = 44,
    MINIOS_FS_PROCFS_TIMENS_OFFSETS_KIND = 45,
    MINIOS_FS_PROCFS_CGROUP_PID_KIND = 49,
    MINIOS_FS_PROCFS_CORE_PATTERN_KIND = 50,
    MINIOS_FS_PROCFS_CORE_USES_PID_KIND = 51,
    MINIOS_FS_PROCFS_LOCKS_KIND = 52,
    MINIOS_FS_PROCFS_MOUNTINFO_KIND = 53,
    MINIOS_FS_PROCFS_PID_MOUNTS_KIND = 54,
    MINIOS_FS_PROCFS_SECCOMP_AUDIT_KIND = 55,
    MINIOS_FS_PROCFS_SYS_SECCOMP_DIR_KIND = 56,
    MINIOS_FS_PROCFS_SECCOMP_ACTIONS_AVAIL_KIND = 57,
    MINIOS_FS_PROCFS_SECCOMP_ACTIONS_LOGGED_KIND = 58,
    MINIOS_FS_PROCFS_TASK_DIR_KIND = 60,
    MINIOS_FS_PROCFS_SYS_FS_DIR_KIND = 61,
    MINIOS_FS_PROCFS_SYS_FS_VERITY_DIR_KIND = 62,
    MINIOS_FS_PROCFS_FS_VERITY_REQUIRE_SIGNATURES_KIND = 63,
    MINIOS_FS_PROCFS_NET_DIR_KIND = 64,
    MINIOS_FS_PROCFS_XFRM_STATE_KIND = 65,
    MINIOS_FS_PROCFS_SYS_YAMA_DIR_KIND = 66,
    MINIOS_FS_PROCFS_YAMA_PTRACE_SCOPE_KIND = 67,
    MINIOS_FS_PROCFS_SCHEDSTAT_KIND = 68,
    MINIOS_FS_PROCFS_SYS_VM_DIR_KIND = 69,
    MINIOS_FS_PROCFS_NR_HUGEPAGES_KIND = 70,
    MINIOS_FS_PROCFS_NR_OVERCOMMIT_HUGEPAGES_KIND = 71,
    MINIOS_FS_PROCFS_SYS_NET_DIR_KIND = 72,
    MINIOS_FS_PROCFS_SYS_IPV4_DIR_KIND = 73,
    MINIOS_FS_PROCFS_SYS_IPV6_DIR_KIND = 74,
    MINIOS_FS_PROCFS_SYS_IPV6_CONF_KIND = 75,
    MINIOS_FS_PROCFS_SYS_IPV6_ALL_KIND = 76,
    MINIOS_FS_PROCFS_IPV4_FORWARD_KIND = 77,
    MINIOS_FS_PROCFS_IPV6_FORWARD_KIND = 78,
    MINIOS_FS_PROCFS_IPV6_MC_FORWARD_KIND = 79,
    MINIOS_FS_PROCFS_SYSVIPC_DIR_KIND = 80,
    MINIOS_FS_PROCFS_SYSVIPC_MSG_KIND = 81,
    MINIOS_FS_PROCFS_SYSVIPC_SEM_KIND = 82,
    MINIOS_FS_PROCFS_SYSVIPC_SHM_KIND = 83,
    MINIOS_FS_PROCFS_IO_KIND = 84,
    MINIOS_FS_PROCFS_TID_DIR_KIND = 85,
    MINIOS_FS_PROCFS_SELF_LINK_KIND = 86,
    MINIOS_FS_PROCFS_THREAD_SELF_LINK_KIND = 87,
    MINIOS_FS_PROCFS_CHILDREN_KIND = 88,
    MINIOS_FS_PROCFS_OOM_ADJ_KIND = 89,
    MINIOS_FS_PROCFS_PERSONALITY_KIND = 90,
    MINIOS_FS_PROCFS_SYSCALL_KIND = 91,
    MINIOS_FS_PROCFS_SMAPS_KIND = 92,
    MINIOS_FS_PROCFS_SMAPS_ROLLUP_KIND = 93,
};

constexpr char MINIOS_FS_PROCFS_SMAPS_NAME[] = "smaps";
constexpr char MINIOS_FS_PROCFS_SMAPS_ROLLUP_NAME[] = "smaps_rollup";

bool maps_kind(ProcEntryKind kind) {
    const auto detailed =
        kind == ProcEntryKind::MINIOS_FS_PROCFS_SMAPS_KIND || kind == ProcEntryKind::MINIOS_FS_PROCFS_SMAPS_ROLLUP_KIND;
    return detailed || kind == ProcEntryKind::MINIOS_FS_PROCFS_MAPS_KIND;
}

constexpr char MINIOS_FS_PROCFS_PERSONALITY_NAME[] = "personality";
constexpr char MINIOS_FS_PROCFS_SYSCALL_NAME[] = "syscall";
constexpr u32 MINIOS_FS_PROCFS_OWNER_READ_MODE = 0400;
constexpr char MINIOS_FS_PROCFS_OOM_LEGACY_NAME[] = "oom_adj";
constexpr i32 MINIOS_FS_PROCFS_OOM_LEGACY_MAX = 15;
constexpr i32 MINIOS_FS_PROCFS_OOM_LEGACY_DISABLE = -17;
constexpr usize MINIOS_FS_PROCFS_OOM_WRITE_BYTES = 12;

bool oom_setting(ProcEntryKind kind) {
    return kind == ProcEntryKind::MINIOS_FS_PROCFS_OOM_ADJ_KIND ||
           kind == ProcEntryKind::MINIOS_FS_PROCFS_OOM_SCORE_ADJ_KIND;
}

constexpr char MINIOS_FS_PROCFS_PID_IO_NAME[] = "io";
constexpr char MINIOS_FS_PROCFS_CHILDREN_NAME[] = "children";
constexpr char MINIOS_FS_PROCFS_TASK_NAME[] = "task";
constexpr u64 MINIOS_FS_PROCFS_SYS_VM_INO = 126;
constexpr u64 MINIOS_FS_PROCFS_NR_HUGEPAGES_INO = 127;
constexpr u64 MINIOS_FS_PROCFS_NR_OVERCOMMIT_HUGEPAGES_INO = 128;
constexpr char MINIOS_FS_PROCFS_SYS_VM_NAME[] = "vm";
constexpr char MINIOS_FS_PROCFS_NR_HUGEPAGES_NAME[] = "nr_hugepages";
constexpr char MINIOS_FS_PROCFS_NR_OVERCOMMIT_HUGEPAGES_NAME[] = "nr_overcommit_hugepages";

bool huge_pool_setting(ProcEntryKind kind) {
    return kind == ProcEntryKind::MINIOS_FS_PROCFS_NR_HUGEPAGES_KIND ||
           kind == ProcEntryKind::MINIOS_FS_PROCFS_NR_OVERCOMMIT_HUGEPAGES_KIND;
}

constexpr usize MINIOS_FS_PROCFS_BUFFER_BYTES = 4096;
constexpr u64 MINIOS_FS_PROCFS_KIB_BYTES = 1024;
constexpr u64 MINIOS_FS_PROCFS_HUGETLB_KIB = mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES / MINIOS_FS_PROCFS_KIB_BYTES;
constexpr u64 MINIOS_FS_PROCFS_PAGE_KIB = mm::MINIOS_MM_PAGE_SIZE_BYTES / MINIOS_FS_PROCFS_KIB_BYTES;
constexpr usize MINIOS_FS_PROCFS_PID_INLINE_COUNT = 64;
constexpr char MINIOS_FS_PROCFS_SELF_LINK_NAME[] = "self";
constexpr char MINIOS_FS_PROCFS_THREAD_SELF_LINK_NAME[] = "thread-self";
constexpr u64 MINIOS_FS_PROCFS_SELF_LINK_INO = 144;
constexpr u64 MINIOS_FS_PROCFS_THREAD_SELF_LINK_INO = 145;
constexpr u64 MINIOS_FS_PROCFS_SYSVIPC_DIR_INO = 140;
constexpr char MINIOS_FS_PROCFS_SYSVIPC_DIR_NAME[] = "sysvipc";
constexpr usize MINIOS_FS_PROCFS_LOCK_ENTRY_LIMIT = 64;
constexpr u32 MINIOS_FS_PROCFS_KEY_KIND_SHIFT = 56;
constexpr u32 MINIOS_FS_PROCFS_KEY_PID_SHIFT = 24;
constexpr u64 MINIOS_FS_PROCFS_KEY_PID_MASK = UINT32_MAX;
constexpr u64 MINIOS_FS_PROCFS_KEY_AUX_MASK = (1ULL << MINIOS_FS_PROCFS_KEY_PID_SHIFT) - 1;
static_assert(FdTable::MINIOS_FS_FD_HARD_LIMIT - 1 <= MINIOS_FS_PROCFS_KEY_AUX_MASK);
constexpr u64 MINIOS_FS_PROCFS_TIME_NS_PER_HUNDREDTH = 10'000'000ULL;
struct Snapshot {
    char bytes[MINIOS_FS_PROCFS_BUFFER_BYTES]{};
    usize size = 0;
};

usize proc_key(ProcEntryKind kind, u32 pid = 0, u32 aux = 0) {
    return (static_cast<usize>(kind) << MINIOS_FS_PROCFS_KEY_KIND_SHIFT) |
           ((static_cast<usize>(pid) & MINIOS_FS_PROCFS_KEY_PID_MASK) << MINIOS_FS_PROCFS_KEY_PID_SHIFT) |
           (static_cast<usize>(aux) & MINIOS_FS_PROCFS_KEY_AUX_MASK);
}

ProcEntryKind proc_key_kind(const Inode* inode) {
    const auto value = reinterpret_cast<usize>(inode->fs_priv);
    return static_cast<ProcEntryKind>(value >> MINIOS_FS_PROCFS_KEY_KIND_SHIFT);
}

u32 proc_key_pid(const Inode* inode) {
    const auto value = reinterpret_cast<usize>(inode->fs_priv);
    return static_cast<u32>((value >> MINIOS_FS_PROCFS_KEY_PID_SHIFT) & MINIOS_FS_PROCFS_KEY_PID_MASK);
}

u32 proc_key_aux(const Inode* inode) {
    const auto value = reinterpret_cast<usize>(inode->fs_priv);
    return static_cast<u32>(value & MINIOS_FS_PROCFS_KEY_AUX_MASK);
}

struct StatUsage {
    bool thread;
    sched::ResourceUsage own{};
    sched::ResourceUsage children{};
    mm::ImageLayout layout{};
};

struct StatusInfo {
    bool present = false;
    bool kernel_thread = false;
    bool core_dumping = false;
    usize fd_capacity = 0;
    usize table_pages = 0;
    char name[sched::MINIOS_SCHED_TASK_NAME_BYTES]{};
    sched::TaskState state = sched::TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    u32 pid = 0;
    u32 tgid = 0;
    u32 ppid = 0;
    i32 exit_signal = 0;
    u32 tracer = 0;
    bool tracing_stop = false;
    bool job_stop = false;
    u32 levels = 0;
    u32 namespace_pids[sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT + 1]{};
    u32 namespace_tgids[sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT + 1]{};
    u32 namespace_pgids[sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT + 1]{};
    u32 namespace_sids[sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT + 1]{};
    u64 pending = 0;
    u64 shared_pending = 0;
    u64 blocked = 0;
    u64 ignored = 0;
    u64 caught = 0;
    u32 uid = 0;
    u32 euid = 0;
    u32 suid = 0;
    u32 fsuid = 0;
    u32 gid = 0;
    u32 egid = 0;
    u32 sgid = 0;
    u32 fsgid = 0;
    u32 umask = 0;
    u32 group_count = 0;
    u32 groups[sched::MINIOS_PROC_CRED_GROUP_LIMIT]{};
    u64 cap_inheritable = 0;
    u64 cap_permitted = 0;
    u64 cap_effective = 0;
    u64 cap_bounding = 0;
    u64 cap_ambient = 0;
    u32 threads = 1;
    bool no_new_privs = false;
    u32 seccomp = 0;
    u32 seccomp_filters = 0;
    arch::CpuMask cpus{};
    mm::MappingStats memory{};
    u64 rss_pages = 0;
    u64 peak_rss_pages = 0;
    u64 swap_pages = 0;
    u64 hugetlb_kib = 0;
    bool thp_enabled = false;
    StatUsage* usage = nullptr;  // Only stat needs a group-wide sample.
    u64 start_tick = 0;
    u32 last_cpu = 0;
    i32 exit_code = 0;
    sched::ScheduleStats schedule{};
};

u32 task_parent_pid(const sched::Task* task, const proc::PidNamespace* viewer_ns) {
    if (!task) {
        return 0;
    }
    const auto* const process = task->process;
    if (!process) {
        return task->pid_ns == viewer_ns ? task->visible_ppid() : 0;
    }
    if (process->adopted) {
        return 1;
    }
    if (process->parent && process->parent->owner) {
        return proc::container::pid_in_namespace(*process->parent->owner, viewer_ns);
    }
    return task->pid_ns == viewer_ns ? task->visible_ppid() : 0;
}

// The task registry pins the tracer, handler table, and thread group while
// taking this snapshot. Never follow those pointers after dropping the lock.
void capture_signals(const sched::Task& task, StatusInfo& info, const proc::PidNamespace* viewer_ns) {
    if (task.ptrace_tracer && task.ptrace_tracer->owner) {
        info.tracer = proc::container::pid_in_namespace(*task.ptrace_tracer->owner, viewer_ns);
    }
    info.tracing_stop = task.ptrace_stopped;
    if (task.signals) {
        info.pending = task.signals->thread_pending.load();
        info.blocked = task.signals->signal_mask.load();
    }
    const auto& process = *task.process;
    info.job_stop = process.stopped.load();
    info.shared_pending = process.pending.load();
    if (!process.handlers) {
        return;
    }
    for (u32 index = 0; index < sched::MINIOS_SCHED_SIGNAL_NUMBER_LIMIT; ++index) {
        const auto handler = process.handlers->actions[index].handler;
        const auto bit = sched::signal_bit(index + 1);
        if (handler == sched::MINIOS_SCHED_SIGNAL_IGNORE_HANDLER) {
            info.ignored |= bit;
        } else if (handler) {
            info.caught |= bit;
        }
    }
}

void capture_status(sched::Task* task, StatusInfo& info, const proc::PidNamespace* viewer_ns, mm::MmStruct** space) {
    if (!task) {
        return;
    }
    info.present = true;
    info.cpus = proc::container::task_cpus(*task);
    {
        sync::IrqLockGuard guard(task->state_lock);
        if (space) {
            *space = task->mm;
            mm::mm_get(*space);
        }
        memcpy(info.name, task->name, sizeof(info.name));
        info.start_tick = task->start_tick;
        info.last_cpu = task->last_cpu;
        info.exit_code = task->exit_code;
        info.state = task->state;
        info.kernel_thread = !task->is_user;
        info.schedule = task->schedule_stats;
        info.schedule.running_us = info.schedule.runtime_us(arch::timer::microseconds());
        info.schedule.running = false;
    }
    info.pid = proc::container::pid_in_namespace(*task, viewer_ns);
    const auto& leader = task->group_leader();
    info.tgid = proc::container::pid_in_namespace(leader, viewer_ns);
    info.ppid = task_parent_pid(task, viewer_ns);
    const auto first = viewer_ns ? viewer_ns->level : 0;
    const auto last = task->pid_ns ? task->pid_ns->level : 0;
    for (auto level = first; level <= last && level <= sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT; ++level) {
        info.namespace_pids[info.levels] = level == first ? info.pid : task->pid_by_level[level];
        info.namespace_tgids[info.levels] = level == first ? info.tgid : leader.pid_by_level[level];
        ++info.levels;
    }
    const auto* const process = task->process;
    if (info.usage) {
        auto& usage = *info.usage;
        const auto individual = usage.thread || task->leader;
        usage.own = individual || !process ? task->resource_usage() : process->resource_usage_locked();
        if (process) {
            usage.children = process->children_usage;
        }
    }
    if (!process) {
        return;
    }
    info.exit_signal = task->leader ? -1 : static_cast<i32>(process->exit_signal);
    auto* ns = task->pid_ns;
    for (auto index = info.levels; index; --index) {
        info.namespace_pgids[index - 1] = process->pgid.visible(ns);
        info.namespace_sids[index - 1] = process->sid.visible(ns);
        ns = ns ? ns->parent : nullptr;
    }
    capture_signals(*task, info, viewer_ns);
    info.umask = process->fs->umask;
    info.core_dumping = process->active_core_dumps.load() != 0;
    {
        sync::IrqLockGuard guard(task->credential_lock);
        const auto& cred = task->credentials;
        info.uid = cred.uid;
        info.euid = cred.euid;
        info.suid = cred.suid;
        info.fsuid = cred.fsuid;
        info.gid = cred.gid;
        info.egid = cred.egid;
        info.sgid = cred.sgid;
        info.fsgid = cred.fsgid;
        info.group_count = cred.group_count;
        memcpy(info.groups, cred.groups, sizeof(info.groups));
        info.cap_inheritable = cred.cap_inheritable;
        info.cap_permitted = cred.cap_permitted;
        info.cap_effective = cred.cap_effective;
        info.cap_bounding = cred.cap_bounding;
        info.cap_ambient = cred.cap_ambient;
    }
    if (process->owner) {
        info.threads = process->owner->workers.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) + 1;
    }
    info.no_new_privs = task->no_new_privs;
    proc::seccomp::snapshot_status(task->seccomp, info.seccomp, info.seccomp_filters);
}

// Run a nonblocking operation without exposing a borrowed task or user
// namespace outside the registry. Namespace replacement uses the same lock.
template<typename Predicate, typename Action>
bool visit_task(Predicate matches, Action action) {
    struct Query {
        Predicate& matches;
        Action& visit;
        bool found = false;
    } query{matches, action};
    sched::for_each_task(
        [](sched::Task* task, void* raw) {
            auto& request = *static_cast<Query*>(raw);
            if (request.found || !request.matches(*task)) {
                return;
            }
            request.found = true;
            request.visit(*task);
        },
        &query);
    return query.found;
}

// Numeric lookup is only for path resolution and open. A bound file
// matches the retained PID identity, even when read by another process.
struct ProcTarget {
    u32 number;
    const sched::PidIdentity* identity = nullptr;
    bool found = false;
    i64 error = 0;

    template<typename Action>
    bool visit(Action action) {
        const auto* const viewer = sched::current();
        const auto* const ns = viewer ? viewer->pid_ns : nullptr;
        this->found = visit_task(
            [&](const sched::Task& task) {
                if (this->identity) {
                    return task.pid_identity == this->identity;
                }
                return this->number ? proc::container::pid_in_namespace(task, ns) == this->number : &task == viewer;
            },
            action);
        return this->found;
    }

    template<typename Action>
    bool visit_process(Action action) {
        bool present = false;
        this->visit([&](sched::Task& task) {
            if (task.process) {
                action(task);
                present = true;
            }
        });
        return present;
    }

    // Authorization and the snapshot use the same live identity. Refuse
    // transiently while exec is installing credentials and the new image.
    template<typename Action>
    void visit_trace(Action action) {
        const auto* const caller = sched::current();
        this->visit_process([&](const sched::Task& task) {
            if (task.process->executing) {
                this->error = static_cast<i64>(FileError::MINIOS_FS_ERROR_AGAIN_CODE);
                return;
            }
            if (!caller || !proc::ptrace::ptrace_may_access(*caller, task, true, true)) {
                this->error = static_cast<i64>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
                return;
            }
            action(task);
        });
    }
};

template<typename Action>
bool visit_visible_process(u32 pid, Action action) {
    return ProcTarget{pid}.visit_process(action);
}

bool status_task_exists(u32 pid) {
    return ProcTarget{pid}.visit([](const sched::Task&) {});
}

// Pin under registry and publication locks; take table and mm locks only
// after dropping both. Threads borrow their leader's file table.
using AddressSpace = lib::ScopedOwner<mm::MmStruct, mm::mm_put>;
using FileTable = lib::ScopedOwner<FdTable, fd_table_put>;

FdTable* retain_files(sched::Task& task) {
    auto& leader = task.group_leader();
    sync::IrqLockGuard guard(leader.state_lock);
    fd_table_get(leader.fd_table);
    return leader.fd_table;
}

FileTable pin_file_table(ProcTarget& query, sched::ProcessLimits* limits = nullptr) {
    FdTable* files = nullptr;
    query.visit([&](sched::Task& task) {
        if (limits && task.process) {
            *limits = task.process->resource_limits();
        }
        files = retain_files(task);
    });
    return FileTable(files);
}

FileTable pin_file_table(u32 pid) {
    ProcTarget query{pid};
    return pin_file_table(query);
}

AddressSpace pin_address_space(ProcTarget& query) {
    mm::MmStruct* space = nullptr;
    query.visit([&](const sched::Task& task) {
        sync::IrqLockGuard guard(task.state_lock);
        space = task.mm;
        mm::mm_get(space);
    });
    return AddressSpace(space);
}

void read_task_status(ProcTarget& query, StatusInfo& info, bool include_tables = false) {
    const auto* const viewer = sched::current();
    FdTable* pinned = nullptr;
    mm::MmStruct* mapping = nullptr;
    bool show_layout = false;
    query.visit([&](sched::Task& task) {
        if (include_tables) {
            pinned = retain_files(task);
        }
        if (info.usage && viewer) {
            const auto stable = task.process && !task.process->executing;
            show_layout = stable && proc::ptrace::ptrace_may_access(*viewer, task, false, true);
        }
        capture_status(&task, info, viewer ? viewer->pid_ns : nullptr, &mapping);
    });
    const AddressSpace space(mapping);
    const FileTable files(pinned);
    if (files) {
        info.fd_capacity = files->capacity();
    }
    if (!space) {
        return;
    }
    sync::IrqLockGuard guard(space->lock);
    if (info.usage) {
        auto& layout = info.usage->layout;
        if (show_layout) {
            layout = space->layout;
        } else {
            layout.start_code = 1;
            layout.end_code = 1;
        }
    }
    if (include_tables && space->page_table) {
        info.table_pages = mm::sv39::user_table_pages(*space->page_table);
    }
    info.memory = space->mappings;
    info.rss_pages = space->rss_pages;
    info.peak_rss_pages = space->peak_rss_pages.load();
    info.swap_pages = space->swap_pages;
    info.hugetlb_kib = space->hugetlb_pages.load() * MINIOS_FS_PROCFS_HUGETLB_KIB;
    info.thp_enabled = space->thp_enabled_locked();
}

usize render_schedstat(char* tmp, usize capacity, ProcTarget& query) {
    constexpr u64 MINIOS_FS_PROCFS_SCHEDSTAT_NS_PER_US = 1000;
    StatusInfo info{};
    const auto* const viewer = sched::current();
    query.visit([&](sched::Task& task) { capture_status(&task, info, viewer ? viewer->pid_ns : nullptr, nullptr); });
    if (!info.present) {
        return 0;
    }
    return lib::ksnprintf(tmp, capacity, "%lu %lu %lu\n",
                          info.schedule.running_us * MINIOS_FS_PROCFS_SCHEDSTAT_NS_PER_US,
                          info.schedule.waiting_us * MINIOS_FS_PROCFS_SCHEDSTAT_NS_PER_US, info.schedule.dispatches);
}

usize render_status(char* tmp, usize capacity, ProcTarget& query) {
    StatusInfo info{};
    read_task_status(query, info, true);
    if (!info.present) {
        return lib::ksnprintf(tmp, capacity, "Name:\t-\n");
    }
    const char* state = "R (running)";
    switch (info.state) {
        case sched::TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE: {
            state = "S (sleeping)";
            break;
        }
        case sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE: {
            state = "Z (zombie)";
            break;
        }
        case sched::TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE: {
            state = "R (runnable)";
            break;
        }
        default: {
            break;
        }
    }
    usize used = 0;
    auto append = [&](const char* format, const auto&... values) {
        if (used >= capacity) {
            return;
        }
        const auto written = lib::ksnprintf(tmp + used, capacity - used, format, values...);
        used += written;
        if (used >= capacity) {
            used = capacity - 1;
        }
    };
    const auto* const viewer_task = sched::current();
    const auto* const viewer_ns = viewer_task && viewer_task->process ? viewer_task->credentials.user_ns : nullptr;
    auto map_uid = [&](u32 id) {
        return proc::userns::from_kernel_or_overflow(viewer_ns, id,
                                                     proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND);
    };
    auto map_gid = [&](u32 id) {
        return proc::userns::from_kernel_or_overflow(viewer_ns, id,
                                                     proc::userns::MapKind::MINIOS_PROC_USERNS_GID_MAP_KIND);
    };
    if (info.state != sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
        if (info.tracing_stop) {
            state = "t (tracing stop)";
        } else if (info.job_stop) {
            state = "T (stopped)";
        }
    }
    constexpr auto MINIOS_FS_PROCFS_STATUS_ESCAPE_FACTOR = 2;
    constexpr char MINIOS_FS_PROCFS_STATUS_ESCAPE_PREFIX = '\\';
    constexpr char MINIOS_FS_PROCFS_STATUS_LINE_BREAK = '\n';
    constexpr char MINIOS_FS_PROCFS_STATUS_NEWLINE_SUFFIX = 'n';
    char escaped[sizeof(info.name) * MINIOS_FS_PROCFS_STATUS_ESCAPE_FACTOR]{};
    usize name_length = 0;
    for (const auto ch : info.name) {
        if (!ch) {
            break;
        }
        if (ch == MINIOS_FS_PROCFS_STATUS_ESCAPE_PREFIX || ch == MINIOS_FS_PROCFS_STATUS_LINE_BREAK) {
            escaped[name_length++] = MINIOS_FS_PROCFS_STATUS_ESCAPE_PREFIX;
        }
        escaped[name_length++] = ch == MINIOS_FS_PROCFS_STATUS_LINE_BREAK ? MINIOS_FS_PROCFS_STATUS_NEWLINE_SUFFIX : ch;
    }
    append("Name:\t%s\n", escaped);
    append("Umask:\t%04o\n", info.umask);
    append("State:\t%s\n", state);
    append("Tgid:\t%u\n", info.tgid);
    append("Pid:\t%u\n", info.pid);
    append("PPid:\t%u\n", info.ppid);
    append("TracerPid:\t%u\n", info.tracer);
    append("Uid:\t%u\t%u\t%u\t%u\n", map_uid(info.uid), map_uid(info.euid), map_uid(info.suid), map_uid(info.fsuid));
    append("Gid:\t%u\t%u\t%u\t%u\n", map_gid(info.gid), map_gid(info.egid), map_gid(info.sgid), map_gid(info.fsgid));
    append("FDSize:\t%lu\n", static_cast<u64>(info.fd_capacity));
    append("%s", "Groups:");
    for (u32 i = 0; i < info.group_count; ++i) {
        append("\t%u", map_gid(info.groups[i]));
    }
    const auto append_ids = [&](const char* label, const u32* ids) {
        append("\n%s:", label);
        for (u32 index = 0; index < info.levels; ++index) {
            append("\t%u", ids[index]);
        }
    };
    append_ids("NStgid", info.namespace_tgids);
    append_ids("NSpid", info.namespace_pids);
    append_ids("NSpgid", info.namespace_pgids);
    append_ids("NSsid", info.namespace_sids);
    append("\nSigPnd:\t%016lx\n", info.pending);
    append("ShdPnd:\t%016lx\n", info.shared_pending);
    append("SigBlk:\t%016lx\n", info.blocked);
    append("SigIgn:\t%016lx\n", info.ignored);
    append("SigCgt:\t%016lx\n", info.caught);
    append("CapInh:\t%016lx\n", info.cap_inheritable);
    append("CapPrm:\t%016lx\n", info.cap_permitted);
    append("CapEff:\t%016lx\n", info.cap_effective);
    append("CapBnd:\t%016lx\n", info.cap_bounding);
    append("CapAmb:\t%016lx\n", info.cap_ambient);
    append("NoNewPrivs:\t%u\n", info.no_new_privs ? 1U : 0U);
    append("Seccomp:\t%u\n", info.seccomp);
    append("Seccomp_filters:\t%u\n", info.seccomp_filters);
    append("Threads:\t%u\n", info.threads);
    const auto& memory = info.memory;
    const auto cached = memory.mapped.cached();
    const auto anonymous = info.rss_pages >= cached ? info.rss_pages - cached : 0;
    append("VmPeak:\t%lu kB\n", memory.peak_virtual_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("VmSize:\t%lu kB\n", memory.virtual_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("VmHWM:\t%lu kB\n", info.peak_rss_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("VmRSS:\t%lu kB\n", info.rss_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("RssAnon:\t%lu kB\n", anonymous * MINIOS_FS_PROCFS_PAGE_KIB);
    append("RssFile:\t%lu kB\n", memory.mapped.file_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("RssShmem:\t%lu kB\n", memory.mapped.shmem_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("VmData:\t%lu kB\n", memory.data_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("VmStk:\t%lu kB\n", memory.stack_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("VmExe:\t%lu kB\n", memory.text_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("VmPTE:\t%lu kB\n", info.table_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("VmSwap:\t%lu kB\n", info.swap_pages * MINIOS_FS_PROCFS_PAGE_KIB);
    append("HugetlbPages:\t%lu kB\n", info.hugetlb_kib);
    append("CoreDumping:\t%u\n", info.core_dumping ? 1U : 0U);
    append("THP_enabled:\t%u\n", info.thp_enabled ? 1U : 0U);
    append("Kthread:\t%u\n", info.kernel_thread ? 1U : 0U);
    constexpr usize MINIOS_FS_PROCFS_CPU_HEX_BITS = 4;
    constexpr usize MINIOS_FS_PROCFS_CPU_GROUP_BITS = 32;
    constexpr u64 MINIOS_FS_PROCFS_CPU_NIBBLE_MASK = 0xf;
    const auto count = arch::smp::online_cpus();
    const auto digits = (count + MINIOS_FS_PROCFS_CPU_HEX_BITS - 1) / MINIOS_FS_PROCFS_CPU_HEX_BITS;
    append("%s", "Cpus_allowed:\t");
    for (auto remaining = digits; remaining; --remaining) {
        const auto bit = (remaining - 1) * MINIOS_FS_PROCFS_CPU_HEX_BITS;
        const auto word = info.cpus.words[bit / arch::MINIOS_ARCH_SMP_WORD_BITS];
        append("%lx", (word >> (bit % arch::MINIOS_ARCH_SMP_WORD_BITS)) & MINIOS_FS_PROCFS_CPU_NIBBLE_MASK);
        if (bit && bit % MINIOS_FS_PROCFS_CPU_GROUP_BITS == 0) {
            append("%s", ",");
        }
    }
    append("%s", "\nCpus_allowed_list:\t");
    bool any = false;
    info.cpus.visit_ranges([&](usize first, usize last) {
        if (any) {
            append("%s", ",");
        }
        any = true;
        append("%lu", first);
        if (first != last) {
            append("-%lu", last);
        }
    });
    append("%s", "\nMems_allowed:\t1\nMems_allowed_list:\t0\n");
    append("voluntary_ctxt_switches:\t%lu\n", info.schedule.voluntary);
    append("nonvoluntary_ctxt_switches:\t%lu\n", info.schedule.involuntary);
    return used;
}

usize render_limits(char* tmp, usize capacity, ProcTarget& query) {
    u64 soft = 0;
    u64 hard = 0;
    sched::ProcessLimits limits{{0, 0}, {0, 0}};
    const auto files = pin_file_table(query, &limits);
    if (files) {
        soft = files->limit();
        hard = FdTable::MINIOS_FS_FD_HARD_LIMIT;
    }
    constexpr usize MINIOS_FS_PROCFS_LIMIT_TEXT_BYTES = 21;
    constexpr char MINIOS_FS_PROCFS_LIMIT_FORMAT[] = "%lu";
    constexpr char MINIOS_FS_PROCFS_LIMIT_UNLIMITED[] = "unlimited";
    constexpr char MINIOS_FS_PROCFS_LIMIT_ROWS[] =
        "Limit                     Soft Limit           Hard Limit           Units\n"
        "Max core file size        %-20s %-20s bytes\n"
        "Max open files            %-20lu %-20lu files\n"
        "Max locked memory         %-20s %-20s bytes\n";
    const auto format = [&](char* buffer, u64 bytes) -> const char* {
        if (bytes == UINT64_MAX) {
            return MINIOS_FS_PROCFS_LIMIT_UNLIMITED;
        }
        lib::ksnprintf(buffer, MINIOS_FS_PROCFS_LIMIT_TEXT_BYTES, MINIOS_FS_PROCFS_LIMIT_FORMAT, bytes);
        return buffer;
    };
    char core_soft[MINIOS_FS_PROCFS_LIMIT_TEXT_BYTES]{};
    char core_hard[MINIOS_FS_PROCFS_LIMIT_TEXT_BYTES]{};
    char locked_soft[MINIOS_FS_PROCFS_LIMIT_TEXT_BYTES]{};
    char locked_hard[MINIOS_FS_PROCFS_LIMIT_TEXT_BYTES]{};
    return lib::ksnprintf(tmp, capacity, MINIOS_FS_PROCFS_LIMIT_ROWS, format(core_soft, limits.core.soft_bytes),
                          format(core_hard, limits.core.hard_bytes), soft, hard,
                          format(locked_soft, limits.memlock.soft_bytes),
                          format(locked_hard, limits.memlock.hard_bytes));
}

char task_state_char(sched::TaskState state) {
    switch (state) {
        case sched::TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE: {
            return 'S';
        }
        case sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE: {
            return 'Z';
        }
        default: {
            return 'R';
        }
    }
}

FileError image_access(const sched::Task& task, bool check_credentials) {
    using enum FileError;
    if (!task.process || task.process->executing) {
        return MINIOS_FS_ERROR_AGAIN_CODE;
    }
    if (check_credentials) {
        const auto* const viewer = sched::current();
        if (!viewer || !proc::ptrace::ptrace_may_access(*viewer, task, false, true)) {
            return MINIOS_FS_ERROR_ACCESS_CODE;
        }
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

AddressSpace pin_image(ProcTarget& query, bool check_credentials) {
    mm::MmStruct* pinned = nullptr;
    query.visit_process([&](const sched::Task& task) {
        query.error = static_cast<i64>(image_access(task, check_credentials));
        if (!query.error) {
            sync::IrqLockGuard guard(task.state_lock);
            pinned = task.mm;
            mm::mm_get(pinned);
        }
    });
    return AddressSpace(pinned);
}

usize render_image(ProcEntryKind kind, char* tmp, usize capacity, ProcTarget& query) {
    const auto environment = kind == ProcEntryKind::MINIOS_FS_PROCFS_ENVIRON_KIND;
    const auto space = pin_image(query, environment);
    const auto source =
        environment ? mm::ImageText::MINIOS_MM_IMAGE_ENVIRONMENT : mm::ImageText::MINIOS_MM_IMAGE_COMMAND_LINE;
    return space ? mm::read_image_text(*space, source, tmp, capacity) : 0;
}

usize render_task_setting(ProcEntryKind kind, char* tmp, usize capacity, ProcTarget& query) {
    constexpr char MINIOS_FS_PROCFS_SETTING_SIGNED[] = "%d\n";
    constexpr char MINIOS_FS_PROCFS_SETTING_FILTER[] = "%08x\n";
    constexpr char MINIOS_FS_PROCFS_SETTING_SLACK[] = "%lu\n";
    usize count = 0;
    query.visit([&](const sched::Task& task) {
        if (oom_setting(kind)) {
            auto value = task.oom_adjustment();
            if (kind == ProcEntryKind::MINIOS_FS_PROCFS_OOM_ADJ_KIND) {
                value = value * -MINIOS_FS_PROCFS_OOM_LEGACY_DISABLE / sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT;
                if (value > MINIOS_FS_PROCFS_OOM_LEGACY_MAX) {
                    value = MINIOS_FS_PROCFS_OOM_LEGACY_MAX;
                }
            }
            count = lib::ksnprintf(tmp, capacity, MINIOS_FS_PROCFS_SETTING_SIGNED, value);
        } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_TIMER_SLACK_NS_KIND) {
            count = lib::ksnprintf(tmp, capacity, MINIOS_FS_PROCFS_SETTING_SLACK, task.timer_slack_ns.load());
        } else if (task.process) {
            const auto filter = static_cast<u32>(task.process->coredump_filter.load());
            count = lib::ksnprintf(tmp, capacity, MINIOS_FS_PROCFS_SETTING_FILTER, filter);
        }
    });
    return count;
}

usize render_wchan(char* tmp, usize capacity, ProcTarget& query) {
    constexpr char MINIOS_FS_PROCFS_WCHAN_NONE[] = "0";
    constexpr char MINIOS_FS_PROCFS_WCHAN_FORMAT[] = "%s";
    usize length = 0;
    query.visit([&](const sched::Task& task) {
        sync::IrqLockGuard guard(task.state_lock);
        const auto sleeping = task.state == sched::TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE;
        const auto* const channel = sleeping && task.wait_channel ? task.wait_channel : MINIOS_FS_PROCFS_WCHAN_NONE;
        length = lib::ksnprintf(tmp, capacity, MINIOS_FS_PROCFS_WCHAN_FORMAT, channel);
    });
    return length;
}

usize render_statm(char* tmp, usize capacity, ProcTarget& query) {
    const auto space = pin_address_space(query);
    if (!space) {
        return 0;
    }
    mm::MappingStats memory{};
    u64 resident = 0;
    {
        sync::IrqLockGuard guard(space->lock);
        memory = space->mappings;
        resident = space->rss_pages;
    }
    return lib::ksnprintf(tmp, capacity, "%lu %lu %lu %lu 0 %lu 0\n", memory.virtual_pages, resident,
                          memory.mapped.cached(), memory.text_pages, memory.data_pages + memory.stack_pages);
}

usize render_oom_score(char* tmp, usize capacity, ProcTarget& query) {
    constexpr char MINIOS_FS_PROCFS_OOM_SCORE_FORMAT[] = "%lu\n";
    mm::MmStruct* pinned = nullptr;
    i32 adjustment = 0;
    query.visit([&](const sched::Task& task) {
        if (task.is_idle || task.pid <= 1) {
            return;
        }
        sync::IrqLockGuard guard(task.state_lock);
        if (task.state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE || task.oom_killed.load()) {
            return;
        }
        adjustment = task.oom_adjustment();
        pinned = task.mm;
        mm::mm_get(pinned);
    });
    const AddressSpace space(pinned);
    u64 usage_pages = 0;
    if (space) {
        sync::IrqLockGuard guard(space->lock);
        usage_pages = space->rss_pages + space->swap_pages;
    }
    const auto score = space ? mm::vmscan::oom_score(usage_pages, adjustment) : 0;
    return lib::ksnprintf(tmp, capacity, MINIOS_FS_PROCFS_OOM_SCORE_FORMAT, score);
}

usize render_pid_stat(char* tmp, usize capacity, ProcTarget& query, bool thread) {
    constexpr u32 MINIOS_FS_PROCFS_STAT_USAGE_FIRST = 10;
    constexpr u32 MINIOS_FS_PROCFS_STAT_CODE_FIRST = 26;
    constexpr u32 MINIOS_FS_PROCFS_STAT_DATA_FIRST = 45;
    constexpr char MINIOS_FS_PROCFS_STAT_ADDRESS_FORMAT[] = "%lu";
    constexpr u32 MINIOS_FS_PROCFS_STAT_EXIT_SIGNAL_FIELD = 38;
    constexpr char MINIOS_FS_PROCFS_STAT_SIGNED_FORMAT[] = "%d";
    StatUsage usage{thread};
    StatusInfo info{};
    info.usage = &usage;
    read_task_status(query, info);
    if (!info.present) {
        return 0;
    }
    usize used = 0;
    auto append = [&](const char* format, const auto&... values) {
        if (used >= capacity) {
            return;
        }
        const auto written = lib::ksnprintf(tmp + used, capacity - used, format, values...);
        used += written;
        if (used >= capacity) {
            used = capacity - 1;
        }
    };
    append("%u (%s) %c %u %u %u ", info.pid, info.name, task_state_char(info.state), info.ppid, info.namespace_pgids[0],
           info.namespace_sids[0]);
    const u64 counters[] = {usage.own.minor_faults,      usage.children.minor_faults, usage.own.major_faults,
                            usage.children.major_faults, usage.own.user_ticks,        usage.own.system_ticks,
                            usage.children.user_ticks,   usage.children.system_ticks};
    constexpr u32 MINIOS_FS_PROCFS_STAT_USAGE_END = MINIOS_FS_PROCFS_STAT_USAGE_FIRST + sizeof(counters) / sizeof(u64);
    const auto& layout = usage.layout;
    const u64 code[] = {layout.start_code, layout.end_code, layout.start_stack};
    const u64 data[] = {layout.start_data, layout.end_data,  layout.start_brk, layout.arg_start,
                        layout.arg_end,    layout.env_start, layout.env_end};
    constexpr u32 MINIOS_FS_PROCFS_STAT_CODE_END = MINIOS_FS_PROCFS_STAT_CODE_FIRST + sizeof(code) / sizeof(u64);
    constexpr u32 MINIOS_FS_PROCFS_STAT_DATA_END = MINIOS_FS_PROCFS_STAT_DATA_FIRST + sizeof(data) / sizeof(u64);
    for (u32 field = 7; field <= 52; ++field) {
        if (field == 8) {
            append("%s", "-1");
        } else if (field >= MINIOS_FS_PROCFS_STAT_USAGE_FIRST && field < MINIOS_FS_PROCFS_STAT_USAGE_END) {
            append("%lu", counters[field - MINIOS_FS_PROCFS_STAT_USAGE_FIRST]);
        } else if (field == 18) {
            append("%s", "20");
        } else if (field == 20) {
            append("%u", info.threads);
        } else if (field == 22) {
            append("%lu", info.start_tick);
        } else if (field == 23) {
            append("%lu", info.memory.virtual_pages * mm::MINIOS_MM_PAGE_SIZE_BYTES);
        } else if (field == 24) {
            append("%lu", info.rss_pages);
        } else if (field == 25) {
            append("%lu", ~0ULL);
        } else if (field >= MINIOS_FS_PROCFS_STAT_CODE_FIRST && field < MINIOS_FS_PROCFS_STAT_CODE_END) {
            append(MINIOS_FS_PROCFS_STAT_ADDRESS_FORMAT, code[field - MINIOS_FS_PROCFS_STAT_CODE_FIRST]);
        } else if (field == 32) {
            append("%lu", info.blocked);
        } else if (field == MINIOS_FS_PROCFS_STAT_EXIT_SIGNAL_FIELD) {
            append(MINIOS_FS_PROCFS_STAT_SIGNED_FORMAT, info.exit_signal);
        } else if (field == 39) {
            append("%u", info.last_cpu);
        } else if (field >= MINIOS_FS_PROCFS_STAT_DATA_FIRST && field < MINIOS_FS_PROCFS_STAT_DATA_END) {
            append(MINIOS_FS_PROCFS_STAT_ADDRESS_FORMAT, data[field - MINIOS_FS_PROCFS_STAT_DATA_FIRST]);
        } else if (field == 52 && info.state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
            append("%d", info.exit_code >= 0 ? (info.exit_code & 0xff) << 8 : -info.exit_code);
        } else {
            append("%s", "0");
        }
        append("%s", field == 52 ? "\n" : " ");
    }
    return used;
}

usize render_fdinfo(char* tmp, usize capacity, ProcTarget& query, u32 fd) {
    const auto files = pin_file_table(query);
    if (!files) {
        return 0;
    }
    bool close_exec = false;
    auto* const file = files->acquire(static_cast<i32>(fd), &close_exec);
    if (!file) {
        return 0;
    }
    u64 offset = 0;
    u64 inode_number = 0;
    u32 flags = 0;
    {
        sync::IrqLockGuard guard(file->position_lock);
        offset = file->offset;
        constexpr u32 MINIOS_FS_PROCFS_FDINFO_CLOEXEC_MASK = 02000000;
        flags = file->flags & ~MINIOS_FS_PROCFS_FDINFO_CLOEXEC_MASK;
        if (close_exec) {
            flags |= MINIOS_FS_PROCFS_FDINFO_CLOEXEC_MASK;
        }
        if (file->inode) {
            inode_number = file->inode->ino;
        }
    }
    const auto mount_id = file->mount.id;
    const auto* const identity = proc::pidfd::identity(*file);
    if (!identity) {
        file_put(file);
        return lib::ksnprintf(tmp, capacity, "pos:\t%lu\nflags:\t%o\nmnt_id:\t%u\nino:\t%lu\n", offset, flags, mount_id,
                              inode_number);
    }
    struct PidView {
        const sched::PidIdentity* identity;
        i64 visible = -1;
        u32 nested[sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT]{};
        usize count = 0;
    } view{identity};
    sched::for_each_task(
        [](sched::Task* target, void* raw) {
            auto& result = *static_cast<PidView*>(raw);
            if (target->pid_identity != result.identity) {
                return;
            }
            const auto* const viewer_ns = sched::current()->pid_ns;
            result.visible = proc::container::pid_in_namespace(*target, viewer_ns);
            if (!result.visible || !target->pid_ns) {
                return;
            }
            const auto first = viewer_ns ? viewer_ns->level : 0;
            for (auto level = first + 1; level <= target->pid_ns->level; ++level) {
                result.nested[result.count++] = target->pid_by_level[level];
            }
        },
        &view);
    file_put(file);
    auto used = lib::ksnprintf(tmp, capacity, "pos:\t%lu\nflags:\t%o\nmnt_id:\t%u\nino:\t%lu\nPid:\t%ld\nNSpid:\t%ld",
                               offset, flags, mount_id, inode_number, view.visible, view.visible);
    for (usize index = 0; index < view.count && used < capacity; ++index) {
        used += lib::ksnprintf(tmp + used, capacity - used, "\t%u", view.nested[index]);
    }
    if (used < capacity) {
        tmp[used++] = '\n';
        if (used < capacity) {
            tmp[used] = '\0';
        }
    }
    return used;
}

void split_time_offset(i64 offset_ns, i64& seconds, u64& nanoseconds) {
    const auto nsec = static_cast<i64>(proc::MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND);
    if (offset_ns >= 0) {
        seconds = offset_ns / nsec;
        nanoseconds = static_cast<u64>(offset_ns % nsec);
        return;
    }
    const auto magnitude = static_cast<u64>(0) - static_cast<u64>(offset_ns);
    const auto sec_magnitude = (magnitude + proc::MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND - 1) /
                               proc::MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND;
    seconds = -static_cast<i64>(sec_magnitude);
    nanoseconds = static_cast<u64>(offset_ns - seconds * nsec);
}

usize render_timens_offsets(char* tmp, usize capacity, ProcTarget& query) {
    i64 monotonic = 0;
    i64 boottime = 0;
    query.visit_process([&](const sched::Task& task) {
        auto* const ns = proc::container::task_time_for_children_namespace(&task);
        monotonic = proc::container::read_time_namespace_offsets(ns, false);
        boottime = proc::container::read_time_namespace_offsets(ns, true);
    });
    i64 mono_sec = 0;
    u64 mono_nsec = 0;
    i64 boot_sec = 0;
    u64 boot_nsec = 0;
    split_time_offset(monotonic, mono_sec, mono_nsec);
    split_time_offset(boottime, boot_sec, boot_nsec);
    return lib::ksnprintf(tmp, capacity, "monotonic\t%ld\t%lu\nboottime\t%ld\t%lu\n", mono_sec, mono_nsec, boot_sec,
                          boot_nsec);
}

usize render_locks(char* tmp, usize capacity) {
    auto* const locks = new proc::linux_abi::detail::FileLockSnapshot[MINIOS_FS_PROCFS_LOCK_ENTRY_LIMIT];
    if (!locks) {
        return 0;
    }
    const auto total = proc::linux_abi::detail::snapshot_file_locks(locks, MINIOS_FS_PROCFS_LOCK_ENTRY_LIMIT);
    const auto count = total < MINIOS_FS_PROCFS_LOCK_ENTRY_LIMIT ? total : MINIOS_FS_PROCFS_LOCK_ENTRY_LIMIT;
    usize used = 0;
    for (usize i = 0; i < count; ++i) {
        if (used >= capacity) {
            break;
        }
        const auto& lock = locks[i];
        const auto written =
            lib::ksnprintf(tmp + used, capacity - used, "%u: POSIX  ADVISORY  %s %d 00:01:%lu %lu ",
                           static_cast<u32>(i + 1),
                           lock.type == proc::linux_abi::detail::MINIOS_PROC_LINUX_LOCK_TYPE_WRITE ? "WRITE" : "READ",
                           lock.pid, lock.inode_number, lock.start);
        used += written;
        if (used >= capacity) {
            used = capacity - 1;
            break;
        }
        if (lock.infinite) {
            const auto tail = lib::ksnprintf(tmp + used, capacity - used, "EOF\n");
            used += tail;
        } else {
            const auto tail = lib::ksnprintf(tmp + used, capacity - used, "%lu\n", lock.end - 1);
            used += tail;
        }
        if (used >= capacity) {
            used = capacity - 1;
            break;
        }
    }
    delete[] locks;
    return used;
}

usize render_syscall(char* tmp, usize capacity, ProcTarget& query) {
    constexpr char MINIOS_FS_PROCFS_SYSCALL_RUNNING[] = "running\n";
    constexpr char MINIOS_FS_PROCFS_SYSCALL_TRAP_FORMAT[] = "%d 0x%lx 0x%lx\n";
    constexpr char MINIOS_FS_PROCFS_SYSCALL_CALL_FORMAT[] = "%d 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx\n";
    sched::SyscallSnapshot state{};
    query.visit_trace([&](const sched::Task& task) { state = task.syscall_snapshot(); });
    if (query.error || !query.found) {
        return 0;
    }
    if (state.running) {
        return lib::ksnprintf(tmp, capacity, MINIOS_FS_PROCFS_SYSCALL_RUNNING);
    }
    if (state.number < 0) {
        return lib::ksnprintf(tmp, capacity, MINIOS_FS_PROCFS_SYSCALL_TRAP_FORMAT, state.number, state.stack_pointer,
                              state.instruction_pointer);
    }
    const auto& [first, second, third, fourth, fifth, sixth] = state.arguments;
    return lib::ksnprintf(tmp, capacity, MINIOS_FS_PROCFS_SYSCALL_CALL_FORMAT, state.number, first, second, third,
                          fourth, fifth, sixth, state.stack_pointer, state.instruction_pointer);
}

usize render_snapshot(ProcEntryKind kind, char* tmp, ProcTarget& query, u32 aux) {
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_SYSCALL_KIND) {
        return render_syscall(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_PERSONALITY_KIND) {
        constexpr char MINIOS_FS_PROCFS_PERSONALITY_FORMAT[] = "%08x\n";
        usize length = 0;
        query.visit_trace([&](const sched::Task& task) {
            length = lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, MINIOS_FS_PROCFS_PERSONALITY_FORMAT,
                                    task.personality.load());
        });
        return length;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_XFRM_STATE_KIND) {
        return net::ipsec_format_status(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_STATUS_KIND) {
        return render_status(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query);
    }
    const auto id_map =
        kind == ProcEntryKind::MINIOS_FS_PROCFS_UID_MAP_KIND || kind == ProcEntryKind::MINIOS_FS_PROCFS_GID_MAP_KIND;
    if (id_map || kind == ProcEntryKind::MINIOS_FS_PROCFS_SETGROUPS_KIND) {
        usize length = 0;
        query.visit_process([&](const sched::Task& task) {
            const auto* const ns = task.credentials.user_ns;
            if (!id_map) {
                length = proc::userns::format_setgroups(ns, tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
                return;
            }
            using enum proc::userns::MapKind;
            const auto map = kind == ProcEntryKind::MINIOS_FS_PROCFS_UID_MAP_KIND ? MINIOS_PROC_USERNS_UID_MAP_KIND
                                                                                  : MINIOS_PROC_USERNS_GID_MAP_KIND;
            length = proc::userns::format_id_map(ns, map, tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
        });
        return length;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_LIMITS_KIND) {
        return render_limits(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query);
    }
    const auto arguments =
        kind == ProcEntryKind::MINIOS_FS_PROCFS_CMDLINE_KIND || kind == ProcEntryKind::MINIOS_FS_PROCFS_ENVIRON_KIND;
    if (arguments) {
        return render_image(kind, tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_STAT_KIND_PID) {
        return render_pid_stat(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query, aux != 0);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_SCHEDSTAT_KIND) {
        return render_schedstat(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query);
    }
    const auto setting = oom_setting(kind) || kind == ProcEntryKind::MINIOS_FS_PROCFS_TIMER_SLACK_NS_KIND;
    if (setting || kind == ProcEntryKind::MINIOS_FS_PROCFS_COREDUMP_FILTER_KIND) {
        return render_task_setting(kind, tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_STATM_KIND) {
        return render_statm(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_OOM_SCORE_KIND) {
        return render_oom_score(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_WCHAN_KIND) {
        return render_wchan(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_FDINFO_FILE_KIND) {
        return render_fdinfo(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query, aux);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_TIMENS_OFFSETS_KIND) {
        return render_timens_offsets(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, query);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_CGROUP_PID_KIND) {
        usize length = 0;
        query.visit([&](const sched::Task& task) {
            length = proc::container::format_proc_pid_cgroup(&task, tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
        });
        return length;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_CORE_PATTERN_KIND) {
        return proc::coredump::format_core_pattern(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_CORE_USES_PID_KIND) {
        return proc::coredump::format_core_uses_pid(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_LOCKS_KIND) {
        return render_locks(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_SECCOMP_AUDIT_KIND) {
        return proc::seccomp::format_audit(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_SECCOMP_ACTIONS_AVAIL_KIND) {
        return proc::seccomp::format_actions_avail(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_SECCOMP_ACTIONS_LOGGED_KIND) {
        return proc::seccomp::format_actions_logged(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_FS_VERITY_REQUIRE_SIGNATURES_KIND) {
        const auto required = fs::verity_signature_required() ? 1U : 0U;
        return lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, "%u\n", required);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_YAMA_PTRACE_SCOPE_KIND) {
        return lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, "%d\n", proc::ptrace::yama_scope());
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_HOSTNAME_KIND ||
        kind == ProcEntryKind::MINIOS_FS_PROCFS_DOMAINNAME_KIND) {
        const auto* const task = sched::current();
        auto* const ns = task && task->uts_ns ? task->uts_ns : proc::container::root_uts_namespace();
        char value[proc::MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
        {
            sync::IrqLockGuard guard(ns->lock);
            if (kind == ProcEntryKind::MINIOS_FS_PROCFS_HOSTNAME_KIND) {
                memcpy(value, ns->hostname, sizeof(value));
            } else {
                memcpy(value, ns->domainname, sizeof(value));
            }
        }
        value[proc::MINIOS_PROC_CONTAINER_UTS_NAME_CHARS] = '\0';
        return lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, "%s\n", value);
    }
    usize total = 0;

    if (huge_pool_setting(kind)) {
        const auto huge = mm::buddy::hugetlb_pool();
        const auto value =
            kind == ProcEntryKind::MINIOS_FS_PROCFS_NR_HUGEPAGES_KIND ? huge.persistent : huge.overcommit;
        return lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, "%lu\n", value);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_MEM_INFO_KIND) {
        const auto huge = mm::buddy::hugetlb_pool();
        const auto free = huge.total - huge.resident;
        const auto pending = free - huge.idle;
        const auto surplus = huge.total - huge.persistent;
        mm::BuddyStats bs = mm::buddy::stats();
        mm::slub::SlubStats ss = mm::slub::stats();
        PageCacheStats ps = page_cache::stats();
        total = lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES,
                               "MemTotal:   %lu kB\n"
                               "MemFree:    %lu kB\n"
                               "SlubSlabs:  %lu\n"
                               "SlubLive:   %lu objects\n"
                               "PageCache:  %lu pages (dirty=%lu, hits=%lu, misses=%lu)\n"
                               "HugePages_Total: %lu\nHugePages_Free: %lu\nHugePages_Rsvd: %lu\n"
                               "HugePages_Surp: %lu\nHugepagesize: %lu kB\nHugetlb: %lu kB\n",
                               bs.total_pages * 4UL, bs.free_pages * 4UL, ss.active_slabs, ss.live_objects,
                               ps.cached_pages, ps.dirty_pages, ps.hits, ps.misses, huge.total, free, pending, surplus,
                               MINIOS_FS_PROCFS_HUGETLB_KIB, huge.total * MINIOS_FS_PROCFS_HUGETLB_KIB);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_STAT_KIND) {
        DcacheStats ds = dcache_stats();
        total = lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES,
                               "cpus_online: %u\n"
                               "ticks_100hz: %lu\n"
                               "tasks:       %lu\n"
                               "ctxt_switch: %lu\n"
                               "dcache_rcu:  %lu hits\n",
                               arch::smp::online_cpus(), arch::timer::ticks(), sched::total_tasks(),
                               sched::total_switches(), ds.rcu_hits);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_MOUNTS_KIND) {
        total = list_mounts(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_MOUNTINFO_KIND ||
               kind == ProcEntryKind::MINIOS_FS_PROCFS_PID_MOUNTS_KIND) {
        proc::MountNamespace* ns = nullptr;
        query.visit([&](const sched::Task& task) {
            ns = task.mnt_ns ? task.mnt_ns : proc::container::root_mnt_namespace();
            proc::container::get_mnt_ns(ns);
        });
        if (!ns) {
            return 0;
        }
        const lib::ScopedOwner<proc::MountNamespace, proc::container::put_mnt_ns> pinned(ns);
        total = list_namespace_mounts(pinned.get(), tmp, MINIOS_FS_PROCFS_BUFFER_BYTES,
                                      kind == ProcEntryKind::MINIOS_FS_PROCFS_MOUNTINFO_KIND);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_VM_STAT_KIND) {
        mm::BuddyStats bs = mm::buddy::stats();
        mm::VmScanStats vs = mm::vmscan::stats();
        mm::kasan::KasanStats ks = mm::kasan::stats();
        arch::smp::TlbStats ts = arch::smp::tlb_stats();
        PageCacheStats ps = page_cache::stats();
        const auto tmpfs_huge = get_tmpfs_huge_stats();
        total = lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES,
                               "nr_free_pages       %lu\n"
                               "nr_managed_pages    %lu\n"
                               "nr_active_anon      %lu\n"
                               "nr_inactive_anon    %lu\n"
                               "nr_rmap_entries     %lu\n"
                               "nr_file_pages       %lu (dirty=%lu)\n"
                               "pgscan_pte_a_hit    %lu\n"
                               "pglru_demotions     %lu\n"
                               "pglru_promotions    %lu\n"
                               "pswpin              %lu\n"
                               "pswpout             %lu\n"
                               "swap_slots_used     %lu / %lu\n"
                               "zswap_compressed    %lu active (%lu total, %lu bytes)\n"
                               "oom_kills           %lu\n"
                               "hugepages_2m_alloc  %lu\n"
                               "hugepages_2m_split  %lu\n"
                               "tmpfs_huge_active   %lu\n"
                               "tmpfs_huge_alloc    %lu\n"
                               "tmpfs_huge_fallback %lu\n"
                               "file_mmap_faults    %lu\n"
                               "mprotect_calls      %lu\n"
                               "tlb_shootdowns      %lu (targeted=%lu, ipi_sent=%lu, saved=%lu)\n"
                               "watermarks_pages    min=%lu low=%lu high=%lu\n"
                               "io_flusher_min      %lu\n"
                               "kasan_checks        %lu (oob=%lu, uaf=%lu, dfree=%lu, q=%lu)\n"
                               "buddy_orders_0_10   %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu\n",
                               bs.free_pages, bs.managed_pages, vs.active_pages, vs.inactive_pages, vs.rmap_entries,
                               ps.cached_pages, ps.dirty_pages, vs.pte_a_refreshes, vs.lru_demotions, vs.lru_promotions,
                               vs.swap_ins, vs.swap_outs, vs.swap_used_slots, vs.swap_total_slots,
                               vs.zswap_compressed_pages, vs.zswap_total_compressed, vs.zswap_stored_bytes,
                               vs.oom_kills, vs.huge_allocs, vs.huge_splits, tmpfs_huge.active_blocks,
                               tmpfs_huge.total_allocations, tmpfs_huge.fallback_allocations, vs.file_mmap_faults,
                               vs.mprotect_calls, ts.total_shootdowns, ts.targeted_shootdowns, ts.remote_ipis_sent,
                               ts.remote_ipis_saved, vs.wmark_min, vs.wmark_low, vs.wmark_high, vs.wmark_flusher,
                               ks.checks_passed, ks.oob_caught, ks.uaf_caught, ks.double_free_caught, ks.quarantined,
                               bs.free_blocks[0], bs.free_blocks[1], bs.free_blocks[2], bs.free_blocks[3],
                               bs.free_blocks[4], bs.free_blocks[5], bs.free_blocks[6], bs.free_blocks[7],
                               bs.free_blocks[8], bs.free_blocks[9], bs.free_blocks[10]);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_CGROUPS_KIND) {
        total = proc::container::format_proc_cgroups(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_UPTIME_KIND) {
        auto* const ns = proc::container::task_time_namespace(sched::current());
        const auto base = proc::container::time_namespace_base_ns();
        const auto offset = proc::container::read_time_namespace_offsets(ns, true);
        const auto adjusted = proc::container::time_namespace_apply_offset(base, offset);
        const auto seconds = adjusted / proc::MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND;
        const auto hundredths =
            (adjusted % proc::MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND) / MINIOS_FS_PROCFS_TIME_NS_PER_HUNDREDTH;
        total = lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, "%lu.%02lu 0.00\n", seconds, hundredths);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_VERSION_KIND) {
        total = lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, "Linux version 6.12.0-minios (riscv64)\n");
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_FILESYSTEMS_KIND) {
        total = lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES,
                               "nodev\ttmpfs\nnodev\tramfs\nnodev\tproc\nnodev\tdevfs\nnodev\toverlayfs\nnodev\tcowfs\n"
                               "nodev\tcgroup2\nnodev\thugetlbfs\n\text4\n");
    }

    // ksnprintf 的容量包含末尾零，read 只返回正文。
    return total < MINIOS_FS_PROCFS_BUFFER_BYTES ? total : MINIOS_FS_PROCFS_BUFFER_BYTES - 1;
}

template<typename Text>
isize read_snapshot_locked(File& file, const Text& snapshot, void* buf, usize len) {
    if (file.offset >= snapshot.size) {
        return 0;
    }
    const auto available = snapshot.size - file.offset;
    const auto count = len < available ? len : available;
    memcpy(buf, snapshot.bytes + file.offset, count);
    file.offset += count;
    return static_cast<isize>(count);
}

using PidOwner = lib::ScopedOwner<sched::PidIdentity, sched::PidIdentity::put>;
constexpr i64 MINIOS_FS_PROCFS_TARGET_ESRCH_CODE = -3;

struct ProcView {
    PidOwner target{nullptr};
    lib::ScopedOwner<Snapshot> snapshot{nullptr};
};

struct MapsView {
    PidOwner target{nullptr};
    detail::MapSnapshot snapshot{};
};

struct CommView {
    PidOwner target{nullptr};
    char bytes[sched::MINIOS_SCHED_TASK_NAME_BYTES]{};
    usize size = 0;
};

template<typename View>
i64 proc_open(File* file) {
    lib::ScopedOwner<View> view(new View());
    if (!view) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
    }
    const auto pid = proc_key_pid(file->inode);
    if (pid) {
        PidOwner fresh(new sched::PidIdentity());
        if (!fresh) {
            return static_cast<i64>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
        }
        ProcTarget query{pid};
        const auto found = query.visit([&](sched::Task& task) {
            const auto kind = proc_key_kind(file->inode);
            if (kind == ProcEntryKind::MINIOS_FS_PROCFS_ENVIRON_KIND || maps_kind(kind)) {
                query.error = static_cast<i64>(image_access(task, true));
                if (query.error) {
                    return;
                }
            }
            if (!task.pid_identity) {
                task.pid_identity = fresh.release();
            }
            view->target.reset(task.pid_identity->retain());
        });
        if (!found) {
            return MINIOS_FS_PROCFS_TARGET_ESRCH_CODE;
        }
        if (query.error) {
            return query.error;
        }
    }
    file->priv = view.release();
    return 0;
}

isize read_maps(File* file, void* buf, usize len) {
    if (!len) {
        return 0;
    }
    sync::IrqLockGuard guard(file->inode->io_lock);
    auto& view = *static_cast<MapsView*>(file->priv);
    if (!file->offset || !view.snapshot.size()) {
        view.snapshot.invalidate();
        ProcTarget query{0, view.target.get()};
        const auto space = pin_image(query, true);
        if (query.error) {
            return query.error;
        }
        if (!space) {
            return query.found ? 0 : MINIOS_FS_PROCFS_TARGET_ESRCH_CODE;
        }
        const auto kind = proc_key_kind(file->inode);
        auto report = detail::MapReport::MINIOS_FS_MAPS_LIST;
        if (kind == ProcEntryKind::MINIOS_FS_PROCFS_SMAPS_KIND) {
            report = detail::MapReport::MINIOS_FS_MAPS_DETAILS;
        } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_SMAPS_ROLLUP_KIND) {
            report = detail::MapReport::MINIOS_FS_MAPS_ROLLUP;
        }
        const auto error = view.snapshot.refresh(*space, report);
        if (error) {
            return error;
        }
    }
    struct Text {
        const char* bytes;
        usize size;
    };
    return read_snapshot_locked(*file, Text{view.snapshot.bytes(), view.snapshot.size()}, buf, len);
}

i64 maps_ioctl(File* file, u64 command, u64 argument) {
    constexpr i64 MINIOS_FS_PROCFS_MAPS_ENOTTY_CODE = -25;
    if (command != detail::MINIOS_FS_MAPS_QUERY_IOCTL ||
        proc_key_kind(file->inode) != ProcEntryKind::MINIOS_FS_PROCFS_MAPS_KIND) {
        return MINIOS_FS_PROCFS_MAPS_ENOTTY_CODE;
    }
    const auto& view = *static_cast<const MapsView*>(file->priv);
    ProcTarget query{0, view.target.get()};
    const auto space = pin_image(query, true);
    if (query.error) {
        return query.error;
    }
    return space ? detail::query_map(*space, argument) : MINIOS_FS_PROCFS_TARGET_ESRCH_CODE;
}

const FileOps MINIOS_FS_PROCFS_MAPS_FILE_OPS = {
    .read = read_maps,
    .close = [](File* file) { delete static_cast<MapsView*>(file->priv); },
    .open = proc_open<MapsView>,
    .ioctl = maps_ioctl,
};

isize proc_read(File* file, void* buf, usize len) {
    if (!file || !file->priv) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    sync::IrqLockGuard io(file->inode->io_lock);
    auto& view = *static_cast<ProcView*>(file->priv);
    if (!view.snapshot) {
        view.snapshot.reset(new Snapshot());
        if (!view.snapshot) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
        }
    }
    auto& snapshot = *view.snapshot;
    if (!file->offset || !snapshot.size) {
        ProcTarget query{0, view.target.get()};
        snapshot.size = render_snapshot(proc_key_kind(file->inode), snapshot.bytes, query, proc_key_aux(file->inode));
        if (query.error) {
            snapshot.size = 0;
            return query.error;
        }
        if (query.identity && !query.found) {
            snapshot.size = 0;
            return MINIOS_FS_PROCFS_TARGET_ESRCH_CODE;
        }
    }
    return read_snapshot_locked(*file, snapshot, buf, len);
}

void proc_close(File* file) {
    delete static_cast<ProcView*>(file->priv);
}

bool writable_map_kind(ProcEntryKind kind) {
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_UID_MAP_KIND) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_GID_MAP_KIND) {
        return true;
    }
    return kind == ProcEntryKind::MINIOS_FS_PROCFS_SETGROUPS_KIND;
}

bool writable_proc_kind(ProcEntryKind kind) {
    if (writable_map_kind(kind) || huge_pool_setting(kind)) {
        return true;
    }
    if (oom_setting(kind)) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_TIMER_SLACK_NS_KIND) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_COREDUMP_FILTER_KIND) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_HOSTNAME_KIND) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_DOMAINNAME_KIND) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_CORE_PATTERN_KIND) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_CORE_USES_PID_KIND) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_SECCOMP_ACTIONS_LOGGED_KIND) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_FS_VERITY_REQUIRE_SIGNATURES_KIND) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_XFRM_STATE_KIND) {
        return true;
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_YAMA_PTRACE_SCOPE_KIND) {
        return true;
    }
    return kind == ProcEntryKind::MINIOS_FS_PROCFS_TIMENS_OFFSETS_KIND;
}

bool oom_digit(char value) {
    return value >= '0' && value <= '9';
}

bool oom_space(char value) {
    return value == ' ' || value == '\t';
}

bool oom_trailing_space(char value) {
    return oom_space(value) || value == '\r';
}

bool coredump_space(char value) {
    if (oom_trailing_space(value)) {
        return true;
    }
    return value == '\n';
}

bool parse_yama_scope(const char* text, usize length, i32& scope) {
    usize position = 0;
    while (position < length && coredump_space(text[position])) {
        ++position;
    }
    if (position >= length) {
        return false;
    }
    if (text[position] < '0' || text[position] > '9') {
        return false;
    }
    u64 value = 0;
    while (position < length) {
        if (text[position] < '0' || text[position] > '9') {
            break;
        }
        value = value * 10 + static_cast<u64>(text[position] - '0');
        if (value > proc::ptrace::MINIOS_PROC_PTRACE_YAMA_SCOPE_NO_ATTACH) {
            return false;
        }
        ++position;
    }
    while (position < length) {
        if (!coredump_space(text[position])) {
            return false;
        }
        ++position;
    }
    scope = static_cast<i32>(value);
    return true;
}

bool coredump_hex_prefix(char value) {
    return value == 'x' || value == 'X';
}

u32 coredump_digit_value(char value) {
    if (value >= '0' && value <= '9') {
        return static_cast<u32>(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return static_cast<u32>(value - 'a' + 10);
    }
    if (value >= 'A' && value <= 'F') {
        return static_cast<u32>(value - 'A' + 10);
    }
    return UINT32_MAX;
}

bool parse_setting_magnitude(const char* text, usize length, u64& out, bool& range_error, bool* negative = nullptr) {
    range_error = false;
    usize position = 0;
    while (position < length && coredump_space(text[position])) {
        ++position;
    }
    if (position < length && text[position] == '+') {
        ++position;
    } else if (negative && (position < length && text[position] == '-')) {
        *negative = true;
        ++position;
    }
    u32 base = 10;
    u64 value = 0;
    bool digits = false;
    if (position < length && text[position] == '0') {
        digits = true;
        ++position;
        if (position < length) {
            if (coredump_hex_prefix(text[position])) {
                base = 16;
                digits = false;
                ++position;
            } else {
                base = 8;
            }
        }
    }
    while (position < length) {
        const auto digit = coredump_digit_value(text[position]);
        if (digit == UINT32_MAX || digit >= base) {
            break;
        }
        digits = true;
        value = value * base + digit;
        if (value > UINT32_MAX) {
            range_error = true;
            return false;
        }
        ++position;
    }
    if (!digits) {
        return false;
    }
    while (position < length && coredump_space(text[position])) {
        ++position;
    }
    if (position != length) {
        return false;
    }
    out = value;
    return true;
}

bool parse_decimal_setting(const char* text, usize length, u64& out) {
    usize position = 0;
    while (position < length && oom_space(text[position])) {
        ++position;
    }
    if (position >= length || !oom_digit(text[position])) {
        return false;
    }
    u64 value = 0;
    while (position < length && oom_digit(text[position])) {
        const auto digit = static_cast<u64>(text[position] - '0');
        if (value > (UINT64_MAX - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
        ++position;
    }
    while (position < length && oom_trailing_space(text[position])) {
        ++position;
    }
    if (position < length && text[position] != '\n') {
        return false;
    }
    if (position + 1 < length) {
        return false;
    }
    out = value;
    return true;
}

isize write_oom_setting(File* file, const void* buffer, usize length) {
    auto& view = *static_cast<ProcView*>(file->priv);
    const auto* const text = static_cast<const char*>(buffer);
    const auto count = length < MINIOS_FS_PROCFS_OOM_WRITE_BYTES ? length : MINIOS_FS_PROCFS_OOM_WRITE_BYTES;
    if (!count) {
        return 0;
    }
    usize bytes = 0;
    while (bytes < count && text[bytes]) {
        ++bytes;
    }
    u64 magnitude = 0;
    bool overflow = false;
    bool negative = false;
    if (!parse_setting_magnitude(text, bytes, magnitude, overflow, &negative)) {
        return static_cast<isize>(overflow ? FileError::MINIOS_FS_ERROR_RANGE_CODE
                                           : FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (magnitude > static_cast<u64>(INT32_MAX) + static_cast<u64>(negative)) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_RANGE_CODE);
    }
    const auto value = negative ? -static_cast<i64>(magnitude) : static_cast<i64>(magnitude);
    const auto legacy = proc_key_kind(file->inode) == ProcEntryKind::MINIOS_FS_PROCFS_OOM_ADJ_KIND;
    auto score = static_cast<i32>(value);
    if (legacy) {
        if (score < MINIOS_FS_PROCFS_OOM_LEGACY_DISABLE || score > MINIOS_FS_PROCFS_OOM_LEGACY_MAX) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
        }
        score = score == MINIOS_FS_PROCFS_OOM_LEGACY_MAX
                    ? sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT
                    : score * sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT / -MINIOS_FS_PROCFS_OOM_LEGACY_DISABLE;
    }
    if (!view.target) {
        return MINIOS_FS_PROCFS_TARGET_ESRCH_CODE;
    }
    const auto result = sched::set_oom_adjustment(*view.target, score, legacy);
    if (result) {
        return result;
    }
    sync::IrqLockGuard guard(file->inode->io_lock);
    view.snapshot.reset();
    // Both Linux controls ignore the supplied write offset and leave it unchanged.
    return static_cast<isize>(count);
}

i64 update_process_setting(sched::Task& target, const sched::Task& writer, ProcEntryKind kind, const char* text,
                           usize len) {
    using enum ProcEntryKind;
    auto* const ns = target.credentials.user_ns;
    const auto allowed = [&](u64 capability) {
        return writer.process == target.process || proc::userns::capable(writer.credentials, ns, capability);
    };
    constexpr auto MINIOS_FS_PROCFS_SETTING_PERMISSION_ERROR =
        static_cast<i64>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
    constexpr auto MINIOS_FS_PROCFS_SETTING_INVALID_ERROR = static_cast<i64>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    if (kind == MINIOS_FS_PROCFS_TIMER_SLACK_NS_KIND) {
        if (!allowed(proc::userns::MINIOS_PROC_USERNS_CAP_SYS_NICE)) {
            return MINIOS_FS_PROCFS_SETTING_PERMISSION_ERROR;
        }
        u64 value = 0;
        if (!parse_decimal_setting(text, len, value)) {
            return MINIOS_FS_PROCFS_SETTING_INVALID_ERROR;
        }
        target.timer_slack_ns.store(value ? value : sched::MINIOS_SCHED_TIMER_SLACK_DEFAULT_NS);
        return 0;
    }
    if (kind == MINIOS_FS_PROCFS_COREDUMP_FILTER_KIND) {
        if (!allowed(proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN)) {
            return MINIOS_FS_PROCFS_SETTING_PERMISSION_ERROR;
        }
        u64 value = 0;
        bool range_error = false;
        if (!parse_setting_magnitude(text, len, value, range_error)) {
            return range_error ? static_cast<i64>(FileError::MINIOS_FS_ERROR_RANGE_CODE)
                               : MINIOS_FS_PROCFS_SETTING_INVALID_ERROR;
        }
        target.process->coredump_filter.store(value & sched::MINIOS_PROC_COREDUMP_FILTER_MASK);
        return 0;
    }
    if (kind == MINIOS_FS_PROCFS_TIMENS_OFFSETS_KIND) {
        auto* const time = proc::container::task_time_for_children_namespace(&target);
        return proc::container::write_time_namespace_offsets(time, writer.credentials, text, len);
    }
    if (kind == MINIOS_FS_PROCFS_UID_MAP_KIND) {
        return proc::userns::write_uid_map(ns, writer.credentials, text, len);
    }
    if (kind == MINIOS_FS_PROCFS_GID_MAP_KIND) {
        return proc::userns::write_gid_map(ns, writer.credentials, text, len);
    }
    if (kind == MINIOS_FS_PROCFS_SETGROUPS_KIND) {
        return proc::userns::write_setgroups(ns, writer.credentials, text, len);
    }
    return MINIOS_FS_PROCFS_SETTING_INVALID_ERROR;
}

isize proc_write(File* file, const void* buf, usize len) {
    if (!file || !file->inode) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!buf || !file->priv) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    auto& view = *static_cast<ProcView*>(file->priv);
    const auto kind = proc_key_kind(file->inode);
    if (!writable_proc_kind(kind)) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (file->offset != 0) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    auto* const writer_task = sched::current();
    if (!writer_task || !writer_task->process) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    const auto* const text = static_cast<const char*>(buf);
    i64 result = 0;
    if (huge_pool_setting(kind)) {
        if (!proc::userns::capable(writer_task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN)) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        u64 pages = 0;
        if (!parse_decimal_setting(text, len, pages)) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto applied = kind == ProcEntryKind::MINIOS_FS_PROCFS_NR_HUGEPAGES_KIND
                                 ? mm::buddy::set_hugetlb_persistent(pages)
                                 : mm::buddy::set_hugetlb_overcommit(pages);
        if (!applied) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
        }
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_XFRM_STATE_KIND) {
        const auto allowed =
            proc::userns::capable(writer_task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!allowed) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        result = net::ipsec_apply_config_text(text, len);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_HOSTNAME_KIND ||
               kind == ProcEntryKind::MINIOS_FS_PROCFS_DOMAINNAME_KIND) {
        auto* const ns = writer_task->uts_ns ? writer_task->uts_ns : proc::container::root_uts_namespace();
        const auto allowed = proc::userns::capable(writer_task->credentials, ns->user_ns,
                                                   proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!allowed) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        auto count = len;
        if (count && text[count - 1] == '\n') {
            --count;
        }
        if (count > proc::MINIOS_PROC_CONTAINER_UTS_NAME_CHARS) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
        }
        char value[proc::MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
        if (count) {
            memcpy(value, text, count);
        }
        {
            sync::IrqLockGuard guard(ns->lock);
            if (kind == ProcEntryKind::MINIOS_FS_PROCFS_HOSTNAME_KIND) {
                memcpy(ns->hostname, value, sizeof(value));
            } else {
                memcpy(ns->domainname, value, sizeof(value));
            }
        }
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_CORE_PATTERN_KIND ||
               kind == ProcEntryKind::MINIOS_FS_PROCFS_CORE_USES_PID_KIND) {
        const auto allowed =
            proc::userns::capable(writer_task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!allowed) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        result = kind == ProcEntryKind::MINIOS_FS_PROCFS_CORE_PATTERN_KIND
                     ? proc::coredump::set_core_pattern(text, len)
                     : proc::coredump::set_core_uses_pid(text, len);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_FS_VERITY_REQUIRE_SIGNATURES_KIND) {
        const auto allowed =
            proc::userns::capable(writer_task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!allowed) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        auto count = len;
        if (count && text[count - 1] == '\n') {
            --count;
        }
        if (count != 1) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
        }
        if (text[0] != '0' && text[0] != '1') {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
        }
        fs::verity_set_signature_required(text[0] == '1');
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_SECCOMP_ACTIONS_LOGGED_KIND) {
        const auto allowed =
            proc::userns::capable(writer_task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!allowed) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        result = proc::seccomp::set_actions_logged(text, len);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_YAMA_PTRACE_SCOPE_KIND) {
        const auto allowed =
            proc::userns::capable(writer_task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_PTRACE);
        if (!allowed) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        i32 scope = 0;
        if (!parse_yama_scope(text, len, scope) || !proc::ptrace::yama_set_scope(scope)) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
        }
    } else {
        ProcTarget query{0, view.target.get()};
        const auto found = query.visit_process(
            [&](sched::Task& target) { result = update_process_setting(target, *writer_task, kind, text, len); });
        if (!found) {
            return MINIOS_FS_PROCFS_TARGET_ESRCH_CODE;
        }
    }
    if (result < 0) {
        return static_cast<isize>(result);
    }
    sync::IrqLockGuard io(file->inode->io_lock);
    view.snapshot.reset();
    file->offset += len;
    return static_cast<isize>(len);
}

isize comm_read(File* file, void* buf, usize len) {
    constexpr char MINIOS_FS_PROCFS_COMM_NEWLINE = '\n';
    if (!file->priv) {
        return MINIOS_FS_PROCFS_TARGET_ESRCH_CODE;
    }
    sync::IrqLockGuard io(file->inode->io_lock);
    auto& view = *static_cast<CommView*>(file->priv);
    if (!file->offset || !view.size) {
        const auto found = visit_task([&](const sched::Task& task) { return task.pid_identity == view.target.get(); },
                                      [&](const sched::Task& task) {
                                          view.size = task.snapshot_name(view.bytes, sizeof(view.bytes));
                                          view.bytes[view.size++] = MINIOS_FS_PROCFS_COMM_NEWLINE;
                                      });
        if (!found) {
            view.size = 0;
            return MINIOS_FS_PROCFS_TARGET_ESRCH_CODE;
        }
    }
    return read_snapshot_locked(*file, view, buf, len);
}

isize comm_write(File* file, const void* buf, usize len) {
    if (!file->priv) {
        return MINIOS_FS_PROCFS_TARGET_ESRCH_CODE;
    }
    const auto* const writer = sched::current();
    const auto& view = *static_cast<const CommView*>(file->priv);
    auto result = static_cast<isize>(MINIOS_FS_PROCFS_TARGET_ESRCH_CODE);
    visit_task([&](const sched::Task& task) { return task.pid_identity == view.target.get(); },
               [&](sched::Task& task) {
                   result = static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
                   if (!writer || !writer->process) {
                       return;
                   }
                   if (task.process == writer->process) {
                       task.set_comm(static_cast<const char*>(buf), len);
                       result = static_cast<isize>(len);
                   }
               });
    return result;
}

bool comm_access(const Inode& inode, u32 mask) {
    const auto* const caller = sched::current();
    if (!caller || (mask & MINIOS_FS_PERMISSION_EXECUTE_MASK)) {
        return false;
    }
    bool allowed = false;
    visit_visible_process(proc_key_pid(&inode), [&](const sched::Task& target) {
        const auto thread_path = target.leader || proc_key_aux(&inode);
        allowed = thread_path && caller->process == target.process;
    });
    return allowed;
}

const InodeOps MINIOS_FS_PROCFS_COMM_INODE_OPS = {
    .truncate = [](Inode*, u64 size) { return size == 0; },
    .allow_access = comm_access,
};

const FileOps MINIOS_FS_PROCFS_COMM_FILE_OPS = {
    .read = comm_read,
    .write = comm_write,
    .close = [](File* file) { delete static_cast<CommView*>(file->priv); },
    .open = proc_open<CommView>,
    .write_returns_errno = true,
    .write_prefix_bytes = sched::MINIOS_SCHED_TASK_COMM_BYTES - 1,
};

// Assigned only inside the task registry. Neither an inherited descriptor
// nor reuse of a numeric PID can redirect a previously opened view.
u64 g_last_io_identity = 0;
constexpr i64 MINIOS_FS_PROCFS_IO_ESRCH_CODE = -3;
struct IoView {
    u64 identity = 0;
    bool thread = false;
    Snapshot snapshot{};
};

struct IoQuery {
    sched::Task& viewer;
    u32 pid;
    IoView* view;
    Inode* metadata = nullptr;
    sched::IoCounters* counters = nullptr;
    i64 result = MINIOS_FS_PROCFS_IO_ESRCH_CODE;
};

bool matches_io_target(const IoQuery& query, sched::Task& task) {
    if (!task.process) {
        return false;
    }
    if (query.view && query.view->identity) {
        if (query.view->thread) {
            return query.view->identity == task.proc_io_id;
        }
        return !task.leader && query.view->identity == task.process->proc_io_id;
    }
    if (!query.pid) {
        return &task == &query.viewer.group_leader();
    }
    return proc::container::pid_in_namespace(task, query.viewer.pid_ns) == query.pid;
}

void collect_io(sched::Task* task, void* raw) {
    auto& query = *static_cast<IoQuery*>(raw);
    if (query.result != MINIOS_FS_PROCFS_IO_ESRCH_CODE || !matches_io_target(query, *task)) {
        return;
    }
    auto& process = *task->process;
    query.result = 0;
    if (query.metadata) {
        sync::IrqLockGuard guard(task->credential_lock);
        query.metadata->uid = task->credentials.euid;
        query.metadata->gid = task->credentials.egid;
        return;
    }
    if (!proc::ptrace::ptrace_may_access(query.viewer, *task, false, true)) {
        query.result = static_cast<i64>(FileError::MINIOS_FS_ERROR_ACCESS_CODE);
        return;
    }
    auto& view = *query.view;
    if (!view.identity) {
        view.thread = view.thread || task->leader;
        auto& identity = view.thread ? task->proc_io_id : process.proc_io_id;
        if (!identity) {
            if (g_last_io_identity == UINT64_MAX) {
                query.result = static_cast<i64>(FileError::MINIOS_FS_ERROR_OVERFLOW_CODE);
                return;
            }
            identity = ++g_last_io_identity;
        }
        view.identity = identity;
        return;
    }
    auto& totals = *query.counters;
    totals = task->io_snapshot();
    if (view.thread) {
        return;
    }
    totals.add(process.collected_io);
    for (auto* link = process.members.next; link != &process.members; link = link->next) {
        const auto* const member = lib::container_of(link, &sched::Task::member_link);
        totals.add(member->io_snapshot());
    }
}

i64 proc_io_open(File* file) {
    auto* const viewer = sched::current();
    if (!viewer) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_ACCESS_CODE);
    }
    lib::ScopedOwner<IoView> view(new IoView());
    if (!view) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
    }
    view->thread = proc_key_aux(file->inode) != 0;
    IoQuery query{*viewer, proc_key_pid(file->inode), view.get()};
    sched::for_each_task(collect_io, &query);
    if (query.result) {
        return query.result;
    }
    file->priv = view.release();
    return 0;
}

isize proc_io_read(File* file, void* buffer, usize length) {
    constexpr char MINIOS_FS_PROCFS_IO_COUNTER_FORMAT[] =
        "rchar: %lu\nwchar: %lu\nsyscr: %lu\nsyscw: %lu\nread_bytes: %lu\nwrite_bytes: %lu\ncancelled_write_bytes: "
        "%lu\n";
    auto* const viewer = sched::current();
    if (!viewer || !file->priv) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_ACCESS_CODE);
    }
    sync::IrqLockGuard io(file->inode->io_lock);
    auto& view = *static_cast<IoView*>(file->priv);
    auto& snapshot = view.snapshot;
    if (!file->offset || !snapshot.size) {
        sched::IoCounters counters{};
        IoQuery query{*viewer, 0, &view, nullptr, &counters};
        sched::for_each_task(collect_io, &query);
        if (query.result) {
            snapshot.size = 0;
            return query.result;
        }
        snapshot.size =
            lib::ksnprintf(snapshot.bytes, sizeof(snapshot.bytes), MINIOS_FS_PROCFS_IO_COUNTER_FORMAT,
                           counters.read_chars, counters.written_chars, counters.read_calls, counters.write_calls,
                           counters.read_bytes, counters.write_bytes, counters.cancelled_bytes);
    }
    return read_snapshot_locked(*file, snapshot, buffer, length);
}

const FileOps MINIOS_FS_PROCFS_IO_FILE_OPS = {
    .read = proc_io_read,
    .close = [](File* file) { delete static_cast<IoView*>(file->priv); },
    .open = proc_io_open,
};

i64 open_auxv(File* file) {
    const auto* const caller = sched::current();
    auto error = MINIOS_FS_PROCFS_TARGET_ESRCH_CODE;
    visit_visible_process(proc_key_pid(file->inode), [&](sched::Task& task) {
        // Do not authorize using the previous image's credentials while
        // exec publishes a new address space and its security attributes.
        if (task.process->executing) {
            error = static_cast<i64>(FileError::MINIOS_FS_ERROR_AGAIN_CODE);
            return;
        }
        if (!caller || !proc::ptrace::ptrace_may_access(*caller, task, false, true)) {
            error = static_cast<i64>(FileError::MINIOS_FS_ERROR_ACCESS_CODE);
            return;
        }
        sync::IrqLockGuard state(task.state_lock);
        if (task.mm && task.mm->auxv) {
            file->priv = task.mm->auxv->retain();
        }
        error = 0;
    });
    return error;
}

isize read_auxv(File* file, void* buffer, usize length) {
    const auto* const vector = static_cast<const mm::AuxiliaryVector*>(file->priv);
    if (!vector) {
        return 0;
    }
    sync::IrqLockGuard io(file->inode->io_lock);
    const auto bytes = vector->read(buffer, length, file->offset);
    file->offset += bytes;
    return static_cast<isize>(bytes);
}

const FileOps MINIOS_FS_PROCFS_AUXV_FILE_OPS{
    .read = read_auxv,
    .close = [](File* file) { mm::AuxiliaryVector::put(static_cast<mm::AuxiliaryVector*>(file->priv)); },
    .open = open_auxv,
};

const FileOps MINIOS_FS_PROCFS_FILE_OPS = {
    .read = proc_read,
    .write = nullptr,
    .poll = nullptr,
    .sync = nullptr,
    .close = proc_close,
    .open = proc_open<ProcView>,
};

const FileOps MINIOS_FS_PROCFS_OOM_FILE_OPS = {
    .read = proc_read,
    .write = write_oom_setting,
    .close = proc_close,
    .open = proc_open<ProcView>,
    .write_returns_errno = true,
    .write_prefix_bytes = MINIOS_FS_PROCFS_OOM_WRITE_BYTES,
    .write_reports_prefix = true,
};

const FileOps MINIOS_FS_PROCFS_WRITABLE_FILE_OPS = {
    .read = proc_read,
    .write = proc_write,
    .poll = nullptr,
    .sync = nullptr,
    .close = proc_close,
    .open = proc_open<ProcView>,
    .write_returns_errno = true,
};

extern const InodeOps MINIOS_FS_PROCFS_PID_DIR_INODE_OPS;
extern const FileOps MINIOS_FS_PROCFS_CHILDREN_FILE_OPS;
extern const InodeOps MINIOS_FS_PROCFS_NS_DIR_INODE_OPS;
extern const InodeOps MINIOS_FS_PROCFS_FD_DIR_INODE_OPS;
extern const InodeOps MINIOS_FS_PROCFS_FDINFO_DIR_INODE_OPS;
extern const InodeOps MINIOS_FS_PROCFS_TASK_DIR_INODE_OPS;
extern const InodeOps MINIOS_FS_PROCFS_FD_LINK_INODE_OPS;
extern const InodeOps MINIOS_FS_PROCFS_PID_LINK_INODE_OPS;

Inode* make_proc_file(Superblock* sb, u64 ino_num, ProcEntryKind kind, u32 pid = 0, u32 aux = 0) {
    auto* const ino = new Inode();
    if (!ino) {
        return nullptr;
    }
    ino->ino = ino_num;
    ino->type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    ino->mode = MINIOS_FS_MODE_REGULAR_DEFAULT;
    ino->sb = sb;
    ino->fops = writable_proc_kind(kind) ? &MINIOS_FS_PROCFS_WRITABLE_FILE_OPS : &MINIOS_FS_PROCFS_FILE_OPS;
    const auto comm = kind == ProcEntryKind::MINIOS_FS_PROCFS_COMM_KIND;
    const auto auxv = kind == ProcEntryKind::MINIOS_FS_PROCFS_AUXV_KIND;
    const auto trace = kind == ProcEntryKind::MINIOS_FS_PROCFS_PERSONALITY_KIND ||
                       kind == ProcEntryKind::MINIOS_FS_PROCFS_SYSCALL_KIND;
    const auto protected_image = auxv || kind == ProcEntryKind::MINIOS_FS_PROCFS_ENVIRON_KIND;
    const auto restricted = protected_image || trace;
    if (comm) {
        ino->iops = &MINIOS_FS_PROCFS_COMM_INODE_OPS;
        ino->fops = &MINIOS_FS_PROCFS_COMM_FILE_OPS;
    } else if (oom_setting(kind)) {
        ino->fops = &MINIOS_FS_PROCFS_OOM_FILE_OPS;
    } else if (auxv) {
        ino->fops = &MINIOS_FS_PROCFS_AUXV_FILE_OPS;
    } else if (maps_kind(kind)) {
        constexpr u32 MINIOS_FS_PROCFS_MAPS_MODE = 0444;
        ino->mode = MINIOS_FS_PROCFS_MAPS_MODE;
        ino->fops = &MINIOS_FS_PROCFS_MAPS_FILE_OPS;
    }
    if (restricted) {
        ino->mode = MINIOS_FS_PROCFS_OWNER_READ_MODE;
    }
    const auto owned = comm || restricted;
    if (owned || writable_proc_kind(kind)) {
        visit_visible_process(pid, [&](const sched::Task& task) {
            sync::IrqLockGuard guard(task.credential_lock);
            ino->uid = task.credentials.euid;
            ino->gid = task.credentials.egid;
        });
    }
    ino->fs_priv = reinterpret_cast<void*>(proc_key(kind, pid, aux));
    ino->init_lists();
    return ino;
}

Inode* make_proc_dir(Superblock* sb, u64 ino_num, ProcEntryKind kind, const InodeOps* iops, u32 pid) {
    auto* const ino = new Inode();
    if (!ino) {
        return nullptr;
    }
    ino->ino = ino_num;
    ino->type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    ino->mode = MINIOS_FS_MODE_DIRECTORY_DEFAULT;
    ino->sb = sb;
    ino->iops = iops;
    ino->fs_priv = reinterpret_cast<void*>(proc_key(kind, pid));
    ino->init_lists();
    return ino;
}

Inode* make_proc_pid_dir(Superblock* sb, u64 ino_num, u32 pid) {
    return make_proc_dir(sb, ino_num, ProcEntryKind::MINIOS_FS_PROCFS_PID_DIR_KIND, &MINIOS_FS_PROCFS_PID_DIR_INODE_OPS,
                         pid);
}

Inode* make_proc_task_dir(Superblock* sb, u64 ino_num, u32 pid) {
    return make_proc_dir(sb, ino_num, ProcEntryKind::MINIOS_FS_PROCFS_TASK_DIR_KIND,
                         &MINIOS_FS_PROCFS_TASK_DIR_INODE_OPS, pid);
}

Inode* make_proc_fd_dir(Superblock* sb, u64 ino_num, u32 pid) {
    return make_proc_dir(sb, ino_num, ProcEntryKind::MINIOS_FS_PROCFS_FD_DIR_KIND, &MINIOS_FS_PROCFS_FD_DIR_INODE_OPS,
                         pid);
}

Inode* make_proc_fdinfo_dir(Superblock* sb, u64 ino_num, u32 pid) {
    return make_proc_dir(sb, ino_num, ProcEntryKind::MINIOS_FS_PROCFS_FDINFO_DIR_KIND,
                         &MINIOS_FS_PROCFS_FDINFO_DIR_INODE_OPS, pid);
}

Inode* make_proc_ns_dir(Superblock* sb, u64 ino_num, u32 pid) {
    return make_proc_dir(sb, ino_num, ProcEntryKind::MINIOS_FS_PROCFS_NS_DIR_KIND, &MINIOS_FS_PROCFS_NS_DIR_INODE_OPS,
                         pid);
}

Inode* make_proc_fd_link(Superblock* sb, u64 ino_num, u32 pid, u32 fd) {
    auto* const ino = new Inode();
    if (!ino) {
        return nullptr;
    }
    ino->ino = ino_num;
    ino->type = InodeType::MINIOS_FS_INODE_SYMLINK_TYPE;
    ino->mode = MINIOS_FS_MODE_SYMLINK_DEFAULT;
    ino->sb = sb;
    ino->iops = &MINIOS_FS_PROCFS_FD_LINK_INODE_OPS;
    ino->fs_priv = reinterpret_cast<void*>(proc_key(ProcEntryKind::MINIOS_FS_PROCFS_FD_LINK_KIND, pid, fd));
    ino->init_lists();
    return ino;
}

Inode* make_proc_pid_link(Superblock* sb, u64 ino_num, ProcEntryKind kind, u32 pid) {
    auto* const ino = new Inode();
    if (!ino) {
        return nullptr;
    }
    ino->ino = ino_num;
    ino->type = InodeType::MINIOS_FS_INODE_SYMLINK_TYPE;
    ino->mode = MINIOS_FS_MODE_SYMLINK_DEFAULT;
    ino->sb = sb;
    ino->iops = &MINIOS_FS_PROCFS_PID_LINK_INODE_OPS;
    ino->fs_priv = reinterpret_cast<void*>(proc_key(kind, pid));
    ino->init_lists();
    return ino;
}

Inode* g_proc_meminfo = nullptr;
Inode* g_proc_stat = nullptr;
Inode* g_proc_mounts = nullptr;
Inode* g_proc_vmstat = nullptr;
Inode* g_proc_cgroups = nullptr;
Inode* g_proc_uptime = nullptr;
Inode* g_proc_version = nullptr;
Inode* g_proc_filesystems = nullptr;
Inode* g_proc_sys_dir = nullptr;
Inode* g_proc_sys_kernel_dir = nullptr;
Inode* g_proc_sys_vm_dir = nullptr;
Inode* g_proc_nr_hugepages = nullptr;
Inode* g_proc_nr_overcommit_hugepages = nullptr;
Inode* g_proc_hostname = nullptr;
Inode* g_proc_domainname = nullptr;
Inode* g_proc_core_pattern = nullptr;
Inode* g_proc_core_uses_pid = nullptr;
Inode* g_proc_locks = nullptr;
Inode* g_proc_seccomp_audit = nullptr;
Inode* g_proc_sys_seccomp_dir = nullptr;
Inode* g_proc_seccomp_actions_avail = nullptr;
Inode* g_proc_seccomp_actions_logged = nullptr;
Inode* g_proc_sys_fs_dir = nullptr;
Inode* g_proc_sys_fs_verity_dir = nullptr;
Inode* g_proc_fs_verity_require_signatures = nullptr;
Inode* g_proc_net_dir = nullptr;
Inode* g_proc_xfrm_state = nullptr;
Inode* g_proc_sys_yama_dir = nullptr;
Inode* g_proc_yama_ptrace_scope = nullptr;

lib::Atomic<u64> g_proc_next_ino{200};

bool parse_u32_text(const char* text, u32& out, bool allow_zero) {
    if (!text || !text[0]) {
        return false;
    }
    u64 value = 0;
    for (const char* p = text; *p; ++p) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        value = value * 10 + static_cast<u64>(*p - '0');
        if (value > UINT32_MAX) {
            return false;
        }
    }
    if (!allow_zero && !value) {
        return false;
    }
    out = static_cast<u32>(value);
    return true;
}

bool parse_pid(const char* text, u32& out) {
    return parse_u32_text(text, out, false);
}

bool parse_fd(const char* text, u32& out) {
    return parse_u32_text(text, out, true);
}

// Keep the namespace selected at open, including across setns, dup and
// fork. Recheck the writer's credentials against that namespace on write.
i64 forward_open(File* file) {
    auto* const task = sched::current();
    if (!task) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    auto* const ns = task->net_ns ? task->net_ns : proc::container::root_net_namespace();
    proc::container::get_net_ns(ns);
    file->priv = ns;
    return 0;
}

void forward_close(File* file) {
    proc::container::put_net_ns(static_cast<proc::NetworkNamespace*>(file->priv));
}

lib::Atomic<bool>& forwarding_switch(File& file) {
    auto& ns = *static_cast<proc::NetworkNamespace*>(file.priv);
    if (proc_key_kind(file.inode) == ProcEntryKind::MINIOS_FS_PROCFS_IPV6_MC_FORWARD_KIND) {
        return ns.ipv6_multicast_forward;
    }
    return proc_key_kind(file.inode) == ProcEntryKind::MINIOS_FS_PROCFS_IPV4_FORWARD_KIND ? ns.ipv4_forward
                                                                                          : ns.ipv6_forward;
}

isize forward_read(File* file, void* buffer, usize length) {
    constexpr char MINIOS_FS_PROCFS_FORWARD_ENABLED[] = "1\n";
    constexpr char MINIOS_FS_PROCFS_FORWARD_DISABLED[] = "0\n";
    constexpr usize MINIOS_FS_PROCFS_FORWARD_BYTES = sizeof(MINIOS_FS_PROCFS_FORWARD_ENABLED) - 1;
    sync::IrqLockGuard guard(file->inode->io_lock);
    if (file->offset >= MINIOS_FS_PROCFS_FORWARD_BYTES || !length) {
        return 0;
    }
    const auto* const text =
        forwarding_switch(*file).load() ? MINIOS_FS_PROCFS_FORWARD_ENABLED : MINIOS_FS_PROCFS_FORWARD_DISABLED;
    const auto remaining = MINIOS_FS_PROCFS_FORWARD_BYTES - file->offset;
    const auto count = length < remaining ? length : remaining;
    memcpy(buffer, text + file->offset, count);
    file->offset += count;
    return static_cast<isize>(count);
}

isize forward_write(File* file, const void* buffer, usize length) {
    const auto* const task = sched::current();
    const auto* const ns = static_cast<proc::NetworkNamespace*>(file->priv);
    if (!task || !task->process) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    if (!proc::userns::capable(task->credentials, ns->user_ns, proc::userns::MINIOS_PROC_USERNS_CAP_NET_ADMIN)) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    if (!length) {
        return 0;
    }
    u64 value = 0;
    if (!parse_decimal_setting(static_cast<const char*>(buffer), length, value) || value > 1) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    sync::IrqLockGuard guard(file->inode->io_lock);
    if (file->offset) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    forwarding_switch(*file).store(value != 0);
    file->offset += length;
    return static_cast<isize>(length);
}

const FileOps MINIOS_FS_PROCFS_FORWARD_FILE_OPS = {
    .read = forward_read,
    .write = forward_write,
    .close = forward_close,
    .open = forward_open,
    .write_returns_errno = true,
};

struct NetworkSetting {
    ProcEntryKind parent;
    ProcEntryKind kind;
    const char* name;
    bool directory;
};

constexpr u64 MINIOS_FS_PROCFS_SYS_NET_INO = 129;
constexpr char MINIOS_FS_PROCFS_SYS_NET_NAME[] = "net";
constexpr NetworkSetting MINIOS_FS_PROCFS_NETWORK_SETTINGS[] = {
    {ProcEntryKind::MINIOS_FS_PROCFS_SYS_NET_DIR_KIND, ProcEntryKind::MINIOS_FS_PROCFS_SYS_IPV4_DIR_KIND, "ipv4", true},
    {ProcEntryKind::MINIOS_FS_PROCFS_SYS_NET_DIR_KIND, ProcEntryKind::MINIOS_FS_PROCFS_SYS_IPV6_DIR_KIND, "ipv6", true},
    {ProcEntryKind::MINIOS_FS_PROCFS_SYS_IPV4_DIR_KIND, ProcEntryKind::MINIOS_FS_PROCFS_IPV4_FORWARD_KIND, "ip_forward",
     false},
    {ProcEntryKind::MINIOS_FS_PROCFS_SYS_IPV6_DIR_KIND, ProcEntryKind::MINIOS_FS_PROCFS_SYS_IPV6_CONF_KIND, "conf",
     true},
    {ProcEntryKind::MINIOS_FS_PROCFS_SYS_IPV6_CONF_KIND, ProcEntryKind::MINIOS_FS_PROCFS_SYS_IPV6_ALL_KIND, "all",
     true},
    {ProcEntryKind::MINIOS_FS_PROCFS_SYS_IPV6_ALL_KIND, ProcEntryKind::MINIOS_FS_PROCFS_IPV6_FORWARD_KIND, "forwarding",
     false},
    {ProcEntryKind::MINIOS_FS_PROCFS_SYS_IPV6_ALL_KIND, ProcEntryKind::MINIOS_FS_PROCFS_IPV6_MC_FORWARD_KIND,
     "mc_forwarding", false},
};

LookupResult proc_sys_net_lookup(Inode* dir, const char* name, Inode* cached) {
    auto ino = MINIOS_FS_PROCFS_SYS_NET_INO;
    for (const auto& entry : MINIOS_FS_PROCFS_NETWORK_SETTINGS) {
        ++ino;
        if (entry.parent != proc_key_kind(dir) || strcmp(entry.name, name)) {
            continue;
        }
        if (cached) {
            return {cached};
        }
        if (entry.directory) {
            return {make_proc_dir(dir->sb, ino, entry.kind, dir->iops, 0)};
        }
        auto* const inode = make_proc_file(dir->sb, ino, entry.kind);
        if (inode) {
            inode->fops = &MINIOS_FS_PROCFS_FORWARD_FILE_OPS;
        }
        return {inode};
    }
    return {};
}

isize proc_sys_net_readdir(Inode* dir, DirEntryInfo* out, usize max_entries, usize skip) {
    auto ino = MINIOS_FS_PROCFS_SYS_NET_INO;
    usize count = 0;
    for (const auto& entry : MINIOS_FS_PROCFS_NETWORK_SETTINGS) {
        ++ino;
        if (entry.parent != proc_key_kind(dir) || count == max_entries) {
            continue;
        }
        if (skip) {
            --skip;
            continue;
        }
        auto& item = out[count];
        memset(&item, 0, sizeof(item));
        memcpy(item.name, entry.name, strlen(entry.name) + 1);
        item.ino = ino;
        item.type =
            entry.directory ? InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE : InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
        ++count;
    }
    return static_cast<isize>(count);
}

const InodeOps MINIOS_FS_PROCFS_SYS_NET_INODE_OPS = {
    .lookup = proc_sys_net_lookup,
    .readdir = proc_sys_net_readdir,
};

LookupResult proc_sys_lookup(Inode* dir, const char* name, Inode* cached) {
    if (!strcmp(name, MINIOS_FS_PROCFS_SYS_NET_NAME)) {
        if (cached) {
            return {cached};
        }
        return {make_proc_dir(dir->sb, MINIOS_FS_PROCFS_SYS_NET_INO, ProcEntryKind::MINIOS_FS_PROCFS_SYS_NET_DIR_KIND,
                              &MINIOS_FS_PROCFS_SYS_NET_INODE_OPS, 0)};
    }
    if (!strcmp(name, MINIOS_FS_PROCFS_SYS_VM_NAME)) {
        return {g_proc_sys_vm_dir};
    }
    if (strcmp(name, "kernel") == 0) {
        return {g_proc_sys_kernel_dir};
    }
    if (strcmp(name, "fs") == 0) {
        return {g_proc_sys_fs_dir};
    }
    return {};
}

isize proc_sys_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    const char* const names[] = {"kernel", "fs", MINIOS_FS_PROCFS_SYS_VM_NAME, MINIOS_FS_PROCFS_SYS_NET_NAME};
    const u64 inodes[] = {g_proc_sys_kernel_dir->ino, g_proc_sys_fs_dir->ino, MINIOS_FS_PROCFS_SYS_VM_INO,
                          MINIOS_FS_PROCFS_SYS_NET_INO};
    constexpr usize MINIOS_FS_PROCFS_SYS_COUNT = sizeof(names) / sizeof(names[0]);
    if (!max_entries || skip >= MINIOS_FS_PROCFS_SYS_COUNT) {
        return 0;
    }
    const auto available = MINIOS_FS_PROCFS_SYS_COUNT - skip;
    const auto n = max_entries < available ? max_entries : available;
    for (usize i = 0; i < n; ++i) {
        memset(&out[i], 0, sizeof(out[i]));
        const auto index = skip + i;
        memcpy(out[i].name, names[index], strlen(names[index]) + 1);
        out[i].ino = inodes[index];
        out[i].type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    }
    return static_cast<isize>(n);
}

const InodeOps MINIOS_FS_PROCFS_SYS_INODE_OPS = {
    .lookup = proc_sys_lookup,
    .readdir = proc_sys_readdir,
};

LookupResult proc_sys_vm_lookup(Inode*, const char* name, Inode*) {
    if (!strcmp(name, MINIOS_FS_PROCFS_NR_HUGEPAGES_NAME)) {
        return {g_proc_nr_hugepages};
    }
    if (!strcmp(name, MINIOS_FS_PROCFS_NR_OVERCOMMIT_HUGEPAGES_NAME)) {
        return {g_proc_nr_overcommit_hugepages};
    }
    return {};
}

isize proc_sys_vm_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    constexpr const char* MINIOS_FS_PROCFS_SYS_VM_NAMES[] = {MINIOS_FS_PROCFS_NR_HUGEPAGES_NAME,
                                                             MINIOS_FS_PROCFS_NR_OVERCOMMIT_HUGEPAGES_NAME};
    constexpr u64 MINIOS_FS_PROCFS_SYS_VM_INODES[] = {MINIOS_FS_PROCFS_NR_HUGEPAGES_INO,
                                                      MINIOS_FS_PROCFS_NR_OVERCOMMIT_HUGEPAGES_INO};
    constexpr usize MINIOS_FS_PROCFS_SYS_VM_COUNT =
        sizeof(MINIOS_FS_PROCFS_SYS_VM_NAMES) / sizeof(MINIOS_FS_PROCFS_SYS_VM_NAMES[0]);
    usize count = 0;
    while (skip < MINIOS_FS_PROCFS_SYS_VM_COUNT && count < max_entries) {
        auto& entry = out[count];
        memset(&entry, 0, sizeof(entry));
        const auto* const name = MINIOS_FS_PROCFS_SYS_VM_NAMES[skip];
        memcpy(entry.name, name, strlen(name) + 1);
        entry.ino = MINIOS_FS_PROCFS_SYS_VM_INODES[skip];
        entry.type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
        ++skip;
        ++count;
    }
    return static_cast<isize>(count);
}

const InodeOps MINIOS_FS_PROCFS_SYS_VM_INODE_OPS = {
    .lookup = proc_sys_vm_lookup,
    .readdir = proc_sys_vm_readdir,
};

LookupResult proc_sys_fs_lookup(Inode*, const char* name, Inode*) {
    if (strcmp(name, "verity") == 0) {
        return {g_proc_sys_fs_verity_dir};
    }
    return {};
}

isize proc_sys_fs_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    const char* const names[] = {"verity"};
    constexpr usize MINIOS_FS_PROCFS_SYS_FS_COUNT = sizeof(names) / sizeof(names[0]);
    if (!max_entries || skip >= MINIOS_FS_PROCFS_SYS_FS_COUNT) {
        return 0;
    }
    memset(&out[0], 0, sizeof(out[0]));
    memcpy(out[0].name, names[skip], strlen(names[skip]) + 1);
    out[0].ino = 522;
    out[0].type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    return 1;
}

LookupResult proc_sys_fs_verity_lookup(Inode*, const char* name, Inode*) {
    if (strcmp(name, "require_signatures") == 0) {
        return {g_proc_fs_verity_require_signatures};
    }
    return {};
}

isize proc_sys_fs_verity_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    const char* const names[] = {"require_signatures"};
    constexpr usize MINIOS_FS_PROCFS_SYS_FS_VERITY_COUNT = sizeof(names) / sizeof(names[0]);
    if (!max_entries || skip >= MINIOS_FS_PROCFS_SYS_FS_VERITY_COUNT) {
        return 0;
    }
    memset(&out[0], 0, sizeof(out[0]));
    memcpy(out[0].name, names[skip], strlen(names[skip]) + 1);
    out[0].ino = 523;
    out[0].type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    return 1;
}

const InodeOps MINIOS_FS_PROCFS_SYS_FS_INODE_OPS = {
    .lookup = proc_sys_fs_lookup,
    .readdir = proc_sys_fs_readdir,
};

const InodeOps MINIOS_FS_PROCFS_SYS_FS_VERITY_INODE_OPS = {
    .lookup = proc_sys_fs_verity_lookup,
    .readdir = proc_sys_fs_verity_readdir,
};

// Namespace references belong to the open description, not to the dentry.
// Reads at offset zero refresh the rows, including after setns or fork.
struct SysvipcView {
    lib::ScopedOwner<proc::IpcNamespace, proc::ipc::put> ipc;
    lib::ScopedOwner<proc::PidNamespace, proc::container::put_pid_ns> pid;
    lib::ScopedOwner<proc::userns::UserNamespace, proc::userns::put> user;
    Snapshot snapshot{};

    explicit SysvipcView(const sched::Task& task)
            : ipc(task.ipc_ns ? task.ipc_ns : proc::ipc::root()),
              pid(task.pid_ns),
              user(task.process ? task.credentials.user_ns : nullptr) {
        proc::ipc::get(this->ipc.get());
        proc::container::get_pid_ns(this->pid.get());
        proc::userns::get(this->user.get());
    }

    [[nodiscard]] u32 uid(u32 id) const {
        return proc::userns::from_kernel_or_overflow(this->user.get(), id,
                                                     proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND);
    }
    [[nodiscard]] u32 gid(u32 id) const {
        return proc::userns::from_kernel_or_overflow(this->user.get(), id,
                                                     proc::userns::MapKind::MINIOS_PROC_USERNS_GID_MAP_KIND);
    }

    template<usize Size>
    void header(const char (&text)[Size]) {
        static_assert(Size <= MINIOS_FS_PROCFS_BUFFER_BYTES);
        memcpy(this->snapshot.bytes, text, Size);
        this->snapshot.size = Size - 1;
    }

    template<typename... Args>
    void append(const char* format, Args... args) {
        auto& text = this->snapshot;
        text.size += lib::ksnprintf(text.bytes + text.size, sizeof(text.bytes) - text.size, format, args...);
    }

    void messages_locked() {
        constexpr char MINIOS_FS_PROCFS_SYSVIPC_MSG_HEADER[] =
            "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid"
            "      stime      rtime      ctime\n";
        constexpr char MINIOS_FS_PROCFS_SYSVIPC_MSG_FORMAT[] =
            "%10d %10u  %4o  %10lu %10lu %5u %5u %5u %5u %5u %5u %10lu %10lu %10lu\n";
        this->header(MINIOS_FS_PROCFS_SYSVIPC_MSG_HEADER);
        for (const auto& queue : this->ipc->queues) {
            if (queue.used) {
                this->append(MINIOS_FS_PROCFS_SYSVIPC_MSG_FORMAT, queue.key, queue.id, queue.mode, queue.cbytes,
                             queue.count, queue.lspid.visible(this->pid.get()), queue.lrpid.visible(this->pid.get()),
                             this->uid(queue.uid), this->gid(queue.gid), this->uid(queue.cuid), this->gid(queue.cgid),
                             queue.stime, queue.rtime, queue.ctime);
            }
        }
    }

    void semaphores_locked() {
        constexpr char MINIOS_FS_PROCFS_SYSVIPC_SEM_HEADER[] =
            "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n";
        constexpr char MINIOS_FS_PROCFS_SYSVIPC_SEM_FORMAT[] = "%10d %10u  %4o %10u %5u %5u %5u %5u %10lu %10lu\n";
        this->header(MINIOS_FS_PROCFS_SYSVIPC_SEM_HEADER);
        for (const auto& set : this->ipc->sem_sets) {
            if (set.used) {
                this->append(MINIOS_FS_PROCFS_SYSVIPC_SEM_FORMAT, set.key, set.id, set.mode, set.nsems,
                             this->uid(set.uid), this->gid(set.gid), this->uid(set.cuid), this->gid(set.cgid),
                             set.otime, set.ctime);
            }
        }
    }

    void segments_locked() {
        constexpr char MINIOS_FS_PROCFS_SYSVIPC_SHM_HEADER[] =
            "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid"
            "      atime      dtime      ctime                   rss                  swap\n";
        constexpr char MINIOS_FS_PROCFS_SYSVIPC_SHM_FORMAT[] =
            "%10d %10u  %4o %21lu %5u %5u  %5lu %5u %5u %5u %5u %10lu %10lu %10lu %21lu %21lu\n";
        constexpr u64 MINIOS_FS_PROCFS_SYSVIPC_SWAP_BYTES = 0;
        this->header(MINIOS_FS_PROCFS_SYSVIPC_SHM_HEADER);
        for (const auto& segment : this->ipc->shm_segments) {
            if (!segment.used) {
                continue;
            }
            const auto attached = segment.attachments;
            this->append(MINIOS_FS_PROCFS_SYSVIPC_SHM_FORMAT, segment.key, segment.id, segment.status_mode(),
                         segment.size, segment.cpid.visible(this->pid.get()), segment.lpid.visible(this->pid.get()),
                         attached, this->uid(segment.uid), this->gid(segment.gid), this->uid(segment.cuid),
                         this->gid(segment.cgid), segment.atime, segment.dtime, segment.ctime,
                         segment.resident_pages() * mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_FS_PROCFS_SYSVIPC_SWAP_BYTES);
        }
    }
};

// The longest table has 16 columns. Allow a full-width RV64 decimal value,
// padding and separators for each column, and one extra row for the header.
constexpr usize MINIOS_FS_PROCFS_SYSVIPC_LINE_BYTES = 384;
constexpr usize MINIOS_FS_PROCFS_SYSVIPC_ROW_LIMIT =
    (MINIOS_FS_PROCFS_BUFFER_BYTES - 1) / MINIOS_FS_PROCFS_SYSVIPC_LINE_BYTES - 1;
static_assert(proc::MINIOS_PROC_IPC_MSG_QUEUE_LIMIT <= MINIOS_FS_PROCFS_SYSVIPC_ROW_LIMIT);
static_assert(proc::MINIOS_PROC_IPC_SEM_SET_LIMIT <= MINIOS_FS_PROCFS_SYSVIPC_ROW_LIMIT);
static_assert(proc::MINIOS_PROC_IPC_SHM_SEGMENT_LIMIT <= MINIOS_FS_PROCFS_SYSVIPC_ROW_LIMIT);

i64 sysvipc_open(File* file) {
    const auto* const task = sched::current();
    if (!task) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_MISSING_CODE);
    }
    file->priv = new SysvipcView(*task);
    return file->priv ? 0 : static_cast<i64>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
}

isize sysvipc_read(File* file, void* buffer, usize length) {
    using enum ProcEntryKind;
    sync::IrqLockGuard io(file->inode->io_lock);
    auto& view = *static_cast<SysvipcView*>(file->priv);
    if (!file->offset || !view.snapshot.size) {
        const auto kind = proc_key_kind(file->inode);
        sync::IrqLockGuard guard(view.ipc->lock);
        if (kind == MINIOS_FS_PROCFS_SYSVIPC_MSG_KIND) {
            view.messages_locked();
        } else if (kind == MINIOS_FS_PROCFS_SYSVIPC_SEM_KIND) {
            view.semaphores_locked();
        } else {
            view.segments_locked();
        }
    }
    return read_snapshot_locked(*file, view.snapshot, buffer, length);
}

const FileOps MINIOS_FS_PROCFS_SYSVIPC_FILE_OPS = {
    .read = sysvipc_read,
    .close = [](File* file) { delete static_cast<SysvipcView*>(file->priv); },
    .open = sysvipc_open,
};

struct SysvipcEntry {
    const char* name;
    ProcEntryKind kind;
    u64 ino;
};
constexpr SysvipcEntry MINIOS_FS_PROCFS_SYSVIPC_ENTRIES[] = {
    {"msg", ProcEntryKind::MINIOS_FS_PROCFS_SYSVIPC_MSG_KIND, 141},
    {"sem", ProcEntryKind::MINIOS_FS_PROCFS_SYSVIPC_SEM_KIND, 142},
    {"shm", ProcEntryKind::MINIOS_FS_PROCFS_SYSVIPC_SHM_KIND, 143},
};

LookupResult sysvipc_lookup(Inode* dir, const char* name, Inode* cached) {
    constexpr u32 MINIOS_FS_PROCFS_SYSVIPC_READ_MODE = 0444;
    for (const auto& entry : MINIOS_FS_PROCFS_SYSVIPC_ENTRIES) {
        if (strcmp(name, entry.name)) {
            continue;
        }
        if (cached) {
            return {cached};
        }
        auto* const inode = make_proc_file(dir->sb, entry.ino, entry.kind);
        if (!inode) {
            return {.failed = true, .error = FileError::MINIOS_FS_ERROR_MEMORY_CODE};
        }
        inode->mode = MINIOS_FS_PROCFS_SYSVIPC_READ_MODE;
        inode->fops = &MINIOS_FS_PROCFS_SYSVIPC_FILE_OPS;
        return {inode};
    }
    return {};
}

isize sysvipc_readdir(Inode*, DirEntryInfo* out, usize limit, usize skip) {
    usize written = 0;
    for (const auto& entry : MINIOS_FS_PROCFS_SYSVIPC_ENTRIES) {
        if (written == limit) {
            break;
        }
        if (skip) {
            --skip;
            continue;
        }
        auto& item = out[written++];
        item = {};
        memcpy(item.name, entry.name, strlen(entry.name) + 1);
        item.ino = entry.ino;
        item.type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    }
    return static_cast<isize>(written);
}

const InodeOps MINIOS_FS_PROCFS_SYSVIPC_DIR_OPS = {.lookup = sysvipc_lookup, .readdir = sysvipc_readdir};

LookupResult proc_net_lookup(Inode*, const char* name, Inode*) {
    if (strcmp(name, "xfrm_state") == 0) {
        return {g_proc_xfrm_state};
    }
    return {};
}

isize proc_net_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    const char* const names[] = {"xfrm_state"};
    constexpr usize MINIOS_FS_PROCFS_NET_ENTRY_COUNT = sizeof(names) / sizeof(names[0]);
    if (!max_entries || skip >= MINIOS_FS_PROCFS_NET_ENTRY_COUNT) {
        return 0;
    }
    memset(&out[0], 0, sizeof(out[0]));
    memcpy(out[0].name, names[skip], strlen(names[skip]) + 1);
    out[0].ino = 124;
    out[0].type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    return 1;
}

const InodeOps MINIOS_FS_PROCFS_NET_INODE_OPS = {
    .lookup = proc_net_lookup,
    .readdir = proc_net_readdir,
};

LookupResult proc_sys_kernel_lookup(Inode*, const char* name, Inode*) {
    if (strcmp(name, "hostname") == 0) {
        return {g_proc_hostname};
    }
    if (strcmp(name, "domainname") == 0) {
        return {g_proc_domainname};
    }
    if (strcmp(name, "core_pattern") == 0) {
        return {g_proc_core_pattern};
    }
    if (strcmp(name, "core_uses_pid") == 0) {
        return {g_proc_core_uses_pid};
    }
    if (strcmp(name, "seccomp") == 0) {
        return {g_proc_sys_seccomp_dir};
    }
    if (strcmp(name, "yama") == 0) {
        return {g_proc_sys_yama_dir};
    }
    return {};
}

isize proc_sys_kernel_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    const char* const names[] = {"hostname", "domainname", "core_pattern", "core_uses_pid", "seccomp", "yama"};
    constexpr usize MINIOS_FS_PROCFS_SYS_KERNEL_COUNT = sizeof(names) / sizeof(names[0]);
    if (!max_entries || skip >= MINIOS_FS_PROCFS_SYS_KERNEL_COUNT) {
        return 0;
    }
    const auto available = MINIOS_FS_PROCFS_SYS_KERNEL_COUNT - skip;
    const auto n = max_entries < available ? max_entries : available;
    for (usize i = 0; i < n; ++i) {
        memset(&out[i], 0, sizeof(out[i]));
        const auto index = skip + i;
        memcpy(out[i].name, names[index], strlen(names[index]) + 1);
        out[i].ino = 530 + index;
        if (strcmp(names[index], "seccomp") == 0 || strcmp(names[index], "yama") == 0) {
            out[i].type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
        } else {
            out[i].type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
        }
    }
    return static_cast<isize>(n);
}

LookupResult proc_sys_yama_lookup(Inode*, const char* name, Inode*) {
    if (strcmp(name, "ptrace_scope") == 0) {
        return {g_proc_yama_ptrace_scope};
    }
    return {};
}

isize proc_sys_yama_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    const char* const names[] = {"ptrace_scope"};
    constexpr usize MINIOS_FS_PROCFS_SYS_YAMA_COUNT = sizeof(names) / sizeof(names[0]);
    if (!max_entries || skip >= MINIOS_FS_PROCFS_SYS_YAMA_COUNT) {
        return 0;
    }
    memset(&out[0], 0, sizeof(out[0]));
    memcpy(out[0].name, names[skip], strlen(names[skip]) + 1);
    out[0].ino = 570;
    out[0].type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    return 1;
}

const InodeOps MINIOS_FS_PROCFS_SYS_YAMA_INODE_OPS = {
    .lookup = proc_sys_yama_lookup,
    .readdir = proc_sys_yama_readdir,
};

LookupResult proc_sys_seccomp_lookup(Inode*, const char* name, Inode*) {
    if (strcmp(name, "actions_avail") == 0) {
        return {g_proc_seccomp_actions_avail};
    }
    if (strcmp(name, "actions_logged") == 0) {
        return {g_proc_seccomp_actions_logged};
    }
    return {};
}

isize proc_sys_seccomp_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    const char* const names[] = {"actions_avail", "actions_logged"};
    constexpr usize MINIOS_FS_PROCFS_SYS_SECCOMP_COUNT = sizeof(names) / sizeof(names[0]);
    if (!max_entries || skip >= MINIOS_FS_PROCFS_SYS_SECCOMP_COUNT) {
        return 0;
    }
    const auto available = MINIOS_FS_PROCFS_SYS_SECCOMP_COUNT - skip;
    const auto n = max_entries < available ? max_entries : available;
    for (usize i = 0; i < n; ++i) {
        memset(&out[i], 0, sizeof(out[i]));
        const auto index = skip + i;
        memcpy(out[i].name, names[index], strlen(names[index]) + 1);
        out[i].ino = 560 + index;
        out[i].type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    }
    return static_cast<isize>(n);
}

const InodeOps MINIOS_FS_PROCFS_SYS_SECCOMP_INODE_OPS = {
    .lookup = proc_sys_seccomp_lookup,
    .readdir = proc_sys_seccomp_readdir,
};

const InodeOps MINIOS_FS_PROCFS_SYS_KERNEL_INODE_OPS = {
    .lookup = proc_sys_kernel_lookup,
    .readdir = proc_sys_kernel_readdir,
};

struct RootEntry {
    const char* name;
    Inode* const* fixed;
    u64 ino = 0;
    ProcEntryKind kind = ProcEntryKind::MINIOS_FS_PROCFS_ROOT_KIND;
};

// Both lookup and readdir use the published inode for fixed files. Only
// the link text is caller-dependent, so link inodes may be cached.
constexpr RootEntry MINIOS_FS_PROCFS_ROOT_ENTRIES[] = {
    {"meminfo", &g_proc_meminfo},
    {"stat", &g_proc_stat},
    {"mounts", &g_proc_mounts},
    {"vmstat", &g_proc_vmstat},
    {"cgroups", &g_proc_cgroups},
    {"uptime", &g_proc_uptime},
    {"version", &g_proc_version},
    {"filesystems", &g_proc_filesystems},
    {"locks", &g_proc_locks},
    {"seccomp_audit", &g_proc_seccomp_audit},
    {"sys", &g_proc_sys_dir},
    {"net", &g_proc_net_dir},
    {MINIOS_FS_PROCFS_SYSVIPC_DIR_NAME, nullptr, MINIOS_FS_PROCFS_SYSVIPC_DIR_INO,
     ProcEntryKind::MINIOS_FS_PROCFS_SYSVIPC_DIR_KIND},
    {MINIOS_FS_PROCFS_SELF_LINK_NAME, nullptr, MINIOS_FS_PROCFS_SELF_LINK_INO,
     ProcEntryKind::MINIOS_FS_PROCFS_SELF_LINK_KIND},
    {MINIOS_FS_PROCFS_THREAD_SELF_LINK_NAME, nullptr, MINIOS_FS_PROCFS_THREAD_SELF_LINK_INO,
     ProcEntryKind::MINIOS_FS_PROCFS_THREAD_SELF_LINK_KIND}};

LookupResult proc_lookup(Inode* dir, const char* name, Inode* cached) {
    for (const auto& entry : MINIOS_FS_PROCFS_ROOT_ENTRIES) {
        if (strcmp(name, entry.name)) {
            continue;
        }
        if (entry.fixed) {
            return {*entry.fixed};
        }
        if (cached) {
            return {cached};
        }
        const auto sysvipc = entry.kind == ProcEntryKind::MINIOS_FS_PROCFS_SYSVIPC_DIR_KIND;
        auto* const inode = sysvipc
                                ? make_proc_dir(dir->sb, entry.ino, entry.kind, &MINIOS_FS_PROCFS_SYSVIPC_DIR_OPS, 0)
                                : make_proc_pid_link(dir->sb, entry.ino, entry.kind, 0);
        return {.inode = inode, .failed = !inode, .error = FileError::MINIOS_FS_ERROR_MEMORY_CODE};
    }
    u32 pid = 0;
    if (!parse_pid(name, pid)) {
        return {};
    }
    if (!status_task_exists(pid)) {
        return {};
    }
    auto* const inode = make_proc_pid_dir(dir->sb, g_proc_next_ino.fetch_add(1), pid);
    return {inode};
}

usize format_pid_name(char* out, u32 pid) {
    char digits[16]{};
    usize count = 0;
    auto value = pid;
    do {
        digits[count++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value);
    for (usize i = 0; i < count; ++i) {
        out[i] = digits[count - 1 - i];
    }
    out[count] = '\0';
    return count;
}

bool pid_symlink(const char* name) {
    if (strcmp(name, "cwd") == 0) {
        return true;
    }
    if (strcmp(name, "root") == 0) {
        return true;
    }
    return strcmp(name, "exe") == 0;
}

bool pid_subdirectory(const char* name) {
    if (strcmp(name, "fd") == 0) {
        return true;
    }
    if (strcmp(name, "fdinfo") == 0) {
        return true;
    }
    if (strcmp(name, MINIOS_FS_PROCFS_TASK_NAME) == 0) {
        return true;
    }
    return strcmp(name, "ns") == 0;
}

LookupResult proc_pid_lookup(Inode* dir, const char* name, Inode*) {
    ProcEntryKind kind = ProcEntryKind::MINIOS_FS_PROCFS_STATUS_KIND;
    if (strcmp(name, MINIOS_FS_PROCFS_PID_IO_NAME) == 0) {
        constexpr u32 MINIOS_FS_PROCFS_IO_OWNER_MODE = 0400;
        const auto pid = proc_key_pid(dir);
        const auto thread = proc_key_kind(dir) == ProcEntryKind::MINIOS_FS_PROCFS_TID_DIR_KIND;
        lib::ScopedOwner<Inode> file(make_proc_file(dir->sb, g_proc_next_ino.fetch_add(1),
                                                    ProcEntryKind::MINIOS_FS_PROCFS_IO_KIND, pid, thread));
        auto* const viewer = sched::current();
        if (!file || !viewer) {
            return {};
        }
        IoQuery query{*viewer, pid, nullptr, file.get()};
        sched::for_each_task(collect_io, &query);
        if (query.result) {
            return {};
        }
        file->mode = MINIOS_FS_PROCFS_IO_OWNER_MODE;
        file->fops = &MINIOS_FS_PROCFS_IO_FILE_OPS;
        return {file.release()};
    } else if (strcmp(name, "status") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_STATUS_KIND;
    } else if (strcmp(name, "maps") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_MAPS_KIND;
    } else if (!strcmp(name, MINIOS_FS_PROCFS_SMAPS_NAME)) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_SMAPS_KIND;
    } else if (!strcmp(name, MINIOS_FS_PROCFS_SMAPS_ROLLUP_NAME)) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_SMAPS_ROLLUP_KIND;
    } else if (strcmp(name, "limits") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_LIMITS_KIND;
    } else if (strcmp(name, "uid_map") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_UID_MAP_KIND;
    } else if (strcmp(name, "gid_map") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_GID_MAP_KIND;
    } else if (strcmp(name, "setgroups") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_SETGROUPS_KIND;
    } else if (strcmp(name, "cmdline") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_CMDLINE_KIND;
    } else if (strcmp(name, "environ") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_ENVIRON_KIND;
    } else if (strcmp(name, "comm") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_COMM_KIND;
    } else if (strcmp(name, "stat") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_STAT_KIND_PID;
    } else if (strcmp(name, "schedstat") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_SCHEDSTAT_KIND;
    } else if (strcmp(name, "oom_score_adj") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_OOM_SCORE_ADJ_KIND;
    } else if (strcmp(name, MINIOS_FS_PROCFS_OOM_LEGACY_NAME) == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_OOM_ADJ_KIND;
    } else if (strcmp(name, "timerslack_ns") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_TIMER_SLACK_NS_KIND;
    } else if (strcmp(name, "statm") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_STATM_KIND;
    } else if (strcmp(name, "oom_score") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_OOM_SCORE_KIND;
    } else if (strcmp(name, "coredump_filter") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_COREDUMP_FILTER_KIND;
    } else if (strcmp(name, "wchan") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_WCHAN_KIND;
    } else if (strcmp(name, "auxv") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_AUXV_KIND;
    } else if (strcmp(name, MINIOS_FS_PROCFS_PERSONALITY_NAME) == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_PERSONALITY_KIND;
    } else if (strcmp(name, MINIOS_FS_PROCFS_SYSCALL_NAME) == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_SYSCALL_KIND;
    } else if (strcmp(name, "timens_offsets") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_TIMENS_OFFSETS_KIND;
    } else if (strcmp(name, "cgroup") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_CGROUP_PID_KIND;
    } else if (strcmp(name, "mountinfo") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_MOUNTINFO_KIND;
    } else if (strcmp(name, "mounts") == 0) {
        kind = ProcEntryKind::MINIOS_FS_PROCFS_PID_MOUNTS_KIND;
    } else if (strcmp(name, "cwd") == 0) {
        const auto pid = proc_key_pid(dir);
        if (pid != 0 && !status_task_exists(pid)) {
            return {};
        }
        return {
            make_proc_pid_link(dir->sb, g_proc_next_ino.fetch_add(1), ProcEntryKind::MINIOS_FS_PROCFS_CWD_KIND, pid)};
    } else if (strcmp(name, "root") == 0) {
        const auto pid = proc_key_pid(dir);
        if (pid != 0 && !status_task_exists(pid)) {
            return {};
        }
        return {make_proc_pid_link(dir->sb, g_proc_next_ino.fetch_add(1),
                                   ProcEntryKind::MINIOS_FS_PROCFS_ROOT_LINK_KIND, pid)};
    } else if (strcmp(name, "exe") == 0) {
        const auto pid = proc_key_pid(dir);
        if (pid != 0 && !status_task_exists(pid)) {
            return {};
        }
        return {
            make_proc_pid_link(dir->sb, g_proc_next_ino.fetch_add(1), ProcEntryKind::MINIOS_FS_PROCFS_EXE_KIND, pid)};
    } else if (strcmp(name, MINIOS_FS_PROCFS_CHILDREN_NAME) == 0) {
        if (proc_key_kind(dir) != ProcEntryKind::MINIOS_FS_PROCFS_TID_DIR_KIND) {
            return {};
        }
        kind = ProcEntryKind::MINIOS_FS_PROCFS_CHILDREN_KIND;
    } else if (strcmp(name, MINIOS_FS_PROCFS_TASK_NAME) == 0) {
        if (proc_key_kind(dir) == ProcEntryKind::MINIOS_FS_PROCFS_TID_DIR_KIND) {
            return {};
        }
        const auto pid = proc_key_pid(dir);
        if (pid != 0 && !status_task_exists(pid)) {
            return {};
        }
        return {make_proc_task_dir(dir->sb, g_proc_next_ino.fetch_add(1), pid)};
    } else if (pid_subdirectory(name)) {
        const auto pid = proc_key_pid(dir);
        if (pid != 0 && !status_task_exists(pid)) {
            return {};
        }
        if (strcmp(name, "fd") == 0) {
            return {make_proc_fd_dir(dir->sb, g_proc_next_ino.fetch_add(1), pid)};
        }
        if (strcmp(name, "fdinfo") == 0) {
            return {make_proc_fdinfo_dir(dir->sb, g_proc_next_ino.fetch_add(1), pid)};
        }
        return {make_proc_ns_dir(dir->sb, g_proc_next_ino.fetch_add(1), pid)};
    } else {
        return {};
    }
    const auto pid = proc_key_pid(dir);
    if (pid != 0 && !status_task_exists(pid)) {
        return {};
    }
    const auto per_thread =
        kind == ProcEntryKind::MINIOS_FS_PROCFS_STAT_KIND_PID || kind == ProcEntryKind::MINIOS_FS_PROCFS_COMM_KIND;
    const auto thread_path = per_thread && proc_key_kind(dir) == ProcEntryKind::MINIOS_FS_PROCFS_TID_DIR_KIND;
    auto* const inode = make_proc_file(dir->sb, g_proc_next_ino.fetch_add(1), kind, pid, thread_path);
    if (inode && kind == ProcEntryKind::MINIOS_FS_PROCFS_CHILDREN_KIND) {
        constexpr u32 MINIOS_FS_PROCFS_CHILDREN_MODE = 0444;
        inode->mode = MINIOS_FS_PROCFS_CHILDREN_MODE;
        inode->fops = &MINIOS_FS_PROCFS_CHILDREN_FILE_OPS;
    }
    return {inode};
}

isize proc_pid_readdir(Inode* dir, DirEntryInfo* out, usize max_entries, usize skip) {
    const auto thread = proc_key_kind(dir) == ProcEntryKind::MINIOS_FS_PROCFS_TID_DIR_KIND;
    const char* const names[] = {"status",
                                 "stat",
                                 "schedstat",
                                 MINIOS_FS_PROCFS_PID_IO_NAME,
                                 "cmdline",
                                 "environ",
                                 "comm",
                                 "maps",
                                 MINIOS_FS_PROCFS_SMAPS_NAME,
                                 MINIOS_FS_PROCFS_SMAPS_ROLLUP_NAME,
                                 "limits",
                                 "fd",
                                 "fdinfo",
                                 "uid_map",
                                 "gid_map",
                                 "setgroups",
                                 "ns",
                                 "oom_score_adj",
                                 MINIOS_FS_PROCFS_OOM_LEGACY_NAME,
                                 "timerslack_ns",
                                 "statm",
                                 "oom_score",
                                 "coredump_filter",
                                 "wchan",
                                 "auxv",
                                 MINIOS_FS_PROCFS_PERSONALITY_NAME,
                                 MINIOS_FS_PROCFS_SYSCALL_NAME,
                                 "cwd",
                                 "root",
                                 "exe",
                                 "timens_offsets",
                                 "cgroup",
                                 "mounts",
                                 "mountinfo",
                                 thread ? MINIOS_FS_PROCFS_CHILDREN_NAME : MINIOS_FS_PROCFS_TASK_NAME};
    constexpr usize MINIOS_FS_PROCFS_PID_ENTRY_COUNT = sizeof(names) / sizeof(names[0]);
    if (skip >= MINIOS_FS_PROCFS_PID_ENTRY_COUNT || !max_entries) {
        return 0;
    }
    const auto available = MINIOS_FS_PROCFS_PID_ENTRY_COUNT - skip;
    const auto n = max_entries < available ? max_entries : available;
    for (usize i = 0; i < n; ++i) {
        memset(&out[i], 0, sizeof(out[i]));
        const auto index = skip + i;
        memcpy(out[i].name, names[index], strlen(names[index]) + 1);
        out[i].ino = 300 + index;
        const auto* const name = names[index];
        if (pid_subdirectory(name)) {
            out[i].type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
        } else if (pid_symlink(name)) {
            out[i].type = InodeType::MINIOS_FS_INODE_SYMLINK_TYPE;
        } else {
            out[i].type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
        }
        out[i].size = 0;
    }
    return static_cast<isize>(n);
}

const InodeOps MINIOS_FS_PROCFS_PID_DIR_INODE_OPS = {
    .lookup = proc_pid_lookup,
    .readdir = proc_pid_readdir,
};

isize proc_fd_link(Inode* inode, char* out, usize capacity, LinkTarget* target) {
    if (!inode || !out) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!capacity) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    const auto pid = proc_key_pid(inode);
    const auto fd = proc_key_aux(inode);
    FileTable files(nullptr);
    const auto* const viewer = sched::current();
    const auto found = visit_visible_process(pid, [&](sched::Task& task) {
        if (viewer && proc::ptrace::ptrace_may_access(*viewer, task, false, true)) {
            files.reset(retain_files(task));
        }
    });
    if (!files) {
        return static_cast<isize>(found ? FileError::MINIOS_FS_ERROR_ACCESS_CODE
                                        : FileError::MINIOS_FS_ERROR_MISSING_CODE);
    }
    lib::ScopedOwner<File, file_put> file(files->acquire(static_cast<i32>(fd)));
    if (!file) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_MISSING_CODE);
    }
    auto length = 0UL;
    const auto usable = capacity < abi::MINIOS_ABI_FILE_PATH_BYTES ? capacity : abi::MINIOS_ABI_FILE_PATH_BYTES;
    if (namespace_from_file(*file)) {
        if (target) {
            inode_get_ref(file->inode);
            *target = {.inode = file->inode, .mount = {.id = MINIOS_FS_MOUNT_NSFS_ID}};
            return 0;
        }
        return static_cast<isize>(nsfs::readlink(*file->inode, out, capacity));
    }
    if (file->dentry) {
        if (get_dentry_path(file->dentry.get(), out, usable, file->mount.id)) {
            length = strlen(out);
        }
    }
    if (!length) {
        const char* prefix = "anon_inode";
        if (file->inode) {
            switch (file->inode->type) {
                case InodeType::MINIOS_FS_INODE_PIPE_TYPE: {
                    prefix = "pipe";
                    break;
                }
                case InodeType::MINIOS_FS_INODE_SOCKET_TYPE: {
                    prefix = "socket";
                    break;
                }
                case InodeType::MINIOS_FS_INODE_PIDFD_TYPE: {
                    prefix = "pidfd";
                    break;
                }
                default: {
                    break;
                }
            }
        }
        const u64 inode_number = file->inode ? static_cast<u64>(file->inode->ino) : 0;
        length = lib::ksnprintf(out, capacity, "%s:[%lu]", prefix, inode_number);
    }
    return static_cast<isize>(length < capacity ? length : capacity);
}

isize proc_fd_readlink(Inode* inode, char* out, usize capacity) {
    return proc_fd_link(inode, out, capacity, nullptr);
}

isize proc_fd_resolve(Inode& inode, char* out, usize capacity, LinkTarget& target) {
    return proc_fd_link(&inode, out, capacity, &target);
}

void destroy_proc_link(Inode* link) {
    delete link;
}

const InodeOps MINIOS_FS_PROCFS_FD_LINK_INODE_OPS = {
    .readlink = proc_fd_readlink,
    .resolve_link = proc_fd_resolve,
    .destroy = destroy_proc_link,
};

isize proc_self_link(bool thread, char* out, usize capacity) {
    auto* const task = sched::current();
    if (!task) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_MISSING_CODE);
    }
    constexpr usize MINIOS_FS_PROCFS_SELF_LINK_BYTES = 32;
    constexpr char MINIOS_FS_PROCFS_SELF_TASK_SEPARATOR[] = "/task/";
    constexpr auto MINIOS_FS_PROCFS_SELF_SEPARATOR_BYTES = sizeof(MINIOS_FS_PROCFS_SELF_TASK_SEPARATOR) - 1;
    char path[MINIOS_FS_PROCFS_SELF_LINK_BYTES]{};
    auto length = format_pid_name(path, task->group_leader().visible_pid());
    if (thread) {
        memcpy(path + length, MINIOS_FS_PROCFS_SELF_TASK_SEPARATOR, MINIOS_FS_PROCFS_SELF_SEPARATOR_BYTES);
        length += MINIOS_FS_PROCFS_SELF_SEPARATOR_BYTES;
        length += format_pid_name(path + length, task->visible_pid());
    }
    const auto copied = length < capacity ? length : capacity;
    memcpy(out, path, copied);
    return static_cast<isize>(copied);
}

isize proc_exe_link(Inode& inode, char* out, usize capacity, LinkTarget* target) {
    using enum FileError;
    const auto* const viewer = sched::current();
    auto result = static_cast<isize>(MINIOS_FS_ERROR_MISSING_CODE);
    mm::MmStruct* pinned = nullptr;
    visit_visible_process(proc_key_pid(&inode), [&](sched::Task& task) {
        if (task.process->executing) {
            result = static_cast<isize>(MINIOS_FS_ERROR_AGAIN_CODE);
            return;
        }
        if (!viewer || !proc::ptrace::ptrace_may_access(*viewer, task, false, true)) {
            result = static_cast<isize>(MINIOS_FS_ERROR_ACCESS_CODE);
            return;
        }
        {
            sync::IrqLockGuard guard(task.state_lock);
            pinned = task.mm;
            mm::mm_get(pinned);
        }
        if (pinned) {
            // Embedded lab images do not originate from an open file.
            sync::IrqLockGuard metadata(task.group_leader().state_lock);
            const auto length = strlen(task.process->exe_path);
            const auto bytes = length < capacity ? length : capacity;
            memcpy(out, task.process->exe_path, bytes);
            result = static_cast<isize>(bytes);
        }
    });
    const AddressSpace space(pinned);
    if (!space) {
        return result;
    }
    lib::ScopedOwner<File, file_put> file(nullptr);
    {
        sync::IrqLockGuard guard(space->lock);
        file_get(space->executable.get());
        file.reset(space->executable.get());
    }
    if (!file) {
        return result;
    }
    if (target) {
        inode_get_ref(file->inode);
        *target = {.inode = file->inode, .mount = file->mount, .path = file->dentry};
        return 0;
    }
    lib::ScopedOwner<Snapshot> path(new Snapshot());
    if (!path) {
        return static_cast<isize>(MINIOS_FS_ERROR_MEMORY_CODE);
    }
    if (!file->dentry || !get_dentry_path(file->dentry.get(), path->bytes, sizeof(path->bytes), file->mount.id)) {
        return static_cast<isize>(MINIOS_FS_ERROR_MISSING_CODE);
    }
    const auto length = strlen(path->bytes);
    auto bytes = length < capacity ? length : capacity;
    memcpy(out, path->bytes, bytes);
    if (bytes < capacity && file->dentry->inode.load() != file->inode) {
        constexpr char MINIOS_FS_PROCFS_EXE_DELETED_SUFFIX[] = " (deleted)";
        constexpr auto MINIOS_FS_PROCFS_EXE_SUFFIX_BYTES = sizeof(MINIOS_FS_PROCFS_EXE_DELETED_SUFFIX) - 1;
        const auto room = capacity - bytes;
        const auto suffix = room < MINIOS_FS_PROCFS_EXE_SUFFIX_BYTES ? room : MINIOS_FS_PROCFS_EXE_SUFFIX_BYTES;
        memcpy(out + bytes, MINIOS_FS_PROCFS_EXE_DELETED_SUFFIX, suffix);
        bytes += suffix;
    }
    return static_cast<isize>(bytes);
}

isize proc_pid_link_readlink(Inode* inode, char* out, usize capacity) {
    if (!inode || !out) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!capacity) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    const auto kind = proc_key_kind(inode);
    const auto thread = kind == ProcEntryKind::MINIOS_FS_PROCFS_THREAD_SELF_LINK_KIND;
    if (thread || kind == ProcEntryKind::MINIOS_FS_PROCFS_SELF_LINK_KIND) {
        return proc_self_link(thread, out, capacity);
    }
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_EXE_KIND) {
        return proc_exe_link(*inode, out, capacity, nullptr);
    }
    auto result = static_cast<isize>(FileError::MINIOS_FS_ERROR_MISSING_CODE);
    visit_visible_process(proc_key_pid(inode), [&](sched::Task& task) {
        constexpr char MINIOS_FS_PROCFS_PID_ROOT_PATH[] = "/";
        sync::IrqLockGuard metadata(task.group_leader().state_lock);
        const char* target = MINIOS_FS_PROCFS_PID_ROOT_PATH;
        if (kind == ProcEntryKind::MINIOS_FS_PROCFS_CWD_KIND) {
            target = task.process->fs->cwd;
        }
        if (!target[0]) {
            target = MINIOS_FS_PROCFS_PID_ROOT_PATH;
        }
        const auto length = strlen(target);
        const auto copied = length < capacity ? length : capacity;
        memcpy(out, target, copied);
        result = static_cast<isize>(copied);
    });
    return result;
}

isize proc_pid_link_resolve(Inode& inode, char* out, usize capacity, LinkTarget& target) {
    if (proc_key_kind(&inode) == ProcEntryKind::MINIOS_FS_PROCFS_EXE_KIND) {
        return proc_exe_link(inode, out, capacity, &target);
    }
    return proc_pid_link_readlink(&inode, out, capacity);
}

const InodeOps MINIOS_FS_PROCFS_PID_LINK_INODE_OPS = {
    .readlink = proc_pid_link_readlink,
    .resolve_link = proc_pid_link_resolve,
};

LookupResult proc_fd_lookup(Inode* dir, const char* name, Inode* cached) {
    u32 fd = 0;
    if (!parse_fd(name, fd)) {
        return {};
    }
    if (fd >= FdTable::MINIOS_FS_FD_HARD_LIMIT) {
        return {};
    }
    const auto pid = proc_key_pid(dir);
    const auto files = pin_file_table(pid);
    if (!files) {
        return {};
    }
    auto* const file = files->acquire(static_cast<i32>(fd));
    if (!file) {
        return {};
    }
    file_put(file);
    if (cached && proc_key_pid(cached) == pid && proc_key_aux(cached) == fd) {
        return {cached};
    }
    return {make_proc_fd_link(dir->sb, g_proc_next_ino.fetch_add(1), pid, fd)};
}

isize proc_fd_readdir(Inode* dir, DirEntryInfo* out, usize max_entries, usize skip) {
    if (!max_entries) {
        return 0;
    }
    const auto files = pin_file_table(proc_key_pid(dir));
    if (!files) {
        return 0;
    }
    // Keep only descriptor numbers under the table lock. Returning a
    // short batch tells the VFS that the entire directory fits.
    const auto total =
        files->visit_fds(skip, max_entries, [out](usize index, i32 fd) { out[index].ino = static_cast<u32>(fd); });
    if (skip >= total) {
        return 0;
    }
    constexpr u64 MINIOS_FS_PROCFS_FD_INO_BASE = 4000;
    constexpr u64 MINIOS_FS_PROCFS_FDINFO_INO_BASE = 6000;
    const auto info = proc_key_kind(dir) == ProcEntryKind::MINIOS_FS_PROCFS_FDINFO_DIR_KIND;
    const auto available = total - skip;
    const auto n = max_entries < available ? max_entries : available;
    for (usize i = 0; i < n; ++i) {
        const auto fd = static_cast<u32>(out[i].ino);
        memset(&out[i], 0, sizeof(out[i]));
        (void)format_pid_name(out[i].name, fd);
        out[i].ino = (info ? MINIOS_FS_PROCFS_FDINFO_INO_BASE : MINIOS_FS_PROCFS_FD_INO_BASE) + fd;
        out[i].type = info ? InodeType::MINIOS_FS_INODE_REGULAR_TYPE : InodeType::MINIOS_FS_INODE_SYMLINK_TYPE;
        out[i].size = 0;
    }
    return static_cast<isize>(n);
}

const InodeOps MINIOS_FS_PROCFS_FD_DIR_INODE_OPS = {
    .lookup = proc_fd_lookup,
    .readdir = proc_fd_readdir,
};

LookupResult proc_fdinfo_lookup(Inode* dir, const char* name, Inode*) {
    u32 fd = 0;
    if (!parse_fd(name, fd)) {
        return {};
    }
    if (fd >= FdTable::MINIOS_FS_FD_HARD_LIMIT) {
        return {};
    }
    const auto pid = proc_key_pid(dir);
    const auto files = pin_file_table(pid);
    if (!files) {
        return {};
    }
    auto* const file = files->acquire(static_cast<i32>(fd));
    if (!file) {
        return {};
    }
    file_put(file);
    return {make_proc_file(dir->sb, g_proc_next_ino.fetch_add(1), ProcEntryKind::MINIOS_FS_PROCFS_FDINFO_FILE_KIND, pid,
                           fd)};
}

const InodeOps MINIOS_FS_PROCFS_FDINFO_DIR_INODE_OPS = {
    .lookup = proc_fdinfo_lookup,
    .readdir = proc_fd_readdir,
};

u32 task_directory_owner(const Inode* dir) {
    const auto pid = proc_key_pid(dir);
    const auto* const viewer = sched::current();
    return !pid && viewer ? viewer->visible_pid() : pid;
}

struct GroupMembership {
    const proc::PidNamespace* pid_ns;
    u32 tid;
    bool present = false;
};

void match_group_member(sched::Task* task, void* raw) {
    auto& query = *static_cast<GroupMembership*>(raw);
    if (proc::container::pid_in_namespace(*task, query.pid_ns) == query.tid) {
        query.present = true;
    }
}

LookupResult proc_task_lookup(Inode* dir, const char* name, Inode*) {
    u32 tid = 0;
    if (!parse_pid(name, tid) || !tid) {
        return {};
    }
    const auto* const viewer = sched::current();
    GroupMembership query{viewer ? viewer->pid_ns : nullptr, tid};
    sched::for_each_group_member(task_directory_owner(dir), match_group_member, &query);
    if (!query.present) {
        return {};
    }
    return {make_proc_dir(dir->sb, g_proc_next_ino.fetch_add(1), ProcEntryKind::MINIOS_FS_PROCFS_TID_DIR_KIND,
                          &MINIOS_FS_PROCFS_PID_DIR_INODE_OPS, tid)};
}

struct VisibleIds {
    const proc::PidNamespace* pid_ns;
    u32 group_member;
    u32* ids;
    usize capacity;
    usize count = 0;
};

void collect_visible_id(sched::Task* task, void* raw) {
    auto& list = *static_cast<VisibleIds*>(raw);
    if (!list.group_member && task->leader) {
        return;
    }
    const auto tid = proc::container::pid_in_namespace(*task, list.pid_ns);
    if (!tid) {
        return;
    }
    if (list.count < list.capacity) {
        list.ids[list.count] = tid;
    }
    ++list.count;
}

void collect_visible_ids(VisibleIds& list) {
    list.count = 0;
    if (list.group_member) {
        sched::for_each_group_member(list.group_member, collect_visible_id, &list);
    } else {
        sched::for_each_task(collect_visible_id, &list);
    }
}

// PID allocation order can differ from numeric order after clone3 set_tid
// and a worker exec. Sort only the detached ID array, outside the registry.
constexpr usize MINIOS_FS_PROCFS_ID_HEAP_ARITY = 2;
void sift_ids(u32* ids, usize root, usize count) {
    while (root < count / MINIOS_FS_PROCFS_ID_HEAP_ARITY) {
        auto child = root * MINIOS_FS_PROCFS_ID_HEAP_ARITY + 1;
        if (child + 1 < count && ids[child] < ids[child + 1]) {
            ++child;
        }
        if (ids[root] >= ids[child]) {
            return;
        }
        const auto saved = ids[root];
        ids[root] = ids[child];
        ids[child] = saved;
        root = child;
    }
}

void sort_visible_ids(u32* ids, usize count) {
    for (auto index = count / MINIOS_FS_PROCFS_ID_HEAP_ARITY; index; --index) {
        sift_ids(ids, index - 1, count);
    }
    while (count > 1) {
        --count;
        const auto saved = ids[count];
        ids[count] = ids[0];
        ids[0] = saved;
        sift_ids(ids, 0, count);
    }
}

void free_visible_ids(u32* ids) {
    delete[] ids;
}

void free_children_text(char* text) {
    delete[] text;
}

struct ChildrenView {
    PidOwner target{nullptr};
    lib::ScopedOwner<char, free_children_text> text{nullptr};
    usize size = 0;
};

// Match the actual parent thread, including after reparenting. A tracer
// waiting on another process's child does not acquire a child list entry.
usize collect_children(const sched::PidIdentity* identity, u32* ids, usize capacity) {
    const auto* const viewer = sched::current();
    const auto* const ns = viewer ? viewer->pid_ns : nullptr;
    usize count = 0;
    ProcTarget query{0, identity};
    query.visit_process([&](const sched::Task& parent) {
        const auto& list = parent.process->children;
        for (auto* node = list.next; node != &list; node = node->next) {
            const auto& child = *lib::container_of(node, &sched::Process::sibling);
            if (child.parent_tid != parent.pid || !child.owner) {
                continue;
            }
            const auto pid = proc::container::pid_in_namespace(*child.owner, ns);
            if (!pid) {
                continue;
            }
            if (count < capacity) {
                ids[count] = pid;
            }
            ++count;
        }
    });
    return count;
}

isize snapshot_children(ChildrenView& view) {
    constexpr usize MINIOS_FS_PROCFS_CHILDREN_GROW_FACTOR = 2;
    constexpr usize MINIOS_FS_PROCFS_CHILDREN_ID_BYTES = 11;  // Decimal u32 and a space.
    constexpr char MINIOS_FS_PROCFS_CHILDREN_SEPARATOR = ' ';
    u32 local[MINIOS_FS_PROCFS_PID_INLINE_COUNT]{};
    auto* ids = local;
    lib::ScopedOwner<u32, free_visible_ids> heap(nullptr);
    auto count = collect_children(view.target.get(), ids, MINIOS_FS_PROCFS_PID_INLINE_COUNT);
    if (count > MINIOS_FS_PROCFS_PID_INLINE_COUNT) {
        const auto capacity = count * MINIOS_FS_PROCFS_CHILDREN_GROW_FACTOR;
        heap.reset(new u32[capacity]);
        if (!heap) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
        }
        ids = heap.get();
        count = collect_children(view.target.get(), ids, capacity);
        if (count > capacity) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_AGAIN_CODE);
        }
    }
    // The task registry protects only numeric collection. Format in sibling
    // order after unlocking, retaining one snapshot across short reads.
    view.size = 0;
    view.text.reset(count ? new char[count * MINIOS_FS_PROCFS_CHILDREN_ID_BYTES] : nullptr);
    if (count && !view.text) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
    }
    for (usize i = 0; i < count; ++i) {
        view.size += format_pid_name(view.text.get() + view.size, ids[i]);
        view.text.get()[view.size++] = MINIOS_FS_PROCFS_CHILDREN_SEPARATOR;
    }
    return 0;
}

isize read_children(File* file, void* buf, usize len) {
    if (!len) {
        return 0;
    }
    sync::IrqLockGuard guard(file->inode->io_lock);
    auto& view = *static_cast<ChildrenView*>(file->priv);
    if (!file->offset || !view.text) {
        const auto error = snapshot_children(view);
        if (error) {
            return error;
        }
    }
    struct Text {
        const char* bytes;
        usize size;
    };
    return read_snapshot_locked(*file, Text{view.text.get(), view.size}, buf, len);
}

const FileOps MINIOS_FS_PROCFS_CHILDREN_FILE_OPS{
    .read = read_children,
    .close = [](File* file) { delete static_cast<ChildrenView*>(file->priv); },
    .open = proc_open<ChildrenView>,
};

isize visible_id_entries(u32 group_member, DirEntryInfo* out, usize max_entries, usize skip) {
    constexpr u64 MINIOS_FS_PROCFS_PID_INO_BASE = 1000;
    constexpr u64 MINIOS_FS_PROCFS_TID_INO_BASE = 7000;
    constexpr usize MINIOS_FS_PROCFS_PID_GROW_FACTOR = 2;
    if (!max_entries) {
        return 0;
    }
    const auto* const viewer = sched::current();
    u32 local[MINIOS_FS_PROCFS_PID_INLINE_COUNT]{};
    VisibleIds tasks{viewer ? viewer->pid_ns : nullptr, group_member, local, MINIOS_FS_PROCFS_PID_INLINE_COUNT};
    collect_visible_ids(tasks);
    lib::ScopedOwner<u32, free_visible_ids> grown(nullptr);
    if (tasks.count > tasks.capacity) {
        tasks.capacity = tasks.count * MINIOS_FS_PROCFS_PID_GROW_FACTOR;
        grown.reset(new u32[tasks.capacity]);
        if (!grown) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
        }
        tasks.ids = grown.get();
        collect_visible_ids(tasks);
        if (tasks.count > tasks.capacity) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_AGAIN_CODE);
        }
    }
    if (skip >= tasks.count) {
        return 0;
    }
    sort_visible_ids(tasks.ids, tasks.count);
    const auto available = tasks.count - skip;
    const auto n = max_entries < available ? max_entries : available;
    for (usize i = 0; i < n; ++i) {
        memset(&out[i], 0, sizeof(out[i]));
        const auto tid = tasks.ids[skip + i];
        (void)format_pid_name(out[i].name, tid);
        out[i].ino = (group_member ? MINIOS_FS_PROCFS_TID_INO_BASE : MINIOS_FS_PROCFS_PID_INO_BASE) + tid;
        out[i].type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
        out[i].size = 0;
    }
    return static_cast<isize>(n);
}

isize proc_task_readdir(Inode* dir, DirEntryInfo* out, usize max_entries, usize skip) {
    const auto owner = task_directory_owner(dir);
    return owner ? visible_id_entries(owner, out, max_entries, skip) : 0;
}

const InodeOps MINIOS_FS_PROCFS_TASK_DIR_INODE_OPS = {
    .lookup = proc_task_lookup,
    .readdir = proc_task_readdir,
};

struct NamespaceEntry {
    const char* name;
    NamespaceFileKind kind;
};
constexpr NamespaceEntry MINIOS_FS_PROCFS_NAMESPACE_ENTRIES[] = {
    {"user", NamespaceFileKind::MINIOS_FS_NAMESPACE_USER_KIND},
    {"pid", NamespaceFileKind::MINIOS_FS_NAMESPACE_PID_KIND},
    {"pid_for_children", NamespaceFileKind::MINIOS_FS_NAMESPACE_PID_FOR_CHILDREN_KIND},
    {"mnt", NamespaceFileKind::MINIOS_FS_NAMESPACE_MNT_KIND},
    {"uts", NamespaceFileKind::MINIOS_FS_NAMESPACE_UTS_KIND},
    {"ipc", NamespaceFileKind::MINIOS_FS_NAMESPACE_IPC_KIND},
    {"net", NamespaceFileKind::MINIOS_FS_NAMESPACE_NET_KIND},
    {"time", NamespaceFileKind::MINIOS_FS_NAMESPACE_TIME_KIND},
    {"time_for_children", NamespaceFileKind::MINIOS_FS_NAMESPACE_TIME_FOR_CHILDREN_KIND},
    {"cgroup", NamespaceFileKind::MINIOS_FS_NAMESPACE_CGROUP_KIND},
};
constexpr usize MINIOS_FS_PROCFS_NS_ENTRY_COUNT = sizeof(MINIOS_FS_PROCFS_NAMESPACE_ENTRIES) / sizeof(NamespaceEntry);
constexpr u64 MINIOS_FS_PROCFS_NS_LINK_INO_BASE = 700;

isize proc_ns_resolve(Inode& link, char*, usize, LinkTarget& target) {
    const auto kind = static_cast<NamespaceFileKind>(proc_key_aux(&link));
    i64 error = 0;
    target.inode = nsfs::resolve(proc_key_pid(&link), kind, error);
    target.mount.id = MINIOS_FS_MOUNT_NSFS_ID;
    return error;
}

isize proc_ns_readlink(Inode* link, char* out, usize capacity) {
    LinkTarget resolved{};
    const auto error = proc_ns_resolve(*link, out, capacity, resolved);
    if (error) {
        return error;
    }
    lib::ScopedOwner<Inode, inode_put_ref> target(resolved.inode);
    return static_cast<isize>(nsfs::readlink(*target, out, capacity));
}

const InodeOps MINIOS_FS_PROCFS_NS_LINK_INODE_OPS = {
    .readlink = proc_ns_readlink,
    .resolve_link = proc_ns_resolve,
    .destroy = destroy_proc_link,
};

LookupResult proc_ns_lookup(Inode* dir, const char* name, Inode* cached) {
    const auto pid = proc_key_pid(dir);
    if (pid && !status_task_exists(pid)) {
        return {};
    }
    for (usize index = 0; index < MINIOS_FS_PROCFS_NS_ENTRY_COUNT; ++index) {
        const auto& entry = MINIOS_FS_PROCFS_NAMESPACE_ENTRIES[index];
        if (strcmp(entry.name, name)) {
            continue;
        }
        const auto kind = ProcEntryKind::MINIOS_FS_PROCFS_NS_LINK_KIND;
        const auto key = proc_key(kind, pid, static_cast<u32>(entry.kind));
        if (cached && reinterpret_cast<usize>(cached->fs_priv) == key) {
            return {cached};
        }
        auto* const link = make_proc_pid_link(dir->sb, MINIOS_FS_PROCFS_NS_LINK_INO_BASE + index, kind, pid);
        if (!link) {
            return {nullptr, true, FileError::MINIOS_FS_ERROR_MEMORY_CODE};
        }
        link->iops = &MINIOS_FS_PROCFS_NS_LINK_INODE_OPS;
        link->fs_priv = reinterpret_cast<void*>(key);
        return {link};
    }
    return {};
}

isize proc_ns_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    if (skip >= MINIOS_FS_PROCFS_NS_ENTRY_COUNT || !max_entries) {
        return 0;
    }
    const auto available = MINIOS_FS_PROCFS_NS_ENTRY_COUNT - skip;
    const auto n = max_entries < available ? max_entries : available;
    for (usize i = 0; i < n; ++i) {
        const auto index = skip + i;
        const auto* const name = MINIOS_FS_PROCFS_NAMESPACE_ENTRIES[index].name;
        out[i] = {};
        memcpy(out[i].name, name, strlen(name) + 1);
        out[i].ino = MINIOS_FS_PROCFS_NS_LINK_INO_BASE + index;
        out[i].type = InodeType::MINIOS_FS_INODE_SYMLINK_TYPE;
    }
    return static_cast<isize>(n);
}

const InodeOps MINIOS_FS_PROCFS_NS_DIR_INODE_OPS = {
    .lookup = proc_ns_lookup,
    .readdir = proc_ns_readdir,
};

isize proc_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    constexpr usize MINIOS_FS_PROCFS_STATIC_ENTRY_COUNT = sizeof(MINIOS_FS_PROCFS_ROOT_ENTRIES) / sizeof(RootEntry);
    usize written = 0;
    while (skip < MINIOS_FS_PROCFS_STATIC_ENTRY_COUNT && written < max_entries) {
        auto& item = out[written];
        memset(&item, 0, sizeof(item));
        const auto& entry = MINIOS_FS_PROCFS_ROOT_ENTRIES[skip];
        memcpy(item.name, entry.name, strlen(entry.name) + 1);
        if (entry.fixed) {
            item.type = (*entry.fixed)->type;
            item.ino = (*entry.fixed)->ino;
        } else {
            item.ino = entry.ino;
            item.type = entry.kind == ProcEntryKind::MINIOS_FS_PROCFS_SYSVIPC_DIR_KIND
                            ? InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE
                            : InodeType::MINIOS_FS_INODE_SYMLINK_TYPE;
        }
        ++written;
        ++skip;
    }
    if (written == max_entries) {
        return static_cast<isize>(written);
    }
    const auto count =
        visible_id_entries(0, out + written, max_entries - written, skip - MINIOS_FS_PROCFS_STATIC_ENTRY_COUNT);
    return count < 0 ? count : static_cast<isize>(written) + count;
}

const InodeOps MINIOS_FS_PROCFS_DIR_INODE_OPS = {
    .lookup = proc_lookup,
    .readdir = proc_readdir,
};

}  // namespace

Superblock* create_procfs() {
    if (g_proc_meminfo) {
        return nullptr;
    }
    lib::ScopedOwner<Superblock> sb(new Superblock());
    lib::ScopedOwner<Inode> root_ino(new Inode());
    lib::ScopedOwner<Dentry> root_d(new Dentry());
    if (!sb) {
        return nullptr;
    }
    if (!root_ino || !root_d) {
        return nullptr;
    }
    memcpy(sb->fs_type, "procfs", sizeof("procfs"));
    constexpr u32 MINIOS_FS_PROCFS_SUPER_MAGIC = 0x9fa0;
    sb->magic = MINIOS_FS_PROCFS_SUPER_MAGIC;
    sb->lookup_revalidate = true;
    lib::ScopedOwner<Inode> meminfo(make_proc_file(sb.get(), 100, ProcEntryKind::MINIOS_FS_PROCFS_MEM_INFO_KIND));
    if (!meminfo) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> stat(make_proc_file(sb.get(), 101, ProcEntryKind::MINIOS_FS_PROCFS_STAT_KIND));
    if (!stat) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> mounts(make_proc_file(sb.get(), 102, ProcEntryKind::MINIOS_FS_PROCFS_MOUNTS_KIND));
    if (!mounts) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> vmstat(make_proc_file(sb.get(), 103, ProcEntryKind::MINIOS_FS_PROCFS_VM_STAT_KIND));
    if (!vmstat) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> cgroups(make_proc_file(sb.get(), 104, ProcEntryKind::MINIOS_FS_PROCFS_CGROUPS_KIND));
    if (!cgroups) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> uptime(make_proc_file(sb.get(), 105, ProcEntryKind::MINIOS_FS_PROCFS_UPTIME_KIND));
    if (!uptime) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> version(make_proc_file(sb.get(), 106, ProcEntryKind::MINIOS_FS_PROCFS_VERSION_KIND));
    if (!version) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> filesystems(
        make_proc_file(sb.get(), 107, ProcEntryKind::MINIOS_FS_PROCFS_FILESYSTEMS_KIND));
    if (!filesystems) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> sys_dir(
        make_proc_dir(sb.get(), 108, ProcEntryKind::MINIOS_FS_PROCFS_SYS_DIR_KIND, &MINIOS_FS_PROCFS_SYS_INODE_OPS, 0));
    if (!sys_dir) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> sys_kernel_dir(make_proc_dir(
        sb.get(), 109, ProcEntryKind::MINIOS_FS_PROCFS_SYS_KERNEL_DIR_KIND, &MINIOS_FS_PROCFS_SYS_KERNEL_INODE_OPS, 0));
    if (!sys_kernel_dir) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> hostname(make_proc_file(sb.get(), 110, ProcEntryKind::MINIOS_FS_PROCFS_HOSTNAME_KIND));
    if (!hostname) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> domainname(make_proc_file(sb.get(), 111, ProcEntryKind::MINIOS_FS_PROCFS_DOMAINNAME_KIND));
    if (!domainname) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> core_pattern(
        make_proc_file(sb.get(), 112, ProcEntryKind::MINIOS_FS_PROCFS_CORE_PATTERN_KIND));
    if (!core_pattern) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> core_uses_pid(
        make_proc_file(sb.get(), 113, ProcEntryKind::MINIOS_FS_PROCFS_CORE_USES_PID_KIND));
    if (!core_uses_pid) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> locks(make_proc_file(sb.get(), 114, ProcEntryKind::MINIOS_FS_PROCFS_LOCKS_KIND));
    if (!locks) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> seccomp_audit(
        make_proc_file(sb.get(), 115, ProcEntryKind::MINIOS_FS_PROCFS_SECCOMP_AUDIT_KIND));
    if (!seccomp_audit) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> sys_seccomp_dir(make_proc_dir(sb.get(), 116,
                                                          ProcEntryKind::MINIOS_FS_PROCFS_SYS_SECCOMP_DIR_KIND,
                                                          &MINIOS_FS_PROCFS_SYS_SECCOMP_INODE_OPS, 0));
    if (!sys_seccomp_dir) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> seccomp_actions_avail(
        make_proc_file(sb.get(), 117, ProcEntryKind::MINIOS_FS_PROCFS_SECCOMP_ACTIONS_AVAIL_KIND));
    if (!seccomp_actions_avail) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> seccomp_actions_logged(
        make_proc_file(sb.get(), 118, ProcEntryKind::MINIOS_FS_PROCFS_SECCOMP_ACTIONS_LOGGED_KIND));
    if (!seccomp_actions_logged) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> sys_fs_dir(make_proc_dir(sb.get(), 119, ProcEntryKind::MINIOS_FS_PROCFS_SYS_FS_DIR_KIND,
                                                     &MINIOS_FS_PROCFS_SYS_FS_INODE_OPS, 0));
    if (!sys_fs_dir) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> sys_fs_verity_dir(make_proc_dir(sb.get(), 120,
                                                            ProcEntryKind::MINIOS_FS_PROCFS_SYS_FS_VERITY_DIR_KIND,
                                                            &MINIOS_FS_PROCFS_SYS_FS_VERITY_INODE_OPS, 0));
    if (!sys_fs_verity_dir) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> fs_verity_require_signatures(
        make_proc_file(sb.get(), 121, ProcEntryKind::MINIOS_FS_PROCFS_FS_VERITY_REQUIRE_SIGNATURES_KIND));
    if (!fs_verity_require_signatures) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> net_dir(
        make_proc_dir(sb.get(), 122, ProcEntryKind::MINIOS_FS_PROCFS_NET_DIR_KIND, &MINIOS_FS_PROCFS_NET_INODE_OPS, 0));
    if (!net_dir) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> xfrm_state(make_proc_file(sb.get(), 123, ProcEntryKind::MINIOS_FS_PROCFS_XFRM_STATE_KIND));
    if (!xfrm_state) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> sys_yama_dir(make_proc_dir(sb.get(), 124, ProcEntryKind::MINIOS_FS_PROCFS_SYS_YAMA_DIR_KIND,
                                                       &MINIOS_FS_PROCFS_SYS_YAMA_INODE_OPS, 0));
    if (!sys_yama_dir) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> yama_ptrace_scope(
        make_proc_file(sb.get(), 125, ProcEntryKind::MINIOS_FS_PROCFS_YAMA_PTRACE_SCOPE_KIND));
    if (!yama_ptrace_scope) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> sys_vm_dir(make_proc_dir(sb.get(), MINIOS_FS_PROCFS_SYS_VM_INO,
                                                     ProcEntryKind::MINIOS_FS_PROCFS_SYS_VM_DIR_KIND,
                                                     &MINIOS_FS_PROCFS_SYS_VM_INODE_OPS, 0));
    if (!sys_vm_dir) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> nr_hugepages(
        make_proc_file(sb.get(), MINIOS_FS_PROCFS_NR_HUGEPAGES_INO, ProcEntryKind::MINIOS_FS_PROCFS_NR_HUGEPAGES_KIND));
    lib::ScopedOwner<Inode> nr_overcommit_hugepages(
        make_proc_file(sb.get(), MINIOS_FS_PROCFS_NR_OVERCOMMIT_HUGEPAGES_INO,
                       ProcEntryKind::MINIOS_FS_PROCFS_NR_OVERCOMMIT_HUGEPAGES_KIND));
    if (!nr_hugepages || !nr_overcommit_hugepages) {
        return nullptr;
    }
    g_proc_sys_vm_dir = sys_vm_dir.release();
    g_proc_nr_hugepages = nr_hugepages.release();
    g_proc_nr_overcommit_hugepages = nr_overcommit_hugepages.release();
    g_proc_meminfo = meminfo.release();
    g_proc_stat = stat.release();
    g_proc_mounts = mounts.release();
    g_proc_vmstat = vmstat.release();
    g_proc_cgroups = cgroups.release();
    g_proc_uptime = uptime.release();
    g_proc_version = version.release();
    g_proc_filesystems = filesystems.release();
    g_proc_sys_dir = sys_dir.release();
    g_proc_sys_kernel_dir = sys_kernel_dir.release();
    g_proc_hostname = hostname.release();
    g_proc_domainname = domainname.release();
    g_proc_core_pattern = core_pattern.release();
    g_proc_core_uses_pid = core_uses_pid.release();
    g_proc_locks = locks.release();
    g_proc_seccomp_audit = seccomp_audit.release();
    g_proc_sys_seccomp_dir = sys_seccomp_dir.release();
    g_proc_seccomp_actions_avail = seccomp_actions_avail.release();
    g_proc_seccomp_actions_logged = seccomp_actions_logged.release();
    g_proc_sys_fs_dir = sys_fs_dir.release();
    g_proc_sys_fs_verity_dir = sys_fs_verity_dir.release();
    g_proc_fs_verity_require_signatures = fs_verity_require_signatures.release();
    g_proc_net_dir = net_dir.release();
    g_proc_xfrm_state = xfrm_state.release();
    g_proc_sys_yama_dir = sys_yama_dir.release();
    g_proc_yama_ptrace_scope = yama_ptrace_scope.release();
    root_ino->ino = 99;
    root_ino->type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    root_ino->mode = MINIOS_FS_MODE_DIRECTORY_DEFAULT;
    root_ino->sb = sb.get();
    root_ino->iops = &MINIOS_FS_PROCFS_DIR_INODE_OPS;
    root_ino->init_lists();

    strncpy(root_d->name, "proc", sizeof(root_d->name) - 1);
    root_d->inode.store(root_ino.release(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_d->init_lists();

    sb->root = root_d.release();
    return sb.release();
}

}  // namespace fs
