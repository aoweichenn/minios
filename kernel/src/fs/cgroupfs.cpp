#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <proc/container.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sched/task.hpp>

namespace fs {
namespace {

using enum FileError;

enum class CgroupFileKind : u8 {
    MINIOS_FS_CGROUPFS_PROCS_KIND = 0,
    MINIOS_FS_CGROUPFS_THREADS_KIND = 1,
    MINIOS_FS_CGROUPFS_CONTROLLERS_KIND = 2,
    MINIOS_FS_CGROUPFS_SUBTREE_CONTROL_KIND = 3,
    MINIOS_FS_CGROUPFS_MEMORY_MAX_KIND = 4,
    MINIOS_FS_CGROUPFS_MEMORY_CURRENT_KIND = 5,
    MINIOS_FS_CGROUPFS_CPU_MAX_KIND = 6,
    MINIOS_FS_CGROUPFS_TYPE_KIND = 7,
    MINIOS_FS_CGROUPFS_EVENTS_KIND = 8,
    MINIOS_FS_CGROUPFS_MEMORY_EVENTS_KIND = 9,
    MINIOS_FS_CGROUPFS_MEMORY_PEAK_KIND = 10,
    MINIOS_FS_CGROUPFS_CPU_STAT_KIND = 11,
    MINIOS_FS_CGROUPFS_PIDS_MAX_KIND = 12,
    MINIOS_FS_CGROUPFS_PIDS_CURRENT_KIND = 13,
    MINIOS_FS_CGROUPFS_PIDS_PEAK_KIND = 14,
    MINIOS_FS_CGROUPFS_PIDS_EVENTS_KIND = 15,
    MINIOS_FS_CGROUPFS_PIDS_EVENTS_LOCAL_KIND = 16,
    MINIOS_FS_CGROUPFS_FREEZE_KIND = 17,
    MINIOS_FS_CGROUPFS_KILL_KIND = 18,
    MINIOS_FS_CGROUPFS_MEMORY_STAT_KIND = 19,
    MINIOS_FS_CGROUPFS_CGROUP_STAT_KIND = 20,
    MINIOS_FS_CGROUPFS_MEMORY_SWAP_CURRENT_KIND = 21,
    MINIOS_FS_CGROUPFS_MEMORY_SWAP_MAX_KIND = 22,
    MINIOS_FS_CGROUPFS_MEMORY_SWAP_EVENTS_KIND = 23,
    MINIOS_FS_CGROUPFS_MEMORY_SWAP_HIGH_KIND = 24,
    MINIOS_FS_CGROUPFS_MEMORY_SWAP_PEAK_KIND = 25,
    MINIOS_FS_CGROUPFS_CPU_STAT_LOCAL_KIND = 26,
};

constexpr usize MINIOS_FS_CGROUPFS_SNAPSHOT_BYTES = 4096;
constexpr usize MINIOS_FS_CGROUPFS_PID_LIMIT = 128;
constexpr usize MINIOS_FS_CGROUPFS_CPU_TICK_US = 10000;
constexpr u64 MINIOS_FS_CGROUPFS_BYTES_PER_PAGE = 4096;
constexpr u64 MINIOS_FS_CGROUPFS_PIDS_MAX_LIMIT = 4'194'305ULL;

lib::Atomic<u64> g_cgroupfs_next_ino{1};

struct CgroupDirData {
    proc::Cgroup* group = nullptr;
};

struct CgroupFileData {
    proc::Cgroup* group = nullptr;
    CgroupFileKind kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND;
};

struct CgroupSnapshot {
    char bytes[MINIOS_FS_CGROUPFS_SNAPSHOT_BYTES]{};
    usize size = 0;
};

// 每个打开文件描述符独立的渲染与峰值局部水位状态；dup/fork 共享同一 File 对象。
struct CgroupFileState {
    CgroupSnapshot snapshot;
    bool has_snapshot = false;
    bool peak_registered = false;
    proc::Cgroup* peak_group = nullptr;
    CgroupFileKind peak_kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND;
    u64 peak_pages = 0;
    lib::ListHead peak_link{};
};

struct CgroupOutput {
    char* data = nullptr;
    usize capacity = 0;
    usize size = 0;

    void append_char(char value) {
        if (!this->data || this->size + 1 >= this->capacity) {
            return;
        }
        this->data[this->size++] = value;
        this->data[this->size] = '\0';
    }

    void append_text(const char* text) {
        if (!this->data || !text) {
            return;
        }
        while (*text && this->size + 1 < this->capacity) {
            this->data[this->size++] = *text++;
        }
        if (this->data && this->capacity) {
            this->data[this->size] = '\0';
        }
    }

    void append_u64(u64 value) {
        char digits[32]{};
        usize count = 0;
        if (!value) {
            digits[count++] = '0';
        } else {
            while (value && count < sizeof(digits)) {
                digits[count++] = static_cast<char>('0' + value % 10);
                value /= 10;
            }
        }
        while (count > 0) {
            this->append_char(digits[--count]);
        }
    }
};

bool cgroup_file_kind_from_name(const char* name, CgroupFileKind& kind) {
    if (strcmp(name, "cgroup.procs") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.threads") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_THREADS_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.controllers") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CONTROLLERS_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.subtree_control") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_SUBTREE_CONTROL_KIND;
        return true;
    }
    if (strcmp(name, "memory.max") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MAX_KIND;
        return true;
    }
    if (strcmp(name, "memory.current") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_CURRENT_KIND;
        return true;
    }
    if (strcmp(name, "cpu.max") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.type") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_TYPE_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.events") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_EVENTS_KIND;
        return true;
    }
    if (strcmp(name, "memory.events") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_EVENTS_KIND;
        return true;
    }
    if (strcmp(name, "memory.peak") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PEAK_KIND;
        return true;
    }
    if (strcmp(name, "cpu.stat") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_STAT_KIND;
        return true;
    }
    if (strcmp(name, "cpu.stat.local") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_STAT_LOCAL_KIND;
        return true;
    }
    if (strcmp(name, "pids.max") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_MAX_KIND;
        return true;
    }
    if (strcmp(name, "pids.current") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_CURRENT_KIND;
        return true;
    }
    if (strcmp(name, "pids.peak") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_PEAK_KIND;
        return true;
    }
    if (strcmp(name, "pids.events") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_KIND;
        return true;
    }
    if (strcmp(name, "pids.events.local") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_LOCAL_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.freeze") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_FREEZE_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.kill") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_KILL_KIND;
        return true;
    }
    if (strcmp(name, "memory.stat") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_STAT_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.stat") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CGROUP_STAT_KIND;
        return true;
    }
    if (strcmp(name, "memory.swap.current") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_CURRENT_KIND;
        return true;
    }
    if (strcmp(name, "memory.swap.max") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_MAX_KIND;
        return true;
    }
    if (strcmp(name, "memory.swap.events") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_EVENTS_KIND;
        return true;
    }
    if (strcmp(name, "memory.swap.high") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_HIGH_KIND;
        return true;
    }
    if (strcmp(name, "memory.swap.peak") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_PEAK_KIND;
        return true;
    }
    return false;
}

bool cgroup_kind_controller_bit(CgroupFileKind kind, u32& bit) {
    switch (kind) {
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PEAK_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_STAT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_HIGH_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_PEAK_KIND: {
            bit = proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_MEMORY_BIT;
            return true;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_STAT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_STAT_LOCAL_KIND: {
            bit = proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT;
            return true;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_PEAK_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_LOCAL_KIND: {
            bit = proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT;
            return true;
        }
        default: {
            return false;
        }
    }
}

bool cgroup_kind_root_hidden(CgroupFileKind kind) {
    switch (kind) {
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_PEAK_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_LOCAL_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_FREEZE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_KILL_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_TYPE_KIND: {
            return true;
        }
        default: {
            return false;
        }
    }
}

bool cgroup_kind_available(const proc::Cgroup* group, CgroupFileKind kind) {
    if (group == proc::container::root_cgroup() && cgroup_kind_root_hidden(kind)) {
        return false;
    }
    u32 bit = 0;
    if (!cgroup_kind_controller_bit(kind, bit)) {
        return true;
    }
    return (proc::container::cgroup_available_controllers(group) & bit) != 0;
}

bool cgroup_file_is_writable(CgroupFileKind kind) {
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_THREADS_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_SUBTREE_CONTROL_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MAX_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PEAK_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_MAX_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_HIGH_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_PEAK_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_MAX_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_FREEZE_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_TYPE_KIND) {
        return true;
    }
    return kind == CgroupFileKind::MINIOS_FS_CGROUPFS_KILL_KIND;
}

struct CgroupTaskList {
    const sched::Task* viewer = nullptr;
    const proc::Cgroup* group = nullptr;
    bool threads = false;
    u32 pids[MINIOS_FS_CGROUPFS_PID_LIMIT]{};
    usize count = 0;
};

void collect_cgroup_pid(sched::Task* task, void* raw) {
    auto& list = *static_cast<CgroupTaskList*>(raw);
    if (!task || task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
        return;
    }
    auto* const group = task->cgroup ? task->cgroup : proc::container::root_cgroup();
    if (list.threads) {
        if (group != list.group) {
            return;
        }
    } else {
        auto* const domain = proc::container::cgroup_thread_domain(group);
        if (domain != list.group) {
            return;
        }
    }
    const auto* const selected = list.threads ? task : &task->group_leader();
    const auto pid = proc::container::pid_in_namespace(*selected, list.viewer ? list.viewer->pid_ns : nullptr);
    if (!pid || list.count == MINIOS_FS_CGROUPFS_PID_LIMIT) {
        return;
    }
    for (usize i = 0; i < list.count; ++i) {
        if (list.pids[i] == pid) {
            return;
        }
    }
    list.pids[list.count++] = pid;
}

void render_pid_list(const CgroupFileData& data, CgroupOutput& out, bool threads) {
    CgroupTaskList list{};
    list.viewer = sched::current();
    list.group = data.group;
    list.threads = threads;
    sched::for_each_task(collect_cgroup_pid, &list);
    for (usize i = 0; i < list.count; ++i) {
        out.append_u64(list.pids[i]);
        out.append_char('\n');
    }
}

void render_subtree_control(proc::Cgroup* group, CgroupOutput& out) {
    u32 controls = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        controls = group->subtree_controls;
    }
    bool any = false;
    if (controls & proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT) {
        out.append_text("cpu");
        any = true;
    }
    if (controls & proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_MEMORY_BIT) {
        if (any) {
            out.append_text(" ");
        }
        out.append_text("memory");
        any = true;
    }
    if (controls & proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT) {
        if (any) {
            out.append_text(" ");
        }
        out.append_text("pids");
        any = true;
    }
    (void)any;
    out.append_text("\n");
}

void render_controllers(proc::Cgroup* group, CgroupOutput& out) {
    const auto available = proc::container::cgroup_available_controllers(group);
    bool any = false;
    if (available & proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT) {
        out.append_text("cpu");
        any = true;
    }
    if (available & proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_MEMORY_BIT) {
        if (any) {
            out.append_text(" ");
        }
        out.append_text("memory");
        any = true;
    }
    if (available & proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT) {
        if (any) {
            out.append_text(" ");
        }
        out.append_text("pids");
        any = true;
    }
    (void)any;
    out.append_text("\n");
}

void render_memory_events(proc::Cgroup* group, CgroupOutput& out) {
    u64 max_events = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        max_events = group->memory_oom_rejects;
    }
    out.append_text("low 0\nhigh 0\nmax ");
    out.append_u64(max_events);
    out.append_text("\noom 0\noom_kill 0\noom_group_kill 0\n");
}

void render_memory_peak(proc::Cgroup* group, CgroupOutput& out, const CgroupFileState* state) {
    u64 pages = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        if (state && state->peak_registered) {
            pages = state->peak_pages;
            if (group->memory_peak_local_pages > pages) {
                pages = group->memory_peak_local_pages;
            }
        } else {
            pages = group->memory_peak_pages;
        }
    }
    out.append_u64(pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    out.append_text("\n");
}

void render_cpu_stat(proc::Cgroup* group, CgroupOutput& out) {
    u64 total_ticks = 0;
    u64 periods = 0;
    u64 throttles = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        total_ticks = group->cpu_total_ticks;
        periods = group->cpu_periods;
        throttles = group->cpu_throttles;
    }
    const auto usage_usec = total_ticks * MINIOS_FS_CGROUPFS_CPU_TICK_US;
    const auto throttled_usec = throttles * MINIOS_FS_CGROUPFS_CPU_TICK_US;
    out.append_text("usage_usec ");
    out.append_u64(usage_usec);
    out.append_text("\nuser_usec ");
    out.append_u64(usage_usec);
    out.append_text("\nsystem_usec 0\nnr_periods ");
    out.append_u64(periods);
    out.append_text("\nnr_throttled ");
    out.append_u64(throttles);
    out.append_text("\nthrottled_usec ");
    out.append_u64(throttled_usec);
    out.append_text("\n");
}

void render_cpu_stat_local(proc::Cgroup* group, CgroupOutput& out) {
    u64 throttles = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        throttles = group->cpu_throttles;
    }
    out.append_text("throttled_usec ");
    out.append_u64(throttles * MINIOS_FS_CGROUPFS_CPU_TICK_US);
    out.append_text("\n");
}

void render_pids_max(proc::Cgroup* group, CgroupOutput& out) {
    bool limited = false;
    u64 limit = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        limited = group->pids_max_set;
        limit = group->pids_max;
    }
    if (!limited) {
        out.append_text("max\n");
        return;
    }
    out.append_u64(limit);
    out.append_char('\n');
}

void render_pids_value(proc::Cgroup* group, CgroupOutput& out, bool peak) {
    u64 value = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        value = peak ? group->pids_peak : group->pids_current;
    }
    out.append_u64(value);
    out.append_char('\n');
}

void render_pids_events(proc::Cgroup* group, CgroupOutput& out, bool local) {
    u64 events = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        events = local ? group->pids_events_local : group->pids_events;
    }
    out.append_text("max ");
    out.append_u64(events);
    out.append_char('\n');
}

void render_memory_max(proc::Cgroup* group, CgroupOutput& out) {
    u64 pages = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        pages = group->memory_max_pages;
    }
    if (!pages) {
        out.append_text("max\n");
        return;
    }
    out.append_u64(pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    out.append_text("\n");
}

void render_memory_current(proc::Cgroup* group, CgroupOutput& out) {
    u64 pages = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        pages = group->memory_current_pages;
    }
    out.append_u64(pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    out.append_text("\n");
}

void render_memory_swap_current(proc::Cgroup* group, CgroupOutput& out) {
    u64 pages = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        pages = group->memory_swap_current_pages;
    }
    out.append_u64(pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    out.append_char('\n');
}

void render_memory_swap_max(proc::Cgroup* group, CgroupOutput& out) {
    bool limited = false;
    u64 pages = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        limited = group->memory_swap_max_set;
        pages = group->memory_swap_max_pages;
    }
    if (!limited) {
        out.append_text("max\n");
        return;
    }
    out.append_u64(pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    out.append_char('\n');
}

void render_memory_swap_events(proc::Cgroup* group, CgroupOutput& out) {
    u64 high_events = 0;
    u64 max_events = 0;
    u64 fail_events = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        high_events = group->memory_swap_high_events;
        max_events = group->memory_swap_max_events;
        fail_events = group->memory_swap_fail_events;
    }
    out.append_text("high ");
    out.append_u64(high_events);
    out.append_text("\nmax ");
    out.append_u64(max_events);
    out.append_text("\nfail ");
    out.append_u64(fail_events);
    out.append_char('\n');
}

void render_memory_swap_high(proc::Cgroup* group, CgroupOutput& out) {
    bool limited = false;
    u64 pages = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        limited = group->memory_swap_high_set;
        pages = group->memory_swap_high_pages;
    }
    if (!limited) {
        out.append_text("max\n");
        return;
    }
    out.append_u64(pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    out.append_char('\n');
}

void render_memory_swap_peak(proc::Cgroup* group, CgroupOutput& out, const CgroupFileState* state) {
    u64 pages = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        if (state && state->peak_registered) {
            pages = state->peak_pages;
            if (group->memory_swap_peak_local_pages > pages) {
                pages = group->memory_swap_peak_local_pages;
            }
        } else {
            pages = group->memory_swap_peak_pages;
        }
    }
    out.append_u64(pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    out.append_char('\n');
}

void render_cpu_max(proc::Cgroup* group, CgroupOutput& out) {
    u64 quota = 0;
    u64 period = 100;
    {
        sync::IrqLockGuard guard(group->lock);
        quota = group->cpu_quota_ticks;
        period = group->cpu_period_ticks;
    }
    if (!quota) {
        out.append_text("max 100000\n");
        return;
    }
    if (!period) {
        period = 100;
    }
    out.append_u64(quota * MINIOS_FS_CGROUPFS_CPU_TICK_US);
    out.append_text(" ");
    out.append_u64(period * MINIOS_FS_CGROUPFS_CPU_TICK_US);
    out.append_text("\n");
}

void render_memory_stat(proc::Cgroup* group, CgroupOutput& out) {
    u64 pages = 0;
    u64 kernel = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        pages = group->memory_current_pages;
        kernel = group->kernel_bytes;
    }
    const auto total = pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE;
    const auto anon = total > kernel ? total - kernel : 0;
    out.append_text("anon ");
    out.append_u64(anon);
    out.append_text("\nfile 0\nkernel ");
    out.append_u64(kernel);
    out.append_text(
        "\nkernel_stack 0\npagetables 0\nsec_pagetables 0\npercpu 0\nsock 0\nvmalloc 0\nshmem 0\n"
        "zswap 0\nzswapped 0\nfile_mapped 0\nfile_dirty 0\nfile_writeback 0\nswapcached 0\n"
        "anon_thp 0\nfile_thp 0\nshmem_thp 0\ninactive_anon 0\nactive_anon ");
    out.append_u64(anon);
    out.append_text("\ninactive_file 0\nactive_file 0\nunevictable 0\nslab_reclaimable 0\nslab_unreclaimable ");
    out.append_u64(kernel);
    out.append_text("\nslab ");
    out.append_u64(kernel);
    out.append_text(
        "\nworkingset_refault_anon 0\nworkingset_refault_file 0\nworkingset_activate_anon 0\n"
        "workingset_activate_file 0\nworkingset_restore_anon 0\nworkingset_restore_file 0\n"
        "workingset_nodereclaim 0\npgscan 0\npgsteal 0\npgscan_direct 0\npgsteal_direct 0\n"
        "pgscan_kswapd 0\npgsteal_kswapd 0\n");
}

void render_cgroup_stat(proc::Cgroup* group, CgroupOutput& out) {
    out.append_text("nr_descendants ");
    out.append_u64(proc::container::cgroup_descendant_count(group));
    out.append_text("\nnr_dying_descendants 0\n");
}

void render_freeze(proc::Cgroup* group, CgroupOutput& out) {
    const auto frozen = group->freeze_request.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    out.append_text(frozen ? "1\n" : "0\n");
}

void render_cgroup_snapshot(CgroupFileKind kind, proc::Cgroup* group, CgroupOutput& out, const CgroupFileState* state) {
    const CgroupFileData data{group, kind};
    switch (kind) {
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND: {
            render_pid_list(data, out, false);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_THREADS_KIND: {
            render_pid_list(data, out, true);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CONTROLLERS_KIND: {
            render_controllers(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_SUBTREE_CONTROL_KIND: {
            render_subtree_control(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MAX_KIND: {
            render_memory_max(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_CURRENT_KIND: {
            render_memory_current(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_KIND: {
            render_cpu_max(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_TYPE_KIND: {
            out.append_text(proc::container::cgroup_type_name(group));
            out.append_char('\n');
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_EVENTS_KIND: {
            u32 tasks = 0;
            {
                sync::IrqLockGuard guard(group->lock);
                tasks = group->nr_tasks;
            }
            out.append_text("populated ");
            out.append_u64(tasks ? 1ULL : 0ULL);
            out.append_text("\nfrozen ");
            out.append_u64(proc::container::cgroup_is_frozen(group) ? 1ULL : 0ULL);
            out.append_char('\n');
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_EVENTS_KIND: {
            render_memory_events(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PEAK_KIND: {
            render_memory_peak(group, out, state);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_STAT_KIND: {
            render_cpu_stat(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_STAT_LOCAL_KIND: {
            render_cpu_stat_local(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_MAX_KIND: {
            render_pids_max(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_CURRENT_KIND: {
            render_pids_value(group, out, false);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_PEAK_KIND: {
            render_pids_value(group, out, true);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_KIND: {
            render_pids_events(group, out, false);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_LOCAL_KIND: {
            render_pids_events(group, out, true);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_FREEZE_KIND: {
            render_freeze(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_STAT_KIND: {
            render_memory_stat(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CGROUP_STAT_KIND: {
            render_cgroup_stat(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_CURRENT_KIND: {
            render_memory_swap_current(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_MAX_KIND: {
            render_memory_swap_max(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_EVENTS_KIND: {
            render_memory_swap_events(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_HIGH_KIND: {
            render_memory_swap_high(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_PEAK_KIND: {
            render_memory_swap_peak(group, out, state);
            break;
        }
        default: {
            break;
        }
    }
}

extern const FileOps MINIOS_FS_CGROUPFS_RO_FILE_OPS;
extern const FileOps MINIOS_FS_CGROUPFS_RW_FILE_OPS;
extern const InodeOps MINIOS_FS_CGROUPFS_DIR_INODE_OPS;
extern const InodeOps MINIOS_FS_CGROUPFS_FILE_INODE_OPS;

Inode* make_cgroup_dir(Superblock* sb, proc::Cgroup* group) {
    if (!sb || !group) {
        return nullptr;
    }
    auto* const data = new CgroupDirData();
    if (!data) {
        return nullptr;
    }
    data->group = group;
    auto* const inode = new Inode();
    if (!inode) {
        delete data;
        return nullptr;
    }
    inode->ino = g_cgroupfs_next_ino.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    inode->type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    inode->mode = MINIOS_FS_MODE_DIRECTORY_DEFAULT;
    inode->sb = sb;
    inode->iops = &MINIOS_FS_CGROUPFS_DIR_INODE_OPS;
    inode->fs_priv = data;
    inode->init_lists();
    auto* const task = sched::current();
    if (task && task->process) {
        inode->uid = task->process->fsuid;
        inode->gid = task->process->fsgid;
    }
    return inode;
}

Inode* make_cgroup_file(Superblock* sb, proc::Cgroup* group, CgroupFileKind kind) {
    if (!sb || !group) {
        return nullptr;
    }
    auto* const data = new CgroupFileData();
    if (!data) {
        return nullptr;
    }
    data->group = group;
    data->kind = kind;
    proc::container::get_cgroup(group);
    auto* const inode = new Inode();
    if (!inode) {
        proc::container::destroy_cgroup(group);
        delete data;
        return nullptr;
    }
    inode->ino = g_cgroupfs_next_ino.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    inode->type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    inode->mode = MINIOS_FS_MODE_REGULAR_DEFAULT;
    inode->sb = sb;
    inode->iops = &MINIOS_FS_CGROUPFS_FILE_INODE_OPS;
    inode->fops = cgroup_file_is_writable(kind) ? &MINIOS_FS_CGROUPFS_RW_FILE_OPS : &MINIOS_FS_CGROUPFS_RO_FILE_OPS;
    inode->fs_priv = data;
    inode->init_lists();
    auto* const task = sched::current();
    if (task && task->process) {
        inode->uid = task->process->fsuid;
        inode->gid = task->process->fsgid;
    }
    return inode;
}

void destroy_cgroup_dir(Inode* inode) {
    if (!inode) {
        return;
    }
    auto* const data = static_cast<CgroupDirData*>(inode->fs_priv);
    if (data) {
        proc::container::destroy_cgroup(data->group);
        delete data;
    }
    delete inode;
}

void destroy_cgroup_file(Inode* inode) {
    if (!inode) {
        return;
    }
    auto* const data = static_cast<CgroupFileData*>(inode->fs_priv);
    if (data) {
        proc::container::destroy_cgroup(data->group);
        delete data;
    }
    delete inode;
}

LookupResult cgroupfs_lookup(Inode* dir, const char* name, Inode* cached) {
    auto* const dir_data = static_cast<CgroupDirData*>(dir->fs_priv);
    if (!dir_data || !dir_data->group) {
        return {.failed = true, .error = MINIOS_FS_ERROR_INVALID_CODE};
    }
    CgroupFileKind kind{};
    if (cgroup_file_kind_from_name(name, kind)) {
        if (!cgroup_kind_available(dir_data->group, kind)) {
            return {};
        }
        if (cached) {
            if (cached->sb == dir->sb) {
                if (cached->iops == &MINIOS_FS_CGROUPFS_FILE_INODE_OPS) {
                    auto* const old = static_cast<CgroupFileData*>(cached->fs_priv);
                    if (old) {
                        if (old->group == dir_data->group) {
                            if (old->kind == kind) {
                                return {cached};
                            }
                        }
                    }
                }
            }
        }
        auto* const inode = make_cgroup_file(dir->sb, dir_data->group, kind);
        if (!inode) {
            return {.failed = true, .error = MINIOS_FS_ERROR_MEMORY_CODE};
        }
        return {inode};
    }
    auto* const child = proc::container::cgroup_lookup_child(dir_data->group, name);
    if (!child) {
        return {};
    }
    if (cached) {
        if (cached->sb == dir->sb) {
            if (cached->iops == &MINIOS_FS_CGROUPFS_DIR_INODE_OPS) {
                auto* const old = static_cast<CgroupDirData*>(cached->fs_priv);
                if (old) {
                    if (old->group == child) {
                        proc::container::destroy_cgroup(child);
                        return {cached};
                    }
                }
            }
        }
    }
    auto* const inode = make_cgroup_dir(dir->sb, child);
    if (!inode) {
        proc::container::destroy_cgroup(child);
        return {.failed = true, .error = MINIOS_FS_ERROR_MEMORY_CODE};
    }
    return {inode};
}

Inode* cgroupfs_mkdir(Inode* dir, const char* name, const InodeAttributes&, FileError& error) {
    auto* const dir_data = static_cast<CgroupDirData*>(dir->fs_priv);
    if (!dir_data || !dir_data->group) {
        error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    auto* const child = proc::container::cgroup_create_child(dir_data->group, name);
    if (!child) {
        error = FileError::MINIOS_FS_ERROR_FULL_CODE;
        return nullptr;
    }
    auto* const inode = make_cgroup_dir(dir->sb, child);
    if (!inode) {
        proc::container::destroy_cgroup(child);
        (void)proc::container::cgroup_remove_child(dir_data->group, name);
        error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    return inode;
}

bool cgroupfs_unlink(Inode* dir, const char* name, Inode* target) {
    auto* const dir_data = static_cast<CgroupDirData*>(dir->fs_priv);
    auto* const target_data = target ? static_cast<CgroupDirData*>(target->fs_priv) : nullptr;
    if (!dir_data) {
        return false;
    }
    if (!target_data) {
        return false;
    }
    if (!dir_data->group) {
        return false;
    }
    if (!target_data->group) {
        return false;
    }
    if (target->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return false;
    }
    if (target_data->group->parent != dir_data->group) {
        return false;
    }
    if (!proc::container::cgroup_remove_child(dir_data->group, name)) {
        return false;
    }
    target->nlink = 0;
    return true;
}

struct CgroupReaddirContext {
    DirEntryInfo* out = nullptr;
    usize count = 0;
    usize limit = 0;
};

void fill_child_entry(void* raw, const char* name, u64 id) {
    auto& context = *static_cast<CgroupReaddirContext*>(raw);
    if (context.count >= context.limit) {
        return;
    }
    auto& entry = context.out[context.count];
    memset(&entry, 0, sizeof(entry));
    strncpy(entry.name, name, sizeof(entry.name) - 1);
    entry.ino = id;
    entry.type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    entry.size = 0;
    ++context.count;
}

isize cgroupfs_readdir(Inode* dir, DirEntryInfo* out, usize limit, usize skip) {
    auto* const data = static_cast<CgroupDirData*>(dir->fs_priv);
    if (!data) {
        return 0;
    }
    if (!data->group) {
        return 0;
    }
    if (!out) {
        return 0;
    }
    if (!limit) {
        return 0;
    }
    const char* const names[] = {"cgroup.procs",
                                 "cgroup.threads",
                                 "cgroup.controllers",
                                 "cgroup.subtree_control",
                                 "memory.max",
                                 "memory.current",
                                 "memory.events",
                                 "memory.peak",
                                 "cpu.max",
                                 "cpu.stat",
                                 "cpu.stat.local",
                                 "cgroup.type",
                                 "cgroup.events",
                                 "pids.max",
                                 "pids.current",
                                 "pids.peak",
                                 "pids.events",
                                 "pids.events.local",
                                 "cgroup.freeze",
                                 "cgroup.kill",
                                 "memory.stat",
                                 "cgroup.stat",
                                 "memory.swap.current",
                                 "memory.swap.max",
                                 "memory.swap.events",
                                 "memory.swap.high",
                                 "memory.swap.peak"};
    constexpr usize MINIOS_FS_CGROUPFS_FIXED_ENTRY_COUNT = sizeof(names) / sizeof(names[0]);
    usize count = 0;
    for (usize i = 0; i < MINIOS_FS_CGROUPFS_FIXED_ENTRY_COUNT && count < limit; ++i) {
        CgroupFileKind entry_kind{};
        if (cgroup_file_kind_from_name(names[i], entry_kind) && !cgroup_kind_available(data->group, entry_kind)) {
            continue;
        }
        if (skip) {
            --skip;
            continue;
        }
        auto& entry = out[count];
        memset(&entry, 0, sizeof(entry));
        strncpy(entry.name, names[i], sizeof(entry.name) - 1);
        entry.ino = static_cast<u64>(i + 1);
        entry.type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
        entry.size = 0;
        ++count;
    }
    if (count < limit) {
        CgroupReaddirContext context{out + count, 0, limit - count};
        (void)proc::container::visit_cgroup_children(data->group, skip, limit - count, fill_child_entry, &context);
        count += context.count;
    }
    return static_cast<isize>(count);
}

bool cgroupfs_can_manage(File* file) {
    auto* const task = sched::current();
    if (!task) {
        return false;
    }
    if (!task->process) {
        return false;
    }
    if (!file) {
        return false;
    }
    if (!file->inode) {
        return false;
    }
    const auto* const owner = file->inode->sb ? file->inode->sb->user_ns : nullptr;
    return proc::userns::capable(*task->process, owner, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
}

isize cgroupfs_read(File* file, void* buf, usize capacity) {
    if (!file) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!file->inode) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!buf) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    auto* const data = static_cast<CgroupFileData*>(file->inode->fs_priv);
    if (!data || !data->group) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!cgroup_kind_available(data->group, data->kind)) {
        return static_cast<isize>(MINIOS_FS_ERROR_MISSING_CODE);
    }
    if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_KILL_KIND) {
        return static_cast<isize>(MINIOS_FS_ERROR_ACCESS_CODE);
    }
    if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND &&
        proc::container::cgroup_is_threaded(data->group)) {
        return static_cast<isize>(MINIOS_FS_ERROR_UNSUPPORTED_CODE);
    }
    sync::IrqLockGuard guard(file->inode->io_lock);
    auto* state = static_cast<CgroupFileState*>(file->priv);
    if (!state) {
        state = new CgroupFileState();
        if (!state) {
            return static_cast<isize>(MINIOS_FS_ERROR_MEMORY_CODE);
        }
        file->priv = state;
    }
    if (!state->has_snapshot || file->offset == 0) {
        CgroupOutput output{state->snapshot.bytes, sizeof(state->snapshot.bytes), 0};
        render_cgroup_snapshot(data->kind, data->group, output, state);
        state->snapshot.size = output.size;
        state->has_snapshot = true;
    }
    auto* const snapshot = &state->snapshot;
    if (file->offset >= snapshot->size) {
        return 0;
    }
    const auto remaining = snapshot->size - file->offset;
    const auto count = capacity < remaining ? capacity : remaining;
    memcpy(buf, snapshot->bytes + file->offset, count);
    file->offset += count;
    return static_cast<isize>(count);
}

void cgroupfs_close(File* file) {
    if (!file) {
        return;
    }
    auto* const state = static_cast<CgroupFileState*>(file->priv);
    if (!state) {
        return;
    }
    if (state->peak_registered && state->peak_group) {
        auto* const group = state->peak_group;
        sync::IrqLockGuard guard(group->lock);
        state->peak_link.unlink();
    }
    delete state;
    file->priv = nullptr;
}

bool is_cgroup_space(char value) {
    if (value == ' ') {
        return true;
    }
    if (value == '\t') {
        return true;
    }
    if (value == '\r') {
        return true;
    }
    return value == '\n';
}

bool skip_cgroup_space(const char* text, usize length, usize& position) {
    while (position < length) {
        if (!is_cgroup_space(text[position])) {
            break;
        }
        ++position;
    }
    return position < length;
}

bool parse_cgroup_u64(const char* text, usize length, usize& position, u64& out) {
    if (!skip_cgroup_space(text, length, position)) {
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
        const auto digit = static_cast<u64>(text[position] - '0');
        if (value > (UINT64_MAX - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
        ++position;
    }
    out = value;
    return true;
}

bool parse_cgroup_type_threaded(const char* text, usize length) {
    usize position = 0;
    if (!skip_cgroup_space(text, length, position)) {
        return false;
    }
    constexpr char MINIOS_FS_CGROUPFS_THREADED_TYPE[] = "threaded";
    constexpr usize MINIOS_FS_CGROUPFS_THREADED_TYPE_BYTES = 8;
    if (length - position < MINIOS_FS_CGROUPFS_THREADED_TYPE_BYTES) {
        return false;
    }
    if (memcmp(text + position, MINIOS_FS_CGROUPFS_THREADED_TYPE, MINIOS_FS_CGROUPFS_THREADED_TYPE_BYTES) != 0) {
        return false;
    }
    position += MINIOS_FS_CGROUPFS_THREADED_TYPE_BYTES;
    if (skip_cgroup_space(text, length, position)) {
        return false;
    }
    return position == length;
}

bool parse_cgroup_pid(const char* text, usize length, u32& out) {
    usize position = 0;
    u64 value = 0;
    if (!parse_cgroup_u64(text, length, position, value)) {
        return false;
    }
    if (value > UINT32_MAX) {
        return false;
    }
    skip_cgroup_space(text, length, position);
    if (position != length) {
        return false;
    }
    out = static_cast<u32>(value);
    return true;
}

bool parse_subtree_control(const char* text, usize length, u32& enable, u32& disable) {
    usize position = 0;
    u32 enable_mask = 0;
    u32 disable_mask = 0;
    for (;;) {
        if (!skip_cgroup_space(text, length, position)) {
            break;
        }
        const auto sign = text[position];
        if (sign != '+' && sign != '-') {
            return false;
        }
        ++position;
        const auto start = position;
        while (position < length) {
            if (is_cgroup_space(text[position])) {
                break;
            }
            ++position;
        }
        const auto token_length = position - start;
        u32 bit = 0;
        if (token_length == 3 && strncmp(text + start, "cpu", 3) == 0) {
            bit = proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT;
        } else if (token_length == 6 && strncmp(text + start, "memory", 6) == 0) {
            bit = proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_MEMORY_BIT;
        } else if (token_length == 4 && strncmp(text + start, "pids", 4) == 0) {
            bit = proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT;
        } else {
            return false;
        }
        if (sign == '+') {
            enable_mask |= bit;
            disable_mask &= ~bit;
        } else {
            disable_mask |= bit;
            enable_mask &= ~bit;
        }
    }
    enable = enable_mask;
    disable = disable_mask;
    return true;
}

bool parse_memory_max(const char* text, usize length, u64& pages) {
    usize position = 0;
    if (!skip_cgroup_space(text, length, position)) {
        return false;
    }
    if (length - position >= 3 && strncmp(text + position, "max", 3) == 0) {
        position += 3;
        skip_cgroup_space(text, length, position);
        if (position != length) {
            return false;
        }
        pages = 0;
        return true;
    }
    u64 bytes = 0;
    if (!parse_cgroup_u64(text, length, position, bytes)) {
        return false;
    }
    skip_cgroup_space(text, length, position);
    if (position != length) {
        return false;
    }
    if (!bytes) {
        pages = 0;
        return true;
    }
    pages = bytes / MINIOS_FS_CGROUPFS_BYTES_PER_PAGE + (bytes % MINIOS_FS_CGROUPFS_BYTES_PER_PAGE != 0);
    return pages != 0;
}

bool parse_pids_max(const char* text, usize length, bool& limited, u64& limit) {
    usize position = 0;
    if (!skip_cgroup_space(text, length, position)) {
        return false;
    }
    if (length - position >= 3 && strncmp(text + position, "max", 3) == 0) {
        position += 3;
        skip_cgroup_space(text, length, position);
        if (position != length) {
            return false;
        }
        limited = false;
        limit = 0;
        return true;
    }
    u64 value = 0;
    if (!parse_cgroup_u64(text, length, position, value)) {
        return false;
    }
    skip_cgroup_space(text, length, position);
    if (position != length) {
        return false;
    }
    if (value >= MINIOS_FS_CGROUPFS_PIDS_MAX_LIMIT) {
        return false;
    }
    limited = true;
    limit = value;
    return true;
}

bool parse_memory_swap_max(const char* text, usize length, bool& limited, u64& pages) {
    usize position = 0;
    if (!skip_cgroup_space(text, length, position)) {
        return false;
    }
    if (length - position >= 3 && strncmp(text + position, "max", 3) == 0) {
        position += 3;
        skip_cgroup_space(text, length, position);
        if (position != length) {
            return false;
        }
        limited = false;
        pages = 0;
        return true;
    }
    u64 bytes = 0;
    if (!parse_cgroup_u64(text, length, position, bytes)) {
        return false;
    }
    skip_cgroup_space(text, length, position);
    if (position != length) {
        return false;
    }
    pages = bytes / MINIOS_FS_CGROUPFS_BYTES_PER_PAGE + (bytes % MINIOS_FS_CGROUPFS_BYTES_PER_PAGE != 0);
    limited = true;
    return true;
}

bool parse_cgroup_control_int(const char* text, usize length, i64& value) {
    usize position = 0;
    if (!skip_cgroup_space(text, length, position)) {
        return false;
    }
    bool negative = false;
    if (text[position] == '-') {
        negative = true;
        ++position;
    }
    if (position >= length) {
        return false;
    }
    if (text[position] < '0' || text[position] > '9') {
        return false;
    }
    u64 magnitude = 0;
    while (position < length) {
        if (text[position] < '0' || text[position] > '9') {
            break;
        }
        const auto digit = static_cast<u64>(text[position] - '0');
        if (magnitude > (UINT64_MAX - digit) / 10) {
            return false;
        }
        magnitude = magnitude * 10 + digit;
        ++position;
    }
    skip_cgroup_space(text, length, position);
    if (position != length) {
        return false;
    }
    if (negative) {
        if (magnitude > static_cast<u64>(INT64_MAX) + 1) {
            return false;
        }
        value = magnitude == static_cast<u64>(INT64_MAX) + 1 ? INT64_MIN : -static_cast<i64>(magnitude);
    } else {
        if (magnitude > static_cast<u64>(INT64_MAX)) {
            return false;
        }
        value = static_cast<i64>(magnitude);
    }
    return true;
}

bool parse_cpu_max(const char* text, usize length, u64& quota_ticks, u64& period_ticks) {
    usize position = 0;
    if (!skip_cgroup_space(text, length, position)) {
        return false;
    }
    if (length - position >= 3 && strncmp(text + position, "max", 3) == 0) {
        position += 3;
        u64 period = 100000;
        if (skip_cgroup_space(text, length, position)) {
            if (!parse_cgroup_u64(text, length, position, period) || !period) {
                return false;
            }
        }
        skip_cgroup_space(text, length, position);
        if (position != length) {
            return false;
        }
        quota_ticks = 0;
        period_ticks = (period + MINIOS_FS_CGROUPFS_CPU_TICK_US - 1) / MINIOS_FS_CGROUPFS_CPU_TICK_US;
        return period_ticks != 0;
    }
    u64 quota = 0;
    u64 period = 0;
    if (!parse_cgroup_u64(text, length, position, quota)) {
        return false;
    }
    if (!parse_cgroup_u64(text, length, position, period)) {
        return false;
    }
    if (!quota) {
        return false;
    }
    if (!period) {
        return false;
    }
    skip_cgroup_space(text, length, position);
    if (position != length) {
        return false;
    }
    quota_ticks = (quota + MINIOS_FS_CGROUPFS_CPU_TICK_US - 1) / MINIOS_FS_CGROUPFS_CPU_TICK_US;
    period_ticks = (period + MINIOS_FS_CGROUPFS_CPU_TICK_US - 1) / MINIOS_FS_CGROUPFS_CPU_TICK_US;
    return quota_ticks != 0 && period_ticks != 0;
}

bool reset_peak_file(proc::Cgroup* group, CgroupFileKind kind, CgroupFileState* state) {
    if (!group || !state) {
        return false;
    }
    u64* current = nullptr;
    u64* local = nullptr;
    lib::ListHead* list = nullptr;
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PEAK_KIND) {
        current = &group->memory_current_pages;
        local = &group->memory_peak_local_pages;
        list = &group->memory_peak_watchers;
    } else if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_PEAK_KIND) {
        current = &group->memory_swap_current_pages;
        local = &group->memory_swap_peak_local_pages;
        list = &group->memory_swap_peak_watchers;
    } else {
        return false;
    }
    sync::IrqLockGuard guard(group->lock);
    if (state->peak_registered) {
        if (state->peak_group != group || state->peak_kind != kind) {
            return false;
        }
    }
    const auto usage = *current;
    const auto old_local = *local;
    *local = usage;
    // 保留其他已重置描述符已经观察到的峰值，再为当前描述符建立新基线。
    for (auto* link = list->next; link != list; link = link->next) {
        auto* const peer = lib::container_of(link, &CgroupFileState::peak_link);
        if (peer == state) {
            continue;
        }
        if (old_local > peer->peak_pages) {
            peer->peak_pages = old_local;
        }
    }
    if (!state->peak_registered) {
        state->peak_group = group;
        state->peak_kind = kind;
        state->peak_registered = true;
        list->push_back(&state->peak_link);
    }
    state->peak_pages = usage;
    return true;
}

isize cgroupfs_write(File* file, const void* buf, usize length) {
    if (!file) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!file->inode) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!buf) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (file->offset != 0) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    auto* const data = static_cast<CgroupFileData*>(file->inode->fs_priv);
    if (!data || !data->group) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!cgroup_kind_available(data->group, data->kind)) {
        return static_cast<isize>(MINIOS_FS_ERROR_MISSING_CODE);
    }
    if (!cgroup_file_is_writable(data->kind)) {
        return static_cast<isize>(MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    if (!cgroupfs_can_manage(file)) {
        return static_cast<isize>(MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    if (proc::container::cgroup_nsdelegate_enabled()) {
        auto* const task = sched::current();
        auto* const ns = proc::container::task_cgroup_namespace(task);
        const auto ns_root = ns && ns->root ? ns->root : proc::container::root_cgroup();
        if (ns_root != proc::container::root_cgroup() && data->group == ns_root) {
            const auto delegatable = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND ||
                                     data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_THREADS_KIND ||
                                     data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_SUBTREE_CONTROL_KIND;
            if (!delegatable) {
                return static_cast<isize>(MINIOS_FS_ERROR_PERMISSION_CODE);
            }
        }
    }
    const auto* const text = static_cast<const char*>(buf);
    if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND ||
        data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_THREADS_KIND) {
        u32 pid = 0;
        if (!parse_cgroup_pid(text, length, pid)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        auto* const writer = sched::current();
        if (!writer) {
            return static_cast<isize>(MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        const auto threads_only = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_THREADS_KIND;
        const auto moved = proc::container::cgroup_move_pid(*writer, data->group, pid, threads_only);
        if (moved < 0) {
            return static_cast<isize>(moved);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_SUBTREE_CONTROL_KIND) {
        u32 enable = 0;
        u32 disable = 0;
        if (!parse_subtree_control(text, length, enable, disable)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto changed = proc::container::cgroup_update_subtree_control(data->group, enable, disable);
        if (changed < 0) {
            return static_cast<isize>(changed);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MAX_KIND) {
        u64 pages = 0;
        if (!parse_memory_max(text, length, pages)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        sync::IrqLockGuard guard(data->group->lock);
        data->group->memory_max_pages = pages;
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_KIND) {
        u64 quota_ticks = 0;
        u64 period_ticks = 0;
        if (!parse_cpu_max(text, length, quota_ticks, period_ticks)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        sync::IrqLockGuard guard(data->group->lock);
        data->group->cpu_quota_ticks = quota_ticks;
        data->group->cpu_period_ticks = period_ticks;
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_MAX_KIND) {
        bool limited = false;
        u64 limit = 0;
        if (!parse_pids_max(text, length, limited, limit)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        sync::IrqLockGuard guard(data->group->lock);
        data->group->pids_max_set = limited;
        data->group->pids_max = limit;
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_MAX_KIND) {
        bool limited = false;
        u64 pages = 0;
        if (!parse_memory_swap_max(text, length, limited, pages)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        sync::IrqLockGuard guard(data->group->lock);
        data->group->memory_swap_max_set = limited;
        data->group->memory_swap_max_pages = pages;
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_HIGH_KIND) {
        bool limited = false;
        u64 pages = 0;
        if (!parse_memory_swap_max(text, length, limited, pages)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        sync::IrqLockGuard guard(data->group->lock);
        data->group->memory_swap_high_set = limited;
        data->group->memory_swap_high_pages = pages;
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PEAK_KIND ||
               data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_PEAK_KIND) {
        if (!length) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        auto* state = static_cast<CgroupFileState*>(file->priv);
        if (!state) {
            state = new CgroupFileState();
            if (!state) {
                return static_cast<isize>(MINIOS_FS_ERROR_MEMORY_CODE);
            }
            file->priv = state;
        }
        if (!reset_peak_file(data->group, data->kind, state)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_FREEZE_KIND) {
        i64 value = 0;
        if (!parse_cgroup_control_int(text, length, value)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        if (value < 0 || value > 1) {
            return static_cast<isize>(MINIOS_FS_ERROR_RANGE_CODE);
        }
        proc::container::cgroup_set_freeze(data->group, value == 1);
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_TYPE_KIND) {
        if (!parse_cgroup_type_threaded(text, length)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto changed = proc::container::cgroup_set_threaded(data->group);
        if (changed < 0) {
            return static_cast<isize>(changed);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_KILL_KIND) {
        i64 value = 0;
        if (!parse_cgroup_control_int(text, length, value)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        if (value != 1) {
            return static_cast<isize>(MINIOS_FS_ERROR_RANGE_CODE);
        }
        if (proc::container::cgroup_is_threaded(data->group)) {
            return static_cast<isize>(MINIOS_FS_ERROR_UNSUPPORTED_CODE);
        }
        proc::container::cgroup_kill_all(data->group);
    } else {
        return static_cast<isize>(MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    auto* const state = static_cast<CgroupFileState*>(file->priv);
    if (state) {
        state->has_snapshot = false;
        state->snapshot.size = 0;
    }
    file->offset += length;
    return static_cast<isize>(length);
}

const FileOps MINIOS_FS_CGROUPFS_RO_FILE_OPS = {
    .read = cgroupfs_read,
    .write = nullptr,
    .poll = nullptr,
    .sync = nullptr,
    .close = cgroupfs_close,
};

const FileOps MINIOS_FS_CGROUPFS_RW_FILE_OPS = {
    .read = cgroupfs_read,
    .write = cgroupfs_write,
    .poll = nullptr,
    .sync = nullptr,
    .close = cgroupfs_close,
    .write_returns_errno = true,
};

Inode* cgroupfs_create_file(Inode*, const char*, Inode*, FileError& error, const InodeAttributes&) {
    error = MINIOS_FS_ERROR_READ_ONLY_CODE;
    return nullptr;
}

const InodeOps MINIOS_FS_CGROUPFS_DIR_INODE_OPS = {
    .lookup = cgroupfs_lookup,
    .create = cgroupfs_create_file,
    .mkdir = cgroupfs_mkdir,
    .unlink = cgroupfs_unlink,
    .readdir = cgroupfs_readdir,
    .destroy = destroy_cgroup_dir,
};

const InodeOps MINIOS_FS_CGROUPFS_FILE_INODE_OPS = {
    .destroy = destroy_cgroup_file,
};

}  // namespace

bool cgroup_from_file(File& file, proc::Cgroup*& group) {
    group = nullptr;
    if (!file.inode || file.inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return false;
    }
    if (file.inode->iops != &MINIOS_FS_CGROUPFS_DIR_INODE_OPS) {
        return false;
    }
    auto* const data = static_cast<CgroupDirData*>(file.inode->fs_priv);
    if (!data || !data->group) {
        return false;
    }
    group = data->group;
    return true;
}

Superblock* create_cgroupfs(proc::Cgroup* root, proc::userns::UserNamespace* owner) {
    if (!root) {
        root = proc::container::root_cgroup();
    }
    lib::ScopedOwner<Superblock> sb(new Superblock());
    lib::ScopedOwner<Dentry> root_dentry(new Dentry());
    if (!sb || !root_dentry) {
        return nullptr;
    }
    proc::container::get_cgroup(root);
    auto* const inode = make_cgroup_dir(sb.get(), root);
    if (!inode) {
        proc::container::destroy_cgroup(root);
        return nullptr;
    }
    inode->ino = 1;
    memcpy(sb->fs_type, "cgroup2", sizeof("cgroup2"));
    sb->mount_release = true;
    sb->external_version = proc::container::cgroup_hierarchy_version();
    if (owner) {
        proc::userns::get(owner);
        sb->user_ns = owner;
    }
    memcpy(root_dentry->name, "cgroup", sizeof("cgroup"));
    root_dentry->inode.store(inode, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_dentry->init_lists();
    sb->root = root_dentry.release();
    return sb.release();
}

}  // namespace fs
