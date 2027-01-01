#include <arch/timer.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/detail/pressure_window.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/sv39.hpp>
#include <mm/vmscan.hpp>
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
    MINIOS_FS_CGROUPFS_CPU_WEIGHT_KIND = 27,
    MINIOS_FS_CGROUPFS_CPU_WEIGHT_NICE_KIND = 28,
    MINIOS_FS_CGROUPFS_CPU_IDLE_KIND = 29,
    MINIOS_FS_CGROUPFS_CPU_MAX_BURST_KIND = 30,
    MINIOS_FS_CGROUPFS_CPU_UCLAMP_MIN_KIND = 31,
    MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_KIND = 32,
    MINIOS_FS_CGROUPFS_MEMORY_OOM_GROUP_KIND = 33,
    MINIOS_FS_CGROUPFS_CPU_PRESSURE_KIND = 34,
    MINIOS_FS_CGROUPFS_MEMORY_PRESSURE_KIND = 35,
    MINIOS_FS_CGROUPFS_MEMORY_HIGH_KIND = 36,
    MINIOS_FS_CGROUPFS_MEMORY_RECLAIM_KIND = 37,
    MINIOS_FS_CGROUPFS_MEMORY_EVENTS_LOCAL_KIND = 38,
    MINIOS_FS_CGROUPFS_MEMORY_LOW_KIND = 39,
    MINIOS_FS_CGROUPFS_MEMORY_MIN_KIND = 40,
    MINIOS_FS_CGROUPFS_IO_PRESSURE_KIND = 41,
    MINIOS_FS_CGROUPFS_PRESSURE_KIND = 42,
    MINIOS_FS_CGROUPFS_IO_STAT_KIND = 43,
    MINIOS_FS_CGROUPFS_IO_MAX_KIND = 44,
    MINIOS_FS_CGROUPFS_MAX_DEPTH_KIND = 45,
    MINIOS_FS_CGROUPFS_MAX_DESCENDANTS_KIND = 46,
    MINIOS_FS_CGROUPFS_CPUSET_CPUS_KIND = 47,
    MINIOS_FS_CGROUPFS_CPUSET_MEMS_KIND = 48,
    MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_CPUS_KIND = 49,
    MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_MEMS_KIND = 50,
    MINIOS_FS_CGROUPFS_CPUSET_ISOLATED_KIND = 51,
    MINIOS_FS_CGROUPFS_HUGETLB_CURRENT_KIND = 52,
    MINIOS_FS_CGROUPFS_HUGETLB_MAX_KIND = 53,
    MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_CURRENT_KIND = 54,
    MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_MAX_KIND = 55,
    MINIOS_FS_CGROUPFS_HUGETLB_EVENTS_KIND = 56,
    MINIOS_FS_CGROUPFS_HUGETLB_LOCAL_KIND = 57,
    MINIOS_FS_CGROUPFS_HUGETLB_NUMA_KIND = 58,
    MINIOS_FS_CGROUPFS_IRQ_PRESSURE_KIND = 59,
    MINIOS_FS_CGROUPFS_CPUSET_EXCLUSIVE_KIND = 60,
    MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_EXCLUSIVE_KIND = 61,
    MINIOS_FS_CGROUPFS_CPUSET_PARTITION_KIND = 62,
    MINIOS_FS_CGROUPFS_IO_WEIGHT_KIND = 63,
    MINIOS_FS_CGROUPFS_IO_LATENCY_KIND = 64,
    MINIOS_FS_CGROUPFS_ZSWAP_CURRENT_KIND = 65,
    MINIOS_FS_CGROUPFS_ZSWAP_MAX_KIND = 66,
    MINIOS_FS_CGROUPFS_ZSWAP_WRITEBACK_KIND = 67,
    MINIOS_FS_CGROUPFS_MEMORY_NUMA_KIND = 68,
};

constexpr char MINIOS_FS_CGROUPFS_MEMORY_NUMA_NAME[] = "memory.numa_stat";
constexpr char MINIOS_FS_CGROUPFS_ZSWAP_CURRENT_NAME[] = "memory.zswap.current";
constexpr char MINIOS_FS_CGROUPFS_ZSWAP_MAX_NAME[] = "memory.zswap.max";
constexpr char MINIOS_FS_CGROUPFS_ZSWAP_WRITEBACK_NAME[] = "memory.zswap.writeback";
constexpr usize MINIOS_FS_CGROUPFS_SNAPSHOT_BYTES = 4096;
constexpr usize MINIOS_FS_CGROUPFS_PID_LIMIT = 128;
constexpr u64 MINIOS_FS_CGROUPFS_BYTES_PER_PAGE = 4096;
constexpr u64 MINIOS_FS_CGROUPFS_PIDS_MAX_LIMIT = 4'194'305ULL;
constexpr u64 MINIOS_FS_CGROUPFS_CPU_UCLAMP_PERCENT_DIVISOR = 100;
constexpr u64 MINIOS_FS_CGROUPFS_CPU_UCLAMP_TWO_DIGIT_LIMIT = 10;
constexpr u64 MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_PERCENT = 10000;
constexpr u64 MINIOS_FS_CGROUPFS_PRESSURE_HUNDREDTHS_DIVISOR = 100;
constexpr u32 MINIOS_FS_CGROUPFS_PRESSURE_TWO_DIGIT_LIMIT = 10;
// MiniFS is backed by a single disk. Use the same dev_t reported by statx.
constexpr char MINIOS_FS_CGROUPFS_IO_DEVICE_TEXT[] = "0:1";
constexpr char MINIOS_FS_CGROUPFS_IO_MAX_TEXT[] = "max";
constexpr u32 MINIOS_FS_CGROUPFS_RECLAIM_KIB_SHIFT = 10;
constexpr u32 MINIOS_FS_CGROUPFS_RECLAIM_MIB_SHIFT = 20;
constexpr u32 MINIOS_FS_CGROUPFS_RECLAIM_GIB_SHIFT = 30;
constexpr u32 MINIOS_FS_CGROUPFS_RECLAIM_TIB_SHIFT = 40;
constexpr u32 MINIOS_FS_CGROUPFS_RECLAIM_PIB_SHIFT = 50;
constexpr u32 MINIOS_FS_CGROUPFS_RECLAIM_EIB_SHIFT = 60;

lib::Atomic<u64> g_cgroupfs_next_ino{1};

struct CgroupDirData {
    proc::Cgroup* group = nullptr;
};

struct CgroupFileData {
    proc::Cgroup* group = nullptr;
    CgroupFileKind kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND;
    u64 controller_epoch = 0;
    [[nodiscard]] u64 current_epoch() const;
    [[nodiscard]] bool cpu_stats() const {
        return this->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_STAT_KIND ||
               this->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_STAT_LOCAL_KIND;
    }
    [[nodiscard]] bool pids_events() const {
        return this->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_KIND ||
               this->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_LOCAL_KIND;
    }
    [[nodiscard]] proc::CgroupCounterEvent& pids_changes() const {
        const auto local = this->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_LOCAL_KIND;
        return local ? this->group->pids_local_changes : this->group->pids_subtree_changes;
    }
    [[nodiscard]] bool revoked() const {
        if (this->cpu_stats()) {
            return this->group->events_revoked.load();
        }
        return this->controller_epoch && this->controller_epoch != this->current_epoch();
    }
    [[nodiscard]] proc::container::CpuControl cpu_control() const { return {*this->group, this->controller_epoch}; }
};

struct CgroupSnapshot {
    char bytes[MINIOS_FS_CGROUPFS_SNAPSHOT_BYTES]{};
    usize size = 0;
};

// 每个打开文件描述符独立的渲染与峰值局部水位状态；dup/fork 共享同一 File 对象。
struct CgroupFileState {
    CgroupSnapshot snapshot;
    bool has_snapshot = false;
    u64 partition_epoch = 0;
    u64 snapshot_version = 0;
    lib::Atomic<u64> notification_seen{0};
    proc::Cgroup* event_group = nullptr;  // Pinned by the open inode until close.
    bool peak_registered = false;
    proc::Cgroup* peak_group = nullptr;
    CgroupFileKind peak_kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND;
    u64 peak_pages = 0;
    lib::ListHead peak_link{};
};

struct PressureFile final : CgroupFileState {
    proc::Cgroup* group = nullptr;  // Pinned by the open inode.
    proc::PressureResource resource{};
    bool privileged = false;
    bool full = false;
    detail::PressureWindow window{};
    lib::Atomic<bool> armed{false};
    lib::Atomic<bool> ready{false};
    sched::WaitQueueHead waiters{};
    lib::ListHead link{};
};

constexpr usize MINIOS_FS_CGROUPFS_PRESSURE_TRIGGER_LIMIT = 64;
// The timer and last close serialize list access. Group locks are released
// before notifying epoll. Readiness probes and delivery never take this lock.
constinit sync::IrqSpinLock g_pressure_lock;
constinit lib::ListHead g_pressure_files;
constinit lib::Atomic<usize> g_pressure_count{0};

PressureFile& pressure_file(File* file) {
    return *static_cast<PressureFile*>(static_cast<CgroupFileState*>(file->priv));
}

constexpr u64 MINIOS_FS_CGROUPFS_CPU_UCLAMP_CAPACITY_ROUNDING = 5000;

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

struct HugeTlbFile {
    const char* name;
    CgroupFileKind kind;
};
constexpr HugeTlbFile MINIOS_FS_CGROUPFS_HUGETLB_FILES[] = {
    {"hugetlb.2MB.current", CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_CURRENT_KIND},
    {"hugetlb.2MB.max", CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_MAX_KIND},
    {"hugetlb.2MB.rsvd.current", CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_CURRENT_KIND},
    {"hugetlb.2MB.rsvd.max", CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_MAX_KIND},
    {"hugetlb.2MB.events", CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_EVENTS_KIND},
    {"hugetlb.2MB.events.local", CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_LOCAL_KIND},
    {"hugetlb.2MB.numa_stat", CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_NUMA_KIND},
};

bool cgroup_file_kind_from_name(const char* name, CgroupFileKind& kind) {
    for (const auto& entry : MINIOS_FS_CGROUPFS_HUGETLB_FILES) {
        if (strcmp(name, entry.name) == 0) {
            kind = entry.kind;
            return true;
        }
    }
    if (strcmp(name, "cpuset.cpus") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_CPUS_KIND;
        return true;
    }
    if (strcmp(name, "cpuset.mems") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_MEMS_KIND;
        return true;
    }
    if (strcmp(name, "cpuset.cpus.effective") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_CPUS_KIND;
        return true;
    }
    if (strcmp(name, "cpuset.mems.effective") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_MEMS_KIND;
        return true;
    }
    if (strcmp(name, "cpuset.cpus.isolated") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_ISOLATED_KIND;
        return true;
    }
    if (strcmp(name, "cpuset.cpus.exclusive") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EXCLUSIVE_KIND;
        return true;
    }
    if (strcmp(name, "cpuset.cpus.exclusive.effective") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_EXCLUSIVE_KIND;
        return true;
    }
    if (strcmp(name, "cpuset.cpus.partition") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_PARTITION_KIND;
        return true;
    }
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
    if (strcmp(name, "memory.events.local") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_EVENTS_LOCAL_KIND;
        return true;
    }
    if (strcmp(name, "memory.high") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_HIGH_KIND;
        return true;
    }
    if (strcmp(name, "memory.low") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_LOW_KIND;
        return true;
    }
    if (strcmp(name, "memory.min") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MIN_KIND;
        return true;
    }
    if (strcmp(name, "memory.reclaim") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_RECLAIM_KIND;
        return true;
    }
    if (strcmp(name, "memory.oom.group") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_OOM_GROUP_KIND;
        return true;
    }
    if (strcmp(name, "cpu.pressure") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_PRESSURE_KIND;
        return true;
    }
    if (strcmp(name, "memory.pressure") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PRESSURE_KIND;
        return true;
    }
    if (strcmp(name, "io.pressure") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_IO_PRESSURE_KIND;
        return true;
    }
    if (strcmp(name, "irq.pressure") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_IRQ_PRESSURE_KIND;
        return true;
    }
    if (strcmp(name, "io.stat") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_IO_STAT_KIND;
        return true;
    }
    if (strcmp(name, "io.max") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_IO_MAX_KIND;
        return true;
    }
    if (strcmp(name, "io.weight") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_IO_WEIGHT_KIND;
        return true;
    }
    if (strcmp(name, "io.latency") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_IO_LATENCY_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.pressure") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_PRESSURE_KIND;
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
    if (strcmp(name, "cpu.weight") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_KIND;
        return true;
    }
    if (strcmp(name, "cpu.weight.nice") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_NICE_KIND;
        return true;
    }
    if (strcmp(name, "cpu.idle") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_IDLE_KIND;
        return true;
    }
    if (strcmp(name, "cpu.max.burst") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_BURST_KIND;
        return true;
    }
    if (strcmp(name, "cpu.uclamp.min") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MIN_KIND;
        return true;
    }
    if (strcmp(name, "cpu.uclamp.max") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_KIND;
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
    if (strcmp(name, MINIOS_FS_CGROUPFS_MEMORY_NUMA_NAME) == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_NUMA_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.stat") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_CGROUP_STAT_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.max.depth") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MAX_DEPTH_KIND;
        return true;
    }
    if (strcmp(name, "cgroup.max.descendants") == 0) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_MAX_DESCENDANTS_KIND;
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
    if (!strcmp(name, MINIOS_FS_CGROUPFS_ZSWAP_CURRENT_NAME)) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_CURRENT_KIND;
        return true;
    }
    if (!strcmp(name, MINIOS_FS_CGROUPFS_ZSWAP_MAX_NAME)) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_MAX_KIND;
        return true;
    }
    if (!strcmp(name, MINIOS_FS_CGROUPFS_ZSWAP_WRITEBACK_NAME)) {
        kind = CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_WRITEBACK_KIND;
        return true;
    }
    return false;
}

bool cgroup_kind_controller_bit(CgroupFileKind kind, u32& bit) {
    switch (kind) {
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_LOCAL_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_NUMA_KIND: {
            bit = proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_HUGETLB_BIT;
            return true;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_CPUS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_MEMS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EXCLUSIVE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_EXCLUSIVE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_PARTITION_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_CPUS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_MEMS_KIND: {
            bit = proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPUSET_BIT;
            return true;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_STAT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_LATENCY_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_WEIGHT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_MAX_KIND: {
            bit = proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_IO_BIT;
            return true;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_EVENTS_LOCAL_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_HIGH_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_LOW_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MIN_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_RECLAIM_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_OOM_GROUP_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PEAK_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_STAT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_NUMA_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_WRITEBACK_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_HIGH_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_PEAK_KIND: {
            bit = proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_MEMORY_BIT;
            return true;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_NICE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_IDLE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_BURST_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MIN_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_KIND: {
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

u64 CgroupFileData::current_epoch() const {
    u32 bit = 0;
    if (!cgroup_kind_controller_bit(this->kind, bit)) {
        return 0;
    }
    if (bit == proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT) {
        return this->group->cpu_epoch.load();
    }
    if (bit == proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT) {
        return this->group->pids_epoch.load();
    }
    return 0;
}

bool cgroup_kind_root_hidden(CgroupFileKind kind) {
    switch (kind) {
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EXCLUSIVE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_EXCLUSIVE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_PARTITION_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_CPUS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_MEMS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_LATENCY_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_WEIGHT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_EVENTS_LOCAL_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_HIGH_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_LOW_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MIN_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_OOM_GROUP_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PEAK_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_PEAK_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_LOCAL_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_FREEZE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_KILL_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_HIGH_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_PEAK_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_TYPE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_NICE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_IDLE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_BURST_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MIN_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_KIND: {
            return true;
        }
        default: {
            return false;
        }
    }
}

bool pressure_enabled(const proc::Cgroup& group) {
    sync::IrqLockGuard guard(group.lock);
    return group.pressure_enabled;
}

bool is_pressure_resource(CgroupFileKind kind) {
    return kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_PRESSURE_KIND ||
           kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PRESSURE_KIND ||
           kind == CgroupFileKind::MINIOS_FS_CGROUPFS_IO_PRESSURE_KIND ||
           kind == CgroupFileKind::MINIOS_FS_CGROUPFS_IRQ_PRESSURE_KIND;
}

proc::PressureResource pressure_resource(CgroupFileKind kind) {
    using enum proc::PressureResource;
    switch (kind) {
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_PRESSURE_KIND: {
            return MINIOS_PROC_CONTAINER_PSI_CPU_RESOURCE;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PRESSURE_KIND: {
            return MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IRQ_PRESSURE_KIND: {
            return MINIOS_PROC_CONTAINER_PSI_IRQ_RESOURCE;
        }
        default: {
            return MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE;
        }
    }
}

bool cgroup_kind_available(const proc::Cgroup* group, CgroupFileKind kind) {
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_ISOLATED_KIND) {
        return group == proc::container::root_cgroup();
    }
    // PSI files belong to the core hierarchy, including root and threaded groups.
    if (is_pressure_resource(kind)) {
        return pressure_enabled(*group);
    }
    if (group == proc::container::root_cgroup() && cgroup_kind_root_hidden(kind)) {
        return false;
    }
    u32 bit = 0;
    if (!cgroup_kind_controller_bit(kind, bit)) {
        return true;
    }
    if (bit == proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT) {
        return group->cpu_delegated();
    }
    if (bit == proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT) {
        return group->pids_delegated();
    }
    if (bit == proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_HUGETLB_BIT && group == proc::container::root_cgroup()) {
        return false;
    }
    return (proc::container::cgroup_available_controllers(group) & bit) != 0;
}

bool is_memory_threshold(CgroupFileKind kind) {
    const auto protection = kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_LOW_KIND ||
                            kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MIN_KIND;
    return protection || kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_HIGH_KIND;
}

bool is_hierarchy_limit(CgroupFileKind kind) {
    return kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MAX_DEPTH_KIND ||
           kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MAX_DESCENDANTS_KIND;
}

bool is_cpuset_request(CgroupFileKind kind) {
    return kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_CPUS_KIND ||
           kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_MEMS_KIND ||
           kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EXCLUSIVE_KIND;
}

bool is_hugetlb_limit(CgroupFileKind kind) {
    return kind == CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_MAX_KIND ||
           kind == CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_MAX_KIND;
}

bool cgroup_file_is_writable(CgroupFileKind kind) {
    if (is_pressure_resource(kind)) {
        return true;
    }
    if (is_hugetlb_limit(kind)) {
        return true;
    }
    if (is_cpuset_request(kind) || kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_PARTITION_KIND) {
        return true;
    }
    if (is_hierarchy_limit(kind)) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_IO_MAX_KIND ||
        kind == CgroupFileKind::MINIOS_FS_CGROUPFS_IO_WEIGHT_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_IO_LATENCY_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PRESSURE_KIND) {
        return true;
    }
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
    if (is_memory_threshold(kind)) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_RECLAIM_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_OOM_GROUP_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PEAK_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_MAX_KIND ||
        kind == CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_WRITEBACK_KIND) {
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
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_NICE_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_IDLE_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_BURST_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MIN_KIND) {
        return true;
    }
    if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_KIND) {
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

struct Controller {
    const char* name;
    u32 bit;
};
constexpr Controller MINIOS_FS_CGROUPFS_CONTROLLER_TABLE[] = {
    {"cpuset", proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPUSET_BIT},
    {"cpu", proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT},
    {"io", proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_IO_BIT},
    {"memory", proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_MEMORY_BIT},
    {"hugetlb", proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_HUGETLB_BIT},
    {"pids", proc::MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT},
};

void render_controllers(u32 controls, CgroupOutput& out) {
    bool any = false;
    for (const auto& controller : MINIOS_FS_CGROUPFS_CONTROLLER_TABLE) {
        if (!(controls & controller.bit)) {
            continue;
        }
        if (any) {
            out.append_char(' ');
        }
        out.append_text(controller.name);
        any = true;
    }
    out.append_char('\n');
}

struct PartitionName {
    const char* text;
    proc::CpusetPartition mode;
};
constexpr PartitionName MINIOS_FS_CGROUPFS_PARTITION_NAMES[] = {
    {"member", proc::CpusetPartition::MINIOS_PROC_CONTAINER_CPUSET_MEMBER_MODE},
    {"root", proc::CpusetPartition::MINIOS_PROC_CONTAINER_CPUSET_ROOT_MODE},
    {"isolated", proc::CpusetPartition::MINIOS_PROC_CONTAINER_CPUSET_ISOLATED_MODE},
};

void render_partition(const proc::Cgroup& group, CgroupOutput& out, u64& version) {
    const auto status = proc::container::cpuset_partition(group, version);
    for (const auto& entry : MINIOS_FS_CGROUPFS_PARTITION_NAMES) {
        if (status.mode == entry.mode) {
            out.append_text(entry.text);
            break;
        }
    }
    if (status.error) {
        out.append_text(" invalid (");
        out.append_text(status.error);
        out.append_char(')');
    }
    out.append_char('\n');
}

void render_cpuset(const arch::CpuMask& mask, CgroupOutput& out) {
    bool any = false;
    mask.visit_ranges([&](usize first, usize last) {
        if (any) {
            out.append_char(',');
        }
        any = true;
        out.append_u64(first);
        if (last != first) {
            out.append_char('-');
            out.append_u64(last);
        }
    });
    out.append_char('\n');
}

void render_io_stat(proc::Cgroup& group, CgroupOutput& out) {
    proc::IoUsage usage{};
    u64 window_us = 0;
    u64 average_us = 0;
    {
        sync::IrqLockGuard guard(group.lock);
        usage = group.io_usage;
        const auto& latency = group.io_share.latency;
        if (latency.target_us()) {
            window_us = latency.window_us();
            average_us = latency.average_us();
        }
    }
    if (!usage.reads && !usage.writes) {
        return;
    }
    out.append_text(MINIOS_FS_CGROUPFS_IO_DEVICE_TEXT);
    out.append_text(" rbytes=");
    out.append_u64(usage.read_bytes);
    out.append_text(" wbytes=");
    out.append_u64(usage.write_bytes);
    out.append_text(" rios=");
    out.append_u64(usage.reads);
    out.append_text(" wios=");
    out.append_u64(usage.writes);
    out.append_text(" dbytes=0 dios=0");
    if (window_us) {
        out.append_text(" depth=1 avg_lat=");
        out.append_u64(average_us);
        out.append_text(" win=");
        out.append_u64(window_us);
    }
    out.append_char('\n');
}

void render_io_latency(const proc::Cgroup& group, CgroupOutput& out) {
    const auto target = group.io_share.latency.target_us();
    if (target) {
        out.append_text(MINIOS_FS_CGROUPFS_IO_DEVICE_TEXT);
        out.append_text(" target=");
        out.append_u64(target);
        out.append_char('\n');
    }
}

void render_io_weight(const proc::Cgroup& group, CgroupOutput& out) {
    u32 base = 0;
    u32 device = 0;
    {
        sync::IrqLockGuard guard(group.lock);
        base = group.io_default_weight;
        device = group.io_device_weight;
    }
    out.append_text("default ");
    out.append_u64(base);
    out.append_char('\n');
    if (device) {
        out.append_text(MINIOS_FS_CGROUPFS_IO_DEVICE_TEXT);
        out.append_char(' ');
        out.append_u64(device);
        out.append_char('\n');
    }
}

struct IoField {
    const char* name;
    u64 proc::IoLimits::* rate;
    u64 unlimited;
};
constexpr IoField MINIOS_FS_CGROUPFS_IO_FIELDS[] = {
    {"rbps", &proc::IoLimits::rbps, UINT64_MAX},
    {"wbps", &proc::IoLimits::wbps, UINT64_MAX},
    {"riops", &proc::IoLimits::riops, UINT32_MAX},
    {"wiops", &proc::IoLimits::wiops, UINT32_MAX},
};

void render_io_max(proc::Cgroup& group, CgroupOutput& out) {
    proc::IoLimits limits{};
    {
        sync::IrqLockGuard guard(group.lock);
        limits = group.io_limiter.limits();
    }
    if (!limits.active()) {
        return;
    }
    out.append_text(MINIOS_FS_CGROUPFS_IO_DEVICE_TEXT);
    for (const auto& field : MINIOS_FS_CGROUPFS_IO_FIELDS) {
        out.append_char(' ');
        out.append_text(field.name);
        out.append_char('=');
        if (const auto rate = limits.*field.rate) {
            out.append_u64(rate);
        } else {
            out.append_text(MINIOS_FS_CGROUPFS_IO_MAX_TEXT);
        }
    }
    out.append_char('\n');
}

void render_memory_events(proc::Cgroup* group, CgroupOutput& out, bool local) {
    u64 low_events = 0;
    u64 high_events = 0;
    u64 max_events = 0;
    u64 oom_events = 0;
    u64 oom_kills = 0;
    u64 oom_group_kills = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        if (local) {
            low_events = group->memory_low_events_local;
            high_events = group->memory_high_events_local;
            max_events = group->memory_oom_rejects;
            oom_events = group->memory_oom_events_local;
            oom_kills = group->memory_oom_kills_local;
            oom_group_kills = group->memory_oom_group_kills_local;
        } else {
            low_events = group->memory_low_events;
            high_events = group->memory_high_events;
            max_events = group->memory_max_events;
            oom_events = group->memory_oom_events;
            oom_kills = group->memory_oom_kills;
            oom_group_kills = group->memory_oom_group_kills;
        }
    }
    out.append_text("low ");
    out.append_u64(low_events);
    out.append_text("\nhigh ");
    out.append_u64(high_events);
    out.append_text("\nmax ");
    out.append_u64(max_events);
    out.append_text("\noom ");
    out.append_u64(oom_events);
    out.append_text("\noom_kill ");
    out.append_u64(oom_kills);
    out.append_text("\noom_group_kill ");
    out.append_u64(oom_group_kills);
    out.append_char('\n');
}

void render_memory_threshold(proc::Cgroup* group, CgroupOutput& out, CgroupFileKind kind) {
    u64 pages = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_HIGH_KIND) {
            pages = group->memory_high_set ? group->memory_high_pages : UINT64_MAX;
        } else if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MIN_KIND) {
            pages = group->memory_min_pages;
        } else {
            pages = group->memory_low_pages;
        }
    }
    if (pages == UINT64_MAX) {
        out.append_text("max\n");
        return;
    }
    out.append_u64(pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    out.append_text("\n");
}

void render_memory_oom_group(proc::Cgroup* group, CgroupOutput& out) {
    bool enabled = false;
    {
        sync::IrqLockGuard guard(group->lock);
        enabled = group->memory_oom_group;
    }
    out.append_text(enabled ? "1\n" : "0\n");
}

void append_pressure_average(CgroupOutput& out, u32 hundredths) {
    out.append_u64(hundredths / MINIOS_FS_CGROUPFS_PRESSURE_HUNDREDTHS_DIVISOR);
    out.append_char('.');
    const auto fraction = hundredths % MINIOS_FS_CGROUPFS_PRESSURE_HUNDREDTHS_DIVISOR;
    if (fraction < MINIOS_FS_CGROUPFS_PRESSURE_TWO_DIGIT_LIMIT) {
        out.append_char('0');
    }
    out.append_u64(fraction);
}

void render_pressure(proc::Cgroup* group, CgroupOutput& out, proc::PressureResource resource) {
    const auto snapshot = proc::container::cgroup_pressure_snapshot(*group, resource);
    if (resource != proc::PressureResource::MINIOS_PROC_CONTAINER_PSI_IRQ_RESOURCE) {
        out.append_text("some avg10=");
        append_pressure_average(out, snapshot.some_avg10_hundredths);
        out.append_text(" avg60=");
        append_pressure_average(out, snapshot.some_avg60_hundredths);
        out.append_text(" avg300=");
        append_pressure_average(out, snapshot.some_avg300_hundredths);
        out.append_text(" total=");
        out.append_u64(snapshot.some_total_us);
        out.append_char('\n');
    }
    out.append_text("full avg10=");
    append_pressure_average(out, snapshot.full_avg10_hundredths);
    out.append_text(" avg60=");
    append_pressure_average(out, snapshot.full_avg60_hundredths);
    out.append_text(" avg300=");
    append_pressure_average(out, snapshot.full_avg300_hundredths);
    out.append_text(" total=");
    out.append_u64(snapshot.full_total_us);
    out.append_char('\n');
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
    constexpr char MINIOS_FS_CGROUPFS_CPU_SYSTEM_KEY[] = "\nsystem_usec ";
    constexpr char MINIOS_FS_CGROUPFS_CPU_PERIODS_KEY[] = "\nnr_periods ";
    const auto stats = proc::container::cgroup_cpu_stats(*group, arch::timer::ticks());
    out.append_text("usage_usec ");
    out.append_u64(proc::CgroupCpuStats::microseconds(stats.total_ticks()));
    out.append_text("\nuser_usec ");
    out.append_u64(proc::CgroupCpuStats::microseconds(stats.user_ticks));
    out.append_text(MINIOS_FS_CGROUPFS_CPU_SYSTEM_KEY);
    out.append_u64(proc::CgroupCpuStats::microseconds(stats.system_ticks));
    if (!stats.delegated) {
        constexpr char MINIOS_FS_CGROUPFS_CPU_STAT_END[] = "\n";
        out.append_text(MINIOS_FS_CGROUPFS_CPU_STAT_END);
        return;
    }
    out.append_text(MINIOS_FS_CGROUPFS_CPU_PERIODS_KEY);
    out.append_u64(stats.periods);
    out.append_text("\nnr_throttled ");
    out.append_u64(stats.throttles);
    out.append_text("\nthrottled_usec ");
    out.append_u64(proc::CgroupCpuStats::microseconds(stats.throttled_ticks));
    out.append_text("\nnr_bursts ");
    out.append_u64(stats.bursts);
    out.append_text("\nburst_usec ");
    out.append_u64(proc::CgroupCpuStats::microseconds(stats.burst_ticks));
    out.append_text("\n");
}

void render_cpu_stat_local(proc::Cgroup* group, CgroupOutput& out) {
    const auto stats = proc::container::cgroup_cpu_stats(*group, arch::timer::ticks());
    if (!stats.delegated) {
        return;
    }
    out.append_text("throttled_usec ");
    out.append_u64(stats.local_throttled_us);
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

void render_pids_events(const CgroupFileData& data, CgroupOutput& out, u64& version) {
    const auto* const group = data.group;
    const auto local = data.kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_LOCAL_KIND;
    u64 events = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        version = data.pids_changes().version.load();
        if (proc::container::cgroup_mount_flags() & proc::MINIOS_PROC_CONTAINER_MOUNT_PIDS_LOCALEVENTS_FLAG) {
            events = group->pids_fork_failures;
        } else {
            events = local ? group->pids_events_local : group->pids_events;
        }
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
    if (pages == UINT64_MAX) {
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
    u64 period = proc::MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_DEFAULT_US;
    {
        sync::IrqLockGuard guard(group->lock);
        quota = group->cpu_quota_us;
        period = group->cpu_period_us;
    }
    if (!quota) {
        out.append_text("max ");
    } else {
        out.append_u64(quota);
        out.append_text(" ");
    }
    out.append_u64(period);
    out.append_text("\n");
}

void render_cpu_max_burst(proc::Cgroup* group, CgroupOutput& out) {
    u64 burst = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        burst = group->cpu_burst_us;
    }
    out.append_u64(burst);
    out.append_text("\n");
}

void render_cpu_weight(proc::Cgroup* group, CgroupOutput& out) {
    out.append_u64(proc::container::cgroup_cpu_weight_value(group));
    out.append_text("\n");
}

void render_cpu_weight_nice(proc::Cgroup* group, CgroupOutput& out) {
    const auto nice = proc::container::cgroup_cpu_weight_nice_value(group);
    if (nice < 0) {
        out.append_char('-');
        out.append_u64(static_cast<u64>(-nice));
    } else {
        out.append_u64(static_cast<u64>(nice));
    }
    out.append_text("\n");
}

void render_cpu_idle(proc::Cgroup* group, CgroupOutput& out) {
    const auto idle = group->cpu_idle_request.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    out.append_text(idle ? "1\n" : "0\n");
}

void append_cpu_uclamp_percent(CgroupOutput& out, u64 percent) {
    const auto capacity = (percent * proc::MINIOS_PROC_CONTAINER_CGROUP_CPU_UCLAMP_CAPACITY_SCALE +
                           MINIOS_FS_CGROUPFS_CPU_UCLAMP_CAPACITY_ROUNDING) /
                          proc::MINIOS_PROC_CONTAINER_CGROUP_CPU_UCLAMP_PERCENT_SCALE;
    if (capacity >= proc::MINIOS_PROC_CONTAINER_CGROUP_CPU_UCLAMP_CAPACITY_SCALE) {
        out.append_text("max\n");
        return;
    }
    out.append_u64(percent / MINIOS_FS_CGROUPFS_CPU_UCLAMP_PERCENT_DIVISOR);
    out.append_char('.');
    const auto remainder = percent % MINIOS_FS_CGROUPFS_CPU_UCLAMP_PERCENT_DIVISOR;
    if (remainder < MINIOS_FS_CGROUPFS_CPU_UCLAMP_TWO_DIGIT_LIMIT) {
        out.append_char('0');
    }
    out.append_u64(remainder);
    out.append_text("\n");
}

void render_cpu_uclamp(proc::Cgroup* group, CgroupOutput& out, bool minimum) {
    u64 percent = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        percent = minimum ? group->cpu_uclamp_min_percent : group->cpu_uclamp_max_percent;
    }
    append_cpu_uclamp_percent(out, percent);
}

void render_hugetlb(const proc::Cgroup& group, CgroupFileKind kind, CgroupOutput& out) {
    const auto state = proc::container::hugetlb_snapshot(group);
    const auto current_bytes = state.current * mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
    if (is_hugetlb_limit(kind)) {
        const auto pages =
            kind == CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_MAX_KIND ? state.maximum : state.reserved_max;
        if (pages == UINT64_MAX) {
            out.append_text("max");
        } else {
            out.append_u64(pages * mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES);
        }
    } else if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_CURRENT_KIND) {
        out.append_u64(state.reserved * mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES);
    } else if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_CURRENT_KIND) {
        out.append_u64(current_bytes);
    } else if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_NUMA_KIND) {
        out.append_text("total=");
        out.append_u64(current_bytes);
        out.append_text(" N0=");
        out.append_u64(current_bytes);
    } else {
        out.append_text("max ");
        out.append_u64(kind == CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_LOCAL_KIND ? state.events_local
                                                                                     : state.events);
    }
    out.append_char('\n');
}

void render_vm_events(CgroupOutput& out, const proc::VirtualMemoryEvents& events, const proc::ZswapState& zswap) {
    const auto field = [&](const char* name, u64 count) {
        out.append_text(name);
        out.append_char(' ');
        out.append_u64(count);
        out.append_char('\n');
    };
    constexpr char MINIOS_FS_CGROUPFS_VM_SCAN_TOTAL[] = "pgscan";
    constexpr char MINIOS_FS_CGROUPFS_VM_STEAL_TOTAL[] = "pgsteal";
    constexpr char MINIOS_FS_CGROUPFS_VM_SCAN_DIRECT[] = "pgscan_direct";
    constexpr char MINIOS_FS_CGROUPFS_VM_STEAL_DIRECT[] = "pgsteal_direct";
    constexpr char MINIOS_FS_CGROUPFS_VM_SCAN_WORKER[] = "pgscan_kswapd";
    constexpr char MINIOS_FS_CGROUPFS_VM_STEAL_WORKER[] = "pgsteal_kswapd";
    constexpr char MINIOS_FS_CGROUPFS_VM_SCAN_PROACTIVE[] = "pgscan_proactive";
    constexpr char MINIOS_FS_CGROUPFS_VM_STEAL_PROACTIVE[] = "pgsteal_proactive";
    constexpr char MINIOS_FS_CGROUPFS_VM_FAULT_TOTAL[] = "pgfault";
    constexpr char MINIOS_FS_CGROUPFS_VM_FAULT_MAJOR[] = "pgmajfault";
    constexpr char MINIOS_FS_CGROUPFS_VM_FAULT_THP[] = "thp_fault_alloc";
    constexpr char MINIOS_FS_CGROUPFS_VM_SWAP_IN[] = "pswpin";
    constexpr char MINIOS_FS_CGROUPFS_VM_SWAP_OUT[] = "pswpout";
    constexpr char MINIOS_FS_CGROUPFS_VM_ZSWAP_IN[] = "zswpin";
    constexpr char MINIOS_FS_CGROUPFS_VM_ZSWAP_OUT[] = "zswpout";
    field(MINIOS_FS_CGROUPFS_VM_SCAN_TOTAL,
          events.direct.scanned + events.background.scanned + events.proactive.scanned);
    field(MINIOS_FS_CGROUPFS_VM_STEAL_TOTAL, events.direct.stolen + events.background.stolen + events.proactive.stolen);
    field(MINIOS_FS_CGROUPFS_VM_SCAN_DIRECT, events.direct.scanned);
    field(MINIOS_FS_CGROUPFS_VM_STEAL_DIRECT, events.direct.stolen);
    field(MINIOS_FS_CGROUPFS_VM_SCAN_WORKER, events.background.scanned);
    field(MINIOS_FS_CGROUPFS_VM_STEAL_WORKER, events.background.stolen);
    field(MINIOS_FS_CGROUPFS_VM_SCAN_PROACTIVE, events.proactive.scanned);
    field(MINIOS_FS_CGROUPFS_VM_STEAL_PROACTIVE, events.proactive.stolen);
    field(MINIOS_FS_CGROUPFS_VM_FAULT_TOTAL, events.faults);
    field(MINIOS_FS_CGROUPFS_VM_FAULT_MAJOR, events.major_faults);
    field(MINIOS_FS_CGROUPFS_VM_FAULT_THP, events.thp_faults);
    field(MINIOS_FS_CGROUPFS_VM_SWAP_IN, events.swap_ins);
    field(MINIOS_FS_CGROUPFS_VM_SWAP_OUT, events.swap_outs);
    field(MINIOS_FS_CGROUPFS_VM_ZSWAP_IN, zswap.loads);
    field(MINIOS_FS_CGROUPFS_VM_ZSWAP_OUT, zswap.stores);
}

struct MemoryStatOutput {
    CgroupOutput& out;
    bool numa;

    void field(const char* key, u64 value) const {
        constexpr char MINIOS_FS_CGROUPFS_STAT_NODE_ZERO[] = " N0=";
        constexpr char MINIOS_FS_CGROUPFS_STAT_SEPARATOR[] = " ";
        this->out.append_text(key);
        this->out.append_text(this->numa ? MINIOS_FS_CGROUPFS_STAT_NODE_ZERO : MINIOS_FS_CGROUPFS_STAT_SEPARATOR);
        this->out.append_u64(value);
        this->out.append_char('\n');
    }
};

void render_node_events(const MemoryStatOutput& stat, const proc::VirtualMemoryEvents& events) {
    constexpr char MINIOS_FS_CGROUPFS_STAT_REFAULT_ANON[] = "workingset_refault_anon";
    constexpr char MINIOS_FS_CGROUPFS_STAT_REFAULT_FILE[] = "workingset_refault_file";
    constexpr char MINIOS_FS_CGROUPFS_STAT_ACTIVATE_ANON[] = "workingset_activate_anon";
    constexpr char MINIOS_FS_CGROUPFS_STAT_ACTIVATE_FILE[] = "workingset_activate_file";
    constexpr char MINIOS_FS_CGROUPFS_STAT_RESTORE_ANON[] = "workingset_restore_anon";
    constexpr char MINIOS_FS_CGROUPFS_STAT_RESTORE_FILE[] = "workingset_restore_file";
    constexpr char MINIOS_FS_CGROUPFS_STAT_NODE_RECLAIM[] = "workingset_nodereclaim";
    constexpr char MINIOS_FS_CGROUPFS_STAT_DEMOTE_WORKER[] = "pgdemote_kswapd";
    constexpr char MINIOS_FS_CGROUPFS_STAT_DEMOTE_DIRECT[] = "pgdemote_direct";
    constexpr char MINIOS_FS_CGROUPFS_STAT_DEMOTE_HUGE[] = "pgdemote_khugepaged";
    stat.field(MINIOS_FS_CGROUPFS_STAT_REFAULT_ANON, events.anon.refaults);
    stat.field(MINIOS_FS_CGROUPFS_STAT_REFAULT_FILE, events.file.refaults);
    stat.field(MINIOS_FS_CGROUPFS_STAT_ACTIVATE_ANON, events.anon.activations);
    stat.field(MINIOS_FS_CGROUPFS_STAT_ACTIVATE_FILE, events.file.activations);
    stat.field(MINIOS_FS_CGROUPFS_STAT_RESTORE_ANON, events.anon.restores);
    stat.field(MINIOS_FS_CGROUPFS_STAT_RESTORE_FILE, events.file.restores);
    stat.field(MINIOS_FS_CGROUPFS_STAT_NODE_RECLAIM, events.shadow_reclaims);
    // Linux pgdemote counts migration to another memory tier, not LRU aging.
    stat.field(MINIOS_FS_CGROUPFS_STAT_DEMOTE_WORKER, 0);
    stat.field(MINIOS_FS_CGROUPFS_STAT_DEMOTE_DIRECT, 0);
    stat.field(MINIOS_FS_CGROUPFS_STAT_DEMOTE_HUGE, 0);
}

void render_memory_stat(proc::Cgroup* group, CgroupOutput& out, bool numa) {
    u64 pages = 0;
    u64 inactive = 0;
    u64 slab = 0;
    u64 hugetlb = 0;
    proc::KernelMemoryClasses classes{};
    proc::ZswapState zswap{};
    mm::MappedPages mapped{};
    proc::VirtualMemoryEvents events{};
    {
        sync::IrqLockGuard guard(group->lock);
        pages = group->memory_current_pages;
        slab = group->memory_slab_bytes;
        classes = group->memory_classes;
        zswap = group->zswap;
        mapped = group->mapped;
        events = group->vm_events;
        hugetlb = group->memory_hugetlb_pages;
        pages -= hugetlb + group->memory_kernel_pages + mapped.cached();
        inactive = group->inactive_anon_pages;
    }
    constexpr char MINIOS_FS_CGROUPFS_STAT_ANON_KEY[] = "anon";
    constexpr char MINIOS_FS_CGROUPFS_STAT_FILE_KEY[] = "file";
    constexpr char MINIOS_FS_CGROUPFS_STAT_KERNEL_KEY[] = "kernel";
    constexpr char MINIOS_FS_CGROUPFS_STAT_HUGETLB_KEY[] = "hugetlb";
    constexpr char MINIOS_FS_CGROUPFS_STAT_STACK_KEY[] = "kernel_stack";
    constexpr char MINIOS_FS_CGROUPFS_STAT_TABLES_KEY[] = "pagetables";
    constexpr char MINIOS_FS_CGROUPFS_STAT_SECONDARY_KEY[] = "sec_pagetables";
    constexpr char MINIOS_FS_CGROUPFS_STAT_PERCPU_KEY[] = "percpu";
    constexpr char MINIOS_FS_CGROUPFS_STAT_SOCK_KEY[] = "sock";
    constexpr char MINIOS_FS_CGROUPFS_STAT_VMALLOC_KEY[] = "vmalloc";
    constexpr char MINIOS_FS_CGROUPFS_STAT_SHMEM_KEY[] = "shmem";
    constexpr char MINIOS_FS_CGROUPFS_STAT_ZSWAP_KEY[] = "zswap";
    constexpr char MINIOS_FS_CGROUPFS_STAT_ZSWAPPED_KEY[] = "zswapped";
    constexpr char MINIOS_FS_CGROUPFS_STAT_MAPPED_KEY[] = "file_mapped";
    constexpr char MINIOS_FS_CGROUPFS_STAT_DIRTY_KEY[] = "file_dirty";
    constexpr char MINIOS_FS_CGROUPFS_STAT_WRITEBACK_KEY[] = "file_writeback";
    constexpr char MINIOS_FS_CGROUPFS_STAT_SWAPCACHE_KEY[] = "swapcached";
    constexpr char MINIOS_FS_CGROUPFS_STAT_ANON_THP[] = "anon_thp";
    constexpr char MINIOS_FS_CGROUPFS_STAT_FILE_THP[] = "file_thp";
    constexpr char MINIOS_FS_CGROUPFS_STAT_SHMEM_THP[] = "shmem_thp";
    constexpr char MINIOS_FS_CGROUPFS_STAT_ANON_INACTIVE[] = "inactive_anon";
    constexpr char MINIOS_FS_CGROUPFS_STAT_ANON_ACTIVE[] = "active_anon";
    constexpr char MINIOS_FS_CGROUPFS_STAT_FILE_INACTIVE[] = "inactive_file";
    constexpr char MINIOS_FS_CGROUPFS_STAT_FILE_ACTIVE[] = "active_file";
    constexpr char MINIOS_FS_CGROUPFS_STAT_UNEVICTABLE_KEY[] = "unevictable";
    constexpr char MINIOS_FS_CGROUPFS_STAT_SLAB_RECLAIMABLE[] = "slab_reclaimable";
    constexpr char MINIOS_FS_CGROUPFS_STAT_SLAB_UNRECLAIMABLE[] = "slab_unreclaimable";
    constexpr char MINIOS_FS_CGROUPFS_STAT_SLAB_KEY[] = "slab";
    const MemoryStatOutput stat{out, numa};
    const auto file_mapped = mapped.cached() * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE;
    stat.field(MINIOS_FS_CGROUPFS_STAT_ANON_KEY, pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    stat.field(MINIOS_FS_CGROUPFS_STAT_FILE_KEY, classes.file_bytes() + file_mapped);
    if (!numa) {
        stat.field(MINIOS_FS_CGROUPFS_STAT_KERNEL_KEY, slab + classes.table_bytes + classes.stack_bytes);
        stat.field(MINIOS_FS_CGROUPFS_STAT_HUGETLB_KEY, hugetlb * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    }
    stat.field(MINIOS_FS_CGROUPFS_STAT_STACK_KEY, classes.stack_bytes);
    stat.field(MINIOS_FS_CGROUPFS_STAT_TABLES_KEY, classes.table_bytes);
    stat.field(MINIOS_FS_CGROUPFS_STAT_SECONDARY_KEY, 0);
    if (!numa) {
        stat.field(MINIOS_FS_CGROUPFS_STAT_PERCPU_KEY, 0);
        stat.field(MINIOS_FS_CGROUPFS_STAT_SOCK_KEY, 0);
        stat.field(MINIOS_FS_CGROUPFS_STAT_VMALLOC_KEY, 0);
    }
    stat.field(MINIOS_FS_CGROUPFS_STAT_SHMEM_KEY,
               classes.shmem_bytes() + mapped.shmem_pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    if (!numa) {
        stat.field(MINIOS_FS_CGROUPFS_STAT_ZSWAP_KEY, zswap.current_bytes);
        stat.field(MINIOS_FS_CGROUPFS_STAT_ZSWAPPED_KEY, zswap.pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    }
    stat.field(MINIOS_FS_CGROUPFS_STAT_MAPPED_KEY, file_mapped);
    stat.field(MINIOS_FS_CGROUPFS_STAT_DIRTY_KEY, classes.dirty_bytes);
    stat.field(MINIOS_FS_CGROUPFS_STAT_WRITEBACK_KEY, classes.writeback_bytes);
    stat.field(MINIOS_FS_CGROUPFS_STAT_SWAPCACHE_KEY, 0);
    stat.field(MINIOS_FS_CGROUPFS_STAT_ANON_THP, mapped.thp_pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    stat.field(MINIOS_FS_CGROUPFS_STAT_FILE_THP, 0);
    stat.field(MINIOS_FS_CGROUPFS_STAT_SHMEM_THP, classes.shmem_huge_bytes);
    stat.field(MINIOS_FS_CGROUPFS_STAT_ANON_INACTIVE, inactive * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    stat.field(MINIOS_FS_CGROUPFS_STAT_ANON_ACTIVE, (pages - inactive) * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE);
    stat.field(MINIOS_FS_CGROUPFS_STAT_FILE_INACTIVE, classes.inactive_file_bytes());
    stat.field(MINIOS_FS_CGROUPFS_STAT_FILE_ACTIVE, classes.active_file_bytes);
    stat.field(MINIOS_FS_CGROUPFS_STAT_UNEVICTABLE_KEY, classes.unevictable_bytes);
    stat.field(MINIOS_FS_CGROUPFS_STAT_SLAB_RECLAIMABLE, 0);
    stat.field(MINIOS_FS_CGROUPFS_STAT_SLAB_UNRECLAIMABLE, slab);
    if (!numa) {
        stat.field(MINIOS_FS_CGROUPFS_STAT_SLAB_KEY, slab);
    }
    render_node_events(stat, events);
    if (!numa) {
        render_vm_events(out, events, zswap);
    }
}

void render_cgroup_stat(proc::Cgroup* group, CgroupOutput& out) {
    const auto descendants = proc::container::cgroup_descendants(*group);
    out.append_text("nr_descendants ");
    out.append_u64(descendants.live);
    out.append_text("\nnr_dying_descendants ");
    out.append_u64(descendants.dying);
    out.append_char('\n');
}

void render_freeze(proc::Cgroup* group, CgroupOutput& out) {
    const auto frozen = group->freeze_request.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    out.append_text(frozen ? "1\n" : "0\n");
}

void render_cgroup_snapshot(CgroupFileKind kind, proc::Cgroup* group, CgroupOutput& out, CgroupFileState* state) {
    const CgroupFileData data{group, kind};
    switch (kind) {
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_LOCAL_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_NUMA_KIND: {
            render_hugetlb(*group, kind, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND: {
            render_pid_list(data, out, false);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_THREADS_KIND: {
            render_pid_list(data, out, true);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CONTROLLERS_KIND: {
            render_controllers(proc::container::cgroup_available_controllers(group), out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_SUBTREE_CONTROL_KIND: {
            sync::IrqLockGuard guard(group->lock);
            render_controllers(group->subtree_controls, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_CPUS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_MEMS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_CPUS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_MEMS_KIND: {
            const auto memory = kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_MEMS_KIND ||
                                kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_MEMS_KIND;
            render_cpuset(proc::container::cpuset_mask(*group, memory, !is_cpuset_request(kind)), out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_ISOLATED_KIND: {
            render_cpuset(proc::container::cpuset_isolated(), out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EXCLUSIVE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_EXCLUSIVE_KIND: {
            const auto effective = kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EFFECTIVE_EXCLUSIVE_KIND;
            render_cpuset(proc::container::cpuset_exclusive(*group, effective), out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_PARTITION_KIND: {
            render_partition(*group, out, state->snapshot_version);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_STAT_KIND: {
            render_io_stat(*group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_WEIGHT_KIND: {
            render_io_weight(*group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_LATENCY_KIND: {
            render_io_latency(*group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_MAX_KIND: {
            render_io_max(*group, out);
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
            const auto events = sched::cgroup_events(*group);
            state->snapshot_version = events.version;
            out.append_text("populated ");
            out.append_u64(events.populated);
            out.append_text("\nfrozen ");
            out.append_u64(events.frozen);
            out.append_char('\n');
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_EVENTS_KIND: {
            render_memory_events(group, out, false);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_EVENTS_LOCAL_KIND: {
            render_memory_events(group, out, true);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_HIGH_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_LOW_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MIN_KIND: {
            render_memory_threshold(group, out, kind);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_OOM_GROUP_KIND: {
            render_memory_oom_group(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_PRESSURE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_PRESSURE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IRQ_PRESSURE_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_IO_PRESSURE_KIND: {
            render_pressure(group, out, pressure_resource(kind));
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PRESSURE_KIND: {
            out.append_text(pressure_enabled(*group) ? "1\n" : "0\n");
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
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_KIND: {
            render_cpu_weight(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_NICE_KIND: {
            render_cpu_weight_nice(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_IDLE_KIND: {
            render_cpu_idle(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_BURST_KIND: {
            render_cpu_max_burst(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MIN_KIND: {
            render_cpu_uclamp(group, out, true);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_KIND: {
            render_cpu_uclamp(group, out, false);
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
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_EVENTS_LOCAL_KIND: {
            render_pids_events(data, out, state->snapshot_version);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_FREEZE_KIND: {
            render_freeze(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_STAT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_NUMA_KIND: {
            render_memory_stat(group, out, kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_NUMA_KIND);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_CGROUP_STAT_KIND: {
            render_cgroup_stat(group, out);
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MAX_DEPTH_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_MAX_DESCENDANTS_KIND: {
            const auto depth = kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MAX_DEPTH_KIND;
            sync::IrqLockGuard guard(group->lock);
            const auto limit = depth ? group->max_depth : group->max_descendants;
            if (limit == INT32_MAX) {
                out.append_text("max\n");
            } else {
                out.append_u64(limit);
                out.append_char('\n');
            }
            break;
        }
        case CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_CURRENT_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_MAX_KIND:
        case CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_WRITEBACK_KIND: {
            constexpr char MINIOS_FS_CGROUPFS_ZSWAP_UNLIMITED_TEXT[] = "max";
            sync::IrqLockGuard guard(group->lock);
            const auto& zswap = group->zswap;
            if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_CURRENT_KIND) {
                out.append_u64(zswap.current_bytes);
            } else if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_WRITEBACK_KIND) {
                out.append_u64(zswap.writeback);
            } else if (zswap.max_bytes == UINT64_MAX) {
                out.append_text(MINIOS_FS_CGROUPFS_ZSWAP_UNLIMITED_TEXT);
            } else {
                out.append_u64(zswap.max_bytes);
            }
            out.append_char('\n');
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
extern const FileOps MINIOS_FS_CGROUPFS_PRESSURE_FILE_OPS;
extern const FileOps MINIOS_FS_CGROUPFS_PARTITION_FILE_OPS;
extern const FileOps MINIOS_FS_CGROUPFS_EVENTS_FILE_OPS;
extern const FileOps MINIOS_FS_CGROUPFS_PIDS_EVENTS_FILE_OPS;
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
        inode->uid = task->credentials.fsuid;
        inode->gid = task->credentials.fsgid;
    }
    return inode;
}

Inode* make_cgroup_file(Superblock* sb, const CgroupFileData& description) {
    auto* const group = description.group;
    const auto kind = description.kind;
    if (!sb || !group) {
        return nullptr;
    }
    auto* const data = new CgroupFileData(description);
    if (!data) {
        return nullptr;
    }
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
    const auto memory_stats = kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_NUMA_KIND ||
                              kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_STAT_KIND;
    const auto pids_stats = kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_CURRENT_KIND ||
                            kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_PEAK_KIND;
    const auto stats = (memory_stats || data->cpu_stats()) || (pids_stats || data->pids_events());
    if (stats || kind == CgroupFileKind::MINIOS_FS_CGROUPFS_EVENTS_KIND) {
        constexpr u32 MINIOS_FS_CGROUPFS_STATS_READ_MODE = 0444;
        inode->mode = MINIOS_FS_CGROUPFS_STATS_READ_MODE;
    }
    inode->sb = sb;
    inode->iops = &MINIOS_FS_CGROUPFS_FILE_INODE_OPS;
    inode->fops = cgroup_file_is_writable(kind) ? &MINIOS_FS_CGROUPFS_RW_FILE_OPS : &MINIOS_FS_CGROUPFS_RO_FILE_OPS;
    if (is_pressure_resource(kind)) {
        inode->fops = &MINIOS_FS_CGROUPFS_PRESSURE_FILE_OPS;
    } else if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_PARTITION_KIND) {
        inode->fops = &MINIOS_FS_CGROUPFS_PARTITION_FILE_OPS;
    } else if (kind == CgroupFileKind::MINIOS_FS_CGROUPFS_EVENTS_KIND) {
        inode->fops = &MINIOS_FS_CGROUPFS_EVENTS_FILE_OPS;
    } else if (data->pids_events()) {
        inode->fops = &MINIOS_FS_CGROUPFS_PIDS_EVENTS_FILE_OPS;
    }
    inode->fs_priv = data;
    inode->init_lists();
    auto* const task = sched::current();
    if (task && task->process) {
        inode->uid = task->credentials.fsuid;
        inode->gid = task->credentials.fsgid;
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
        CgroupFileData description{dir_data->group, kind};
        description.controller_epoch = description.current_epoch();
        if (!cgroup_kind_available(dir_data->group, kind)) {
            return {};
        }
        if (description.current_epoch() != description.controller_epoch) {
            return {.failed = true, .error = MINIOS_FS_ERROR_AGAIN_CODE};
        }
        const auto same_mount = cached && cached->sb == dir->sb;
        if (same_mount && cached->iops == &MINIOS_FS_CGROUPFS_FILE_INODE_OPS) {
            const auto* const old = static_cast<CgroupFileData*>(cached->fs_priv);
            const auto same_group = old && old->group == dir_data->group;
            if (same_group && (old->kind == kind && old->controller_epoch == description.controller_epoch)) {
                return {cached};
            }
        }
        auto* const inode = make_cgroup_file(dir->sb, description);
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
    bool limited = false;
    auto* const child = proc::container::cgroup_create_child(dir_data->group, name, &limited);
    if (!child) {
        error = limited ? FileError::MINIOS_FS_ERROR_AGAIN_CODE : FileError::MINIOS_FS_ERROR_FULL_CODE;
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
                                 "cpuset.cpus",
                                 "cpuset.cpus.effective",
                                 "cpuset.cpus.isolated",
                                 "cpuset.cpus.exclusive",
                                 "cpuset.cpus.exclusive.effective",
                                 "cpuset.cpus.partition",
                                 "cpuset.mems",
                                 "cpuset.mems.effective",
                                 "memory.max",
                                 "memory.current",
                                 "memory.events",
                                 "memory.events.local",
                                 "memory.high",
                                 "memory.low",
                                 "memory.min",
                                 "memory.reclaim",
                                 "memory.oom.group",
                                 "cpu.pressure",
                                 "memory.pressure",
                                 "io.pressure",
                                 "irq.pressure",
                                 "io.stat",
                                 "io.max",
                                 "io.weight",
                                 "io.latency",
                                 "cgroup.pressure",
                                 "memory.peak",
                                 "cpu.max",
                                 "cpu.stat",
                                 "cpu.stat.local",
                                 "cpu.weight",
                                 "cpu.weight.nice",
                                 "cpu.idle",
                                 "cpu.max.burst",
                                 "cpu.uclamp.min",
                                 "cpu.uclamp.max",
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
                                 MINIOS_FS_CGROUPFS_MEMORY_NUMA_NAME,
                                 "cgroup.stat",
                                 "cgroup.max.depth",
                                 "cgroup.max.descendants",
                                 "memory.swap.current",
                                 "memory.swap.max",
                                 "memory.swap.events",
                                 "memory.swap.high",
                                 "memory.swap.peak",
                                 MINIOS_FS_CGROUPFS_ZSWAP_CURRENT_NAME,
                                 MINIOS_FS_CGROUPFS_ZSWAP_MAX_NAME,
                                 MINIOS_FS_CGROUPFS_ZSWAP_WRITEBACK_NAME};
    constexpr usize MINIOS_FS_CGROUPFS_CORE_ENTRY_COUNT = sizeof(names) / sizeof(names[0]);
    constexpr usize MINIOS_FS_CGROUPFS_FIXED_ENTRY_COUNT =
        MINIOS_FS_CGROUPFS_CORE_ENTRY_COUNT + sizeof(MINIOS_FS_CGROUPFS_HUGETLB_FILES) / sizeof(HugeTlbFile);
    usize count = 0;
    for (usize i = 0; i < MINIOS_FS_CGROUPFS_FIXED_ENTRY_COUNT && count < limit; ++i) {
        CgroupFileKind entry_kind{};
        const auto* name = i < MINIOS_FS_CGROUPFS_CORE_ENTRY_COUNT
                               ? names[i]
                               : MINIOS_FS_CGROUPFS_HUGETLB_FILES[i - MINIOS_FS_CGROUPFS_CORE_ENTRY_COUNT].name;
        if (cgroup_file_kind_from_name(name, entry_kind) && !cgroup_kind_available(data->group, entry_kind)) {
            continue;
        }
        if (skip) {
            --skip;
            continue;
        }
        auto& entry = out[count];
        memset(&entry, 0, sizeof(entry));
        strncpy(entry.name, name, sizeof(entry.name) - 1);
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
    return proc::userns::capable(task->credentials, owner, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
}

i64 events_open(File* file) {
    auto& group = *static_cast<CgroupFileData*>(file->inode->fs_priv)->group;
    lib::ScopedOwner<CgroupFileState> state(new CgroupFileState());
    if (!state) {
        return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
    }
    u64 version = 0;
    if (!sched::watch_cgroup_events(group, version)) {
        return static_cast<i64>(MINIOS_FS_ERROR_MISSING_CODE);
    }
    state->event_group = &group;
    state->notification_seen.store(version);
    file->priv = state.release();
    return 0;
}

u32 notification_mask(bool changed) {
    constexpr u32 MINIOS_FS_CGROUPFS_NOTIFY_DEFAULT_MASK = MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK;
    constexpr u32 MINIOS_FS_CGROUPFS_NOTIFY_CHANGE_MASK = MINIOS_FS_POLL_PRI_MASK | MINIOS_FS_POLL_ERR_MASK;
    return MINIOS_FS_CGROUPFS_NOTIFY_DEFAULT_MASK | (changed ? MINIOS_FS_CGROUPFS_NOTIFY_CHANGE_MASK : 0);
}

u32 events_poll(File* file, sched::WaitQueueHead** queue) {
    const auto& state = *static_cast<CgroupFileState*>(file->priv);
    auto& group = *state.event_group;
    if (queue) {
        *queue = &group.event_waiters;
    }
    const auto changed = state.notification_seen.load() != group.event_version.load();
    return notification_mask(changed || group.events_revoked.load());
}

i64 pids_events_open(File* file) {
    const auto& data = *static_cast<CgroupFileData*>(file->inode->fs_priv);
    lib::ScopedOwner<CgroupFileState> state(new CgroupFileState());
    if (!state) {
        return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
    }
    state->notification_seen.store(data.pids_changes().version.load());
    if (data.revoked()) {
        return static_cast<i64>(MINIOS_FS_ERROR_NO_DEVICE_CODE);
    }
    file->priv = state.release();
    return 0;
}

u32 pids_events_poll(File* file, sched::WaitQueueHead** queue) {
    const auto& data = *static_cast<CgroupFileData*>(file->inode->fs_priv);
    const auto& state = *static_cast<CgroupFileState*>(file->priv);
    auto& changes = data.pids_changes();
    if (queue) {
        *queue = &changes.waiters;
    }
    return notification_mask(data.revoked() || state.notification_seen.load() != changes.version.load());
}

i64 partition_open(File* file) {
    auto& group = *static_cast<CgroupFileData*>(file->inode->fs_priv)->group;
    const auto epoch = group.partition_epoch.load();
    if (!group.parent || !cgroup_kind_available(&group, CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_PARTITION_KIND)) {
        return static_cast<i64>(MINIOS_FS_ERROR_MISSING_CODE);
    }
    auto* const state = new CgroupFileState();
    if (!state) {
        return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
    }
    state->partition_epoch = epoch;
    state->notification_seen.store(group.partition_version.load());
    file->priv = state;
    return 0;
}

u32 partition_poll(File* file, sched::WaitQueueHead** queue) {
    auto& group = *static_cast<CgroupFileData*>(file->inode->fs_priv)->group;
    const auto& state = *static_cast<CgroupFileState*>(file->priv);
    if (queue) {
        *queue = &group.partition_waiters;
    }
    const auto revoked = state.partition_epoch != group.partition_epoch.load();
    const auto changed = state.notification_seen.load() != group.partition_version.load();
    return notification_mask(revoked || changed);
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
    if (data->revoked()) {
        return static_cast<isize>(MINIOS_FS_ERROR_NO_DEVICE_CODE);
    }
    if (!cgroup_kind_available(data->group, data->kind)) {
        return static_cast<isize>(MINIOS_FS_ERROR_MISSING_CODE);
    }
    if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_KILL_KIND) {
        return static_cast<isize>(MINIOS_FS_ERROR_ACCESS_CODE);
    }
    if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_RECLAIM_KIND) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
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
    if (data->revoked()) {
        return static_cast<isize>(MINIOS_FS_ERROR_NO_DEVICE_CODE);
    }
    const auto partition = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_PARTITION_KIND;
    if (partition && state->partition_epoch != data->group->partition_epoch.load()) {
        return static_cast<isize>(MINIOS_FS_ERROR_MISSING_CODE);
    }
    if (state->event_group && state->event_group->events_revoked.load()) {
        return static_cast<isize>(MINIOS_FS_ERROR_MISSING_CODE);
    }
    if (file->offset >= snapshot->size) {
        return 0;
    }
    const auto remaining = snapshot->size - file->offset;
    const auto count = capacity < remaining ? capacity : remaining;
    memcpy(buf, snapshot->bytes + file->offset, count);
    const auto acknowledges = data->pids_events() || (partition || state->event_group);
    const auto first_chunk = count && !file->offset;
    if (acknowledges && first_chunk) {
        state->notification_seen.store(state->snapshot_version);
    }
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
    if (state->event_group) {
        sched::unwatch_cgroup_events(*state->event_group);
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

i64 pressure_open(File* file) {
    auto* const state = new PressureFile();
    if (!state) {
        return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
    }
    const auto& data = *static_cast<CgroupFileData*>(file->inode->fs_priv);
    state->group = data.group;
    state->resource = pressure_resource(data.kind);
    state->waiters.init("psi");
    const auto* const task = sched::current();
    if (task && task->process) {
        state->privileged =
            proc::userns::capable(task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_RESOURCE);
    }
    file->priv = static_cast<CgroupFileState*>(state);
    return 0;
}

void pressure_close(File* file) {
    auto& state = pressure_file(file);
    if (state.armed.load()) {
        sync::IrqLockGuard guard(g_pressure_lock);
        state.link.unlink();
        g_pressure_count.fetch_sub(1);
    }
    file->priv = nullptr;
    delete &state;
}

u32 pressure_poll(File* file, sched::WaitQueueHead** queue) {
    auto& state = pressure_file(file);
    if (queue) {
        *queue = &state.waiters;
    }
    constexpr u32 MINIOS_FS_CGROUPFS_PRESSURE_POLL_DEFAULT = MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK;
    if (!state.armed.load()) {
        return MINIOS_FS_CGROUPFS_PRESSURE_POLL_DEFAULT | MINIOS_FS_POLL_ERR_MASK | MINIOS_FS_POLL_PRI_MASK;
    }
    return MINIOS_FS_CGROUPFS_PRESSURE_POLL_DEFAULT | (state.ready.load() ? MINIOS_FS_POLL_PRI_MASK : 0);
}

bool pressure_consume(File* file) {
    auto& state = pressure_file(file);
    if (!state.armed.load()) {
        return true;
    }
    return state.ready.exchange(false);
}

FileError arm_pressure(PressureFile& state, const char* text, usize length) {
    if (state.armed.load()) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    constexpr usize MINIOS_FS_CGROUPFS_PRESSURE_LABEL_BYTES = 4;
    auto position = MINIOS_FS_CGROUPFS_PRESSURE_LABEL_BYTES;
    if (length <= position || !is_cgroup_space(text[position])) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto full = memcmp(text, "full", position) == 0;
    if (!full && memcmp(text, "some", position)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (!full && state.resource == proc::PressureResource::MINIOS_PROC_CONTAINER_PSI_IRQ_RESOURCE) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    u64 threshold_us = 0;
    u64 window_us = 0;
    if (!parse_cgroup_u64(text, length, position, threshold_us)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (!parse_cgroup_u64(text, length, position, window_us) || skip_cgroup_space(text, length, position)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    sync::IrqLockGuard guard(g_pressure_lock);
    if (g_pressure_count.load() >= MINIOS_FS_CGROUPFS_PRESSURE_TRIGGER_LIMIT) {
        return MINIOS_FS_ERROR_FULL_CODE;
    }
    bool enabled = false;
    const auto total = proc::container::cgroup_pressure_total(*state.group, state.resource, full, enabled);
    if (!enabled) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    const auto armed = state.window.arm(arch::timer::microseconds(), total, threshold_us, window_us, state.privileged);
    if (!armed) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    state.full = full;
    g_pressure_files.push_back(&state.link);
    state.armed.store(true);
    g_pressure_count.fetch_add(1);
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError parse_cpuset_mask(const char* text, usize length, arch::CpuMask& mask) {
    usize pos = 0;
    while (skip_cgroup_space(text, length, pos)) {
        if (text[pos] == ',') {
            ++pos;
            continue;
        }
        u64 first = 0;
        if (!parse_cgroup_u64(text, length, pos, first)) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        auto last = first;
        if (pos < length && text[pos] == '-') {
            ++pos;
            if (!parse_cgroup_u64(text, length, pos, last) || last < first) {
                return MINIOS_FS_ERROR_INVALID_CODE;
            }
        }
        if (last >= arch::MINIOS_ARCH_SMP_CPU_LIMIT) {
            return MINIOS_FS_ERROR_RANGE_CODE;
        }
        for (auto cpu = first; cpu <= last; ++cpu) {
            mask.add(cpu);
        }
        if (skip_cgroup_space(text, length, pos) && text[pos] != ',') {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError parse_io_device(const char* text, usize length, usize& pos) {
    u64 major = 0;
    u64 minor = 0;
    if (!parse_cgroup_u64(text, length, pos, major) || pos >= length) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (text[pos] != ':' || pos + 1 >= length) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    ++pos;
    if (is_cgroup_space(text[pos]) || !parse_cgroup_u64(text, length, pos, minor)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (pos == length || !is_cgroup_space(text[pos])) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (major != 0 || minor != 1) {
        return MINIOS_FS_ERROR_NO_DEVICE_CODE;
    }
    if (!drivers::virtio_blk::is_real_virtio()) {
        return MINIOS_FS_ERROR_NO_DEVICE_CODE;
    }
    if (!skip_cgroup_space(text, length, pos)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError update_io_latency(proc::Cgroup& group, const char* text, usize length) {
    constexpr char MINIOS_FS_CGROUPFS_LATENCY_TARGET_PREFIX[] = "target=";
    constexpr usize MINIOS_FS_CGROUPFS_LATENCY_PREFIX_BYTES = sizeof(MINIOS_FS_CGROUPFS_LATENCY_TARGET_PREFIX) - 1;
    constexpr usize MINIOS_FS_CGROUPFS_LATENCY_MAX_BYTES = sizeof(MINIOS_FS_CGROUPFS_IO_MAX_TEXT) - 1;
    constexpr u64 MINIOS_FS_CGROUPFS_LATENCY_NS_PER_US = 1000;
    usize pos = 0;
    const auto parsed = parse_io_device(text, length, pos);
    if (parsed != MINIOS_FS_ERROR_NONE_CODE) {
        return parsed;
    }
    if (length - pos <= MINIOS_FS_CGROUPFS_LATENCY_PREFIX_BYTES ||
        memcmp(text + pos, MINIOS_FS_CGROUPFS_LATENCY_TARGET_PREFIX, MINIOS_FS_CGROUPFS_LATENCY_PREFIX_BYTES)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    pos += MINIOS_FS_CGROUPFS_LATENCY_PREFIX_BYTES;
    u64 target_us = 0;
    if (length - pos >= MINIOS_FS_CGROUPFS_LATENCY_MAX_BYTES &&
        !memcmp(text + pos, MINIOS_FS_CGROUPFS_IO_MAX_TEXT, MINIOS_FS_CGROUPFS_LATENCY_MAX_BYTES)) {
        pos += MINIOS_FS_CGROUPFS_LATENCY_MAX_BYTES;
    } else if (is_cgroup_space(text[pos]) || !parse_cgroup_u64(text, length, pos, target_us)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (skip_cgroup_space(text, length, pos)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (target_us > UINT64_MAX / MINIOS_FS_CGROUPFS_LATENCY_NS_PER_US) {
        return MINIOS_FS_ERROR_RANGE_CODE;
    }
    sync::IrqLockGuard guard(group.lock);
    group.io_share.latency.configure(target_us);
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError update_io_weight(proc::Cgroup& group, const char* text, usize length) {
    constexpr char MINIOS_FS_CGROUPFS_IO_DEFAULT_WORD[] = "default";
    constexpr usize MINIOS_FS_CGROUPFS_IO_DEFAULT_BYTES = sizeof(MINIOS_FS_CGROUPFS_IO_DEFAULT_WORD) - 1;
    usize pos = 0;
    if (!skip_cgroup_space(text, length, pos)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    auto end = pos;
    while (end < length && !is_cgroup_space(text[end])) {
        ++end;
    }
    const auto first = pos;
    auto value_pos = end;
    const auto pair = skip_cgroup_space(text, length, value_pos);
    const auto is_default = [&](usize begin, usize stop) {
        return stop - begin == MINIOS_FS_CGROUPFS_IO_DEFAULT_BYTES &&
               !memcmp(text + begin, MINIOS_FS_CGROUPFS_IO_DEFAULT_WORD, MINIOS_FS_CGROUPFS_IO_DEFAULT_BYTES);
    };
    const auto device = pair && !is_default(first, end);
    if (device) {
        const auto parsed = parse_io_device(text, length, pos);
        if (parsed != MINIOS_FS_ERROR_NONE_CODE) {
            return parsed;
        }
    }
    pos = pair ? value_pos : first;
    auto stop = length;
    while (stop > pos && is_cgroup_space(text[stop - 1])) {
        --stop;
    }
    u64 value = 0;
    if (!(device && is_default(pos, stop))) {
        if (!parse_cgroup_u64(text, stop, pos, value) || pos != stop) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        if (!value || value > proc::MINIOS_PROC_IO_MAX_WEIGHT) {
            return MINIOS_FS_ERROR_RANGE_CODE;
        }
    }
    sync::IrqLockGuard guard(group.lock);
    auto& weight = device ? group.io_device_weight : group.io_default_weight;
    weight = static_cast<u32>(value);
    group.io_share.weight.store(group.io_device_weight ? group.io_device_weight : group.io_default_weight);
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError update_io_max(proc::Cgroup& group, const char* text, usize length) {
    usize pos = 0;
    const auto parsed = parse_io_device(text, length, pos);
    if (parsed != MINIOS_FS_ERROR_NONE_CODE) {
        return parsed;
    }
    // Zero is invalid input, so it can represent an omitted field. Merge
    // under the group lock only after validating the complete update.
    proc::IoLimits update{};
    while (skip_cgroup_space(text, length, pos)) {
        const auto start = pos;
        while (pos < length && !is_cgroup_space(text[pos])) {
            ++pos;
        }
        const IoField* field = nullptr;
        for (const auto& candidate : MINIOS_FS_CGROUPFS_IO_FIELDS) {
            const auto size = strlen(candidate.name);
            if (pos - start <= size || text[start + size] != '=') {
                continue;
            }
            if (!memcmp(text + start, candidate.name, size)) {
                field = &candidate;
                break;
            }
        }
        if (!field) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        auto value_pos = start + strlen(field->name) + 1;
        u64 value = 0;
        constexpr usize MINIOS_FS_CGROUPFS_IO_MAX_LENGTH = sizeof(MINIOS_FS_CGROUPFS_IO_MAX_TEXT) - 1;
        if (pos - value_pos == MINIOS_FS_CGROUPFS_IO_MAX_LENGTH &&
            !memcmp(text + value_pos, MINIOS_FS_CGROUPFS_IO_MAX_TEXT, MINIOS_FS_CGROUPFS_IO_MAX_LENGTH)) {
            value = field->unlimited;
        } else if (!parse_cgroup_u64(text, pos, value_pos, value) || value_pos != pos) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        if (!value) {
            return MINIOS_FS_ERROR_RANGE_CODE;
        }
        if (value == 1) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        update.*field->rate = value;
    }
    sync::IrqLockGuard guard(group.lock);
    auto limits = group.io_limiter.limits();
    for (const auto& field : MINIOS_FS_CGROUPFS_IO_FIELDS) {
        if (const auto value = update.*field.rate) {
            limits.*field.rate = value >= field.unlimited ? 0 : value;
        }
    }
    group.io_limiter.configure(limits);
    return MINIOS_FS_ERROR_NONE_CODE;
}

bool cgroup_word_matches(const char* text, usize length, const char* word) {
    usize position = 0;
    if (!skip_cgroup_space(text, length, position)) {
        return false;
    }
    const auto bytes = strlen(word);
    if (length - position < bytes) {
        return false;
    }
    if (memcmp(text + position, word, bytes) != 0) {
        return false;
    }
    position += bytes;
    if (skip_cgroup_space(text, length, position)) {
        return false;
    }
    return position == length;
}

i64 update_partition(proc::Cgroup& group, const char* text, usize length, u64 epoch) {
    for (const auto& entry : MINIOS_FS_CGROUPFS_PARTITION_NAMES) {
        if (!cgroup_word_matches(text, length, entry.text)) {
            continue;
        }
        const auto* const task = sched::current();
        if (!task || !task->process) {
            return static_cast<i64>(MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        const auto privileged =
            proc::userns::capable(task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        return proc::container::cpuset_set_partition(group, entry.mode, privileged, epoch);
    }
    return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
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
        for (const auto& controller : MINIOS_FS_CGROUPFS_CONTROLLER_TABLE) {
            if (token_length == strlen(controller.name) && !memcmp(text + start, controller.name, token_length)) {
                bit = controller.bit;
                break;
            }
        }
        if (!bit) {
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

// Non-negative subset of kstrtoint(..., 0), with optional "max" for tree limits.
FileError parse_cgroup_bound(const char* text, usize length, bool allow_max, u32& value,
                             FileError invalid_boolean = FileError::MINIOS_FS_ERROR_RANGE_CODE) {
    using enum FileError;
    constexpr u32 MINIOS_FS_CGROUPFS_BOUND_DECIMAL_BASE = 10;
    constexpr u32 MINIOS_FS_CGROUPFS_BOUND_OCTAL_BASE = 8;
    constexpr u32 MINIOS_FS_CGROUPFS_BOUND_HEX_BASE = 16;
    constexpr usize MINIOS_FS_CGROUPFS_BOUND_MAX_LENGTH = sizeof("max") - 1;
    usize pos = 0;
    if (!skip_cgroup_space(text, length, pos)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (allow_max && length - pos >= MINIOS_FS_CGROUPFS_BOUND_MAX_LENGTH) {
        if (!memcmp(text + pos, "max", MINIOS_FS_CGROUPFS_BOUND_MAX_LENGTH)) {
            pos += MINIOS_FS_CGROUPFS_BOUND_MAX_LENGTH;
            if (skip_cgroup_space(text, length, pos)) {
                return MINIOS_FS_ERROR_INVALID_CODE;
            }
            value = INT32_MAX;
            return MINIOS_FS_ERROR_NONE_CODE;
        }
    }
    const auto negative = text[pos] == '-';
    if (negative || text[pos] == '+') {
        ++pos;
    }
    if (pos >= length) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto leading_zero = text[pos] == '0';
    const auto prefix = leading_zero && pos + 1 < length;
    const auto hex = prefix && (text[pos + 1] == 'x' || text[pos + 1] == 'X');
    if (hex) {
        constexpr usize MINIOS_FS_CGROUPFS_BOUND_HEX_PREFIX_BYTES = 2;
        pos += MINIOS_FS_CGROUPFS_BOUND_HEX_PREFIX_BYTES;
    }
    const auto non_hex_base =
        leading_zero ? MINIOS_FS_CGROUPFS_BOUND_OCTAL_BASE : MINIOS_FS_CGROUPFS_BOUND_DECIMAL_BASE;
    const auto base = hex ? MINIOS_FS_CGROUPFS_BOUND_HEX_BASE : non_hex_base;
    const auto start = pos;
    value = 0;
    while (pos < length && !is_cgroup_space(text[pos])) {
        const auto ch = text[pos++];
        auto digit = base;
        if (ch >= '0' && ch <= '9') {
            digit = static_cast<u32>(ch - '0');
        } else if (ch >= 'a' && ch <= 'f') {
            digit = static_cast<u32>(ch - 'a') + MINIOS_FS_CGROUPFS_BOUND_DECIMAL_BASE;
        } else if (ch >= 'A' && ch <= 'F') {
            digit = static_cast<u32>(ch - 'A') + MINIOS_FS_CGROUPFS_BOUND_DECIMAL_BASE;
        }
        if (digit >= base) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        if (value > (INT32_MAX - digit) / base) {
            return MINIOS_FS_ERROR_RANGE_CODE;
        }
        value = value * base + digit;
    }
    if (start == pos || skip_cgroup_space(text, length, pos)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (negative && value) {
        return invalid_boolean;
    }
    return !allow_max && value > 1 ? invalid_boolean : MINIOS_FS_ERROR_NONE_CODE;
}

bool parse_memory_oom_group(const char* text, usize length, bool& enabled) {
    i64 value = 0;
    if (!parse_cgroup_control_int(text, length, value)) {
        return false;
    }
    if (value < 0 || value > 1) {
        return false;
    }
    enabled = value == 1;
    return true;
}

bool parse_memory_size_bytes(const char* text, usize length, u64& bytes) {
    usize position = 0;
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
    if (position < length) {
        u32 shift = 0;
        switch (text[position]) {
            case 'k':
                [[fallthrough]];
            case 'K': {
                shift = MINIOS_FS_CGROUPFS_RECLAIM_KIB_SHIFT;
                break;
            }
            case 'm':
                [[fallthrough]];
            case 'M': {
                shift = MINIOS_FS_CGROUPFS_RECLAIM_MIB_SHIFT;
                break;
            }
            case 'g':
                [[fallthrough]];
            case 'G': {
                shift = MINIOS_FS_CGROUPFS_RECLAIM_GIB_SHIFT;
                break;
            }
            case 't':
                [[fallthrough]];
            case 'T': {
                shift = MINIOS_FS_CGROUPFS_RECLAIM_TIB_SHIFT;
                break;
            }
            case 'p':
                [[fallthrough]];
            case 'P': {
                shift = MINIOS_FS_CGROUPFS_RECLAIM_PIB_SHIFT;
                break;
            }
            case 'e':
                [[fallthrough]];
            case 'E': {
                shift = MINIOS_FS_CGROUPFS_RECLAIM_EIB_SHIFT;
                break;
            }
            default: {
                break;
            }
        }
        if (shift) {
            if (value > (UINT64_MAX >> shift)) {
                return false;
            }
            value <<= shift;
            ++position;
        }
    }
    skip_cgroup_space(text, length, position);
    if (position != length) {
        return false;
    }
    bytes = value;
    return true;
}

bool parse_memory_limit(const char* text, usize length, u64& pages) {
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
        pages = UINT64_MAX;
        return true;
    }
    u64 bytes = 0;
    if (!parse_memory_size_bytes(text, length, bytes)) {
        return false;
    }
    pages = bytes / MINIOS_FS_CGROUPFS_BYTES_PER_PAGE;
    return true;
}

struct ReclaimRequest {
    u64 pages = 0;
    u32 swappiness = mm::vmscan::MINIOS_MM_RECLAIM_SWAPPINESS_DEFAULT;
};

bool parse_memory_reclaim(const char* text, usize length, ReclaimRequest& request) {
    if (!length) {
        return true;
    }
    usize pos = 0;
    if (!skip_cgroup_space(text, length, pos)) {
        return false;
    }
    while (pos < length && !is_cgroup_space(text[pos])) {
        ++pos;
    }
    u64 bytes = 0;
    if (!parse_memory_size_bytes(text, pos, bytes)) {
        return false;
    }
    request.pages = bytes / MINIOS_FS_CGROUPFS_BYTES_PER_PAGE;
    constexpr char MINIOS_FS_CGROUPFS_RECLAIM_SWAP_KEY[] = "swappiness=";
    constexpr char MINIOS_FS_CGROUPFS_RECLAIM_SWAP_MAX[] = "max";
    constexpr usize MINIOS_FS_CGROUPFS_RECLAIM_KEY_LEN = sizeof(MINIOS_FS_CGROUPFS_RECLAIM_SWAP_KEY) - 1;
    constexpr usize MINIOS_FS_CGROUPFS_RECLAIM_MAX_LEN = sizeof(MINIOS_FS_CGROUPFS_RECLAIM_SWAP_MAX) - 1;
    while (skip_cgroup_space(text, length, pos)) {
        if (length - pos <= MINIOS_FS_CGROUPFS_RECLAIM_KEY_LEN ||
            memcmp(text + pos, MINIOS_FS_CGROUPFS_RECLAIM_SWAP_KEY, MINIOS_FS_CGROUPFS_RECLAIM_KEY_LEN)) {
            return false;
        }
        pos += MINIOS_FS_CGROUPFS_RECLAIM_KEY_LEN;
        const auto start = pos;
        while (pos < length && !is_cgroup_space(text[pos])) {
            ++pos;
        }
        const auto size = pos - start;
        if (size == MINIOS_FS_CGROUPFS_RECLAIM_MAX_LEN &&
            !memcmp(text + start, MINIOS_FS_CGROUPFS_RECLAIM_SWAP_MAX, size)) {
            request.swappiness = mm::vmscan::MINIOS_MM_RECLAIM_SWAPPINESS_ANON_ONLY;
            continue;
        }
        u32 value = 0;
        const auto error = parse_cgroup_bound(text + start, size, true, value);
        if (error != MINIOS_FS_ERROR_NONE_CODE || value > mm::vmscan::MINIOS_MM_RECLAIM_SWAPPINESS_MAX) {
            return false;
        }
        request.swappiness = value;
    }
    return true;
}

bool is_cpu_digit(char value) {
    return value >= '0' && value <= '9';
}

bool parse_cpu_u64_full(const char* text, usize length, u64& value) {
    usize position = 0;
    if (!parse_cgroup_u64(text, length, position, value)) {
        return false;
    }
    skip_cgroup_space(text, length, position);
    return position == length;
}

bool parse_cpu_max_update(const char* text, usize length, u64& quota_us, u64& period_us) {
    usize position = 0;
    if (!skip_cgroup_space(text, length, position)) {
        return false;
    }
    if (length - position >= 3 && strncmp(text + position, "max", 3) == 0) {
        position += 3;
        if (position < length && !is_cgroup_space(text[position])) {
            return false;
        }
        quota_us = 0;
    } else {
        u64 quota = 0;
        if (!parse_cgroup_u64(text, length, position, quota)) {
            return false;
        }
        if (quota < proc::MINIOS_PROC_CONTAINER_CGROUP_CPU_QUOTA_MIN_US ||
            quota > proc::MINIOS_PROC_CONTAINER_CGROUP_CPU_BANDWIDTH_MAX_US) {
            return false;
        }
        quota_us = quota;
    }
    if (skip_cgroup_space(text, length, position) && is_cpu_digit(text[position])) {
        u64 period = 0;
        if (!parse_cgroup_u64(text, length, position, period)) {
            return false;
        }
        if (period < proc::MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_MIN_US ||
            period > proc::MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_MAX_US) {
            return false;
        }
        period_us = period;
    }
    return true;
}

bool parse_cpu_uclamp(const char* text, usize length, u64& percent, bool& range_error) {
    range_error = false;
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
        percent = MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_PERCENT;
        return true;
    }
    if (text[position] == '-') {
        ++position;
        if (position >= length) {
            return false;
        }
        if (!is_cpu_digit(text[position])) {
            return false;
        }
        range_error = true;
        return false;
    }
    if (!is_cpu_digit(text[position])) {
        return false;
    }
    u64 whole = 0;
    u64 divisor = 10;
    while (position < length && is_cpu_digit(text[position])) {
        const auto digit = static_cast<u64>(text[position] - '0');
        if (whole > (UINT64_MAX - digit) / divisor) {
            range_error = true;
            return false;
        }
        whole = whole * divisor + digit;
        ++position;
    }
    u64 fraction = 0;
    u64 fraction_digits = 0;
    bool round_up = false;
    if (position < length && text[position] == '.') {
        ++position;
        while (position < length && is_cpu_digit(text[position])) {
            const auto digit = static_cast<u64>(text[position] - '0');
            if (fraction_digits < 2) {
                fraction = fraction * 10 + digit;
            } else if (fraction_digits == 2) {
                round_up = digit >= 5;
            }
            ++fraction_digits;
            ++position;
        }
        if (!fraction_digits) {
            return false;
        }
        if (fraction_digits == 1) {
            fraction *= 10;
        }
        if (round_up) {
            ++fraction;
        }
    }
    skip_cgroup_space(text, length, position);
    if (position != length) {
        return false;
    }
    if (whole > MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_PERCENT / MINIOS_FS_CGROUPFS_CPU_UCLAMP_PERCENT_DIVISOR) {
        range_error = true;
        return false;
    }
    const auto scaled = whole * MINIOS_FS_CGROUPFS_CPU_UCLAMP_PERCENT_DIVISOR + fraction;
    if (scaled > MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_PERCENT) {
        range_error = true;
        return false;
    }
    percent = scaled;
    return true;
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
    auto* const data = static_cast<CgroupFileData*>(file->inode->fs_priv);
    if (!data || !data->group) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (data->revoked()) {
        return static_cast<isize>(MINIOS_FS_ERROR_NO_DEVICE_CODE);
    }
    const auto pressure = is_pressure_resource(data->kind);
    if (file->offset != 0 && !pressure) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!cgroup_kind_available(data->group, data->kind)) {
        return static_cast<isize>(MINIOS_FS_ERROR_MISSING_CODE);
    }
    if (!cgroup_file_is_writable(data->kind)) {
        return static_cast<isize>(MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    if (!pressure && !cgroupfs_can_manage(file)) {
        return static_cast<isize>(MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    if (proc::container::cgroup_nsdelegate_enabled()) {
        auto* const task = sched::current();
        auto* const ns = proc::container::task_cgroup_namespace(task);
        const auto ns_root = ns && ns->root ? ns->root : proc::container::root_cgroup();
        if (ns_root != proc::container::root_cgroup() && data->group == ns_root) {
            const auto migration = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND ||
                                   data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_THREADS_KIND;
            const auto control = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_SUBTREE_CONTROL_KIND ||
                                 data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_RECLAIM_KIND;
            const auto delegatable = migration || control;
            if (!delegatable) {
                return static_cast<isize>(MINIOS_FS_ERROR_PERMISSION_CODE);
            }
        }
    }
    const auto* const text = static_cast<const char*>(buf);
    if (pressure) {
        const auto result = arm_pressure(pressure_file(file), text, length);
        if (result != MINIOS_FS_ERROR_NONE_CODE) {
            return static_cast<isize>(result);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PROCS_KIND ||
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
    } else if (is_hugetlb_limit(data->kind)) {
        u64 pages = 0;
        if (!parse_memory_limit(text, length, pages)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto reservation = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_HUGETLB_RESERVED_MAX_KIND;
        const auto limit = pages == UINT64_MAX ? pages : pages / mm::sv39::MINIOS_MM_SV39_TABLE_ENTRIES;
        proc::container::set_hugetlb_limit(*data->group, reservation, limit);
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_PARTITION_KIND) {
        const auto epoch = static_cast<CgroupFileState*>(file->priv)->partition_epoch;
        const auto result = update_partition(*data->group, text, length, epoch);
        if (result < 0) {
            return static_cast<isize>(result);
        }
    } else if (is_cpuset_request(data->kind)) {
        arch::CpuMask mask{};
        const auto parsed = parse_cpuset_mask(text, length, mask);
        if (parsed != MINIOS_FS_ERROR_NONE_CODE) {
            return static_cast<isize>(parsed);
        }
        const auto memory = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_MEMS_KIND;
        const auto exclusive = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPUSET_EXCLUSIVE_KIND;
        const auto result = exclusive ? proc::container::cpuset_set_exclusive(*data->group, mask)
                                      : proc::container::cpuset_configure(*data->group, memory, mask);
        if (result < 0) {
            return static_cast<isize>(result);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_IO_LATENCY_KIND) {
        const auto result = update_io_latency(*data->group, text, length);
        if (result != MINIOS_FS_ERROR_NONE_CODE) {
            return static_cast<isize>(result);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_IO_MAX_KIND ||
               data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_IO_WEIGHT_KIND) {
        const auto weight = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_IO_WEIGHT_KIND;
        const auto result =
            weight ? update_io_weight(*data->group, text, length) : update_io_max(*data->group, text, length);
        if (result != MINIOS_FS_ERROR_NONE_CODE) {
            return static_cast<isize>(result);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MAX_KIND) {
        u64 pages = 0;
        if (!parse_memory_limit(text, length, pages)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        sync::IrqLockGuard guard(data->group->lock);
        data->group->memory_max_pages = pages;
    } else if (is_memory_threshold(data->kind)) {
        u64 pages = 0;
        if (!parse_memory_limit(text, length, pages)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        sync::IrqLockGuard guard(data->group->lock);
        if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_LOW_KIND) {
            data->group->memory_low_pages = pages;
        } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_MIN_KIND) {
            data->group->memory_min_pages = pages;
        } else {
            data->group->memory_high_set = pages != UINT64_MAX;
            data->group->memory_high_pages = pages == UINT64_MAX ? 0 : pages;
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_RECLAIM_KIND) {
        ReclaimRequest request{};
        if (!parse_memory_reclaim(text, length, request)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto reclaimed = mm::vmscan::reclaim_cgroup_pages(data->group, request.pages, request.swappiness);
        if (reclaimed < request.pages) {
            return static_cast<isize>(MINIOS_FS_ERROR_AGAIN_CODE);
        }
    } else if (is_hierarchy_limit(data->kind) || data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PRESSURE_KIND) {
        u32 value = 0;
        const auto hierarchy = is_hierarchy_limit(data->kind);
        const auto error = parse_cgroup_bound(text, length, hierarchy, value);
        if (error != MINIOS_FS_ERROR_NONE_CODE) {
            return static_cast<isize>(error);
        }
        if (hierarchy) {
            const auto depth = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MAX_DEPTH_KIND;
            proc::container::cgroup_set_hierarchy_limit(*data->group, depth, value);
        } else {
            proc::container::cgroup_set_pressure(*data->group, value != 0);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_OOM_GROUP_KIND) {
        bool enabled = false;
        if (!parse_memory_oom_group(text, length, enabled)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        sync::IrqLockGuard guard(data->group->lock);
        data->group->memory_oom_group = enabled;
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_KIND) {
        u64 quota_us = 0;
        u64 period_us = 0;
        if (!parse_cpu_max_update(text, length, quota_us, period_us)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto error = proc::container::cgroup_set_cpu_limits(data->cpu_control(), quota_us, period_us);
        if (error) {
            return error;
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_KIND) {
        u64 weight = 0;
        if (!parse_cpu_u64_full(text, length, weight)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto changed = proc::container::cgroup_set_cpu_weight(data->cpu_control(), weight);
        if (changed < 0) {
            return static_cast<isize>(changed);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_WEIGHT_NICE_KIND) {
        i64 nice = 0;
        if (!parse_cgroup_control_int(text, length, nice)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto changed = proc::container::cgroup_set_cpu_weight_nice(data->cpu_control(), nice);
        if (changed < 0) {
            return static_cast<isize>(changed);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_IDLE_KIND) {
        i64 idle = 0;
        if (!parse_cgroup_control_int(text, length, idle)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto changed = proc::container::cgroup_set_cpu_idle(data->cpu_control(), idle);
        if (changed < 0) {
            return static_cast<isize>(changed);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_MAX_BURST_KIND) {
        u64 burst_us = 0;
        if (!parse_cpu_u64_full(text, length, burst_us)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto changed = proc::container::cgroup_set_cpu_burst(data->cpu_control(), burst_us);
        if (changed < 0) {
            return static_cast<isize>(changed);
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MIN_KIND ||
               data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MAX_KIND) {
        u64 percent = 0;
        bool range_error = false;
        if (!parse_cpu_uclamp(text, length, percent, range_error)) {
            return static_cast<isize>(range_error ? MINIOS_FS_ERROR_RANGE_CODE : MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto minimum = data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_CPU_UCLAMP_MIN_KIND;
        const auto changed = proc::container::cgroup_set_cpu_uclamp(data->cpu_control(), minimum, percent);
        if (changed < 0) {
            return changed;
        }
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_PIDS_MAX_KIND) {
        bool limited = false;
        u64 limit = 0;
        if (!parse_pids_max(text, length, limited, limit)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        sync::IrqLockGuard guard(data->group->lock);
        if (data->revoked()) {
            return static_cast<isize>(MINIOS_FS_ERROR_NO_DEVICE_CODE);
        }
        data->group->pids_max_set = limited;
        data->group->pids_max = limit;
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_MAX_KIND) {
        u64 pages = 0;
        if (!parse_memory_limit(text, length, pages)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        sync::IrqLockGuard guard(data->group->lock);
        data->group->zswap.max_bytes = pages == UINT64_MAX ? UINT64_MAX : pages * MINIOS_FS_CGROUPFS_BYTES_PER_PAGE;
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_ZSWAP_WRITEBACK_KIND) {
        u32 enabled = 0;
        const auto error = parse_cgroup_bound(text, length, false, enabled, MINIOS_FS_ERROR_INVALID_CODE);
        if (error != MINIOS_FS_ERROR_NONE_CODE) {
            return static_cast<isize>(error);
        }
        sync::IrqLockGuard guard(data->group->lock);
        data->group->zswap.writeback = enabled != 0;
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_MAX_KIND ||
               data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_HIGH_KIND) {
        u64 pages = 0;
        if (!parse_memory_limit(text, length, pages)) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto limited = pages != UINT64_MAX;
        sync::IrqLockGuard guard(data->group->lock);
        if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_MEMORY_SWAP_MAX_KIND) {
            data->group->memory_swap_max_set = limited;
            data->group->memory_swap_max_pages = limited ? pages : 0;
        } else {
            data->group->memory_swap_high_set = limited;
            data->group->memory_swap_high_pages = limited ? pages : 0;
        }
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
        sched::set_cgroup_freeze(*data->group, value == 1);
    } else if (data->kind == CgroupFileKind::MINIOS_FS_CGROUPFS_TYPE_KIND) {
        if (!cgroup_word_matches(text, length, "threaded")) {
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

const FileOps MINIOS_FS_CGROUPFS_EVENTS_FILE_OPS = {
    .read = cgroupfs_read,
    .poll = events_poll,
    .close = cgroupfs_close,
    .open = events_open,
};

const FileOps MINIOS_FS_CGROUPFS_PIDS_EVENTS_FILE_OPS = {
    .read = cgroupfs_read,
    .poll = pids_events_poll,
    .close = cgroupfs_close,
    .open = pids_events_open,
};

const FileOps MINIOS_FS_CGROUPFS_PARTITION_FILE_OPS = {
    .read = cgroupfs_read,
    .write = cgroupfs_write,
    .poll = partition_poll,
    .close = cgroupfs_close,
    .open = partition_open,
    .write_returns_errno = true,
};

const FileOps MINIOS_FS_CGROUPFS_PRESSURE_FILE_OPS = {
    .read = cgroupfs_read,
    .write = cgroupfs_write,
    .poll = pressure_poll,
    .close = pressure_close,
    .open = pressure_open,
    .write_returns_errno = true,
    .consume_priority = pressure_consume,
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

void cgroup_pressure_tick() {
    if (!g_pressure_count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }
    sync::IrqLockGuard guard(g_pressure_lock);
    const auto now_us = arch::timer::microseconds();
    for (auto* link = g_pressure_files.next; link != &g_pressure_files; link = link->next) {
        auto* const state = lib::container_of(link, &PressureFile::link);
        bool enabled = false;
        const auto total = proc::container::cgroup_pressure_total(*state->group, state->resource, state->full, enabled);
        const auto notify = state->window.sample(now_us, total, enabled);
        if (notify) {
            const auto pending = state->ready.exchange(true);
            if (!pending) {
                state->waiters.wake_all(MINIOS_FS_POLL_PRI_MASK);
            }
        }
    }
}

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
    constexpr u32 MINIOS_FS_CGROUPFS_SUPER_MAGIC = 0x63677270;
    sb->magic = MINIOS_FS_CGROUPFS_SUPER_MAGIC;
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
