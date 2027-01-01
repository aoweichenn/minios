#pragma once

#include <arch/cpu_set.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/types.hpp>
#include <mm/page.hpp>
#include <proc/io_control.hpp>
#include <sched/task.hpp>
#include <sync/spinlock.hpp>

namespace fs {
struct Dentry;
struct Superblock;
struct MountTable;
}  // namespace fs
namespace sched {
struct Task;
struct Credentials;
}  // namespace sched
namespace proc {
struct IpcNamespace;
namespace userns {
struct UserNamespace;
}

// 网络命名空间提供独立回环接口与端口游标；端口游标由套接字表锁保护。
struct NetworkNamespace {
    lib::Atomic<u32> refs{1};
    char name[32]{};
    u64 id = 0;
    userns::UserNamespace* user_ns = nullptr;
    u16 next_port = 0;
    // Independent sysctls. Only the initial namespace owns the VirtIO NIC.
    lib::Atomic<bool> ipv4_forward{false};
    lib::Atomic<bool> ipv6_forward{false};
    lib::Atomic<bool> ipv6_multicast_forward{false};
    lib::Atomic<u64> packets{0};
    lib::Atomic<u64> bytes{0};
    lib::Atomic<u64> rto_retrans{0};
    lib::Atomic<u64> fast_retrans{0};
    lib::Atomic<u64> ooo_reassembled{0};
    lib::Atomic<u64> bad_checksum{0};
};

constexpr u64 MINIOS_PROC_CONTAINER_ROOT_PID_NAMESPACE_ID = 4026531836ULL;
constexpr u64 MINIOS_PROC_CONTAINER_ROOT_NET_NAMESPACE_ID = 4026531840ULL;
constexpr u64 MINIOS_PROC_CONTAINER_ROOT_UTS_NAMESPACE_ID = 4026531838ULL;
constexpr u64 MINIOS_PROC_CONTAINER_ROOT_MNT_NAMESPACE_ID = 4026531841ULL;
constexpr u64 MINIOS_PROC_CONTAINER_ROOT_TIME_NAMESPACE_ID = 4026531834ULL;
constexpr u64 MINIOS_PROC_CONTAINER_ROOT_CGROUP_NAMESPACE_ID = 4026531835ULL;
constexpr u64 MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND = 1'000'000'000ULL;
constexpr u64 MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS = 1ULL << 62;
constexpr usize MINIOS_PROC_CONTAINER_UTS_NAME_CHARS = 64;
constexpr usize MINIOS_PROC_CONTAINER_UTS_NAME_BYTES = MINIOS_PROC_CONTAINER_UTS_NAME_CHARS + 1;
constexpr usize MINIOS_PROC_CONTAINER_CGROUP_NAME_BYTES = 32;
constexpr usize MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT = 16;
constexpr u32 MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT = 1U << 0;
constexpr u32 MINIOS_PROC_CONTAINER_CGROUP_CONTROL_MEMORY_BIT = 1U << 1;
constexpr u32 MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT = 1U << 2;
constexpr u32 MINIOS_PROC_CONTAINER_CGROUP_CONTROL_IO_BIT = 1U << 3;
constexpr u32 MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPUSET_BIT = 1U << 4;
constexpr u32 MINIOS_PROC_CONTAINER_CGROUP_CONTROL_HUGETLB_BIT = 1U << 5;
constexpr u32 MINIOS_PROC_CONTAINER_CGROUP_CONTROL_SUPPORTED =
    MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPUSET_BIT | MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT |
    MINIOS_PROC_CONTAINER_CGROUP_CONTROL_IO_BIT | MINIOS_PROC_CONTAINER_CGROUP_CONTROL_MEMORY_BIT |
    MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT | MINIOS_PROC_CONTAINER_CGROUP_CONTROL_HUGETLB_BIT;
constexpr u32 MINIOS_PROC_CONTAINER_CGROUP_DOMAIN_CONTROL = MINIOS_PROC_CONTAINER_CGROUP_CONTROL_MEMORY_BIT |
                                                            MINIOS_PROC_CONTAINER_CGROUP_CONTROL_IO_BIT |
                                                            MINIOS_PROC_CONTAINER_CGROUP_CONTROL_HUGETLB_BIT;
constexpr u32 MINIOS_PROC_CONTAINER_MOUNT_NSDELEGATE_FLAG = 1U << 0;
constexpr u32 MINIOS_PROC_CONTAINER_MOUNT_MEMORY_LOCALEVENTS_FLAG = 1U << 1;
constexpr u32 MINIOS_PROC_CONTAINER_MOUNT_MEMORY_RECURSIVEPROT_FLAG = 1U << 2;
constexpr u32 MINIOS_PROC_CONTAINER_MOUNT_PIDS_LOCALEVENTS_FLAG = 1U << 3;
constexpr u32 MINIOS_PROC_CONTAINER_MOUNT_MEMORY_HUGETLB_FLAG = 1U << 4;
constexpr u64 MINIOS_PROC_CONTAINER_HUGETLB_POOL_PAGES = mm::MINIOS_MM_HUGETLB_POOL_LIMIT;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_MIN = 1;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_DEFAULT = 100;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_MAX = 10000;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT = 1024;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_IDLE = 3;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_DEFAULT_US = 100000;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_MIN_US = 1000;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_MAX_US = 1000000;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_QUOTA_MIN_US = 1000;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_BANDWIDTH_MAX_US = (1ULL << 44) - 1;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_TICK_US = 10000;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_NSEC_PER_USEC = 1000;
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_CPU_NICE_MIN = -20;
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_CPU_NICE_MAX = 19;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_NICE_LEVELS = 40;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_UCLAMP_PERCENT_SCALE = 10000;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_UCLAMP_CAPACITY_SCALE = 1024;

// PID Namespace (analogous to Linux kernel/pid_namespace.c)
struct PidNamespace {
    lib::Atomic<u32> refs{1};
    char name[32]{};
    PidNamespace* parent = nullptr;
    userns::UserNamespace* user_ns = nullptr;  // Immutable owner, retained until the last PID namespace reference.
    u64 id = 0;
    u32 level = 0;
    // The task registry protects the cursor and lifetime after publication.
    u32 next_pid = 1;
    bool wrapped = false;
    bool closed = false;
    lib::Atomic<u32> task_count{0};
};

struct MountBacking;

// UTS Namespace (analogous to Linux kernel/utsname.c)
struct UtsNamespace {
    lib::Atomic<u32> refs{1};
    char name[32]{};
    char hostname[MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
    char domainname[MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
    u64 id = 0;
    userns::UserNamespace* user_ns = nullptr;
    sync::IrqSpinLock lock{};
};

// Time Namespace (analogous to Linux kernel/time/namespace.c)
struct TimeNamespace {
    lib::Atomic<u32> refs{1};
    char name[32]{};
    u64 id = 0;
    userns::UserNamespace* user_ns = nullptr;
    sync::IrqSpinLock lock{};
    i64 monotonic_offset_ns = 0;
    i64 boottime_offset_ns = 0;
    bool sealed = false;
};

// Mount Namespace (analogous to Linux fs/namespace.c)
struct MountNamespace {
    lib::Atomic<u32> refs{1};
    lib::ListHead registry_link{};  // Creation order, protected by the mount namespace registry.
    char name[32]{};
    fs::Dentry* root = nullptr;
    fs::Superblock* upper = nullptr;
    MountBacking* backing = nullptr;
    fs::MountTable* mount_table = nullptr;
    char root_path[64]{};
    u64 id = 0;
    userns::UserNamespace* user_ns = nullptr;
};

enum class PressureResource : u8 {
    MINIOS_PROC_CONTAINER_PSI_CPU_RESOURCE,
    MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE,
    MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE,
    MINIOS_PROC_CONTAINER_PSI_IRQ_RESOURCE,
};

struct CgroupPressureAverage {
    u64 avg10_q31 = 0;
    u64 avg60_q31 = 0;
    u64 avg300_q31 = 0;
};

struct CgroupPressure {
    u64 some_total_us = 0;
    u64 full_total_us = 0;
    u64 some_pending_us = 0;
    u64 full_pending_us = 0;
    u64 last_update_us = 0;
    CgroupPressureAverage some{};
    CgroupPressureAverage full{};
};

struct CgroupPressureSnapshot {
    u64 some_total_us = 0;
    u64 full_total_us = 0;
    u32 some_avg10_hundredths = 0;
    u32 some_avg60_hundredths = 0;
    u32 some_avg300_hundredths = 0;
    u32 full_avg10_hundredths = 0;
    u32 full_avg60_hundredths = 0;
    u32 full_avg300_hundredths = 0;
};

// Counts explicit 2 MiB pages, never transparent huge pages. Registry lock
// serializes the full hierarchy; a reservation stays live until the last put.
struct HugeTlbState {
    u64 reserved = 0;
    u64 reserved_max = UINT64_MAX;
    u64 current = 0;
    u64 maximum = UINT64_MAX;
    u64 events = 0;
    u64 events_local = 0;
};

enum class CpusetPartition : u8 {
    MINIOS_PROC_CONTAINER_CPUSET_MEMBER_MODE,
    MINIOS_PROC_CONTAINER_CPUSET_ROOT_MODE,
    MINIOS_PROC_CONTAINER_CPUSET_ISOLATED_MODE,
};

struct CpusetPartitionStatus {
    CpusetPartition mode = CpusetPartition::MINIOS_PROC_CONTAINER_CPUSET_MEMBER_MODE;
    const char* error = nullptr;  // Static text; a failed request remains visible.
    bool operator==(const CpusetPartitionStatus&) const = default;
    [[nodiscard]] bool active() const {
        return this->mode != CpusetPartition::MINIOS_PROC_CONTAINER_CPUSET_MEMBER_MODE && !this->error;
    }
};

// Registry lock protects both the requested state and derived grants. Only
// active partitions withdraw CPUs from their donor's runnable mask.
struct CpusetAllocation {
    CpusetPartitionStatus status{};
    arch::CpuMask exclusive{};
    arch::CpuMask granted{};
    arch::CpuMask delegated{};
    bool remote_allowed = false;
};

// All values are subtree bytes under the group's lock. Dirty and writeback
// are subsets of the cache, not additional charges.
struct KernelMemoryClasses {
    u64 stack_bytes = 0;
    u64 table_bytes = 0;
    u64 cache_bytes = 0;
    u64 shmem_cache_bytes = 0;
    u64 shmem_backing_bytes = 0;
    u64 shmem_huge_bytes = 0;
    u64 dirty_bytes = 0;
    u64 writeback_bytes = 0;
    u64 active_file_bytes = 0;
    u64 unevictable_bytes = 0;

    [[nodiscard]] u64 inactive_file_bytes() const {
        return this->cache_bytes + this->shmem_cache_bytes - this->active_file_bytes - this->unevictable_bytes;
    }
    [[nodiscard]] u64 shmem_bytes() const {
        return this->shmem_cache_bytes + this->shmem_backing_bytes + this->shmem_huge_bytes;
    }
    [[nodiscard]] u64 file_bytes() const { return this->cache_bytes + this->shmem_bytes(); }
};

enum class CacheState : u8 {
    MINIOS_PROC_MEMORY_CACHE_CLEAN,
    MINIOS_PROC_MEMORY_CACHE_DIRTY,
    MINIOS_PROC_MEMORY_CACHE_WRITEBACK,
};

// Guarded by Cgroup::lock. Policy is local; usage and events include
// descendants. A slot holds a reference until its last swap PTE is gone.
struct ZswapState {
    u64 max_bytes = UINT64_MAX;
    u64 current_bytes = 0;
    u64 pages = 0;
    u64 stores = 0;
    u64 loads = 0;
    bool writeback = true;
};

struct ReclaimEvents {
    u64 scanned = 0;
    u64 stolen = 0;
};

struct WorkingSetEvents {
    u64 refaults = 0;
    u64 activations = 0;
    u64 restores = 0;
};

enum class RefaultKind : u8 {
    MINIOS_PROC_MEMORY_REFAULT_ANON,
    MINIOS_PROC_MEMORY_REFAULT_FILE,
    MINIOS_PROC_MEMORY_REFAULT_LOCKED_FILE,
};

// Cumulative subtree events, guarded by Cgroup::lock. Reclaim counts
// eligible frames, while faults count completed resolutions.
struct VirtualMemoryEvents {
    ReclaimEvents direct{};
    ReclaimEvents background{};
    ReclaimEvents proactive{};
    WorkingSetEvents anon{};
    WorkingSetEvents file{};
    u64 shadow_reclaims = 0;
    u64 faults = 0;
    u64 major_faults = 0;
    u64 thp_faults = 0;
    u64 swap_ins = 0;
    u64 swap_outs = 0;
};

struct CgroupCpuStats {
    u64 user_ticks = 0;
    u64 system_ticks = 0;
    bool delegated = false;
    u64 periods = 0;
    u64 throttles = 0;
    u64 throttled_ticks = 0;
    u64 local_throttled_us = 0;
    u64 bursts = 0;
    u64 burst_ticks = 0;

    [[nodiscard]] u64 total_ticks() const {
        return this->system_ticks > UINT64_MAX - this->user_ticks ? UINT64_MAX : this->user_ticks + this->system_ticks;
    }
    [[nodiscard]] static constexpr u64 microseconds(u64 ticks) {
        return ticks > UINT64_MAX / MINIOS_PROC_CONTAINER_CGROUP_CPU_TICK_US
                   ? UINT64_MAX
                   : ticks * MINIOS_PROC_CONTAINER_CGROUP_CPU_TICK_US;
    }
};

// Cumulative counter changes are published with the counter under the
// group lock. Poll reads only the version, without taking that lock.
struct CgroupCounterEvent {
    lib::Atomic<u64> version{0};
    sched::WaitQueueHead waiters{};
};

// Mini Cgroup v2 resource control group (analogous to Linux kernel/cgroup/)
struct Cgroup {
    lib::Atomic<u32> refs{1};
    char name[MINIOS_PROC_CONTAINER_CGROUP_NAME_BYTES]{};
    Cgroup* parent = nullptr;
    lib::ListHead child_link{};
    lib::ListHead children{};
    u64 id = 0;
    bool hierarchy_ref = false;
    lib::Atomic<bool> threaded{false};
    u32 subtree_controls = 0;
    u32 max_depth = INT32_MAX;
    u32 max_descendants = INT32_MAX;
    usize dying_descendants = 0;  // Unlinked groups still pinned, under the registry lock.
    // Empty requests inherit from the closest ancestor with a usable mask.
    // Both masks are guarded by the hierarchy registry.
    arch::CpuMask cpuset_cpus{};
    arch::CpuMask cpuset_mems{};
    CpusetAllocation cpuset{};
    // Rebuild publishes the visible mode and error as a single generation.
    // Revocation invalidates existing descriptions even after re-delegation.
    CpusetPartitionStatus published_partition{};
    lib::Atomic<u64> partition_version{0};
    lib::Atomic<u64> partition_epoch{0};
    lib::ListHead partition_pending{};
    sched::WaitQueueHead partition_waiters{};
    mutable sync::IrqSpinLock lock{};
    // Immutable after publication. Holds an independent reference even
    // after rmdir, until the last charge or open file releases this group.
    Cgroup* memory_parent = nullptr;
    u64 memory_max_pages = UINT64_MAX;
    // Subtree totals include pending releases from removed descendants.
    u64 memory_current_pages = 0;
    u64 memory_hugetlb_pages = 0;
    u64 memory_kernel_pages = 0;
    u64 memory_slab_bytes = 0;
    KernelMemoryClasses memory_classes{};
    mm::MappedPages mapped{};
    u64 inactive_anon_pages = 0;
    u64 nonresident_age = 0;
    VirtualMemoryEvents vm_events{};
    u64 memory_peak_pages = 0;
    // 自最近一次文件描述符峰值重置以来的共享水位，配合每个打开描述符的局部基线使用。
    u64 memory_peak_local_pages = 0;
    // 已写入重置的 memory.peak 打开文件描述符链表，受 lock 保护。
    lib::ListHead memory_peak_watchers{};
    u64 kernel_bytes = 0;  // Local bytes, rounded once per owner.
    bool memory_high_set = false;
    u64 memory_high_pages = 0;
    u64 memory_high_events = 0;
    u64 memory_high_events_local = 0;
    // Protected page counts under lock. UINT64_MAX represents the "max" token.
    u64 memory_low_pages = 0;
    u64 memory_min_pages = 0;
    u64 memory_low_events = 0;
    u64 memory_low_events_local = 0;
    u64 memory_max_events = 0;
    // memory_oom_rejects 是 memory.events.local 的 max 计数，其他组级事件保留本地与祖先累计值。
    u64 memory_oom_rejects = 0;
    bool memory_oom_group = false;
    u64 memory_oom_events = 0;
    u64 memory_oom_kills = 0;
    u64 memory_oom_group_kills = 0;
    u64 memory_oom_events_local = 0;
    u64 memory_oom_kills_local = 0;
    u64 memory_oom_group_kills_local = 0;
    bool pressure_enabled = true;
    CgroupPressure cpu_pressure{};
    CgroupPressure memory_pressure{};
    CgroupPressure io_pressure{};
    CgroupPressure irq_pressure{};
    IoUsage io_usage{};
    IoLimiter io_limiter{};
    u32 io_default_weight = MINIOS_PROC_IO_DEFAULT_WEIGHT;
    u32 io_device_weight = 0;  // Zero inherits the default.
    IoShare io_share{};
    HugeTlbState hugetlb{};
    ZswapState zswap{};
    bool memory_swap_max_set = false;
    u64 memory_swap_max_pages = 0;
    u64 memory_swap_current_pages = 0;
    u64 memory_swap_peak_pages = 0;
    u64 memory_swap_peak_local_pages = 0;
    lib::ListHead memory_swap_peak_watchers{};
    bool memory_swap_high_set = false;
    u64 memory_swap_high_pages = 0;
    u64 memory_swap_high_events = 0;
    u64 memory_swap_max_events = 0;
    u64 memory_swap_fail_events = 0;
    // Odd generations have a CPU controller. The registry and group
    // locks serialize changes; cached inodes pin one generation by value.
    lib::Atomic<u64> cpu_epoch{1};
    [[nodiscard]] bool cpu_delegated() const { return (this->cpu_epoch.load() & 1) != 0; }
    u64 cpu_quota_ticks = 0;  // 0 = unlimited
    u64 cpu_period_ticks =
        MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_DEFAULT_US / MINIOS_PROC_CONTAINER_CGROUP_CPU_TICK_US;
    u64 cpu_quota_us = 0;  // 0 = max
    u64 cpu_period_us = MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_DEFAULT_US;
    u64 cpu_burst_us = 0;
    u64 cpu_burst_ticks = 0;
    u64 cpu_burst_credits_ticks = 0;
    u64 period_start = 0;
    u64 cpu_used_ticks = 0;
    // Lifetime subtree runtime, including removed descendants. Guarded by lock.
    u64 cpu_user_ticks = 0;
    u64 cpu_system_ticks = 0;
    u64 cpu_periods = 0;
    u64 cpu_throttles = 0;
    // Publish the end of the current exhausted period to run queues.
    // Only writers holding lock may change it or settle the elapsed time.
    lib::Atomic<u64> cpu_blocked_until{0};
    u64 cpu_blocked_since = 0;
    u64 cpu_throttled_ticks = 0;
    u64 cpu_local_throttled_us = 0;
    u64 cpu_nr_bursts = 0;
    u64 cpu_burst_ticks_used = 0;
    lib::Atomic<u64> cpu_shares{MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT};
    lib::Atomic<bool> cpu_idle_request{false};
    u64 cpu_uclamp_min_percent = 0;
    u64 cpu_uclamp_max_percent = MINIOS_PROC_CONTAINER_CGROUP_CPU_UCLAMP_PERCENT_SCALE;
    // Same generation convention as cpu_epoch. pids_current tracks the
    // subtree even while the controller is absent, for re-delegation and PSI.
    lib::Atomic<u64> pids_epoch{1};
    [[nodiscard]] bool pids_delegated() const { return (this->pids_epoch.load() & 1) != 0; }
    bool pids_max_set = false;
    u64 pids_max = 0;
    u64 pids_current = 0;
    u64 pids_peak = 0;
    u64 pids_events = 0;
    u64 pids_events_local = 0;
    // Failed forks attributed to the requesting pids controller, regardless of which limit was hit.
    u64 pids_fork_failures = 0;
    CgroupCounterEvent pids_subtree_changes{};
    CgroupCounterEvent pids_local_changes{};
    // The hierarchy registry owns one reference while either wake is pending.
    lib::ListHead pids_pending_link{};
    bool pids_subtree_pending = false;
    bool pids_local_pending = false;
    lib::Atomic<bool> freeze_request{false};
    // Subtree activity and watch links are serialized by the scheduler's
    // activity lock. Poll only samples the generation and revocation bit.
    u32 live_users = 0;
    u32 parked_users = 0;
    u32 event_observers = 0;
    bool published_populated = false;
    bool published_frozen = false;
    lib::ListHead event_watch_link{};
    lib::ListHead event_pending_link{};
    lib::Atomic<u64> event_version{0};
    lib::Atomic<bool> events_revoked{false};
    sched::WaitQueueHead event_waiters{};
    lib::Atomic<bool> kill_active{false};
    u32 nr_tasks = 0;

    // Caller pins the owner. IRQ-safe, O(depth), no allocation. Checks all
    // ancestors before publishing current/peak. A rejected charge records
    // events only. Match successful charges with releases on the same owner;
    // kernel objects additionally pin their group until release_kernel.
    [[nodiscard]] bool charge_kernel(u64 bytes,
                                     mm::KernelPageKind kind = mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_SLAB);
    void release_kernel(u64 bytes, mm::KernelPageKind kind = mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_SLAB);
    // One already charged page, serialized by the cache lock. No allocation;
    // takes hierarchy locks root-to-leaf, O(depth). Does not affect limits.
    void change_cache_state(CacheState from, CacheState to);
    // Same lock order and lifetime as change_cache_state. The LRU class is
    // independent of dirty/writeback state, and does not change total usage.
    void change_cache_lru(mm::CacheLru from, mm::CacheLru to);
    // Only reclassifies existing RSS. Caller pins the group and serializes
    // mapping changes. Takes the immutable ancestor path, O(depth), no allocation.
    void change_mapped_pages(const mm::MappedPages& pages, bool added);
    // Reclassify charged anonymous mappings under the rmap lock. The space
    // pins this group. O(depth), no allocation, independent of limits.
    void change_inactive_anon(u64 pages, bool added);
    // Caller pins this group and serializes eviction or publication with
    // the swap/cache lock. Both take the charge path, O(depth), no allocation.
    // The age is local to this group. A refault under a different owner
    // still counts, but cannot use the original owner's activation window.
    [[nodiscard]] u64 record_eviction(bool reclaimed_shadow_node);
    [[nodiscard]] bool record_refault(RefaultKind kind, u64 owner_id, u64 age, bool was_active);
    // Reserve all pages or none along the pinned owner chain. If supplied,
    // refused receives the first limiting group (borrowed while this group
    // lives), or null on success. O(depth), no allocation, IRQ-safe.
    [[nodiscard]] bool try_charge_memory(u64 pages, bool hugetlb = false, Cgroup** refused = nullptr);
    // Optional anonymous THP charge. Same locking and release as ordinary
    // memory. On refusal the caller retries one base page; no OOM event.
    [[nodiscard]] bool try_charge_transparent_huge(u64 pages);
    void uncharge_memory(u64 pages, bool hugetlb = false);
    bool try_charge_swap(u64 pages);
    // The swap lock serializes publication and final release. O(depth),
    // IRQ-safe, no allocation. A refused store leaves the reservation intact.
    // A compressed release covers exactly one slot. Raw or reserved slots
    // can be released in batches with zero compressed bytes.
    [[nodiscard]] bool try_charge_zswap(u64 compressed_bytes);
    [[nodiscard]] bool swap_writeback_allowed();
    void note_zswap_load();
    void uncharge_swap(u64 pages, u64 compressed_bytes = 0);
    void note_swap_fail();
    // Charge synthetic user ticks for the quota probe, returning whether
    // budget remains. Like charge_tick, caller pins the membership chain.
    [[nodiscard]] bool account_cpu(u64 ticks);
    // One non-idle timer sample. Returns the delay to the next period in
    // ticks. IRQ-safe, O(depth), one group lock at a time, no allocation.
    [[nodiscard]] u64 charge_tick(u64 now, bool user = true);
    // Caller pins the group and its immutable ancestors. Sample quota
    // deadlines only, O(depth), lock-free and allocation-free.
    [[nodiscard]] bool cpu_throttled(u64 now) const;
};

// Cgroup Namespace (analogous to Linux kernel/cgroup/namespace.c)
struct CgroupNamespace {
    lib::Atomic<u32> refs{1};
    char name[32]{};
    u64 id = 0;
    userns::UserNamespace* user_ns = nullptr;
    Cgroup* root = nullptr;
};

namespace container {

// 当前任务的内核分配归属。全局共享缓存不计入第一个查找者，延后写回沿用原页归属。
// 临时切换只影响当前任务，不改变其调度配额。调用者在作用域内保持 group 有效。
Cgroup* allocation_group();
class AllocationScope {
public:
    explicit AllocationScope(Cgroup* group);
    ~AllocationScope();
    AllocationScope(const AllocationScope&) = delete;
    AllocationScope& operator=(const AllocationScope&) = delete;

private:
    Cgroup* previous_;
};

// Initialize root PID/Mount namespaces and root Cgroup v2
void init();

PidNamespace* root_pid_namespace();
// Borrow parent and owner, retaining each on success. Returns one owned
// reference or null on allocation failure or nesting overflow. O(1).
PidNamespace* create_pid_ns(const char* name, PidNamespace* parent = nullptr, userns::UserNamespace* owner = nullptr);
void get_pid_ns(PidNamespace* ns);
NetworkNamespace* root_net_namespace();
NetworkNamespace* create_net_ns(const char* name, userns::UserNamespace* owner = nullptr);
void get_net_ns(NetworkNamespace* ns);
void put_net_ns(NetworkNamespace* ns);
u64 net_namespace_id(const NetworkNamespace* ns);
// 返回 task 在 ns 中的 PID；不在该命名空间或其子树中返回 0。ns 为空表示根命名空间。
u32 pid_in_namespace(const sched::Task& task, const PidNamespace* ns);
bool pid_namespace_descendant_of(const PidNamespace* child, const PidNamespace* ancestor);
MountNamespace* root_mnt_namespace();
UtsNamespace* root_uts_namespace();
// 复制当前 UTS 主机名/域名并分配新命名空间 ID；source 为空表示初始 UTS 命名空间。
UtsNamespace* clone_uts_ns(UtsNamespace* source, userns::UserNamespace* owner);
void get_uts_ns(UtsNamespace* ns);
void put_uts_ns(UtsNamespace* ns);
TimeNamespace* root_time_namespace();
// 复制时间偏移并分配新时间命名空间 ID；source 为空表示初始时间命名空间。
TimeNamespace* clone_time_ns(TimeNamespace* source, userns::UserNamespace* owner);
void get_time_ns(TimeNamespace* ns);
void put_time_ns(TimeNamespace* ns);
u64 time_namespace_id(const TimeNamespace* ns);
TimeNamespace* task_time_namespace(const sched::Task* task);
TimeNamespace* task_time_for_children_namespace(const sched::Task* task);
void seal_time_namespace(TimeNamespace* ns);
i64 read_time_namespace_offsets(TimeNamespace* ns, bool boottime);
u64 time_namespace_base_ns();
u64 time_namespace_apply_offset(u64 base_ns, i64 offset_ns);
// 全局 realtime 时钟偏移（仅影响 realtime 系列与 TAI）及每次设置递增的代次。
i64 realtime_clock_offset_ns();
u64 realtime_clock_generation();
u64 realtime_clock_ns();
void set_realtime_clock_ns(u64 clock_ns);
i64 write_time_namespace_offsets(TimeNamespace* ns, const sched::Credentials& writer, const char* text, usize length);
// 借用宿主镜像，创建独立 OverlayFS 和 tmpfs 上层。失败返回空。
// 子任务继承同一个视图。最后一次 put 前须关闭所有句柄，退出清理与缓存和文件数成正比。
MountNamespace* create_mnt_ns(const char* name, const char* root_path);
// 复制当前挂载视图并分配新命名空间 ID；source 为空表示初始挂载命名空间。
// 新命名空间与 source 共享只读/私有后备视图，最后一个命名空间释放时才回收私有上层。
MountNamespace* clone_mnt_ns(const MountNamespace* source, userns::UserNamespace* owner);
void get_mnt_ns(MountNamespace* ns);
// Borrow the starting namespace and credentials. Return one owned reference
// to the next/previous visible namespace, or null at the end. No allocation;
// scans at most the live namespace list under its registry lock.
[[nodiscard]] MountNamespace* adjacent_mnt_ns(MountNamespace& start, const sched::Credentials& caller, bool previous);
// Zero selects the calling thread's namespace. Other namespaces require
// administration rights in their owner. Return a retained reference or null
// for both hidden and absent IDs. O(namespaces + user depth), no allocation.
[[nodiscard]] MountNamespace* lookup_mnt_ns(const sched::Task& caller, u64 id);
// 资源不足或组表已满时返回空指针。调用者在所有任务退出且不再引用该组后销毁。
Cgroup* root_cgroup();
u32 cgroup_available_controllers(const Cgroup* group);
i64 cgroup_update_subtree_control(Cgroup* group, u32 enable, u32 disable);
bool cgroup_is_kill_active(const Cgroup* group);
bool cgroup_is_descendant(const Cgroup* group, const Cgroup* ancestor);
enum class PageFaultKind : u8 {
    MINIOS_PROC_MEMORY_FAULT_MINOR,
    MINIOS_PROC_MEMORY_FAULT_FILE_READ,
    MINIOS_PROC_MEMORY_FAULT_SWAP_IN,
    MINIOS_PROC_MEMORY_FAULT_THP,
};
// Owner is pinned by the address space or swap slot. Null denotes root.
// IRQ-safe, O(depth), no allocation. Call after publishing the translation.
void note_page_fault(Cgroup* owner, PageFaultKind kind);
void note_swap_out(Cgroup* owner);

/// One synchronous scan across file and anonymous pages. Borrow the target
/// (null for global reclaim) and each owner for the duration of its use.
/// Single caller; checks take the registry and one group lock at a time,
/// visit at most the target subtree and allocate no memory.
class MemoryReclaim {
public:
    explicit MemoryReclaim(const Cgroup* root = nullptr)
            : MemoryReclaim(root, root ? mm::ReclaimMode::MINIOS_MM_RECLAIM_PROACTIVE_MODE
                                       : mm::ReclaimMode::MINIOS_MM_RECLAIM_DIRECT_MODE) {}
    MemoryReclaim(const Cgroup* root, mm::ReclaimMode mode) : root_(root), mode_(mode) {}
    [[nodiscard]] const Cgroup* root() const { return this->root_; }
    /// Reject outside groups and any eviction that would breach memory.min.
    [[nodiscard]] bool allows(const Cgroup* owner, u64 charges = 1);
    /// After ordinary candidates run out, allow one pass over memory.low pages.
    [[nodiscard]] bool retry_low();
    /// Count eligible attempts and successes before dropping the owner's
    /// last reference. IRQ-safe, O(depth), never takes the registry lock.
    void note_scan(Cgroup* owner) const;
    void note_eviction(Cgroup* owner) const;

private:
    const Cgroup* root_;
    mm::ReclaimMode mode_;
    [[nodiscard]] ReclaimEvents& counters(Cgroup& group) const;
    bool skipped_low_ = false;
    bool reclaim_low_ = false;
};
struct DescendantCounts {
    usize live = 0;
    usize dying = 0;
};
// Consistent snapshot under the registry lock. Caller pins the group.
// Visits only the live subtree, uses no heap storage.
[[nodiscard]] DescendantCounts cgroup_descendants(const Cgroup& group);
// Caller pins the group. Sample subtree runtime and the group's own
// bandwidth counters under one lock. O(1), no allocation. now is in ticks.
[[nodiscard]] CgroupCpuStats cgroup_cpu_stats(Cgroup& group, u64 now);
// 设置组调度控制项；weight 对应 cpu.weight，shares 直接保持 Linux nice 表权重。
[[nodiscard]] u64 cgroup_cpu_weight_value(const Cgroup* group);
[[nodiscard]] i64 cgroup_cpu_weight_nice_value(const Cgroup* group);
// Borrow one CPU controller incarnation. Callers pin the group. Each
// setter checks the generation under the group lock before modifying it.
// Stale handles return -ENODEV; invalid input leaves the controller intact.
// Weight and idle updates refresh task weights after unlocking, O(tasks *
// depth); bandwidth and clamp updates are O(1). No heap allocation.
struct CpuControl {
    Cgroup& group;
    u64 epoch;
    [[nodiscard]] bool current_locked() const {
        return (this->epoch & 1) && this->epoch == this->group.cpu_epoch.load();
    }
};
[[nodiscard]] i64 cgroup_set_cpu_weight(CpuControl control, u64 weight);
[[nodiscard]] i64 cgroup_set_cpu_weight_nice(CpuControl control, i64 nice);
[[nodiscard]] i64 cgroup_set_cpu_idle(CpuControl control, i64 idle);
// Zero quota disables the limit. Zero period preserves the existing value.
// Validate against the current burst and commit under one group lock.
// Returns -EINVAL without mutation on failure. O(1), caller pins group.
[[nodiscard]] i64 cgroup_set_cpu_limits(CpuControl control, u64 quota_us, u64 period_us);
[[nodiscard]] i64 cgroup_set_cpu_burst(CpuControl control, u64 burst_us);
[[nodiscard]] i64 cgroup_set_cpu_uclamp(CpuControl control, bool minimum, u64 percent);
// 以采样结束时任务所在组为起点，逐级累计到启用 PSI 的祖先。耗时 O(层数)，不分配。
// full 计入 some；同步块 I/O 仅在子树只有一个任务时计 full。调用者不得持有组锁。
void cgroup_note_pressure(sched::Task& task, PressureResource resource, u64 some_us, u64 full_us);
// 开关仅影响本组，保留历史统计并刷新所有挂载上的可见性。以下操作借用组引用，
// 在组锁下完成，无分配、常数时间。快照的平均值单位为百分之一百分点。
void cgroup_set_pressure(Cgroup& group, bool enabled);
[[nodiscard]] CgroupPressureSnapshot cgroup_pressure_snapshot(Cgroup& group, PressureResource resource);
// Sample the selected cumulative counter and enabled bit under one group
// lock, without advancing averages. O(1), no allocation, safe from an IRQ.
[[nodiscard]] u64 cgroup_pressure_total(Cgroup& group, PressureResource resource, bool full, bool& enabled);
enum class OomAction : u8 { kExit, kExitGroup, kRetry };
// Current faulting task, no locks. Its mm pins the refusing ancestor, or
// null denotes global pressure. Group kills may not exceed that subtree.
// kRetry leaves the protected caller alive. O(tasks * depth), no allocation.
[[nodiscard]] OomAction cgroup_handle_oom(sched::Task& task, Cgroup* limiting = nullptr);
// Account a selected victim and apply its group policy after dropping the
// registry. Borrow its pinned charge owner and optional limiting ancestor.
// May visit all tasks and their ancestors; no allocation.
[[nodiscard]] OomAction finish_oom_kill(Cgroup* owner, Cgroup* limiting);
// 根据任务所属 cgroup 层级重新计算有效调度权重与 idle 标记。
void cgroup_refresh_task_weight(sched::Task& task);
void cgroup_refresh_all_task_weights();
// Registry-serialized snapshots, O(depth), no allocation. Effective memory
// nodes consist of node 0 on this UMA machine. An empty request inherits.
[[nodiscard]] arch::CpuMask cpuset_mask(const Cgroup& group, bool memory, bool effective);
// Snapshot exclusive CPU requests and grants, the root isolation list, or
// partition state under the registry lock. No allocation or borrowed group data.
[[nodiscard]] arch::CpuMask cpuset_exclusive(const Cgroup& group, bool effective);
[[nodiscard]] arch::CpuMask cpuset_isolated();
// If requested, version is sampled with the rendered status so a later
// change cannot be acknowledged by an earlier read.
[[nodiscard]] CpusetPartitionStatus cpuset_partition(const Cgroup& group, u64& version);
// Changes membership constraints for the whole subtree, then updates tasks
// without holding the registry lock. Returns a negative Linux errno on failure.
[[nodiscard]] i64 cpuset_configure(Cgroup& group, bool memory, const arch::CpuMask& request);
// Membership and partition updates rebuild grants before refreshing tasks.
// A negative errno leaves the configuration unchanged. An infeasible mode
// is retained with its diagnostic. Work is bounded by the tree and task limits.
[[nodiscard]] i64 cpuset_set_exclusive(Cgroup& group, const arch::CpuMask& request);
[[nodiscard]] i64 cpuset_set_partition(Cgroup& group, CpusetPartition mode, bool remote_allowed, u64 epoch);
// Refresh the task's scheduling mask on publication or migration. No allocation.
void refresh_task_cpus(sched::Task& task);
// Per-thread requests persist across fork and cpuset changes. Reject empty
// intersections without changing the task. Caller validates permissions.
[[nodiscard]] bool set_task_cpus(sched::Task& task, const arch::CpuMask& request);
// Snapshot the effective online set. O(online CPUs), no allocation.
[[nodiscard]] arch::CpuMask task_cpus(const sched::Task& task);
void cgroup_kill_all(Cgroup* group);
Cgroup* create_cgroup(const char* name, u64 mem_max_pages, u64 cpu_quota_ticks);
// 各释放一个持有引用。最后一个引用撤销注册并释放对象。
void destroy_cgroup(Cgroup* group);
void put_pid_ns(PidNamespace* ns);
void put_mnt_ns(MountNamespace* ns);
// Bind the initial kernel task of a fresh, private child of the root PID
// namespace. No other task may access the new namespace yet. O(1), no
// allocation. The task holds all three references until detach.
void attach(sched::Task& task, PidNamespace& pid, MountNamespace& mount, Cgroup& group);
// Unpublished child only. With a pinned explicit target, check migration
// policy before reserving pids and membership. Returns 0 with references
// owned by child (release via detach), or negative errno without references.
// No allocation. Takes the hierarchy lock before parent membership. PID
// numbers are assigned later, during scheduler publication.
[[nodiscard]] i64 inherit(sched::Task& child, const sched::Task* parent, Cgroup* target = nullptr,
                          bool enforce_pids_limit = false);
// Recheck an explicit placement under the task registry just before publication.
// The child owns its reservation. Takes the hierarchy lock, walks ancestors
// without allocation and returns 0 or negative errno. Does not change counts.
[[nodiscard]] i64 check_child_placement(const sched::Task& parent, const sched::Task& child);
void detach(sched::Task& task);

// Owned references prepared for clone, unshare or setns. A null field
// leaves that namespace unchanged. Consume at publication, or release the
// entire set with release_clone_namespaces on failure.
struct CloneNamespaces {
    userns::UserNamespace* user_ns = nullptr;
    PidNamespace* pid_ns = nullptr;
    MountNamespace* mnt_ns = nullptr;
    UtsNamespace* uts_ns = nullptr;
    IpcNamespace* ipc_ns = nullptr;
    NetworkNamespace* net_ns = nullptr;
    TimeNamespace* time_ns = nullptr;
    CgroupNamespace* cgroup_ns = nullptr;
};
void release_clone_namespaces(CloneNamespaces& namespaces);
// 用集合中的命名空间替换未发布子任务的继承值，并转移其非用户命名空间引用。
// 用户命名空间由发布进程凭据时接管。
void attach_child_namespaces(sched::Task& child, CloneNamespaces& namespaces);

// Format active Cgroups & Namespaces for /proc/cgroups
usize format_proc_cgroups(char* buf, usize cap);

// 同步教学实验，调用者必须允许阻塞。创建临时命名空间和资源组，等待测试任务退出后释放。
// 探针先申请 8 页并消耗 5 tick。零配额验证无限制，有限配额还需验证超限拒绝。
// 返回值同时覆盖 PID、路径和配额实验。不同演示的写入保留在各自的上层。
bool run_container_demo(const char* name = "box0", u64 mem_limit_pages = 16, u64 cpu_quota_ticks = 20,
                        bool verbose = true);

// 对加锁后的注册表取快照，包含根组。常数时间，无分配。
usize group_count();
CgroupNamespace* root_cgroup_namespace();
CgroupNamespace* create_cgroup_namespace(Cgroup* root, userns::UserNamespace* owner);
void get_cgroup_namespace(CgroupNamespace* ns);
void put_cgroup_namespace(CgroupNamespace* ns);
u64 cgroup_namespace_id(const CgroupNamespace* ns);
CgroupNamespace* task_cgroup_namespace(const sched::Task* task);
usize format_proc_pid_cgroup(const sched::Task* task, char* out, usize capacity);
// 增加一个组引用；根组不需要引用计数。
void get_cgroup(Cgroup* group);
// 返回子组并持有一个调用者引用（释放用 destroy_cgroup）；未找到返回空。
Cgroup* cgroup_lookup_child(Cgroup* parent, const char* name);
// 修改创建上限与检查祖先额度、挂接新组在注册表锁下串行执行；不删除已有组。
void cgroup_set_hierarchy_limit(Cgroup& group, bool depth, u32 limit);
// 创建层级子组；成功后层级持有基础引用，同时返回一个调用者引用。失败返回空，
// limited 非空时指示是否因祖先额度或内部深度上限被拒绝。最多扫描每层的子树一次。
Cgroup* cgroup_create_child(Cgroup* parent, const char* name, bool* limited = nullptr);
// 删除空且无任务的子组并释放层级基础引用。
bool cgroup_remove_child(Cgroup* parent, const char* name);
using CgroupChildVisitor = void (*)(void* context, const char* name, u64 id);
usize visit_cgroup_children(const Cgroup* parent, usize skip, usize limit, CgroupChildVisitor visitor, void* context);
// 返回从 root 到 group 的相对路径（以 '/' 开头）；group 不在 root 子树返回 0。
usize format_cgroup_relative_path(const Cgroup* root, const Cgroup* group, char* out, usize capacity);
const lib::Atomic<u64>* cgroup_hierarchy_version();
// Caller pins target. Select a visible live user TID (0 means caller), then
// move that thread or all live members under the task registry. Validate all
// sources before committing. No allocation, negative errno on rejection.
[[nodiscard]] i64 cgroup_move_pid(const sched::Task& caller, Cgroup* target, u32 pid, bool threads_only);
// Internal fixtures only. The caller owns the task exclusively.
void assign_task_cgroup(sched::Task& task, Cgroup* target);
// cgroup v2 线程模式类型（domain/domain threaded/domain invalid/threaded）与单向 threaded 切换。
[[nodiscard]] const char* cgroup_type_name(const Cgroup* group);
[[nodiscard]] bool cgroup_is_threaded(const Cgroup* group);
[[nodiscard]] Cgroup* cgroup_thread_domain(Cgroup* group);
i64 cgroup_set_threaded(Cgroup* group);
/// Global cgroup2 flags; publish after a successful mount/remount in the
/// initial cgroup namespace. Atomic snapshots, O(1), no allocation.
[[nodiscard]] u32 cgroup_mount_flags();
[[nodiscard]] bool cgroup_nsdelegate_enabled();
void set_cgroup_mount_flags(u32 flags);

// 计算 swap 用量超过 memory.swap.high 时的限流 tick 数（HZ=100，单次最多 2 秒）。
[[nodiscard]] u64 swap_high_delay_ticks(u64 usage_pages, u64 high_pages, u64 charged_pages);
// 供返回用户态路径消费当前任务累计的超限计费页数并返回应睡眠 tick 数。
[[nodiscard]] u64 take_swap_high_delay_ticks(sched::Task& task);
// 在返回用户态路径按 memory.swap.high 限流可被终止信号打断地睡眠。
void throttle_swap_high(sched::Task& task);
// 计算内存用量超过 memory.high 时的限流 tick 数、消费当前任务待限流批次并限流。
[[nodiscard]] u64 memory_high_delay_ticks(u64 usage_pages, u64 high_pages, u64 charged_pages);
[[nodiscard]] u64 take_memory_high_delay_ticks(sched::Task& task);
void throttle_memory_high(sched::Task& task);
// Current task only, at the return-to-user boundary with no device or filesystem
// locks held. Reserve once per ancestor; stop on exit, migration or limit change.
void throttle_io(sched::Task& task);
/// Borrow a pinned dirtier. Return the maximum outstanding I/O deadline on
/// its immutable parent chain. O(depth), one group lock at a time, no allocation.
[[nodiscard]] u64 writeback_ready_us(const Cgroup& owner);
// All operations run under the hierarchy lock, O(depth) without allocation.
// Each success returns a separate owned charge for the current domain
// (fallback for unpublished spaces); failures return null. A task can
// migrate between mmap and fault. Release consumes both references.
[[nodiscard]] Cgroup* reserve_hugetlb(sched::Task* task, Cgroup* fallback);
[[nodiscard]] Cgroup* fault_hugetlb(sched::Task* task, Cgroup* fallback, bool& accounted);
void release_hugetlb(Cgroup* reservation, Cgroup* resident, bool accounted);
[[nodiscard]] HugeTlbState hugetlb_snapshot(const Cgroup& group);
void set_hugetlb_limit(Cgroup& group, bool reservation, u64 pages);

}  // namespace container
}  // namespace proc
