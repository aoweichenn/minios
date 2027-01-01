#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <proc/container.hpp>
#include <proc/detail/cpuset.hpp>
#include <proc/detail/io_dispatch.hpp>
#include <proc/detail/namespace_id.hpp>
#include <proc/ipc.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sched/task.hpp>

namespace proc {

namespace {
lib::Atomic<i64> g_realtime_offset_ns{0};
lib::Atomic<u64> g_realtime_generation{0};
constexpr u64 MINIOS_PROC_CONTAINER_PSI_US_PER_SECOND = 1'000'000ULL;
constexpr u64 MINIOS_PROC_CONTAINER_PSI_FRACTION_BITS = 31ULL;
constexpr u64 MINIOS_PROC_CONTAINER_PSI_FIXED_ONE = 1ULL << MINIOS_PROC_CONTAINER_PSI_FRACTION_BITS;
constexpr u64 MINIOS_PROC_CONTAINER_PSI_TAU10_US = 10ULL * MINIOS_PROC_CONTAINER_PSI_US_PER_SECOND;
constexpr u64 MINIOS_PROC_CONTAINER_PSI_TAU60_US = 60ULL * MINIOS_PROC_CONTAINER_PSI_US_PER_SECOND;
constexpr u64 MINIOS_PROC_CONTAINER_PSI_TAU300_US = 300ULL * MINIOS_PROC_CONTAINER_PSI_US_PER_SECOND;
constexpr u64 MINIOS_PROC_CONTAINER_PSI_HUNDREDTHS_MAX = 10'000ULL;
constexpr u64 MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_PRECISION_SHIFT = 20ULL;
constexpr u64 MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_SCALING_SHIFT = 14ULL;
constexpr u64 MINIOS_PROC_CONTAINER_SWAP_HIGH_CHARGE_BATCH_PAGES = 64ULL;
constexpr u64 MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_MAX_TICKS = 2ULL * arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
constexpr u64 MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_SKIP_DIVISOR = 100ULL;
constexpr u64 MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_SKIP_TICKS =
    arch::timer::MINIOS_ARCH_TIMER_TICK_HZ / MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_SKIP_DIVISOR;
constexpr u64 MINIOS_PROC_CONTAINER_SWAP_HIGH_OVERAGE_LIMIT = 1ULL << 21;
constexpr u64 MINIOS_PROC_CONTAINER_MEMORY_HIGH_DELAY_SKIP_DIVISOR = 100ULL;
constexpr u64 MINIOS_PROC_CONTAINER_MEMORY_HIGH_DELAY_SKIP_TICKS =
    arch::timer::MINIOS_ARCH_TIMER_TICK_HZ / MINIOS_PROC_CONTAINER_MEMORY_HIGH_DELAY_SKIP_DIVISOR;

u64 pressure_add_saturating(u64 left, u64 right) {
    return right > UINT64_MAX - left ? UINT64_MAX : left + right;
}

// floor(claim * min(budget, total) / total). Used for protection shares
// and the fractional part of large I/O reservations.
u64 capped_share(u64 claim, u64 total, u64 budget) {
    if (total <= budget || !claim) {
        return claim;
    }
    if (budget <= UINT64_MAX / claim) {
        return claim * budget / total;
    }
    // Exact floor(claim * budget / total) without a 128-bit division runtime.
    constexpr usize MINIOS_PROC_CONTAINER_SHARE_PRODUCT_BITS = sizeof(u64) * __CHAR_BIT__;
    u64 quotient = 0;
    u64 remainder = 0;
    for (auto bit = MINIOS_PROC_CONTAINER_SHARE_PRODUCT_BITS; bit; --bit) {
        quotient <<= 1;
        if (remainder >= total - remainder) {
            remainder -= total - remainder;
            ++quotient;
        } else {
            remainder += remainder;
        }
        if ((claim >> (bit - 1)) & 1) {
            if (remainder >= total - budget) {
                remainder -= total - budget;
                ++quotient;
            } else {
                remainder += budget;
            }
        }
    }
    return quotient;
}

u64 pressure_mul_q31(u64 left, u64 right) {
    return (left * right) >> MINIOS_PROC_CONTAINER_PSI_FRACTION_BITS;
}

u64 pressure_fraction_q31(u64 numerator, u64 denominator) {
    if (!numerator || !denominator) {
        return 0;
    }
    if (numerator >= denominator) {
        return MINIOS_PROC_CONTAINER_PSI_FIXED_ONE;
    }
    u64 result = 0;
    u64 remainder = numerator;
    const auto fraction_bits = static_cast<usize>(MINIOS_PROC_CONTAINER_PSI_FRACTION_BITS);
    for (usize bit = 0; bit < fraction_bits; ++bit) {
        const auto shift = fraction_bits - 1 - bit;
        remainder <<= 1;
        if (remainder >= denominator) {
            remainder -= denominator;
            result |= 1ULL << shift;
        }
    }
    return result;
}

u64 pressure_decay_base_q31(u64 tau_us) {
    return MINIOS_PROC_CONTAINER_PSI_FIXED_ONE - MINIOS_PROC_CONTAINER_PSI_FIXED_ONE / tau_us;
}

u64 pressure_pow_q31(u64 base, u64 exponent) {
    u64 result = MINIOS_PROC_CONTAINER_PSI_FIXED_ONE;
    while (exponent) {
        if ((exponent & 1ULL) != 0) {
            result = pressure_mul_q31(result, base);
        }
        base = pressure_mul_q31(base, base);
        exponent >>= 1;
    }
    return result;
}

void pressure_update_window(u64& average, u64 elapsed_us, u64 active_q31, u64 tau_us) {
    const auto decay = pressure_pow_q31(pressure_decay_base_q31(tau_us), elapsed_us);
    const auto kept = pressure_mul_q31(average, decay);
    const auto added = pressure_mul_q31(active_q31, MINIOS_PROC_CONTAINER_PSI_FIXED_ONE - decay);
    average = kept + added;
}

void pressure_flush_locked(CgroupPressure& pressure, u64 now_us) {
    const auto pending =
        pressure.some_pending_us > pressure.full_pending_us ? pressure.some_pending_us : pressure.full_pending_us;
    if (!pressure.last_update_us) {
        pressure.last_update_us = now_us > pending ? now_us - pending : 0;
    }
    auto elapsed_us = now_us > pressure.last_update_us ? now_us - pressure.last_update_us : 0;
    if (!elapsed_us) {
        if (!pending) {
            return;
        }
        elapsed_us = pending;
    }
    const auto some_q31 = pressure_fraction_q31(pressure.some_pending_us, elapsed_us);
    const auto full_q31 = pressure_fraction_q31(pressure.full_pending_us, elapsed_us);
    pressure_update_window(pressure.some.avg10_q31, elapsed_us, some_q31, MINIOS_PROC_CONTAINER_PSI_TAU10_US);
    pressure_update_window(pressure.some.avg60_q31, elapsed_us, some_q31, MINIOS_PROC_CONTAINER_PSI_TAU60_US);
    pressure_update_window(pressure.some.avg300_q31, elapsed_us, some_q31, MINIOS_PROC_CONTAINER_PSI_TAU300_US);
    pressure_update_window(pressure.full.avg10_q31, elapsed_us, full_q31, MINIOS_PROC_CONTAINER_PSI_TAU10_US);
    pressure_update_window(pressure.full.avg60_q31, elapsed_us, full_q31, MINIOS_PROC_CONTAINER_PSI_TAU60_US);
    pressure_update_window(pressure.full.avg300_q31, elapsed_us, full_q31, MINIOS_PROC_CONTAINER_PSI_TAU300_US);
    pressure.some_pending_us = 0;
    pressure.full_pending_us = 0;
    pressure.last_update_us = now_us;
}

void reset_pressure_locked(CgroupPressure& pressure, u64 now_us) {
    pressure = CgroupPressure{};
    pressure.last_update_us = now_us;
}

CgroupPressure& pressure_for(Cgroup& group, PressureResource resource) {
    if (resource == PressureResource::MINIOS_PROC_CONTAINER_PSI_IRQ_RESOURCE) {
        return group.irq_pressure;
    }
    if (resource == PressureResource::MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE) {
        return group.io_pressure;
    }
    return resource == PressureResource::MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE ? group.memory_pressure
                                                                                   : group.cpu_pressure;
}

void note_pressure_locked(Cgroup& group, PressureResource resource, u64 some_us, u64 full_us, u64 now_us) {
    auto& pressure = pressure_for(group, resource);
    if (resource == PressureResource::MINIOS_PROC_CONTAINER_PSI_IRQ_RESOURCE) {
        // IRQ has only a full state. Accumulate at interrupt exit and amortize
        // fixed-point window updates; reads and switch changes flush sooner.
        constexpr u64 MINIOS_PROC_CONTAINER_PSI_IRQ_FLUSH_US = 100000;
        pressure.full_total_us = pressure_add_saturating(pressure.full_total_us, full_us);
        pressure.full_pending_us = pressure_add_saturating(pressure.full_pending_us, full_us);
        if (now_us - pressure.last_update_us >= MINIOS_PROC_CONTAINER_PSI_IRQ_FLUSH_US) {
            pressure_flush_locked(pressure, now_us);
        }
        return;
    }
    const auto normalized_some = some_us > full_us ? some_us : full_us;
    pressure.some_total_us = pressure_add_saturating(pressure.some_total_us, normalized_some);
    pressure.full_total_us = pressure_add_saturating(pressure.full_total_us, full_us);
    pressure.some_pending_us = pressure_add_saturating(pressure.some_pending_us, normalized_some);
    pressure.full_pending_us = pressure_add_saturating(pressure.full_pending_us, full_us);
    pressure_flush_locked(pressure, now_us);
}

u32 pressure_hundredths_from_q31(u64 average_q31) {
    const auto scaled = average_q31 * MINIOS_PROC_CONTAINER_PSI_HUNDREDTHS_MAX;
    const auto rounded = scaled + MINIOS_PROC_CONTAINER_PSI_FIXED_ONE / 2;
    const auto hundredths = rounded >> MINIOS_PROC_CONTAINER_PSI_FRACTION_BITS;
    return hundredths > MINIOS_PROC_CONTAINER_PSI_HUNDREDTHS_MAX
               ? static_cast<u32>(MINIOS_PROC_CONTAINER_PSI_HUNDREDTHS_MAX)
               : static_cast<u32>(hundredths);
}

bool local_memory_events() {
    return (container::cgroup_mount_flags() & MINIOS_PROC_CONTAINER_MOUNT_MEMORY_LOCALEVENTS_FLAG) != 0;
}

}  // namespace

void IoUsage::add(bool write, u64 bytes, u64 operations) {
    auto& volume = write ? this->write_bytes : this->read_bytes;
    auto& count = write ? this->writes : this->reads;
    volume = pressure_add_saturating(volume, bytes);
    count = pressure_add_saturating(count, operations);
}

void IoLimiter::configure(const IoLimits& limits) {
    if (this->limits_ == limits) {
        return;
    }
    this->limits_ = limits;
    ++this->generation_;
    this->read_bytes_until_us_ = 0;
    this->write_bytes_until_us_ = 0;
    this->reads_until_us_ = 0;
    this->writes_until_us_ = 0;
}

u64 IoLimiter::writeback_ready_us() const {
    const auto read =
        this->read_bytes_until_us_ > this->reads_until_us_ ? this->read_bytes_until_us_ : this->reads_until_us_;
    const auto write =
        this->write_bytes_until_us_ > this->writes_until_us_ ? this->write_bytes_until_us_ : this->writes_until_us_;
    return read > write ? read : write;
}

u64 IoLimiter::reserve(const IoUsage& usage, u64 now_us) {
    u64 deadline = 0;
    const auto reserve_one = [&](u64 units, u64 per_second, u64& until_us) {
        if (!units || !per_second) {
            return;
        }
        constexpr u64 MINIOS_PROC_CONTAINER_IO_US_PER_SECOND = 1'000'000;
        const auto whole = units / per_second;
        const auto remainder = units % per_second;
        u64 duration_us = UINT64_MAX;
        if (whole <= UINT64_MAX / MINIOS_PROC_CONTAINER_IO_US_PER_SECOND) {
            const auto seconds_us = whole * MINIOS_PROC_CONTAINER_IO_US_PER_SECOND;
            u64 fraction_us = 0;
            if (remainder <= UINT64_MAX / MINIOS_PROC_CONTAINER_IO_US_PER_SECOND) {
                const auto fraction = remainder * MINIOS_PROC_CONTAINER_IO_US_PER_SECOND;
                fraction_us = fraction / per_second + (fraction % per_second != 0);
            } else {
                // ceil(scale * r / d) = scale - floor(scale * (d - r) / d).
                fraction_us = MINIOS_PROC_CONTAINER_IO_US_PER_SECOND -
                              capped_share(per_second - remainder, per_second, MINIOS_PROC_CONTAINER_IO_US_PER_SECOND);
            }
            duration_us = pressure_add_saturating(seconds_us, fraction_us);
        }
        until_us = pressure_add_saturating(until_us > now_us ? until_us : now_us, duration_us);
        if (deadline < until_us) {
            deadline = until_us;
        }
    };
    reserve_one(usage.read_bytes, this->limits_.rbps, this->read_bytes_until_us_);
    reserve_one(usage.write_bytes, this->limits_.wbps, this->write_bytes_until_us_);
    reserve_one(usage.reads, this->limits_.riops, this->reads_until_us_);
    reserve_one(usage.writes, this->limits_.wiops, this->writes_until_us_);
    return deadline;
}

namespace {
u64 throttled_ticks_locked(const Cgroup& group, u64 now) {
    const auto until = group.cpu_blocked_until.load();
    const auto end = now < until ? now : until;
    const auto elapsed = end > group.cpu_blocked_since ? end - group.cpu_blocked_since : 0;
    return pressure_add_saturating(group.cpu_throttled_ticks, elapsed);
}

void end_throttle_locked(Cgroup& group, u64 now) {
    group.cpu_throttled_ticks = throttled_ticks_locked(group, now);
    group.cpu_blocked_until.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

void refill_cpu_locked(Cgroup& group, u64 now) {
    const auto periods = (now - group.period_start) / group.cpu_period_ticks;
    if (!periods) {
        return;
    }
    end_throttle_locked(group, now);
    if (periods > 1) {
        // At least one completely idle period; burst never exceeds quota.
        group.cpu_burst_credits_ticks = group.cpu_burst_ticks;
    } else if (group.cpu_used_ticks > group.cpu_quota_ticks) {
        const auto extra = group.cpu_used_ticks - group.cpu_quota_ticks;
        const auto credits = group.cpu_burst_credits_ticks;
        group.cpu_burst_credits_ticks = extra >= credits ? 0 : credits - extra;
    } else {
        const auto unused = group.cpu_quota_ticks - group.cpu_used_ticks;
        const auto room = group.cpu_burst_ticks - group.cpu_burst_credits_ticks;
        group.cpu_burst_credits_ticks += unused < room ? unused : room;
    }
    group.period_start += periods * group.cpu_period_ticks;
    group.cpu_used_ticks = 0;
    group.cpu_periods = pressure_add_saturating(group.cpu_periods, periods);
}

u64 charge_bandwidth_locked(Cgroup& group, u64 now) {
    if (!group.cpu_quota_ticks) {
        return 0;
    }
    // Another hart can advance the period after this timer sample.
    if (now < group.period_start) {
        now = group.period_start;
    }
    refill_cpu_locked(group, now);
    group.cpu_used_ticks = pressure_add_saturating(group.cpu_used_ticks, 1);
    const auto allowed = pressure_add_saturating(group.cpu_quota_ticks, group.cpu_burst_credits_ticks);
    if (group.cpu_used_ticks > group.cpu_quota_ticks && group.cpu_used_ticks <= allowed) {
        if (group.cpu_used_ticks - group.cpu_quota_ticks == 1) {
            group.cpu_nr_bursts = pressure_add_saturating(group.cpu_nr_bursts, 1);
        }
        group.cpu_burst_ticks_used = pressure_add_saturating(group.cpu_burst_ticks_used, 1);
    }
    if (group.cpu_used_ticks < allowed) {
        return 0;
    }
    const auto deadline = pressure_add_saturating(group.period_start, group.cpu_period_ticks);
    if (!group.cpu_blocked_until.load()) {
        group.cpu_throttles = pressure_add_saturating(group.cpu_throttles, 1);
        group.cpu_blocked_since = now;
        group.cpu_blocked_until.store(deadline, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }
    return deadline - now;
}
}  // namespace

bool Cgroup::account_cpu(u64 ticks) {
    auto allowed = true;
    for (auto* group = this; group; group = group->memory_parent) {
        sync::IrqLockGuard guard(group->lock);
        group->cpu_user_ticks = pressure_add_saturating(group->cpu_user_ticks, ticks);
        group->cpu_used_ticks = pressure_add_saturating(group->cpu_used_ticks, ticks);
        const auto limit = pressure_add_saturating(group->cpu_quota_ticks, group->cpu_burst_credits_ticks);
        if (group->cpu_quota_ticks && group->cpu_used_ticks >= limit) {
            group->cpu_throttles = pressure_add_saturating(group->cpu_throttles, 1);
            allowed = false;
        }
    }
    return allowed;
}

u64 Cgroup::charge_tick(u64 now, bool user) {
    u64 delay = 0;
    for (auto* group = this; group; group = group->memory_parent) {
        sync::IrqLockGuard guard(group->lock);
        auto& counter = user ? group->cpu_user_ticks : group->cpu_system_ticks;
        counter = pressure_add_saturating(counter, 1);
        const auto wait = charge_bandwidth_locked(*group, now);
        if (wait > delay) {
            delay = wait;
        }
    }
    return delay;
}

bool Cgroup::cpu_throttled(u64 now) const {
    for (auto* group = this; group; group = group->memory_parent) {
        if (group->cpu_blocked_until.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) > now) {
            return true;
        }
    }
    return false;
}

// 挂载命名空间共享同一棵视图树；只有创建私有 OverlayFS 时 owned 才在最后一个持有者退出时释放。
struct MountBacking {
    lib::Atomic<u32> refs{1};
    fs::Dentry* root = nullptr;
    fs::Superblock* upper = nullptr;
    bool owned = false;
};

namespace container {

Cgroup* allocation_group() {
    const auto* const task = sched::current();
    return task ? task->allocation_group : nullptr;
}

AllocationScope::AllocationScope(Cgroup* group) : previous_(allocation_group()) {
    sched::current()->allocation_group = group;
}

AllocationScope::~AllocationScope() {
    sched::current()->allocation_group = this->previous_;
}

namespace {

constexpr usize MINIOS_PROC_CONTAINER_CGROUP_LIMIT = 1024;
constexpr i64 MINIOS_PROC_CONTAINER_TIME_EACCES_CODE = -13;
constexpr i64 MINIOS_PROC_CONTAINER_TIME_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_CONTAINER_TIME_ERANGE_CODE = -34;
constexpr usize MINIOS_PROC_CONTAINER_TIME_OFFSETS_WRITE_LIMIT = 512;
constexpr u64 MINIOS_PROC_CONTAINER_TIME_MAX_OFFSET_SECONDS =
    MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS / MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND;

sync::IrqSpinLock g_ct_lock;
PidNamespace g_root_pid_ns{};
sync::IrqSpinLock g_mnt_ns_lock;
NetworkNamespace g_root_net_ns{};
UtsNamespace g_root_uts_ns{};
TimeNamespace g_root_time_ns{};
MountNamespace g_root_mnt_ns{};
Cgroup g_root_cgroup{};
arch::CpuMask g_isolated_cpus{};
constinit lib::ListHead g_partition_changes;
constinit lib::ListHead g_pids_changes;
CgroupNamespace g_root_cgroup_namespace{};
Cgroup* g_cgroups[MINIOS_PROC_CONTAINER_CGROUP_LIMIT]{};
usize g_num_cgroups = 0;
lib::Atomic<u64> g_cgroup_hierarchy_version{1};
lib::Atomic<u64> g_next_cgroup_id{2};
lib::Atomic<u32> g_cgroup_mount_flags{0};

void account_task(sched::Task& task, PressureResource resource, u64 some_us, u64 full_us,
                  const drivers::virtio_blk::Completion* transfer);

void note_block_completion(const drivers::virtio_blk::Completion& sample) {
    if (auto* const task = sched::current()) {
        if (sample.operations && !sample.write) {
            task->account_io({.read_bytes = sample.bytes});
        }
        const auto waited_us = pressure_add_saturating(sample.queued_us, sample.elapsed_us);
        account_task(*task, PressureResource::MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE, waited_us, waited_us, &sample);
    }
}

}  // namespace

void init() {
    sync::IrqLockGuard registry(g_ct_lock);
    if (g_num_cgroups > 1) {
        return;
    }
    g_root_pid_ns.task_count.store(0);
    sync::IrqLockGuard root(g_root_cgroup.lock);
    g_root_cgroup.memory_current_pages = 0;
    g_root_cgroup.memory_hugetlb_pages = 0;
    g_root_cgroup.memory_kernel_pages = 0;
    g_root_cgroup.memory_slab_bytes = 0;
    g_root_cgroup.memory_classes = {};
    g_root_cgroup.mapped = {};
    g_root_cgroup.inactive_anon_pages = 0;
    g_root_cgroup.nonresident_age = 0;
    g_root_cgroup.vm_events = {};
    g_root_cgroup.kernel_bytes = 0;
    g_root_cgroup.memory_peak_pages = 0;
    g_root_cgroup.memory_peak_local_pages = 0;
    g_root_cgroup.memory_peak_watchers.init();
    g_root_cgroup.memory_high_set = false;
    g_root_cgroup.memory_high_pages = 0;
    g_root_cgroup.memory_high_events = 0;
    g_root_cgroup.memory_high_events_local = 0;
    g_root_cgroup.memory_low_pages = 0;
    g_root_cgroup.memory_min_pages = 0;
    g_root_cgroup.memory_low_events = 0;
    g_root_cgroup.memory_low_events_local = 0;
    g_root_cgroup.memory_max_events = 0;
    g_root_cgroup.memory_oom_rejects = 0;
    g_root_cgroup.memory_oom_group = false;
    g_root_cgroup.memory_oom_events = 0;
    g_root_cgroup.memory_oom_kills = 0;
    g_root_cgroup.memory_oom_group_kills = 0;
    g_root_cgroup.memory_oom_events_local = 0;
    g_root_cgroup.memory_oom_kills_local = 0;
    g_root_cgroup.memory_oom_group_kills_local = 0;
    const auto pressure_now = arch::timer::microseconds();
    g_root_cgroup.pressure_enabled = true;
    g_root_cgroup.io_usage = {};
    g_root_cgroup.hugetlb = {};
    reset_pressure_locked(g_root_cgroup.cpu_pressure, pressure_now);
    reset_pressure_locked(g_root_cgroup.memory_pressure, pressure_now);
    reset_pressure_locked(g_root_cgroup.io_pressure, pressure_now);
    reset_pressure_locked(g_root_cgroup.irq_pressure, pressure_now);
    g_root_cgroup.memory_swap_max_set = false;
    g_root_cgroup.zswap = {};
    g_root_cgroup.memory_swap_max_pages = 0;
    g_root_cgroup.memory_swap_current_pages = 0;
    g_root_cgroup.memory_swap_peak_pages = 0;
    g_root_cgroup.memory_swap_peak_local_pages = 0;
    g_root_cgroup.memory_swap_peak_watchers.init();
    g_root_cgroup.memory_swap_high_set = false;
    g_root_cgroup.memory_swap_high_pages = 0;
    g_root_cgroup.memory_swap_high_events = 0;
    g_root_cgroup.memory_swap_max_events = 0;
    g_root_cgroup.memory_swap_fail_events = 0;
    g_root_cgroup.cpu_used_ticks = 0;
    g_root_cgroup.cpu_user_ticks = 0;
    g_root_cgroup.cpu_system_ticks = 0;
    g_root_cgroup.cpu_periods = 0;
    g_root_cgroup.cpu_throttles = 0;
    g_root_cgroup.cpu_blocked_until.store(0);
    g_root_cgroup.cpu_blocked_since = 0;
    g_root_cgroup.cpu_throttled_ticks = 0;
    g_root_cgroup.cpu_local_throttled_us = 0;
    g_root_cgroup.cpu_nr_bursts = 0;
    g_root_cgroup.cpu_burst_ticks_used = 0;
    g_root_cgroup.cpu_quota_us = 0;
    g_root_cgroup.cpu_period_us = MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_DEFAULT_US;
    g_root_cgroup.cpu_burst_us = 0;
    g_root_cgroup.cpu_burst_ticks = 0;
    g_root_cgroup.cpu_burst_credits_ticks = 0;
    g_root_cgroup.cpu_shares.store(MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT,
                                   lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_root_cgroup.cpu_idle_request.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_root_cgroup.cpu_uclamp_min_percent = 0;
    g_root_cgroup.cpu_uclamp_max_percent = MINIOS_PROC_CONTAINER_CGROUP_CPU_UCLAMP_PERCENT_SCALE;
    g_root_cgroup.period_start = 0;
    g_root_cgroup.pids_max_set = false;
    g_root_cgroup.pids_max = 0;
    g_root_cgroup.pids_current = 0;
    g_root_cgroup.pids_peak = 0;
    g_root_cgroup.pids_events = 0;
    g_root_cgroup.pids_events_local = 0;
    g_root_cgroup.pids_fork_failures = 0;
    g_root_cgroup.freeze_request.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_root_cgroup.kill_active.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_root_cgroup.nr_tasks = 0;
    g_root_cgroup.cpuset = {};
    g_root_cgroup.cpuset.status.mode = CpusetPartition::MINIOS_PROC_CONTAINER_CPUSET_ROOT_MODE;
    g_isolated_cpus = {};
    strncpy(g_root_pid_ns.name, "root", sizeof(g_root_pid_ns.name) - 1);
    g_root_pid_ns.parent = nullptr;
    g_root_pid_ns.id = MINIOS_PROC_CONTAINER_ROOT_PID_NAMESPACE_ID;
    g_root_pid_ns.level = 0;
    strncpy(g_root_net_ns.name, "root", sizeof(g_root_net_ns.name) - 1);
    g_root_net_ns.id = MINIOS_PROC_CONTAINER_ROOT_NET_NAMESPACE_ID;
    g_root_net_ns.user_ns = nullptr;
    strncpy(g_root_mnt_ns.name, "root", sizeof(g_root_mnt_ns.name) - 1);
    strncpy(g_root_mnt_ns.root_path, "/", sizeof(g_root_mnt_ns.root_path) - 1);
    if (!g_root_mnt_ns.id) {
        g_root_mnt_ns.registry_link.init();
    }
    g_root_mnt_ns.id = MINIOS_PROC_CONTAINER_ROOT_MNT_NAMESPACE_ID;
    g_root_mnt_ns.user_ns = nullptr;
    g_root_mnt_ns.backing = nullptr;
    strncpy(g_root_uts_ns.name, "root", sizeof(g_root_uts_ns.name) - 1);
    strncpy(g_root_uts_ns.hostname, "minios", sizeof(g_root_uts_ns.hostname) - 1);
    strncpy(g_root_uts_ns.domainname, "(none)", sizeof(g_root_uts_ns.domainname) - 1);
    g_root_uts_ns.id = MINIOS_PROC_CONTAINER_ROOT_UTS_NAMESPACE_ID;
    g_root_uts_ns.user_ns = nullptr;
    strncpy(g_root_time_ns.name, "root", sizeof(g_root_time_ns.name) - 1);
    g_root_time_ns.id = MINIOS_PROC_CONTAINER_ROOT_TIME_NAMESPACE_ID;
    g_root_time_ns.user_ns = nullptr;
    g_root_time_ns.monotonic_offset_ns = 0;
    g_root_time_ns.boottime_offset_ns = 0;
    g_root_time_ns.sealed = false;
    g_realtime_offset_ns.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_realtime_generation.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    strncpy(g_root_cgroup.name, "/", sizeof(g_root_cgroup.name) - 1);
    g_root_cgroup.parent = nullptr;
    g_root_cgroup.child_link.init();
    g_root_cgroup.children.init();
    g_root_cgroup.id = 1;
    g_root_cgroup.hierarchy_ref = false;
    g_root_cgroup.max_depth = INT32_MAX;
    g_root_cgroup.max_descendants = INT32_MAX;
    g_root_cgroup.memory_max_pages = UINT64_MAX;
    g_root_cgroup.cpu_quota_ticks = 0;
    strncpy(g_root_cgroup_namespace.name, "root", sizeof(g_root_cgroup_namespace.name) - 1);
    g_root_cgroup_namespace.id = MINIOS_PROC_CONTAINER_ROOT_CGROUP_NAMESPACE_ID;
    g_root_cgroup_namespace.user_ns = nullptr;
    g_root_cgroup_namespace.root = &g_root_cgroup;

    g_cgroups[0] = &g_root_cgroup;
    g_num_cgroups = 1;
    drivers::virtio_blk::set_completion_observer(note_block_completion);
    init_io_dispatch();
}

namespace {
void account_transfer(sched::Task& task, Cgroup* submitter, const drivers::virtio_blk::Completion& transfer,
                      u64 waited_us) {
    auto* const owner = task.writeback_group ? task.writeback_group : submitter;
    const auto deferred = task.process && owner == submitter;
    const auto now_us = arch::timer::microseconds();
    IoUsage usage{};
    usage.add(transfer.write, transfer.bytes, transfer.operations);
    bool limited = false;
    for (auto* group = owner; group; group = group->memory_parent) {
        sync::IrqLockGuard guard(group->lock);
        group->io_usage.add(transfer.write, transfer.bytes, transfer.operations);
        group->io_share.latency.sample(now_us, waited_us / transfer.operations);
        if (!group->io_limiter.limits().active()) {
            continue;
        }
        if (deferred) {
            limited = true;
        } else if (task.writeback_group) {
            // Charge the original queue, never the unrelated submitter.
            (void)group->io_limiter.reserve(usage, now_us);
        }
    }
    if (limited) {
        task.pending_io.add(transfer.write, transfer.bytes, transfer.operations);
    }
}

void account_task(sched::Task& task, PressureResource resource, u64 some_us, u64 full_us,
                  const drivers::virtio_blk::Completion* transfer) {
    // Migration drops the old reference only after publishing the new pointer.
    // Take one group lock at a time and never take the registry or device lock here.
    sync::IrqLockGuard membership(task.cgroup_membership_lock);
    auto* cursor = task.cgroup ? task.cgroup : &g_root_cgroup;
    if (resource == PressureResource::MINIOS_PROC_CONTAINER_PSI_CPU_RESOURCE && full_us) {
        for (auto* owner = cursor; owner; owner = owner->memory_parent) {
            sync::IrqLockGuard guard(owner->lock);
            if (owner->cpu_delegated()) {
                owner->cpu_local_throttled_us = pressure_add_saturating(owner->cpu_local_throttled_us, full_us);
                break;
            }
        }
    }
    if (transfer && transfer->operations) {
        account_transfer(task, cursor, *transfer, some_us);
    }
    // Pressure belongs to the task that actually waited, even when
    // servicing someone else's page.
    usize depth = 0;
    while (cursor && depth <= MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT) {
        sync::IrqLockGuard guard(cursor->lock);
        if (cursor->pressure_enabled) {
            const auto some_only =
                resource == PressureResource::MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE && cursor->pids_current != 1;
            note_pressure_locked(*cursor, resource, some_us, some_only ? 0 : full_us, arch::timer::microseconds());
        }
        if (cursor == &g_root_cgroup) {
            break;
        }
        cursor = cursor->parent;
        ++depth;
    }
}
}  // namespace

void cgroup_note_pressure(sched::Task& task, PressureResource resource, u64 some_us, u64 full_us) {
    if (some_us || full_us) {
        account_task(task, resource, some_us, full_us, nullptr);
    }
}

void cgroup_set_pressure(Cgroup& group, bool enabled) {
    sync::IrqLockGuard guard(group.lock);
    if (group.pressure_enabled == enabled) {
        return;
    }
    const auto now_us = arch::timer::microseconds();
    pressure_flush_locked(group.cpu_pressure, now_us);
    pressure_flush_locked(group.memory_pressure, now_us);
    pressure_flush_locked(group.io_pressure, now_us);
    pressure_flush_locked(group.irq_pressure, now_us);
    group.pressure_enabled = enabled;
    g_cgroup_hierarchy_version.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

u64 cgroup_pressure_total(Cgroup& group, PressureResource resource, bool full, bool& enabled) {
    sync::IrqLockGuard guard(group.lock);
    const auto& pressure = pressure_for(group, resource);
    enabled = group.pressure_enabled;
    return full ? pressure.full_total_us : pressure.some_total_us;
}

CgroupPressureSnapshot cgroup_pressure_snapshot(Cgroup& group, PressureResource resource) {
    CgroupPressureSnapshot snapshot{};
    sync::IrqLockGuard guard(group.lock);
    auto& pressure = pressure_for(group, resource);
    pressure_flush_locked(pressure, arch::timer::microseconds());
    snapshot.some_total_us = pressure.some_total_us;
    snapshot.full_total_us = pressure.full_total_us;
    snapshot.some_avg10_hundredths = pressure_hundredths_from_q31(pressure.some.avg10_q31);
    snapshot.some_avg60_hundredths = pressure_hundredths_from_q31(pressure.some.avg60_q31);
    snapshot.some_avg300_hundredths = pressure_hundredths_from_q31(pressure.some.avg300_q31);
    snapshot.full_avg10_hundredths = pressure_hundredths_from_q31(pressure.full.avg10_q31);
    snapshot.full_avg60_hundredths = pressure_hundredths_from_q31(pressure.full.avg60_q31);
    snapshot.full_avg300_hundredths = pressure_hundredths_from_q31(pressure.full.avg300_q31);
    return snapshot;
}

namespace {
struct OomEvents {
    u64 failures = 0;
    u64 groups = 0;
    u64 kills = 0;
};

void note_oom_events(Cgroup* group, OomEvents events) {
    auto* cursor = group ? group : &g_root_cgroup;
    const auto local_only = local_memory_events();
    bool local = true;
    while (cursor) {
        {
            sync::IrqLockGuard guard(cursor->lock);
            cursor->memory_oom_events = pressure_add_saturating(cursor->memory_oom_events, events.failures);
            cursor->memory_oom_group_kills = pressure_add_saturating(cursor->memory_oom_group_kills, events.groups);
            cursor->memory_oom_kills = pressure_add_saturating(cursor->memory_oom_kills, events.kills);
            if (local) {
                cursor->memory_oom_events_local =
                    pressure_add_saturating(cursor->memory_oom_events_local, events.failures);
                cursor->memory_oom_group_kills_local =
                    pressure_add_saturating(cursor->memory_oom_group_kills_local, events.groups);
                cursor->memory_oom_kills_local = pressure_add_saturating(cursor->memory_oom_kills_local, events.kills);
            }
        }
        local = false;
        if (local_only) {
            break;
        }
        cursor = cursor->memory_parent;
    }
}

// Registry held. A group-directed SIGKILL wakes every member, so count and
// signal one leader per process even if the fault occurred on a worker.
void kill_oom_peer(sched::Task* task, void* raw) {
    if (task->leader || !task->process) {
        return;
    }
    if (task->reap_ready || !task->active_members.load()) {
        return;
    }
    if (task->pid <= sched::MINIOS_SCHED_JOB_INIT_PID) {
        return;
    }
    if (task->group_exit.load() != sched::MINIOS_SCHED_GROUP_RUNNING_STATUS ||
        task->oom_adjustment() <= -sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT) {
        return;
    }
    const auto* const root = static_cast<const Cgroup*>(raw);
    if (!cgroup_is_descendant(task->cgroup, root) || task->oom_killed.exchange(true)) {
        return;
    }
    mm::vmscan::note_oom_kill();
    note_oom_events(cgroup_thread_domain(task->cgroup), {.kills = 1});
    sched::queue_signal_locked(*task->process, sched::MINIOS_SCHED_SIGNAL_KILL_NUMBER,
                               sched::MINIOS_SCHED_SIGNAL_KERNEL_CODE, 0, 0);
}
}  // namespace

OomAction cgroup_handle_oom(sched::Task& task, Cgroup* limiting) {
    // An mm keeps the original charge owner across task migration. A local
    // refusal must not select a group above the actual memory.max boundary.
    auto* const domain = task.mm ? task.mm->group : (task.allocation_group ? task.allocation_group : task.cgroup);
    note_oom_events(limiting ? limiting : domain, {.failures = 1});
    auto& leader = task.group_leader();
    if (leader.oom_killed.load()) {
        return OomAction::kExit;
    }
    if (leader.pid == sched::MINIOS_SCHED_JOB_INIT_PID ||
        task.oom_adjustment() <= -sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT) {
        (void)mm::vmscan::oom_kill_victim(nullptr, limiting);
        return OomAction::kRetry;
    }
    if (leader.oom_killed.exchange(true)) {
        return OomAction::kExit;
    }
    if (leader.is_user) {
        mm::vmscan::note_oom_kill();
    }
    return finish_oom_kill(domain, limiting);
}

OomAction finish_oom_kill(Cgroup* domain, Cgroup* limiting) {
    Cgroup* oom_group = nullptr;
    for (auto* cursor = domain; cursor && cursor != &g_root_cgroup; cursor = cursor->memory_parent) {
        bool enabled = false;
        {
            sync::IrqLockGuard guard(cursor->lock);
            enabled = cursor->memory_oom_group;
        }
        if (enabled) {
            oom_group = cursor;
        }
        if (cursor == limiting) {
            break;
        }
    }
    note_oom_events(domain, {.kills = 1});
    if (oom_group) {
        note_oom_events(oom_group, {.groups = 1});
        sched::for_each_task(kill_oom_peer, oom_group);
        return OomAction::kExitGroup;
    }
    return OomAction::kExit;
}

PidNamespace* root_pid_namespace() {
    return &g_root_pid_ns;
}

PidNamespace* create_pid_ns(const char* name, PidNamespace* parent, userns::UserNamespace* owner) {
    auto* ns = new PidNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const effective_parent = parent ? parent : &g_root_pid_ns;
    if (effective_parent->level >= sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT) {
        delete ns;
        return nullptr;
    }
    ns->parent = effective_parent;
    get_pid_ns(effective_parent);
    ns->user_ns = owner;
    userns::get(owner);
    ns->level = effective_parent->level + 1;
    ns->id = nsfs::allocate_id();
    strncpy(ns->name, name ? name : "ns", sizeof(ns->name) - 1);
    ns->task_count.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return ns;
}

void get_pid_ns(PidNamespace* ns) {
    if (!ns || ns == &g_root_pid_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

NetworkNamespace* root_net_namespace() {
    return &g_root_net_ns;
}

NetworkNamespace* create_net_ns(const char* name, userns::UserNamespace* owner) {
    auto* const ns = new NetworkNamespace();
    if (!ns) {
        return nullptr;
    }
    strncpy(ns->name, name ? name : "net", sizeof(ns->name) - 1);
    ns->id = nsfs::allocate_id();
    if (owner) {
        userns::get(owner);
        ns->user_ns = owner;
    }
    return ns;
}

void get_net_ns(NetworkNamespace* ns) {
    if (!ns || ns == &g_root_net_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put_net_ns(NetworkNamespace* ns) {
    if (!ns || ns == &g_root_net_ns) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs != 1) {
        return;
    }
    auto* const owner = ns->user_ns;
    delete ns;
    if (owner) {
        userns::put(owner);
    }
}

u64 net_namespace_id(const NetworkNamespace* ns) {
    return ns ? ns->id : MINIOS_PROC_CONTAINER_ROOT_NET_NAMESPACE_ID;
}

UtsNamespace* root_uts_namespace() {
    return &g_root_uts_ns;
}

UtsNamespace* clone_uts_ns(UtsNamespace* source, userns::UserNamespace* owner) {
    auto* const ns = new UtsNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const active = source && source != &g_root_uts_ns ? source : &g_root_uts_ns;
    {
        sync::IrqLockGuard guard(active->lock);
        memcpy(ns->hostname, active->hostname, sizeof(ns->hostname));
        memcpy(ns->domainname, active->domainname, sizeof(ns->domainname));
    }
    strncpy(ns->name, active->name, sizeof(ns->name) - 1);
    ns->id = nsfs::allocate_id();
    if (owner) {
        userns::get(owner);
        ns->user_ns = owner;
    }
    return ns;
}

void get_uts_ns(UtsNamespace* ns) {
    if (!ns || ns == &g_root_uts_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put_uts_ns(UtsNamespace* ns) {
    if (!ns || ns == &g_root_uts_ns) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs != 1) {
        return;
    }
    auto* const owner = ns->user_ns;
    delete ns;
    if (owner) {
        userns::put(owner);
    }
}

TimeNamespace* root_time_namespace() {
    return &g_root_time_ns;
}

TimeNamespace* clone_time_ns(TimeNamespace* source, userns::UserNamespace* owner) {
    auto* const ns = new TimeNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const active = source ? source : &g_root_time_ns;
    {
        sync::IrqLockGuard guard(active->lock);
        ns->monotonic_offset_ns = active->monotonic_offset_ns;
        ns->boottime_offset_ns = active->boottime_offset_ns;
    }
    strncpy(ns->name, active->name, sizeof(ns->name) - 1);
    ns->id = nsfs::allocate_id();
    if (owner) {
        userns::get(owner);
        ns->user_ns = owner;
    }
    return ns;
}

void get_time_ns(TimeNamespace* ns) {
    if (!ns || ns == &g_root_time_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put_time_ns(TimeNamespace* ns) {
    if (!ns || ns == &g_root_time_ns) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs != 1) {
        return;
    }
    auto* const owner = ns->user_ns;
    delete ns;
    if (owner) {
        userns::put(owner);
    }
}

u64 time_namespace_id(const TimeNamespace* ns) {
    return ns ? ns->id : MINIOS_PROC_CONTAINER_ROOT_TIME_NAMESPACE_ID;
}

TimeNamespace* task_time_namespace(const sched::Task* task) {
    if (task && task->time_ns) {
        return task->time_ns;
    }
    return &g_root_time_ns;
}

TimeNamespace* task_time_for_children_namespace(const sched::Task* task) {
    if (task && task->time_for_children_ns) {
        return task->time_for_children_ns;
    }
    return task_time_namespace(task);
}

void seal_time_namespace(TimeNamespace* ns) {
    if (!ns || ns == &g_root_time_ns) {
        return;
    }
    sync::IrqLockGuard guard(ns->lock);
    ns->sealed = true;
}

i64 read_time_namespace_offsets(TimeNamespace* ns, bool boottime) {
    if (!ns || ns == &g_root_time_ns) {
        return 0;
    }
    sync::IrqLockGuard guard(ns->lock);
    return boottime ? ns->boottime_offset_ns : ns->monotonic_offset_ns;
}

u64 time_namespace_base_ns() {
    const auto ticks = arch::read_time();
    const auto hz = arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ;
    const auto per_tick = MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND / hz;
    return (ticks / hz) * MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND + (ticks % hz) * per_tick;
}

u64 time_namespace_apply_offset(u64 base_ns, i64 offset_ns) {
    if (offset_ns >= 0) {
        const auto add = static_cast<u64>(offset_ns);
        if (base_ns > UINT64_MAX - add) {
            return UINT64_MAX;
        }
        return base_ns + add;
    }
    const auto magnitude = static_cast<u64>(0) - static_cast<u64>(offset_ns);
    return magnitude >= base_ns ? 0 : base_ns - magnitude;
}

i64 realtime_clock_offset_ns() {
    return g_realtime_offset_ns.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

u64 realtime_clock_generation() {
    return g_realtime_generation.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

u64 realtime_clock_ns() {
    return time_namespace_apply_offset(time_namespace_base_ns(), realtime_clock_offset_ns());
}

void set_realtime_clock_ns(u64 clock_ns) {
    const auto base = time_namespace_base_ns();
    i64 offset = 0;
    if (clock_ns >= base) {
        const auto delta = clock_ns - base;
        offset = delta > static_cast<u64>(INT64_MAX) ? INT64_MAX : static_cast<i64>(delta);
    } else {
        const auto delta = base - clock_ns;
        offset = delta > static_cast<u64>(INT64_MAX) ? INT64_MIN : -static_cast<i64>(delta);
    }
    g_realtime_offset_ns.store(offset, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_realtime_generation.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
}

namespace {
bool time_parse_space(char value) {
    return value == ' ' || value == '\t';
}

bool time_parse_delimiter(char value) {
    if (time_parse_space(value)) {
        return true;
    }
    return value == '\n' || value == '\r';
}

bool time_parse_token(const char*& cursor, const char* end, const char*& start, usize& length) {
    while (cursor < end && time_parse_space(*cursor)) {
        ++cursor;
    }
    if (cursor >= end) {
        return false;
    }
    if (time_parse_delimiter(*cursor)) {
        return false;
    }
    start = cursor;
    while (cursor < end && !time_parse_delimiter(*cursor)) {
        ++cursor;
    }
    length = static_cast<usize>(cursor - start);
    return length != 0;
}

bool time_parse_i64(const char* start, usize length, i64& out) {
    if (!length) {
        return false;
    }
    usize index = 0;
    bool negative = false;
    if (start[index] == '+' || start[index] == '-') {
        negative = start[index] == '-';
        ++index;
    }
    if (index == length) {
        return false;
    }
    u64 value = 0;
    for (; index < length; ++index) {
        const auto ch = start[index];
        if (ch < '0' || ch > '9') {
            return false;
        }
        const auto digit = static_cast<u64>(ch - '0');
        if (value > (static_cast<u64>(INT64_MAX) - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    if (negative) {
        if (value > static_cast<u64>(INT64_MAX)) {
            return false;
        }
        out = -static_cast<i64>(value);
    } else {
        out = static_cast<i64>(value);
    }
    return true;
}

bool time_parse_u64(const char* start, usize length, u64& out) {
    if (!length) {
        return false;
    }
    u64 value = 0;
    for (usize i = 0; i < length; ++i) {
        const auto ch = start[i];
        if (ch < '0' || ch > '9') {
            return false;
        }
        const auto digit = static_cast<u64>(ch - '0');
        if (value > (UINT64_MAX - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    out = value;
    return true;
}

bool time_clock_kind(const char* start, usize length, bool& boottime) {
    if (length == 9 && memcmp(start, "monotonic", 9) == 0) {
        boottime = false;
        return true;
    }
    if (length == 1 && start[0] == '1') {
        boottime = false;
        return true;
    }
    if (length == 8 && memcmp(start, "boottime", 8) == 0) {
        boottime = true;
        return true;
    }
    if (length == 1 && start[0] == '7') {
        boottime = true;
        return true;
    }
    return false;
}

bool time_combine_offset(i64 seconds, u64 nanoseconds, i64& offset) {
    if (nanoseconds >= MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND) {
        return false;
    }
    if (seconds > static_cast<i64>(MINIOS_PROC_CONTAINER_TIME_MAX_OFFSET_SECONDS)) {
        return false;
    }
    if (seconds < -static_cast<i64>(MINIOS_PROC_CONTAINER_TIME_MAX_OFFSET_SECONDS)) {
        return false;
    }
    if (seconds >= 0) {
        const auto sec_ns = static_cast<u64>(seconds) * MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND;
        if (sec_ns > MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS - nanoseconds) {
            return false;
        }
        offset = static_cast<i64>(sec_ns + nanoseconds);
        return true;
    }
    const auto magnitude_seconds = static_cast<u64>(-(seconds + 1)) + 1;
    const auto magnitude_ns = magnitude_seconds * MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND;
    if (magnitude_ns < nanoseconds) {
        return false;
    }
    const auto result_magnitude = magnitude_ns - nanoseconds;
    if (result_magnitude > MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS) {
        return false;
    }
    offset = -static_cast<i64>(result_magnitude);
    return true;
}

bool time_offset_against_base(i64 offset, u64 base) {
    if (base > MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS) {
        return false;
    }
    if (offset >= 0) {
        return static_cast<u64>(offset) <= MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS - base;
    }
    const auto magnitude = static_cast<u64>(-(offset + 1)) + 1;
    return magnitude <= base;
}
}  // namespace

i64 write_time_namespace_offsets(TimeNamespace* ns, const sched::Credentials& writer, const char* text, usize length) {
    if (!ns || ns == &g_root_time_ns) {
        return MINIOS_PROC_CONTAINER_TIME_EACCES_CODE;
    }
    if (!userns::capable(writer, ns->user_ns, userns::MINIOS_PROC_USERNS_CAP_SYS_TIME)) {
        return MINIOS_PROC_CONTAINER_TIME_EPERM_CODE;
    }
    if (!text || !length) {
        return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
    }
    if (length >= MINIOS_PROC_CONTAINER_TIME_OFFSETS_WRITE_LIMIT) {
        return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
    }
    i64 monotonic = 0;
    i64 boottime = 0;
    bool has_monotonic = false;
    bool has_boottime = false;
    const char* cursor = text;
    const char* const end = text + length;
    while (cursor < end) {
        const char* clock_start = nullptr;
        usize clock_length = 0;
        if (!time_parse_token(cursor, end, clock_start, clock_length)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        bool is_boottime = false;
        if (!time_clock_kind(clock_start, clock_length, is_boottime)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        const char* seconds_start = nullptr;
        usize seconds_length = 0;
        if (!time_parse_token(cursor, end, seconds_start, seconds_length)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        const char* nanos_start = nullptr;
        usize nanos_length = 0;
        if (!time_parse_token(cursor, end, nanos_start, nanos_length)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        while (cursor < end && time_parse_space(*cursor)) {
            ++cursor;
        }
        if (cursor < end && *cursor != '\n') {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        if (cursor < end) {
            ++cursor;
        }
        i64 seconds = 0;
        u64 nanoseconds = 0;
        if (!time_parse_i64(seconds_start, seconds_length, seconds)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        if (!time_parse_u64(nanos_start, nanos_length, nanoseconds)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        if (nanoseconds >= MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        i64 offset = 0;
        if (!time_combine_offset(seconds, nanoseconds, offset)) {
            return MINIOS_PROC_CONTAINER_TIME_ERANGE_CODE;
        }
        if (is_boottime) {
            boottime = offset;
            has_boottime = true;
        } else {
            monotonic = offset;
            has_monotonic = true;
        }
    }
    if (!has_monotonic && !has_boottime) {
        return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
    }
    const auto base = time_namespace_base_ns();
    sync::IrqLockGuard guard(ns->lock);
    if (ns->sealed) {
        return MINIOS_PROC_CONTAINER_TIME_EACCES_CODE;
    }
    if (has_monotonic) {
        if (!time_offset_against_base(monotonic, base)) {
            return MINIOS_PROC_CONTAINER_TIME_ERANGE_CODE;
        }
        ns->monotonic_offset_ns = monotonic;
    }
    if (has_boottime) {
        if (!time_offset_against_base(boottime, base)) {
            return MINIOS_PROC_CONTAINER_TIME_ERANGE_CODE;
        }
        ns->boottime_offset_ns = boottime;
    }
    return 0;
}

MountNamespace* root_mnt_namespace() {
    return &g_root_mnt_ns;
}

namespace {
// The immortal root is also the list sentinel. Publish only fully initialized
// objects. Serializing the final decrement with traversal prevents revival.
void publish_mount_namespace(MountNamespace& ns, userns::UserNamespace* owner) {
    userns::get(owner);
    ns.user_ns = owner;
    sync::IrqLockGuard registry(g_mnt_ns_lock);
    ns.id = nsfs::allocate_id();
    g_root_mnt_ns.registry_link.push_back(&ns.registry_link);
}

bool may_list_mount_namespace(const sched::Credentials& caller, const MountNamespace& ns) {
    if (userns::capable(caller, ns.user_ns, userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN)) {
        return true;
    }
    for (auto* owner = ns.user_ns; owner; owner = owner->parent) {
        if (owner->parent == caller.user_ns) {
            return owner->owner_uid == caller.euid;
        }
    }
    return false;
}
}  // namespace

MountNamespace* adjacent_mnt_ns(MountNamespace& start, const sched::Credentials& caller, bool previous) {
    sync::IrqLockGuard registry(g_mnt_ns_lock);
    auto* cursor = &start.registry_link;
    for (;;) {
        if (previous && cursor == &g_root_mnt_ns.registry_link) {
            return nullptr;
        }
        cursor = previous ? cursor->prev : cursor->next;
        if (!previous && cursor == &g_root_mnt_ns.registry_link) {
            return nullptr;
        }
        auto* const candidate = lib::container_of(cursor, &MountNamespace::registry_link);
        if (may_list_mount_namespace(caller, *candidate)) {
            get_mnt_ns(candidate);
            return candidate;
        }
    }
}

MountNamespace* lookup_mnt_ns(const sched::Task& caller, u64 id) {
    auto* const own = caller.mnt_ns ? caller.mnt_ns : &g_root_mnt_ns;
    if (!id || id == own->id) {
        get_mnt_ns(own);
        return own;
    }
    sync::IrqLockGuard registry(g_mnt_ns_lock);
    auto* const head = &g_root_mnt_ns.registry_link;
    auto* cursor = head;
    do {
        auto* const candidate = lib::container_of(cursor, &MountNamespace::registry_link);
        if (candidate->id == id) {
            if (!may_list_mount_namespace(caller.credentials, *candidate)) {
                return nullptr;
            }
            get_mnt_ns(candidate);
            return candidate;
        }
        cursor = cursor->next;
    } while (cursor != head);
    return nullptr;
}

MountNamespace* create_mnt_ns(const char* name, const char* root_path) {
    auto* const ns = new MountNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const backing = new MountBacking();
    if (!backing) {
        delete ns;
        return nullptr;
    }
    strncpy(ns->name, name ? name : "mnt", sizeof(ns->name) - 1);
    const auto* const path = root_path ? root_path : "/overlay";
    const auto bytes = strlen(path) + 1;
    if (bytes > sizeof(ns->root_path)) {
        delete backing;
        delete ns;
        return nullptr;
    }
    const auto root = fs::path_lookup(path);
    if (!root || !root->mount_root) {
        delete backing;
        delete ns;
        return nullptr;
    }
    const auto* const task = sched::current();
    auto* const owner = task && task->process ? task->credentials.user_ns : nullptr;
    ns->upper = fs::create_tmpfs(owner);
    if (!ns->upper) {
        delete backing;
        delete ns;
        return nullptr;
    }
    // /overlay 的只读镜像位于 /lower。宿主自己的 /upper 不属于新容器。
    const auto* const image = !strcmp(path, "/overlay") ? "/lower" : path;
    auto* const view = fs::create_overlayfs(image, fs::MINIOS_FS_PRIVATE_UPPER_PATH, ns->upper, owner);
    if (!view) {
        fs::release_private_mount(nullptr, ns->upper);
        delete backing;
        delete ns;
        return nullptr;
    }
    ns->upper->private_mount = true;
    view->private_mount = true;
    fs::mark_mount_root(ns->upper->root);
    ns->root = view->root;
    ns->root->parent = ns->root;
    fs::mark_mount_root(ns->root);
    memcpy(ns->root_path, path, bytes);
    ns->mount_table = fs::create_private_mount_table(ns->root);
    if (!ns->mount_table) {
        fs::release_private_mount(ns->root, ns->upper);
        delete backing;
        delete ns;
        return nullptr;
    }
    backing->root = ns->root;
    backing->upper = ns->upper;
    backing->owned = true;
    ns->backing = backing;
    publish_mount_namespace(*ns, owner);
    return ns;
}

MountNamespace* clone_mnt_ns(const MountNamespace* source, userns::UserNamespace* owner) {
    auto* const ns = new MountNamespace();
    if (!ns) {
        return nullptr;
    }
    const auto* const active = source && source != &g_root_mnt_ns ? source : nullptr;
    ns->mount_table = fs::clone_mount_table(active ? active->mount_table : nullptr);
    if (!ns->mount_table) {
        delete ns;
        return nullptr;
    }
    MountBacking* backing = nullptr;
    if (active && active->backing) {
        backing = active->backing;
        backing->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    } else {
        backing = new MountBacking();
        if (!backing) {
            fs::destroy_mount_table(ns->mount_table);
            delete ns;
            return nullptr;
        }
        backing->root = fs::root_dentry();
        backing->upper = nullptr;
        backing->owned = false;
    }
    ns->backing = backing;
    ns->root = backing->root;
    ns->upper = backing->upper;
    strncpy(ns->root_path, active ? active->root_path : g_root_mnt_ns.root_path, sizeof(ns->root_path) - 1);
    strncpy(ns->name, active ? active->name : g_root_mnt_ns.name, sizeof(ns->name) - 1);
    publish_mount_namespace(*ns, owner);
    return ns;
}

Cgroup* root_cgroup() {
    return &g_root_cgroup;
}

void get_cgroup(Cgroup* group) {
    if (!group || group == &g_root_cgroup) {
        return;
    }
    group->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

const lib::Atomic<u64>* cgroup_hierarchy_version() {
    return &g_cgroup_hierarchy_version;
}

namespace {
bool valid_cgroup_name(const char* name) {
    if (!name || !name[0]) {
        return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    for (const char* cursor = name; *cursor; ++cursor) {
        if (*cursor == '/') {
            return false;
        }
    }
    const auto length = strlen(name);
    return length < MINIOS_PROC_CONTAINER_CGROUP_NAME_BYTES;
}

Cgroup* find_cgroup_child_locked(const Cgroup* parent, const char* name) {
    if (!parent || !name) {
        return nullptr;
    }
    for (auto* link = parent->children.next; link != &parent->children; link = link->next) {
        auto* const child = lib::container_of(link, &Cgroup::child_link);
        if (strcmp(child->name, name) == 0) {
            return child;
        }
    }
    return nullptr;
}

void unregister_cgroup_locked(Cgroup* group) {
    for (usize i = 1; i < g_num_cgroups; ++i) {
        if (g_cgroups[i] == group) {
            g_cgroups[i] = g_cgroups[--g_num_cgroups];
            g_cgroups[g_num_cgroups] = nullptr;
            return;
        }
    }
}

Cgroup* allocate_cgroup(const char* name, u64 mem_max_pages, u64 cpu_quota_ticks, Cgroup* parent, bool hierarchy_ref) {
    auto* const cg = new Cgroup();
    if (!cg) {
        return nullptr;
    }
    strncpy(cg->name, name, sizeof(cg->name) - 1);
    cg->parent = parent;
    cg->child_link.init();
    cg->children.init();
    cg->id = g_next_cgroup_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    cg->hierarchy_ref = hierarchy_ref;
    // The teaching API retains its zero-for-unlimited convention. cgroupfs
    // represents the literal "max" separately from a numeric zero.
    cg->memory_max_pages = mem_max_pages ? mem_max_pages : UINT64_MAX;
    cg->cpu_quota_ticks = cpu_quota_ticks;
    cg->period_start = arch::timer::ticks();
    const auto pressure_now = arch::timer::microseconds();
    reset_pressure_locked(cg->cpu_pressure, pressure_now);
    reset_pressure_locked(cg->memory_pressure, pressure_now);
    reset_pressure_locked(cg->io_pressure, pressure_now);
    reset_pressure_locked(cg->irq_pressure, pressure_now);
    if (cpu_quota_ticks) {
        const auto quota_us = cpu_quota_ticks > UINT64_MAX / MINIOS_PROC_CONTAINER_CGROUP_CPU_TICK_US
                                  ? UINT64_MAX
                                  : cpu_quota_ticks * MINIOS_PROC_CONTAINER_CGROUP_CPU_TICK_US;
        cg->cpu_quota_us = quota_us;
    }
    return cg;
}

void update_pids_peak_locked(Cgroup& group) {
    if (group.pids_current > group.pids_peak) {
        group.pids_peak = group.pids_current;
    }
}

void pids_charge_hierarchy_locked(Cgroup* group) {
    if (!group || group == &g_root_cgroup) {
        return;
    }
    for (auto* cursor = group; cursor && cursor != &g_root_cgroup; cursor = cursor->parent) {
        sync::IrqLockGuard guard(cursor->lock);
        ++cursor->pids_current;
        update_pids_peak_locked(*cursor);
    }
}

void pids_uncharge_hierarchy(Cgroup* group) {
    if (!group || group == &g_root_cgroup) {
        return;
    }
    sync::IrqLockGuard registry(g_ct_lock);
    for (auto* cursor = group; cursor && cursor != &g_root_cgroup; cursor = cursor->parent) {
        sync::IrqLockGuard guard(cursor->lock);
        if (cursor->pids_current) {
            --cursor->pids_current;
        }
    }
}

// Both registry and group lock held. Coalesce wakeups, never increments.
void queue_pids_change_locked(Cgroup& group, bool local) {
    if (group.pids_pending_link.empty()) {
        get_cgroup(&group);
        g_pids_changes.push_back(&group.pids_pending_link);
    }
    auto& pending = local ? group.pids_local_pending : group.pids_subtree_pending;
    auto& changes = local ? group.pids_local_changes : group.pids_subtree_changes;
    pending = true;
    changes.version.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

void notify_pids_changes() {
    for (;;) {
        Cgroup* group = nullptr;
        bool local = false;
        bool subtree = false;
        {
            sync::IrqLockGuard registry(g_ct_lock);
            auto* const link = g_pids_changes.pop_front();
            if (!link) {
                return;
            }
            group = lib::container_of(link, &Cgroup::pids_pending_link);
            local = group->pids_local_pending;
            subtree = group->pids_subtree_pending;
            group->pids_local_pending = false;
            group->pids_subtree_pending = false;
        }
        // Callbacks may take epoll, task and run queue locks.
        if (local) {
            group->pids_local_changes.waiters.wake_all();
        }
        if (subtree) {
            group->pids_subtree_changes.waiters.wake_all();
        }
        destroy_cgroup(group);
    }
}

bool pids_try_charge_hierarchy_locked(Cgroup* group) {
    if (!group || group == &g_root_cgroup) {
        return true;
    }
    // A subtree with no pids delegation uses the closest controller above it.
    auto* requester = group;
    while (requester && requester != &g_root_cgroup) {
        if (requester->pids_delegated()) {
            break;
        }
        requester = requester->parent;
    }
    Cgroup* over_limit = nullptr;
    for (auto* cursor = requester; cursor && cursor != &g_root_cgroup; cursor = cursor->parent) {
        sync::IrqLockGuard guard(cursor->lock);
        if (cursor->pids_max_set && cursor->pids_current >= cursor->pids_max) {
            over_limit = cursor;
            break;
        }
        // Linux retains the watermark of each successful lower charge even
        // when an ancestor rejects the fork. Do not publish a transient current.
        const auto projected = cursor->pids_current + 1;
        if (projected > cursor->pids_peak) {
            cursor->pids_peak = projected;
        }
    }
    if (over_limit) {
        const auto local = (cgroup_mount_flags() & MINIOS_PROC_CONTAINER_MOUNT_PIDS_LOCALEVENTS_FLAG) != 0;
        {
            sync::IrqLockGuard guard(requester->lock);
            ++requester->pids_fork_failures;
            if (local) {
                // Both files report the requesting group's history in
                // local mode, but Linux signals only the local file.
                queue_pids_change_locked(*requester, true);
                return false;
            }
        }
        for (auto* cursor = over_limit; cursor && cursor != &g_root_cgroup; cursor = cursor->parent) {
            sync::IrqLockGuard guard(cursor->lock);
            ++cursor->pids_events;
            queue_pids_change_locked(*cursor, false);
            if (cursor == over_limit) {
                ++cursor->pids_events_local;
                queue_pids_change_locked(*cursor, true);
            }
        }
        return false;
    }
    pids_charge_hierarchy_locked(group);
    return true;
}

void pids_transfer(Cgroup* from, Cgroup* to) {
    if (from == &g_root_cgroup) {
        from = nullptr;
    }
    if (to == &g_root_cgroup) {
        to = nullptr;
    }
    if (from == to) {
        return;
    }
    sync::IrqLockGuard registry(g_ct_lock);
    if (from) {
        for (auto* cursor = from; cursor && cursor != &g_root_cgroup; cursor = cursor->parent) {
            sync::IrqLockGuard guard(cursor->lock);
            if (cursor->pids_current) {
                --cursor->pids_current;
            }
        }
    }
    if (to) {
        for (auto* cursor = to; cursor && cursor != &g_root_cgroup; cursor = cursor->parent) {
            sync::IrqLockGuard guard(cursor->lock);
            ++cursor->pids_current;
            update_pids_peak_locked(*cursor);
        }
    }
}
}  // namespace

u32 cgroup_available_controllers(const Cgroup* group) {
    if (!group) {
        return 0;
    }
    if (group == &g_root_cgroup || !group->parent) {
        return MINIOS_PROC_CONTAINER_CGROUP_CONTROL_SUPPORTED;
    }
    u32 available = 0;
    {
        sync::IrqLockGuard guard(group->parent->lock);
        available = group->parent->subtree_controls & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_SUPPORTED;
    }
    if (group->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        available &= MINIOS_PROC_CONTAINER_CGROUP_CONTROL_SUPPORTED & ~MINIOS_PROC_CONTAINER_CGROUP_DOMAIN_CONTROL;
    }
    return available;
}

bool cgroup_is_kill_active(const Cgroup* group) {
    for (const auto* cursor = group; cursor; cursor = cursor->parent) {
        if (cursor->kill_active.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return true;
        }
    }
    return false;
}

bool cgroup_is_descendant(const Cgroup* group, const Cgroup* ancestor) {
    if (!ancestor) {
        return true;
    }
    const Cgroup* cursor = group ? group : &g_root_cgroup;
    usize depth = 0;
    while (cursor && depth <= MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT) {
        if (cursor == ancestor) {
            return true;
        }
        cursor = cursor->parent;
        ++depth;
    }
    return false;
}

namespace {
struct MemoryBudget {
    u64 min_pages = 0;
    u64 low_pages = 0;
};

struct MemoryDemand {
    u64 usage_pages = 0;
    MemoryBudget claim{};
};

struct MemoryLevel {
    MemoryDemand child{};
    MemoryBudget total{};
    u64 parent_pages = 0;
};

MemoryDemand memory_demand(const Cgroup& group, u64 observed_children = 0) {
    sync::IrqLockGuard guard(group.lock);
    // An uncharge can race sibling sampling. Keep the denominator at least
    // as large as the sum already observed, without double counting children.
    const auto pages = group.memory_current_pages > observed_children ? group.memory_current_pages : observed_children;
    return {pages,
            {pages < group.memory_min_pages ? pages : group.memory_min_pages,
             pages < group.memory_low_pages ? pages : group.memory_low_pages}};
}

u64 distribute_budget(const MemoryLevel& level, u64 MemoryBudget::* field, u64 budget, bool recursive) {
    const auto claim = level.child.claim.*field;
    const auto total = level.total.*field;
    if (budget <= total || !recursive) {
        return capped_share(claim, total, budget);
    }
    // Only the part of each subtree above its own guarantee competes for
    // unused protection. Crediting the whole usage would count claims twice.
    const auto unprotected = level.child.usage_pages - claim;
    return claim + capped_share(unprotected, level.parent_pages - total, budget - total);
}

// Walk up once to collect utilized claims, then distribute from the first
// level below the reclaim root. Concurrent scans never share effective limits.
MemoryBudget effective_budget_locked(const Cgroup& group, const Cgroup* root, MemoryDemand demand, bool recursive) {
    MemoryLevel levels[MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT]{};
    usize depth = 0;
    for (auto* child = &group; child->memory_parent && child->memory_parent != root; child = child->memory_parent) {
        if (depth == MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT) {
            return demand.claim;
        }
        auto& level = levels[depth++];
        level.child = demand;
        level.total = demand.claim;
        const auto& parent = *child->memory_parent;
        for (auto* link = parent.children.next; link != &parent.children; link = link->next) {
            const auto* const sibling = lib::container_of(link, &Cgroup::child_link);
            if (sibling == child) {
                continue;
            }
            const auto peer = memory_demand(*sibling);
            demand.usage_pages = pressure_add_saturating(demand.usage_pages, peer.usage_pages);
            level.total.min_pages = pressure_add_saturating(level.total.min_pages, peer.claim.min_pages);
            level.total.low_pages = pressure_add_saturating(level.total.low_pages, peer.claim.low_pages);
        }
        demand = memory_demand(parent, demand.usage_pages);
        level.parent_pages = demand.usage_pages;
    }
    auto budget = demand.claim;
    while (depth) {
        const auto& level = levels[--depth];
        budget.min_pages = distribute_budget(level, &MemoryBudget::min_pages, budget.min_pages, recursive);
        budget.low_pages = distribute_budget(level, &MemoryBudget::low_pages, budget.low_pages, recursive);
    }
    return budget;
}
}  // namespace

bool MemoryReclaim::allows(const Cgroup* owner, u64 charges) {
    if (!owner || owner == &g_root_cgroup) {
        const auto global = !this->root_ || this->root_ == &g_root_cgroup;
        return global && !this->reclaim_low_;
    }
    if (owner == this->root_) {
        return !this->reclaim_low_;
    }
    sync::IrqLockGuard registry(g_ct_lock);
    if (this->root_) {
        auto* candidate = owner;
        while (candidate && candidate != this->root_) {
            candidate = candidate->memory_parent;
        }
        if (!candidate) {
            return false;
        }
    }
    const auto recursive = (cgroup_mount_flags() & MINIOS_PROC_CONTAINER_MOUNT_MEMORY_RECURSIVEPROT_FLAG) != 0;
    if (!recursive) {
        sync::IrqLockGuard guard(owner->lock);
        if (!owner->memory_min_pages && !owner->memory_low_pages) {
            return !this->reclaim_low_;
        }
    }
    const auto demand = memory_demand(*owner);
    const auto remaining = demand.usage_pages > charges ? demand.usage_pages - charges : 0;
    const auto above_claims = remaining >= demand.claim.min_pages && remaining >= demand.claim.low_pages;
    if (!recursive && above_claims) {
        return !this->reclaim_low_;
    }
    const auto budget = effective_budget_locked(*owner, this->root_ ? this->root_ : &g_root_cgroup, demand, recursive);
    if (remaining < budget.min_pages) {
        return false;
    }
    const auto low = remaining < budget.low_pages;
    if (low) {
        this->skipped_low_ = true;
    }
    return low == this->reclaim_low_;
}

bool MemoryReclaim::retry_low() {
    if (this->reclaim_low_ || !this->skipped_low_) {
        return false;
    }
    this->reclaim_low_ = true;
    return true;
}

namespace {
usize count_cgroup_descendants_locked(const Cgroup* group) {
    usize total = 0;
    for (auto* link = group->children.next; link != &group->children; link = link->next) {
        auto* const child = lib::container_of(link, &Cgroup::child_link);
        ++total;
        total += count_cgroup_descendants_locked(child);
    }
    return total;
}
}  // namespace

DescendantCounts cgroup_descendants(const Cgroup& group) {
    sync::IrqLockGuard registry(g_ct_lock);
    return {count_cgroup_descendants_locked(&group), group.dying_descendants};
}

CgroupCpuStats cgroup_cpu_stats(Cgroup& group, u64 now) {
    sync::IrqLockGuard guard(group.lock);
    return {.user_ticks = group.cpu_user_ticks,
            .system_ticks = group.cpu_system_ticks,
            .delegated = group.cpu_delegated(),
            .periods = group.cpu_periods,
            .throttles = group.cpu_throttles,
            .throttled_ticks = throttled_ticks_locked(group, now),
            .local_throttled_us = group.cpu_local_throttled_us,
            .bursts = group.cpu_nr_bursts,
            .burst_ticks = group.cpu_burst_ticks_used};
}

namespace {
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_EINVAL = -22;
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_ERANGE = -34;
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_ENODEV = -19;
constexpr u64 MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_NICE_WEIGHTS[MINIOS_PROC_CONTAINER_CGROUP_CPU_NICE_LEVELS] = {
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, 9548, 7620, 6100, 4904,
    3906,  3121,  2501,  1991,  1586,  1277,  1024,  820,   655,   526,   423,  335,  272,  215,
    172,   137,   110,   87,    70,    56,    45,    36,    29,    23,    18,   15,
};

u64 cgroup_cpu_shares_from_weight(u64 weight) {
    return (weight * MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT +
            MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_DEFAULT / 2) /
           MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_DEFAULT;
}

void refresh_task_weight_locked(sched::Task& task) {
    u64 effective = task.base_weight ? task.base_weight : sched::MINIOS_SCHED_TASK_NICE0_WEIGHT;
    bool idle = false;
    for (const auto* cursor = task.cgroup; cursor && cursor != &g_root_cgroup; cursor = cursor->parent) {
        if (cursor->cpu_idle_request.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            idle = true;
        }
        const auto shares = cursor->cpu_shares.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (shares == MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT) {
            continue;
        }
        const auto scaled = (effective * shares + MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT / 2) /
                            MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT;
        effective = scaled > sched::MINIOS_SCHED_TASK_MAX_WEIGHT ? sched::MINIOS_SCHED_TASK_MAX_WEIGHT : scaled;
        if (!effective) {
            effective = 1;
        }
    }
    task.cgroup_idle.store(idle, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    task.weight.store(effective, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

void refresh_all_task_weights_callback(sched::Task* task, void*) {
    if (!task) {
        return;
    }
    refresh_task_weight_locked(*task);
}

u64 us_to_cpu_ticks(u64 microseconds) {
    if (microseconds > UINT64_MAX - MINIOS_PROC_CONTAINER_CGROUP_CPU_TICK_US + 1) {
        return UINT64_MAX;
    }
    return (microseconds + MINIOS_PROC_CONTAINER_CGROUP_CPU_TICK_US - 1) / MINIOS_PROC_CONTAINER_CGROUP_CPU_TICK_US;
}
}  // namespace

u64 cgroup_cpu_weight_value(const Cgroup* group) {
    if (!group) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_DEFAULT;
    }
    const auto shares = group->cpu_shares.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    const auto weight = (shares * MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_DEFAULT +
                         MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT / 2) /
                        MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT;
    if (weight < MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_MIN) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_MIN;
    }
    if (weight > MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_MAX) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_MAX;
    }
    return weight;
}

i64 cgroup_cpu_weight_nice_value(const Cgroup* group) {
    if (!group) {
        return 0;
    }
    const auto shares = group->cpu_shares.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    usize best = 0;
    u64 best_delta = UINT64_MAX;
    for (usize i = 0; i < MINIOS_PROC_CONTAINER_CGROUP_CPU_NICE_LEVELS; ++i) {
        const auto value = MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_NICE_WEIGHTS[i];
        const auto delta = value > shares ? value - shares : shares - value;
        if (delta >= best_delta) {
            break;
        }
        best_delta = delta;
        best = i;
    }
    return static_cast<i64>(best) - (-MINIOS_PROC_CONTAINER_CGROUP_CPU_NICE_MIN);
}

namespace {
i64 set_cpu_shares(CpuControl control, u64 shares) {
    auto& group = control.group;
    {
        sync::IrqLockGuard guard(group.lock);
        if (!control.current_locked()) {
            return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_ENODEV;
        }
        if (&group == &g_root_cgroup || group.cpu_idle_request.load()) {
            return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_EINVAL;
        }
        group.cpu_shares.store(shares, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }
    cgroup_refresh_all_task_weights();
    return 0;
}
}  // namespace

i64 cgroup_set_cpu_weight(CpuControl control, u64 weight) {
    if (weight < MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_MIN || weight > MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_MAX) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_ERANGE;
    }
    return set_cpu_shares(control, cgroup_cpu_shares_from_weight(weight));
}

i64 cgroup_set_cpu_weight_nice(CpuControl control, i64 nice) {
    if (nice < MINIOS_PROC_CONTAINER_CGROUP_CPU_NICE_MIN || nice > MINIOS_PROC_CONTAINER_CGROUP_CPU_NICE_MAX) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_ERANGE;
    }
    const auto index = static_cast<usize>(nice - MINIOS_PROC_CONTAINER_CGROUP_CPU_NICE_MIN);
    return set_cpu_shares(control, MINIOS_PROC_CONTAINER_CGROUP_CPU_WEIGHT_NICE_WEIGHTS[index]);
}

i64 cgroup_set_cpu_idle(CpuControl control, i64 idle) {
    auto& group = control.group;
    if (&group == &g_root_cgroup) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_EINVAL;
    }
    if (idle < 0 || idle > 1) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_EINVAL;
    }
    const auto requested = idle == 1;
    {
        sync::IrqLockGuard guard(group.lock);
        if (!control.current_locked()) {
            return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_ENODEV;
        }
        if (group.cpu_idle_request.load() == requested) {
            return 0;
        }
        group.cpu_idle_request.store(requested);
        group.cpu_shares.store(requested ? MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_IDLE
                                         : MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT);
    }
    cgroup_refresh_all_task_weights();
    return 0;
}

namespace {
bool valid_cpu_bandwidth(u64 quota_us, u64 burst_us) {
    if (burst_us > UINT64_MAX / MINIOS_PROC_CONTAINER_CGROUP_CPU_NSEC_PER_USEC) {
        return false;
    }
    if (!quota_us) {
        return true;
    }
    if (quota_us < MINIOS_PROC_CONTAINER_CGROUP_CPU_QUOTA_MIN_US ||
        quota_us > MINIOS_PROC_CONTAINER_CGROUP_CPU_BANDWIDTH_MAX_US) {
        return false;
    }
    return burst_us <= quota_us && burst_us <= MINIOS_PROC_CONTAINER_CGROUP_CPU_BANDWIDTH_MAX_US - quota_us;
}
}  // namespace

i64 cgroup_set_cpu_limits(CpuControl control, u64 quota_us, u64 period_us) {
    auto& group = control.group;
    sync::IrqLockGuard guard(group.lock);
    if (!control.current_locked()) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_ENODEV;
    }
    if (&group == &g_root_cgroup || !valid_cpu_bandwidth(quota_us, group.cpu_burst_us)) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_EINVAL;
    }
    if (!period_us) {
        period_us = group.cpu_period_us;
    }
    if (period_us < MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_MIN_US ||
        period_us > MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_MAX_US) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_EINVAL;
    }
    if (group.cpu_quota_us == quota_us && group.cpu_period_us == period_us) {
        return 0;
    }
    const auto now = arch::timer::ticks();
    end_throttle_locked(group, now);
    group.cpu_quota_us = quota_us;
    group.cpu_period_us = period_us;
    group.cpu_quota_ticks = us_to_cpu_ticks(quota_us);
    group.cpu_period_ticks = us_to_cpu_ticks(period_us);
    group.period_start = now;
    group.cpu_used_ticks = 0;
    group.cpu_burst_credits_ticks = 0;
    return 0;
}

i64 cgroup_set_cpu_burst(CpuControl control, u64 burst_us) {
    auto* const group = &control.group;
    if (group == &g_root_cgroup) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_EINVAL;
    }
    sync::IrqLockGuard guard(group->lock);
    if (!control.current_locked()) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_ENODEV;
    }
    if (!valid_cpu_bandwidth(group->cpu_quota_us, burst_us)) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_EINVAL;
    }
    group->cpu_burst_us = burst_us;
    group->cpu_burst_ticks = burst_us ? us_to_cpu_ticks(burst_us) : 0;
    if (group->cpu_quota_ticks) {
        if (group->cpu_burst_credits_ticks > group->cpu_burst_ticks) {
            group->cpu_burst_credits_ticks = group->cpu_burst_ticks;
        }
    } else {
        group->cpu_burst_credits_ticks = 0;
    }
    return 0;
}

i64 cgroup_set_cpu_uclamp(CpuControl control, bool minimum, u64 percent) {
    auto& group = control.group;
    if (&group == &g_root_cgroup || percent > MINIOS_PROC_CONTAINER_CGROUP_CPU_UCLAMP_PERCENT_SCALE) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_EINVAL;
    }
    sync::IrqLockGuard guard(group.lock);
    if (!control.current_locked()) {
        return MINIOS_PROC_CONTAINER_CGROUP_CPU_ERROR_ENODEV;
    }
    if (minimum) {
        group.cpu_uclamp_min_percent = percent;
    } else {
        group.cpu_uclamp_max_percent = percent;
    }
    return 0;
}

void cgroup_refresh_task_weight(sched::Task& task) {
    refresh_task_weight_locked(task);
}

void cgroup_refresh_all_task_weights() {
    sched::for_each_task(refresh_all_task_weights_callback, nullptr);
}

void cgroup_kill_all(Cgroup* group) {
    if (!group || group == &g_root_cgroup) {
        return;
    }
    group->kill_active.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    sched::kill_cgroup_tasks(group);
    group->kill_active.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

namespace {
u32 cgroup_threaded_control_mask() {
    return MINIOS_PROC_CONTAINER_CGROUP_CONTROL_SUPPORTED & ~MINIOS_PROC_CONTAINER_CGROUP_DOMAIN_CONTROL;
}

u32 cgroup_subtree_controls_locked(const Cgroup* group) {
    if (!group) {
        return 0;
    }
    sync::IrqLockGuard guard(group->lock);
    return group->subtree_controls;
}

bool cgroup_has_direct_tasks_locked(const Cgroup* group) {
    if (!group || group == &g_root_cgroup) {
        return false;
    }
    sync::IrqLockGuard guard(group->lock);
    return group->nr_tasks != 0;
}

bool cgroup_subtree_populated_locked(const Cgroup* group) {
    if (!group || group == &g_root_cgroup) {
        return false;
    }
    if (cgroup_has_direct_tasks_locked(group)) {
        return true;
    }
    for (auto* link = group->children.next; link != &group->children; link = link->next) {
        auto* const child = lib::container_of(link, &Cgroup::child_link);
        if (cgroup_subtree_populated_locked(child)) {
            return true;
        }
    }
    return false;
}

bool cgroup_is_thread_root_locked(const Cgroup* group) {
    if (!group || group == &g_root_cgroup) {
        return false;
    }
    if (group->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return false;
    }
    for (auto* link = group->children.next; link != &group->children; link = link->next) {
        auto* const child = lib::container_of(link, &Cgroup::child_link);
        if (child->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return true;
        }
    }
    if (!cgroup_has_direct_tasks_locked(group)) {
        return false;
    }
    return (cgroup_subtree_controls_locked(group) & cgroup_threaded_control_mask()) != 0;
}

bool cgroup_is_valid_domain_locked(const Cgroup* group) {
    if (!group || group->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return false;
    }
    const Cgroup* ancestor = group->parent;
    while (ancestor) {
        const bool mixable = ancestor == &g_root_cgroup;
        if (!mixable && cgroup_is_thread_root_locked(ancestor)) {
            return false;
        }
        if (ancestor->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return false;
        }
        ancestor = ancestor->parent;
    }
    return true;
}

Cgroup* cgroup_domain_locked(Cgroup* group) {
    if (!group) {
        return &g_root_cgroup;
    }
    auto* cursor = group;
    while (cursor) {
        if (cursor == &g_root_cgroup) {
            return cursor;
        }
        if (!cursor->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return cursor;
        }
        cursor = cursor->parent;
    }
    return &g_root_cgroup;
}

bool cgroup_is_descendant_locked(const Cgroup* group, const Cgroup* ancestor) {
    if (!ancestor || ancestor == &g_root_cgroup) {
        return true;
    }
    const Cgroup* cursor = group ? group : &g_root_cgroup;
    usize depth = 0;
    while (cursor && depth < MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT) {
        if (cursor == ancestor) {
            return true;
        }
        cursor = cursor->parent;
        ++depth;
    }
    return false;
}

bool cgroup_can_be_thread_root_locked(const Cgroup* group) {
    if (!group) {
        return false;
    }
    if (group == &g_root_cgroup) {
        return true;
    }
    if (group->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return false;
    }
    for (auto* link = group->children.next; link != &group->children; link = link->next) {
        auto* const child = lib::container_of(link, &Cgroup::child_link);
        if (!child->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) &&
            cgroup_subtree_populated_locked(child)) {
            return false;
        }
    }
    return (cgroup_subtree_controls_locked(group) & MINIOS_PROC_CONTAINER_CGROUP_DOMAIN_CONTROL) == 0;
}
}  // namespace

const char* cgroup_type_name(const Cgroup* group) {
    sync::IrqLockGuard registry(g_ct_lock);
    if (!group || group == &g_root_cgroup) {
        return "domain";
    }
    if (group->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return "threaded";
    }
    if (!cgroup_is_valid_domain_locked(group)) {
        return "domain invalid";
    }
    if (cgroup_is_thread_root_locked(group)) {
        return "domain threaded";
    }
    return "domain";
}

bool cgroup_is_threaded(const Cgroup* group) {
    return group && group != &g_root_cgroup && group->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

Cgroup* cgroup_thread_domain(Cgroup* group) {
    sync::IrqLockGuard registry(g_ct_lock);
    return cgroup_domain_locked(group);
}

static Cgroup& hugetlb_owner_locked(sched::Task* task, Cgroup* fallback) {
    if (!task) {
        return fallback ? *fallback : g_root_cgroup;
    }
    sync::IrqLockGuard membership(task->cgroup_membership_lock);
    return *cgroup_domain_locked(task->cgroup);
}

Cgroup* reserve_hugetlb(sched::Task* task, Cgroup* fallback) {
    sync::IrqLockGuard registry(g_ct_lock);
    auto* const owner = &hugetlb_owner_locked(task, fallback);
    if (g_root_cgroup.hugetlb.reserved >= MINIOS_PROC_CONTAINER_HUGETLB_POOL_PAGES) {
        return nullptr;
    }
    for (auto* cursor = owner; cursor; cursor = cursor->parent) {
        if (cursor != &g_root_cgroup && !cursor->parent) {
            return nullptr;
        }
        if (cursor->hugetlb.reserved >= cursor->hugetlb.reserved_max) {
            return nullptr;
        }
    }
    for (auto* cursor = owner; cursor; cursor = cursor->parent) {
        ++cursor->hugetlb.reserved;
    }
    get_cgroup(owner);
    return owner;
}

Cgroup* fault_hugetlb(sched::Task* task, Cgroup* fallback, bool& accounted) {
    sync::IrqLockGuard registry(g_ct_lock);
    auto* const owner = &hugetlb_owner_locked(task, fallback);
    for (auto* cursor = owner; cursor; cursor = cursor->parent) {
        if (cursor != &g_root_cgroup && !cursor->parent) {
            return nullptr;
        }
        if (cursor->hugetlb.current >= cursor->hugetlb.maximum) {
            ++cursor->hugetlb.events_local;
            for (auto* ancestor = cursor; ancestor; ancestor = ancestor->parent) {
                ++ancestor->hugetlb.events;
            }
            return nullptr;
        }
    }
    accounted = (cgroup_mount_flags() & MINIOS_PROC_CONTAINER_MOUNT_MEMORY_HUGETLB_FLAG) != 0;
    if (accounted) {
        const auto charged = owner->try_charge_memory(mm::sv39::MINIOS_MM_SV39_TABLE_ENTRIES, true);
        if (!charged) {
            return nullptr;
        }
    }
    for (auto* cursor = owner; cursor; cursor = cursor->parent) {
        ++cursor->hugetlb.current;
    }
    get_cgroup(owner);
    return owner;
}

void release_hugetlb(Cgroup* reservation, Cgroup* resident, bool accounted) {
    {
        sync::IrqLockGuard registry(g_ct_lock);
        for (auto* cursor = reservation; cursor; cursor = cursor->parent) {
            KASSERT(cursor->hugetlb.reserved, "unbalanced hugetlb reservation");
            --cursor->hugetlb.reserved;
        }
        for (auto* cursor = resident; cursor; cursor = cursor->parent) {
            KASSERT(cursor->hugetlb.current, "unbalanced hugetlb charge");
            --cursor->hugetlb.current;
        }
        if (resident && accounted) {
            resident->uncharge_memory(mm::sv39::MINIOS_MM_SV39_TABLE_ENTRIES, true);
        }
    }
    destroy_cgroup(resident);
    destroy_cgroup(reservation);
}

HugeTlbState hugetlb_snapshot(const Cgroup& group) {
    sync::IrqLockGuard registry(g_ct_lock);
    return group.hugetlb;
}

void set_hugetlb_limit(Cgroup& group, bool reservation, u64 pages) {
    sync::IrqLockGuard registry(g_ct_lock);
    if (reservation) {
        group.hugetlb.reserved_max = pages;
    } else {
        group.hugetlb.maximum = pages;
    }
}

i64 cgroup_set_threaded(Cgroup* group) {
    constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_ESUPPORT_CODE = -95;
    if (!group || group == &g_root_cgroup) {
        return MINIOS_PROC_CONTAINER_CGROUP_ESUPPORT_CODE;
    }
    if (!group->parent) {
        return MINIOS_PROC_CONTAINER_CGROUP_ESUPPORT_CODE;
    }
    sync::IrqLockGuard registry(g_ct_lock);
    if (group->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return 0;
    }
    if (cgroup_subtree_populated_locked(group)) {
        return MINIOS_PROC_CONTAINER_CGROUP_ESUPPORT_CODE;
    }
    if ((cgroup_subtree_controls_locked(group) & ~cgroup_threaded_control_mask()) != 0) {
        return MINIOS_PROC_CONTAINER_CGROUP_ESUPPORT_CODE;
    }
    auto* const dom = cgroup_domain_locked(group->parent);
    if (!cgroup_is_valid_domain_locked(dom) || !cgroup_can_be_thread_root_locked(dom)) {
        return MINIOS_PROC_CONTAINER_CGROUP_ESUPPORT_CODE;
    }
    group->threaded.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_cgroup_hierarchy_version.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return 0;
}

namespace {
arch::CpuMask cpuset_online(bool memory) {
    arch::CpuMask mask{};
    if (memory) {
        mask.add(0);
    } else {
        const auto count = arch::smp::online_cpus();
        for (u32 cpu = 0; cpu < count; ++cpu) {
            if (arch::smp::is_online(cpu)) {
                mask.add(cpu);
            }
        }
    }
    return mask;
}

void queue_partition_change_locked(Cgroup& group) {
    group.partition_version.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    if (group.partition_pending.empty()) {
        get_cgroup(&group);
        g_partition_changes.push_back(&group.partition_pending);
    }
}

void revoke_partition_locked(Cgroup& group) {
    group.partition_epoch.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    group.published_partition = {};
    queue_partition_change_locked(group);
}

void rebuild_partitions_locked() {
    g_isolated_cpus = cpuset::rebuild(g_root_cgroup, cpuset_online(false));
    // A donor or sibling can change another partition's validity. Compare
    // only the final visible state, after the whole tree has been rebuilt.
    for (usize i = 1; i < g_num_cgroups; ++i) {
        auto& group = *g_cgroups[i];
        if (group.published_partition != group.cpuset.status) {
            group.published_partition = group.cpuset.status;
            queue_partition_change_locked(group);
        }
    }
}

void notify_partition_changes() {
    // Wakeups take scheduler and epoll locks. Drop the registry first and
    // retain the queued reference through the entire callback.
    for (;;) {
        Cgroup* group = nullptr;
        {
            sync::IrqLockGuard registry(g_ct_lock);
            auto* const link = g_partition_changes.pop_front();
            if (!link) {
                return;
            }
            group = lib::container_of(link, &Cgroup::partition_pending);
        }
        group->partition_waiters.wake_all();
        destroy_cgroup(group);
    }
}

arch::CpuMask effective_cpus_locked(const Cgroup* group, bool* isolated = nullptr) {
    const Cgroup* path[MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT]{};
    usize depth = 0;
    while (group && group != &g_root_cgroup) {
        if (depth == MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT) {
            break;
        }
        path[depth++] = group;
        group = group->parent;
    }
    auto granted = cpuset_online(false).without(g_root_cgroup.cpuset.delegated);
    bool no_balance = false;
    while (depth) {
        const auto& current = *path[--depth];
        if (current.cpuset.status.active()) {
            granted = current.cpuset.granted.without(current.cpuset.delegated);
            no_balance = current.cpuset.status.mode == CpusetPartition::MINIOS_PROC_CONTAINER_CPUSET_ISOLATED_MODE;
            continue;
        }
        const auto requested = granted.intersect(current.cpuset_cpus);
        if (!requested.empty()) {
            granted = requested;
        }
    }
    if (isolated) {
        *isolated = no_balance;
    }
    return granted;
}

void refresh_cpuset_member(sched::Task* task, void*) {
    if (task && !task->is_idle) {
        refresh_task_cpus(*task);
    }
}

// Registry and child lock held. CPU time belongs to the core hierarchy;
// policy, bandwidth and local waits belong to this controller incarnation.
void change_cpu_delegation_locked(Cgroup& child, bool enabled) {
    if (child.cpu_delegated() == enabled) {
        return;
    }
    child.cpu_quota_ticks = 0;
    child.cpu_period_ticks = us_to_cpu_ticks(MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_DEFAULT_US);
    child.cpu_quota_us = 0;
    child.cpu_period_us = MINIOS_PROC_CONTAINER_CGROUP_CPU_PERIOD_DEFAULT_US;
    child.cpu_burst_us = 0;
    child.cpu_burst_ticks = 0;
    child.cpu_burst_credits_ticks = 0;
    child.period_start = 0;
    child.cpu_used_ticks = 0;
    child.cpu_periods = 0;
    child.cpu_throttles = 0;
    child.cpu_blocked_until.store(0);
    child.cpu_blocked_since = 0;
    child.cpu_throttled_ticks = 0;
    child.cpu_local_throttled_us = 0;
    child.cpu_nr_bursts = 0;
    child.cpu_burst_ticks_used = 0;
    child.cpu_idle_request.store(false);
    child.cpu_shares.store(MINIOS_PROC_CONTAINER_CGROUP_CPU_SHARES_DEFAULT);
    child.cpu_uclamp_min_percent = 0;
    child.cpu_uclamp_max_percent = MINIOS_PROC_CONTAINER_CGROUP_CPU_UCLAMP_PERCENT_SCALE;
    child.cpu_epoch.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

void change_pids_delegation_locked(Cgroup& child, bool enabled) {
    if (child.pids_delegated() == enabled) {
        return;
    }
    child.pids_max_set = false;
    child.pids_max = 0;
    child.pids_peak = child.pids_current;
    child.pids_events = 0;
    child.pids_events_local = 0;
    child.pids_fork_failures = 0;
    child.pids_epoch.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    if (!enabled) {
        queue_pids_change_locked(child, false);
        queue_pids_change_locked(child, true);
    }
}

i64 update_subtree_control(Cgroup* group, u32 enable, u32 disable) {
    constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_EBUSY_CODE = -16;
    constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_ENOTFOUND_CODE = -2;
    constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_EINVAL_CODE = -22;
    if (!group) {
        return MINIOS_PROC_CONTAINER_CGROUP_EINVAL_CODE;
    }
    sync::IrqLockGuard registry(g_ct_lock);
    const bool root = group == &g_root_cgroup || !group->parent;
    u32 current = 0;
    {
        sync::IrqLockGuard guard(group->lock);
        current = group->subtree_controls;
    }
    const auto to_enable = enable & ~current;
    const auto to_disable = disable & current;
    if (!to_enable && !to_disable) {
        return 0;
    }
    auto available = MINIOS_PROC_CONTAINER_CGROUP_CONTROL_SUPPORTED;
    if (!root) {
        sync::IrqLockGuard parent_guard(group->parent->lock);
        available = group->parent->subtree_controls & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_SUPPORTED;
        if (group->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            available &= cgroup_threaded_control_mask();
        }
    }
    if ((to_enable & ~available) != 0) {
        return MINIOS_PROC_CONTAINER_CGROUP_ENOTFOUND_CODE;
    }
    if (to_enable) {
        constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_ESUPPORT_CODE = -95;
        if (!cgroup_is_valid_domain_locked(cgroup_domain_locked(group))) {
            return MINIOS_PROC_CONTAINER_CGROUP_ESUPPORT_CODE;
        }
        if (!root) {
            if ((to_enable & MINIOS_PROC_CONTAINER_CGROUP_DOMAIN_CONTROL) != 0) {
                if (cgroup_is_thread_root_locked(group) ||
                    group->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
                    return MINIOS_PROC_CONTAINER_CGROUP_ESUPPORT_CODE;
                }
                if (cgroup_has_direct_tasks_locked(group)) {
                    return MINIOS_PROC_CONTAINER_CGROUP_EBUSY_CODE;
                }
            } else if (!group->threaded.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) &&
                       !cgroup_can_be_thread_root_locked(group)) {
                if (cgroup_has_direct_tasks_locked(group)) {
                    return MINIOS_PROC_CONTAINER_CGROUP_EBUSY_CODE;
                }
            }
        }
    }
    if (to_disable) {
        for (auto* link = group->children.next; link != &group->children; link = link->next) {
            auto* const child = lib::container_of(link, &Cgroup::child_link);
            sync::IrqLockGuard guard(child->lock);
            if ((child->subtree_controls & to_disable) != 0) {
                return MINIOS_PROC_CONTAINER_CGROUP_EBUSY_CODE;
            }
        }
    }
    {
        sync::IrqLockGuard guard(group->lock);
        group->subtree_controls = (current | to_enable) & ~to_disable;
    }
    constexpr auto MINIOS_PROC_CONTAINER_TASK_CONTROLLERS =
        MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT | MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT;
    const auto changed = (to_enable | to_disable) & MINIOS_PROC_CONTAINER_TASK_CONTROLLERS;
    if (changed) {
        for (auto* link = group->children.next; link != &group->children; link = link->next) {
            auto& child = *lib::container_of(link, &Cgroup::child_link);
            sync::IrqLockGuard guard(child.lock);
            if (changed & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT) {
                change_cpu_delegation_locked(child, (to_enable & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT) != 0);
            }
            if (changed & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT) {
                change_pids_delegation_locked(child, (to_enable & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT) != 0);
            }
        }
    }
    if ((to_enable | to_disable) & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_IO_BIT) {
        for (auto* link = group->children.next; link != &group->children; link = link->next) {
            auto* const child = lib::container_of(link, &Cgroup::child_link);
            sync::IrqLockGuard guard(child->lock);
            child->io_limiter.configure({});
            child->io_usage = {};
            child->io_default_weight = MINIOS_PROC_IO_DEFAULT_WEIGHT;
            child->io_device_weight = 0;
            child->io_share.weight.store(MINIOS_PROC_IO_DEFAULT_WEIGHT);
            child->io_share.latency.configure(0);
        }
    }
    if (to_disable & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPUSET_BIT) {
        for (auto* link = group->children.next; link != &group->children; link = link->next) {
            auto* const child = lib::container_of(link, &Cgroup::child_link);
            child->cpuset_cpus = {};
            child->cpuset_mems = {};
            child->cpuset = {};
            revoke_partition_locked(*child);
        }
        rebuild_partitions_locked();
    }
    if (to_disable & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_HUGETLB_BIT) {
        for (auto* link = group->children.next; link != &group->children; link = link->next) {
            auto* const child = lib::container_of(link, &Cgroup::child_link);
            child->hugetlb.maximum = UINT64_MAX;
            child->hugetlb.reserved_max = UINT64_MAX;
        }
    }
    if (to_disable & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_MEMORY_BIT) {
        for (auto* link = group->children.next; link != &group->children; link = link->next) {
            auto* const child = lib::container_of(link, &Cgroup::child_link);
            sync::IrqLockGuard guard(child->lock);
            child->memory_max_pages = UINT64_MAX;
            child->memory_high_set = false;
            child->memory_min_pages = 0;
            child->memory_low_pages = 0;
            child->memory_swap_max_set = false;
            child->memory_swap_high_set = false;
            child->zswap.max_bytes = UINT64_MAX;
            child->zswap.writeback = true;
            child->memory_oom_group = false;
        }
    }
    // Both positive and negative lookups on every mount depend on delegation.
    g_cgroup_hierarchy_version.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return 0;
}
}  // namespace

i64 cgroup_update_subtree_control(Cgroup* group, u32 enable, u32 disable) {
    const auto result = update_subtree_control(group, enable, disable);
    if (!result && (disable & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT)) {
        notify_pids_changes();
    }
    if (!result && (disable & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT)) {
        cgroup_refresh_all_task_weights();
    }
    if (!result && (disable & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPUSET_BIT)) {
        sched::for_each_task(refresh_cpuset_member, nullptr);
        notify_partition_changes();
    }
    return result;
}

arch::CpuMask cpuset_mask(const Cgroup& group, bool memory, bool effective) {
    sync::IrqLockGuard registry(g_ct_lock);
    if (!effective) {
        return memory ? group.cpuset_mems : group.cpuset_cpus;
    }
    return memory ? cpuset_online(true) : effective_cpus_locked(&group);
}

arch::CpuMask cpuset_exclusive(const Cgroup& group, bool effective) {
    sync::IrqLockGuard registry(g_ct_lock);
    return effective ? group.cpuset.granted : group.cpuset.exclusive;
}

arch::CpuMask cpuset_isolated() {
    sync::IrqLockGuard registry(g_ct_lock);
    return g_isolated_cpus;
}

CpusetPartitionStatus cpuset_partition(const Cgroup& group, u64& version) {
    sync::IrqLockGuard registry(g_ct_lock);
    version = group.partition_version.load();
    return group.cpuset.status;
}

arch::CpuMask task_cpus(const sched::Task& task) {
    sync::IrqLockGuard membership(task.cgroup_membership_lock);
    arch::CpuMask mask{};
    const auto count = arch::smp::online_cpus();
    for (u32 cpu = 0; cpu < count; ++cpu) {
        if (task.cpu_allowed(cpu) && arch::smp::is_online(cpu)) {
            mask.add(cpu);
        }
    }
    return mask;
}

namespace {
bool update_task_cpus(sched::Task& task, const arch::CpuMask* request) {
    {
        sync::IrqLockGuard registry(g_ct_lock);
        sync::IrqLockGuard membership(task.cgroup_membership_lock);
        bool isolated = false;
        const auto granted = effective_cpus_locked(task.cgroup, &isolated);
        const auto narrowed = granted.intersect(request ? *request : task.requested_cpus);
        if (request) {
            if (narrowed.empty()) {
                return false;
            }
            task.requested_cpus = *request;
        }
        // Moving to a disjoint cpuset must not strand a runnable task.
        const auto& allowed = narrowed.empty() ? granted : narrowed;
        arch::CpuMask excluded{};
        for (usize i = 0; i < arch::MINIOS_ARCH_SMP_MASK_WORDS; ++i) {
            excluded.words[i] = ~allowed.words[i];
        }
        task.cpuset_isolated.store(isolated);
        task.excluded_cpus.replace(excluded);
    }
    u32 last_cpu = 0;
    {
        sync::IrqLockGuard guard(task.state_lock);
        last_cpu = task.last_cpu;
        if (!task.on_cpu.load() || task.cpu_allowed(last_cpu)) {
            return true;
        }
    }
    if (last_cpu != arch::current_cpu().cpu_index) {
        arch::smp::send_ipi(last_cpu);
    }
    return true;
}
}  // namespace

void refresh_task_cpus(sched::Task& task) {
    (void)update_task_cpus(task, nullptr);
}

bool set_task_cpus(sched::Task& task, const arch::CpuMask& request) {
    return update_task_cpus(task, &request);
}

namespace {
constexpr i64 MINIOS_PROC_CONTAINER_CPUSET_MISSING_CODE = -2;
constexpr i64 MINIOS_PROC_CONTAINER_CPUSET_CONFLICT_CODE = -22;
constexpr i64 MINIOS_PROC_CONTAINER_CPUSET_EMPTY_CODE = -28;
constexpr i64 MINIOS_PROC_CONTAINER_CPUSET_RANGE_CODE = -34;

bool cpuset_delegated_locked(const Cgroup& group) {
    return group.parent && (cgroup_available_controllers(&group) & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPUSET_BIT);
}
}  // namespace

i64 cpuset_configure(Cgroup& group, bool memory, const arch::CpuMask& request) {
    if (request.intersect(cpuset_online(memory)) != request) {
        return MINIOS_PROC_CONTAINER_CPUSET_RANGE_CODE;
    }
    {
        sync::IrqLockGuard registry(g_ct_lock);
        if (!cpuset_delegated_locked(group)) {
            return MINIOS_PROC_CONTAINER_CPUSET_MISSING_CODE;
        }
        auto& current = memory ? group.cpuset_mems : group.cpuset_cpus;
        if (current == request) {
            return 0;
        }
        if (request.empty() && cgroup_subtree_populated_locked(&group)) {
            return MINIOS_PROC_CONTAINER_CPUSET_EMPTY_CODE;
        }
        if (!memory && !cpuset::compatible(group, request, group.cpuset.exclusive)) {
            return MINIOS_PROC_CONTAINER_CPUSET_CONFLICT_CODE;
        }
        current = request;
        if (!memory) {
            rebuild_partitions_locked();
        }
    }
    if (!memory) {
        sched::for_each_task(refresh_cpuset_member, nullptr);
        notify_partition_changes();
    }
    return 0;
}

i64 cpuset_set_exclusive(Cgroup& group, const arch::CpuMask& request) {
    if (request.intersect(cpuset_online(false)) != request) {
        return MINIOS_PROC_CONTAINER_CPUSET_RANGE_CODE;
    }
    {
        sync::IrqLockGuard registry(g_ct_lock);
        if (!cpuset_delegated_locked(group)) {
            return MINIOS_PROC_CONTAINER_CPUSET_MISSING_CODE;
        }
        if (request == group.cpuset.exclusive) {
            return 0;
        }
        if (!cpuset::compatible(group, group.cpuset_cpus, request)) {
            return MINIOS_PROC_CONTAINER_CPUSET_CONFLICT_CODE;
        }
        group.cpuset.exclusive = request;
        rebuild_partitions_locked();
    }
    sched::for_each_task(refresh_cpuset_member, nullptr);
    notify_partition_changes();
    return 0;
}

i64 cpuset_set_partition(Cgroup& group, CpusetPartition mode, bool remote_allowed, u64 epoch) {
    {
        sync::IrqLockGuard registry(g_ct_lock);
        if (epoch != group.partition_epoch.load() || !cpuset_delegated_locked(group)) {
            return MINIOS_PROC_CONTAINER_CPUSET_MISSING_CODE;
        }
        group.cpuset.status.mode = mode;
        group.cpuset.remote_allowed = remote_allowed;
        rebuild_partitions_locked();
    }
    sched::for_each_task(refresh_cpuset_member, nullptr);
    notify_partition_changes();
    return 0;
}

void cgroup_set_hierarchy_limit(Cgroup& group, bool depth, u32 limit) {
    sync::IrqLockGuard registry(g_ct_lock);
    sync::IrqLockGuard guard(group.lock);
    if (depth) {
        group.max_depth = limit;
    } else {
        group.max_descendants = limit;
    }
}

namespace {
void init_task_controllers_locked(Cgroup& child, Cgroup& parent) {
    const auto controls = cgroup_subtree_controls_locked(&parent);
    child.cpu_epoch.store((controls & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_CPU_BIT) ? 1 : 0);
    child.pids_epoch.store((controls & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_PIDS_BIT) ? 1 : 0);
}

bool hierarchy_allows_child_locked(Cgroup* parent) {
    usize level = 0;
    for (auto* group = parent; group; group = group->parent) {
        if (level >= MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT || level >= group->max_depth) {
            return false;
        }
        if (group->max_descendants < MINIOS_PROC_CONTAINER_CGROUP_LIMIT &&
            count_cgroup_descendants_locked(group) >= group->max_descendants) {
            return false;
        }
        if (group == &g_root_cgroup) {
            return true;
        }
        ++level;
    }
    return false;
}
}  // namespace

Cgroup* create_cgroup(const char* name, u64 mem_max_pages, u64 cpu_quota_ticks) {
    const auto* const resolved_name = name ? name : "cg";
    if (!valid_cgroup_name(resolved_name)) {
        return nullptr;
    }
    lib::ScopedOwner<Cgroup> cg(allocate_cgroup(resolved_name, mem_max_pages, cpu_quota_ticks, &g_root_cgroup, false));
    if (!cg) {
        return nullptr;
    }
    {
        sync::IrqLockGuard guard(g_ct_lock);
        if (g_num_cgroups >= MINIOS_PROC_CONTAINER_CGROUP_LIMIT || !hierarchy_allows_child_locked(&g_root_cgroup)) {
            return nullptr;
        }
        if (find_cgroup_child_locked(&g_root_cgroup, resolved_name)) {
            return nullptr;
        }
        cg->memory_parent = &g_root_cgroup;
        init_task_controllers_locked(*cg, g_root_cgroup);
        g_root_cgroup.children.push_back(&cg->child_link);
        g_cgroups[g_num_cgroups++] = cg.get();
        g_cgroup_hierarchy_version.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    return cg.release();
}

Cgroup* cgroup_lookup_child(Cgroup* parent, const char* name) {
    if (!parent || !name) {
        return nullptr;
    }
    sync::IrqLockGuard guard(g_ct_lock);
    auto* const child = find_cgroup_child_locked(parent, name);
    if (!child) {
        return nullptr;
    }
    get_cgroup(child);
    return child;
}

Cgroup* cgroup_create_child(Cgroup* parent, const char* name, bool* limited) {
    if (limited) {
        *limited = false;
    }
    if (!parent || !valid_cgroup_name(name)) {
        return nullptr;
    }
    lib::ScopedOwner<Cgroup> cg(allocate_cgroup(name, 0, 0, parent, true));
    if (!cg) {
        return nullptr;
    }
    {
        sync::IrqLockGuard guard(g_ct_lock);
        if (!hierarchy_allows_child_locked(parent)) {
            if (limited) {
                *limited = true;
            }
            return nullptr;
        }
        if (g_num_cgroups >= MINIOS_PROC_CONTAINER_CGROUP_LIMIT || find_cgroup_child_locked(parent, name)) {
            return nullptr;
        }
        get_cgroup(parent);
        cg->memory_parent = parent;
        init_task_controllers_locked(*cg, *parent);
        parent->children.push_back(&cg->child_link);
        g_cgroups[g_num_cgroups++] = cg.get();
        get_cgroup(cg.get());
        g_cgroup_hierarchy_version.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    return cg.release();
}

bool cgroup_remove_child(Cgroup* parent, const char* name) {
    if (!parent || !name) {
        return false;
    }
    Cgroup* child = nullptr;
    bool had_hierarchy_ref = false;
    bool refresh = false;
    {
        sync::IrqLockGuard guard(g_ct_lock);
        child = find_cgroup_child_locked(parent, name);
        if (!child) {
            return false;
        }
        const auto charged = child->hugetlb.reserved || child->hugetlb.current;
        if (!child->children.empty() || charged) {
            return false;
        }
        {
            sync::IrqLockGuard group_guard(child->lock);
            if (child->nr_tasks != 0) {
                return false;
            }
            // No writer can reset a removed group's limit. Ancestor limits
            // still apply to every outstanding dirty page.
            child->io_limiter.configure({});
            change_cpu_delegation_locked(*child, false);
            change_pids_delegation_locked(*child, false);
        }
        had_hierarchy_ref = child->hierarchy_ref;
        refresh = !child->cpuset_cpus.empty() || !child->cpuset.exclusive.empty();
        child->hierarchy_ref = false;
        revoke_partition_locked(*child);
        child->child_link.unlink();
        child->parent = nullptr;
        // The accounting chain remains pinned through final release. It
        // includes ancestors that may themselves be unlinked in the meantime.
        for (auto* cursor = child->memory_parent; cursor; cursor = cursor->memory_parent) {
            ++cursor->dying_descendants;
        }
        unregister_cgroup_locked(child);
        if (refresh) {
            rebuild_partitions_locked();
        }
        g_cgroup_hierarchy_version.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    sched::revoke_cgroup_events(*child);
    notify_pids_changes();
    if (refresh) {
        sched::for_each_task(refresh_cpuset_member, nullptr);
    }
    notify_partition_changes();
    if (had_hierarchy_ref) {
        destroy_cgroup(child);
    }
    return true;
}

usize visit_cgroup_children(const Cgroup* parent, usize skip, usize limit, CgroupChildVisitor visitor, void* context) {
    if (!parent) {
        return 0;
    }
    if (!limit) {
        return 0;
    }
    if (!visitor) {
        return 0;
    }
    sync::IrqLockGuard guard(g_ct_lock);
    usize visited = 0;
    for (auto* link = parent->children.next; link != &parent->children && visited < limit; link = link->next) {
        auto* const child = lib::container_of(link, &Cgroup::child_link);
        if (skip) {
            --skip;
            continue;
        }
        visitor(context, child->name, child->id);
        ++visited;
    }
    return visited;
}

usize format_cgroup_relative_path(const Cgroup* root, const Cgroup* group, char* out, usize capacity) {
    if (!root) {
        return 0;
    }
    if (!group) {
        return 0;
    }
    if (!out) {
        return 0;
    }
    if (!capacity) {
        return 0;
    }
    const char* parts[MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT]{};
    usize depth = 0;
    {
        sync::IrqLockGuard guard(g_ct_lock);
        const Cgroup* cursor = group;
        while (cursor && cursor != root) {
            if (depth == MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT) {
                return 0;
            }
            parts[depth++] = cursor->name;
            cursor = cursor->parent;
        }
        if (cursor != root) {
            return 0;
        }
    }
    if (!depth) {
        if (capacity < 2) {
            return 0;
        }
        out[0] = '/';
        out[1] = '\0';
        return 1;
    }
    usize length = 0;
    for (usize i = depth; i > 0; --i) {
        const auto* const part = parts[i - 1];
        const auto part_length = strlen(part);
        if (length + 1 + part_length + 1 > capacity) {
            return 0;
        }
        out[length++] = '/';
        memcpy(out + length, part, part_length);
        length += part_length;
    }
    out[length] = '\0';
    return length;
}

void put_pid_ns(PidNamespace* ns) {
    if (!ns || ns == &g_root_pid_ns) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs == 1) {
        auto* const parent = ns->parent;
        ns->parent = nullptr;
        userns::put(ns->user_ns);
        delete ns;
        put_pid_ns(parent);
    }
}

void get_mnt_ns(MountNamespace* ns) {
    if (!ns || ns == &g_root_mnt_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put_mnt_ns(MountNamespace* ns) {
    if (!ns || ns == &g_root_mnt_ns) {
        return;
    }
    {
        sync::IrqLockGuard registry(g_mnt_ns_lock);
        const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
        if (refs != 1) {
            return;
        }
        ns->registry_link.unlink();
    }
    auto* const backing = ns->backing;
    auto* const table = ns->mount_table;
    auto* const owner = ns->user_ns;
    delete ns;
    if (table) {
        fs::destroy_mount_table(table);
    }
    if (owner) {
        userns::put(owner);
    }
    if (!backing) {
        return;
    }
    const auto backing_refs = backing->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (backing_refs != 1) {
        return;
    }
    if (backing->owned) {
        fs::release_private_mount(backing->root, backing->upper);
    }
    delete backing;
}

namespace {
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_MOVE_ESRCH = -3;
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_MOVE_ENOENT = -2;
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_MOVE_EBUSY = -16;
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_MOVE_EINVAL = -22;
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_MOVE_ESUPPORT = -95;
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_FORK_ENODEV = -19;
constexpr i64 MINIOS_PROC_CONTAINER_CGROUP_FORK_EAGAIN = -11;

bool valid_cgroup_move_target_locked(const Cgroup* target);

i64 check_destination_locked(Cgroup* target, Cgroup* source, bool thread) {
    auto* const domain = cgroup_domain_locked(target);
    if (!cgroup_is_valid_domain_locked(domain)) {
        return MINIOS_PROC_CONTAINER_CGROUP_MOVE_ESUPPORT;
    }
    if (thread && cgroup_domain_locked(source) != domain) {
        return MINIOS_PROC_CONTAINER_CGROUP_MOVE_ESUPPORT;
    }
    const auto domain_only = !target->threaded.load() && !cgroup_can_be_thread_root_locked(target);
    if (domain_only && cgroup_subtree_controls_locked(target)) {
        return MINIOS_PROC_CONTAINER_CGROUP_MOVE_EBUSY;
    }
    return 0;
}

i64 check_fork_target_locked(const sched::Task& parent, Cgroup* target, bool thread) {
    if (!valid_cgroup_move_target_locked(target)) {
        return MINIOS_PROC_CONTAINER_CGROUP_FORK_ENODEV;
    }
    if (cgroup_nsdelegate_enabled()) {
        const auto* const root = task_cgroup_namespace(&parent)->root;
        if (!cgroup_is_descendant_locked(target, root) || !cgroup_is_descendant_locked(parent.cgroup, root)) {
            return MINIOS_PROC_CONTAINER_CGROUP_MOVE_ENOENT;
        }
    }
    return check_destination_locked(target, parent.cgroup, thread);
}

// The hierarchy cannot be unlinked between the pids check and acquisition
// of the direct task count. A rejected child has no membership to undo.
i64 attach_group_locked(sched::Task& task, Cgroup* group, bool enforce) {
    if (!group || group == &g_root_cgroup) {
        return 0;
    }
    if (enforce) {
        if (!pids_try_charge_hierarchy_locked(group)) {
            return MINIOS_PROC_CONTAINER_CGROUP_FORK_EAGAIN;
        }
    } else {
        pids_charge_hierarchy_locked(group);
    }
    get_cgroup(group);
    task.cgroup = group;
    auto* const domain = cgroup_domain_locked(group);
    task.allocation_group = domain == &g_root_cgroup ? nullptr : domain;
    sync::IrqLockGuard guard(group->lock);
    ++group->nr_tasks;
    return 0;
}

void attach_mount(sched::Task& task, MountNamespace* mount) {
    if (mount) {
        get_mnt_ns(mount);
        task.mnt_ns = mount;
    }
    refresh_task_weight_locked(task);
}

void attach_pid_namespace(sched::Task& task, PidNamespace& pid) {
    get_pid_ns(&pid);
    task.pid_ns = &pid;
    pid.task_count.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}
}  // namespace

u32 pid_in_namespace(const sched::Task& task, const PidNamespace* ns) {
    if (!ns || ns == root_pid_namespace()) {
        return task.pid;
    }
    if (!task.pid_ns || task.pid_ns->level < ns->level) {
        return 0;
    }
    const auto* cursor = task.pid_ns;
    while (cursor && cursor->level > ns->level) {
        cursor = cursor->parent;
    }
    if (cursor != ns) {
        return 0;
    }
    if (ns->level > sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT) {
        return 0;
    }
    return task.pid_by_level[ns->level];
}

bool pid_namespace_descendant_of(const PidNamespace* child, const PidNamespace* ancestor) {
    if (!ancestor) {
        return true;
    }
    if (!child) {
        return false;
    }
    for (const auto* cursor = child; cursor; cursor = cursor->parent) {
        if (cursor == ancestor) {
            return true;
        }
    }
    return false;
}

void attach(sched::Task& task, PidNamespace& pid, MountNamespace& mount, Cgroup& group) {
    KASSERT(pid.parent == root_pid_namespace() && pid.next_pid == 1, "container needs a fresh PID namespace");
    task.ns_pid = pid.next_pid++;
    task.pid_by_level[pid.level] = task.ns_pid;
    attach_pid_namespace(task, pid);
    {
        sync::IrqLockGuard registry(g_ct_lock);
        (void)attach_group_locked(task, &group, false);
    }
    attach_mount(task, &mount);
}

i64 inherit(sched::Task& child, const sched::Task* parent, Cgroup* target, bool enforce_pids_limit) {
    if (!parent) {
        return 0;
    }
    i64 admission = 0;
    {
        sync::IrqLockGuard registry(g_ct_lock);
        sync::IrqLockGuard membership(parent->cgroup_membership_lock);
        if (target) {
            const auto error = check_fork_target_locked(*parent, target, child.leader != nullptr);
            if (error) {
                return error;
            }
        }
        admission = attach_group_locked(child, target ? target : parent->cgroup, enforce_pids_limit);
        if (!admission) {
            child.requested_cpus = parent->requested_cpus;
        }
    }
    if (admission) {
        notify_pids_changes();
        return admission;
    }
    PidNamespace* pending = nullptr;
    if (!child.leader && parent->process) {
        pending = parent->process->child_pid_ns;
    }
    if (pending) {
        if (pending != root_pid_namespace()) {
            attach_pid_namespace(child, *pending);
        }
        child.ns_ppid = 0;
    } else if (parent->pid_ns) {
        attach_pid_namespace(child, *parent->pid_ns);
        child.ns_ppid = parent->ns_pid;
    } else {
        child.ns_ppid = 0;
    }
    attach_mount(child, parent->mnt_ns);
    if (parent->uts_ns) {
        get_uts_ns(parent->uts_ns);
        child.uts_ns = parent->uts_ns;
    }
    if (parent->ipc_ns) {
        ipc::get(parent->ipc_ns);
        child.ipc_ns = parent->ipc_ns;
    }
    if (parent->net_ns) {
        get_net_ns(parent->net_ns);
        child.net_ns = parent->net_ns;
    }
    if (parent->cgroup_ns) {
        get_cgroup_namespace(parent->cgroup_ns);
        child.cgroup_ns = parent->cgroup_ns;
    }
    if (child.process && child.cgroup) {
        if (cgroup_is_kill_active(child.cgroup)) {
            child.group_leader().group_exit.store(-static_cast<i32>(sched::MINIOS_SCHED_SIGNAL_KILL_NUMBER));
            child.io_canceled.store(true);
        }
    }
    if (child.leader) {
        if (parent->time_ns) {
            get_time_ns(parent->time_ns);
            child.time_ns = parent->time_ns;
        }
        if (parent->time_for_children_ns) {
            get_time_ns(parent->time_for_children_ns);
            child.time_for_children_ns = parent->time_for_children_ns;
        }
    } else {
        auto* const child_time = task_time_for_children_namespace(parent);
        if (child_time != &g_root_time_ns) {
            get_time_ns(child_time);
            child.time_ns = child_time;
            seal_time_namespace(child_time);
        }
    }
    return 0;
}

i64 check_child_placement(const sched::Task& parent, const sched::Task& child) {
    sync::IrqLockGuard registry(g_ct_lock);
    auto* const target = child.cgroup ? child.cgroup : &g_root_cgroup;
    return check_fork_target_locked(parent, target, child.leader != nullptr);
}

void release_clone_namespaces(CloneNamespaces& namespaces) {
    if (namespaces.pid_ns) {
        put_pid_ns(namespaces.pid_ns);
        namespaces.pid_ns = nullptr;
    }
    if (namespaces.mnt_ns) {
        put_mnt_ns(namespaces.mnt_ns);
        namespaces.mnt_ns = nullptr;
    }
    if (namespaces.uts_ns) {
        put_uts_ns(namespaces.uts_ns);
        namespaces.uts_ns = nullptr;
    }
    if (namespaces.ipc_ns) {
        ipc::put(namespaces.ipc_ns);
        namespaces.ipc_ns = nullptr;
    }
    if (namespaces.net_ns) {
        put_net_ns(namespaces.net_ns);
        namespaces.net_ns = nullptr;
    }
    if (namespaces.time_ns) {
        put_time_ns(namespaces.time_ns);
        namespaces.time_ns = nullptr;
    }
    if (namespaces.cgroup_ns) {
        put_cgroup_namespace(namespaces.cgroup_ns);
        namespaces.cgroup_ns = nullptr;
    }
    if (namespaces.user_ns) {
        userns::put(namespaces.user_ns);
        namespaces.user_ns = nullptr;
    }
}

void attach_child_namespaces(sched::Task& child, CloneNamespaces& namespaces) {
    if (namespaces.pid_ns) {
        if (child.pid_ns) {
            child.pid_ns->task_count.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            put_pid_ns(child.pid_ns);
            child.pid_ns = nullptr;
        }
        attach_pid_namespace(child, *namespaces.pid_ns);
        put_pid_ns(namespaces.pid_ns);
        namespaces.pid_ns = nullptr;
        child.ns_ppid = 0;
    }
    if (namespaces.mnt_ns) {
        put_mnt_ns(child.mnt_ns);
        child.mnt_ns = namespaces.mnt_ns;
        namespaces.mnt_ns = nullptr;
    }
    if (namespaces.uts_ns) {
        put_uts_ns(child.uts_ns);
        child.uts_ns = namespaces.uts_ns;
        namespaces.uts_ns = nullptr;
    }
    if (namespaces.ipc_ns) {
        ipc::put(child.ipc_ns);
        child.ipc_ns = namespaces.ipc_ns;
        namespaces.ipc_ns = nullptr;
    }
    if (namespaces.net_ns) {
        put_net_ns(child.net_ns);
        child.net_ns = namespaces.net_ns;
        namespaces.net_ns = nullptr;
    }
    if (namespaces.cgroup_ns) {
        put_cgroup_namespace(child.cgroup_ns);
        child.cgroup_ns = namespaces.cgroup_ns;
        namespaces.cgroup_ns = nullptr;
    }
    if (namespaces.time_ns) {
        put_time_ns(child.time_ns);
        put_time_ns(child.time_for_children_ns);
        child.time_ns = namespaces.time_ns;
        child.time_for_children_ns = nullptr;
        namespaces.time_ns = nullptr;
        seal_time_namespace(child.time_ns);
    }
}

void detach(sched::Task& task) {
    if (task.pid_ns) {
        task.pid_ns->task_count.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        put_pid_ns(task.pid_ns);
        task.pid_ns = nullptr;
    }
    if (task.mnt_ns) {
        put_mnt_ns(task.mnt_ns);
        task.mnt_ns = nullptr;
    }
    if (task.uts_ns) {
        put_uts_ns(task.uts_ns);
        task.uts_ns = nullptr;
    }
    if (task.ipc_ns) {
        ipc::put(task.ipc_ns);
        task.ipc_ns = nullptr;
    }
    if (task.net_ns) {
        put_net_ns(task.net_ns);
        task.net_ns = nullptr;
    }
    if (task.time_ns) {
        put_time_ns(task.time_ns);
        task.time_ns = nullptr;
    }
    if (task.time_for_children_ns) {
        put_time_ns(task.time_for_children_ns);
        task.time_for_children_ns = nullptr;
    }
    if (task.cgroup_ns) {
        put_cgroup_namespace(task.cgroup_ns);
        task.cgroup_ns = nullptr;
    }
    if (task.cgroup) {
        auto* const previous = task.cgroup;
        {
            sync::IrqLockGuard membership(task.cgroup_membership_lock);
            task.cgroup = nullptr;
        }
        pids_uncharge_hierarchy(previous);
        {
            sync::IrqLockGuard guard(previous->lock);
            --previous->nr_tasks;
        }
        destroy_cgroup(previous);
    }
    task.allocation_group = nullptr;
}

void destroy_cgroup(Cgroup* group) {
    while (group && group != &g_root_cgroup) {
        const auto refs = group->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
        if (refs != 1) {
            return;
        }
        {
            sync::IrqLockGuard guard(g_ct_lock);
            if (group->parent) {
                group->child_link.unlink();
                group->parent = nullptr;
                unregister_cgroup_locked(group);
                g_cgroup_hierarchy_version.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            } else {
                for (auto* cursor = group->memory_parent; cursor; cursor = cursor->memory_parent) {
                    KASSERT(cursor->dying_descendants, "unbalanced dying cgroup count");
                    --cursor->dying_descendants;
                }
            }
        }
        // Deallocation can release a kernel charge. Keep the parent pinned
        // until afterwards, and drop the chain iteratively outside the registry.
        auto* const parent = group->memory_parent;
        delete group;
        group = parent;
    }
}

CgroupNamespace* root_cgroup_namespace() {
    return &g_root_cgroup_namespace;
}

CgroupNamespace* create_cgroup_namespace(Cgroup* root, userns::UserNamespace* owner) {
    auto* const ns = new CgroupNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const selected = root ? root : &g_root_cgroup;
    strncpy(ns->name, selected->name, sizeof(ns->name) - 1);
    ns->id = nsfs::allocate_id();
    ns->root = selected;
    if (selected != &g_root_cgroup) {
        selected->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    if (owner) {
        userns::get(owner);
        ns->user_ns = owner;
    }
    return ns;
}

void get_cgroup_namespace(CgroupNamespace* ns) {
    if (!ns || ns == &g_root_cgroup_namespace) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put_cgroup_namespace(CgroupNamespace* ns) {
    if (!ns || ns == &g_root_cgroup_namespace) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs != 1) {
        return;
    }
    auto* const root = ns->root;
    auto* const owner = ns->user_ns;
    delete ns;
    if (owner) {
        userns::put(owner);
    }
    if (root && root != &g_root_cgroup) {
        destroy_cgroup(root);
    }
}

u64 cgroup_namespace_id(const CgroupNamespace* ns) {
    return ns ? ns->id : MINIOS_PROC_CONTAINER_ROOT_CGROUP_NAMESPACE_ID;
}

CgroupNamespace* task_cgroup_namespace(const sched::Task* task) {
    if (task && task->cgroup_ns) {
        return task->cgroup_ns;
    }
    return &g_root_cgroup_namespace;
}

namespace {
// Reserve the first new membership with the hierarchy locked. The target
// cannot then disappear or switch domain before the remaining members move.
void reserve_membership(const sched::Task& task, Cgroup* target) {
    if (target != &g_root_cgroup && task.cgroup != target) {
        get_cgroup(target);
        sync::IrqLockGuard guard(target->lock);
        ++target->nr_tasks;
    }
}

void commit_membership(sched::Task& task, Cgroup* target, Cgroup* allocation) {
    auto* const old = task.cgroup ? task.cgroup : &g_root_cgroup;
    if (old == target) {
        sync::IrqLockGuard membership(task.cgroup_membership_lock);
        task.allocation_group = allocation;
        return;
    }
    sched::move_cgroup_membership(task, target == &g_root_cgroup ? nullptr : target, allocation);
    refresh_task_weight_locked(task);
    refresh_task_cpus(task);
    pids_transfer(old, target);
    // Keep the old parent chain linked until the final accounting walk.
    if (old != &g_root_cgroup) {
        sync::IrqLockGuard guard(old->lock);
        if (old->nr_tasks) {
            --old->nr_tasks;
        }
    }
    destroy_cgroup(old);
}

struct CgroupMove {
    const sched::Task& caller;
    Cgroup* target;
    u32 pid;
    bool threads_only;
    i64 result = MINIOS_PROC_CONTAINER_CGROUP_MOVE_ESRCH;
};

bool live_user(const sched::Task& task) {
    sync::IrqLockGuard state(task.state_lock);
    return task.is_user && task.state != sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE;
}

bool valid_cgroup_move_target_locked(const Cgroup* target) {
    if (!target) {
        return false;
    }
    if (target == &g_root_cgroup) {
        return true;
    }
    // 目标需要仍在层级中，父链可到达根。
    const auto* cursor = target;
    usize depth = 0;
    while (cursor && cursor != &g_root_cgroup) {
        if (depth++ == MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT) {
            return false;
        }
        cursor = cursor->parent;
    }
    return cursor == &g_root_cgroup;
}

// The caller holds the task registry for both passes. No borrowed task or
// process pointer is used after the callback returns.
template<typename Visit>
void visit_move_peers(sched::Task& anchor, bool threads_only, Visit visit) {
    if (threads_only || !anchor.process) {
        return;
    }
    auto& leader = anchor.group_leader();
    if (&leader != &anchor) {
        visit(leader);
    }
    auto& members = anchor.process->members;
    for (auto* node = members.next; node != &members; node = node->next) {
        auto* const worker = lib::container_of(node, &sched::Task::member_link);
        if (worker != &anchor) {
            visit(*worker);
        }
    }
}

i64 prepare_migration_locked(const CgroupMove& move, sched::Task& anchor, Cgroup*& allocation) {
    auto* const target = move.target;
    if (!valid_cgroup_move_target_locked(target)) {
        return MINIOS_PROC_CONTAINER_CGROUP_MOVE_EINVAL;
    }
    if (cgroup_nsdelegate_enabled()) {
        const auto* const root = task_cgroup_namespace(&move.caller)->root;
        if (!cgroup_is_descendant_locked(target, root) || !cgroup_is_descendant_locked(anchor.cgroup, root)) {
            return MINIOS_PROC_CONTAINER_CGROUP_MOVE_ENOENT;
        }
        auto permitted = true;
        visit_move_peers(anchor, move.threads_only, [&](const sched::Task& peer) {
            sync::IrqLockGuard membership(peer.cgroup_membership_lock);
            if (peer.counted_in_subtree && !cgroup_is_descendant_locked(peer.cgroup, root)) {
                permitted = false;
            }
        });
        if (!permitted) {
            return MINIOS_PROC_CONTAINER_CGROUP_MOVE_ENOENT;
        }
    }
    const auto error = check_destination_locked(target, anchor.cgroup, move.threads_only);
    if (error) {
        return error;
    }
    auto* const domain = cgroup_domain_locked(target);
    allocation = domain == &g_root_cgroup ? nullptr : domain;
    reserve_membership(anchor, target);
    return 0;
}

void migrate_visible_task(sched::Task* task, void* raw) {
    auto& move = *static_cast<CgroupMove*>(raw);
    if (move.result != MINIOS_PROC_CONTAINER_CGROUP_MOVE_ESRCH) {
        return;
    }
    const auto matches = move.pid ? pid_in_namespace(*task, move.caller.pid_ns) == move.pid : task == &move.caller;
    if (!matches || !live_user(*task)) {
        return;
    }
    Cgroup* allocation = nullptr;
    {
        sync::IrqLockGuard registry(g_ct_lock);
        move.result = prepare_migration_locked(move, *task, allocation);
    }
    if (move.result) {
        return;
    }
    commit_membership(*task, move.target, allocation);
    visit_move_peers(*task, move.threads_only, [&](sched::Task& peer) {
        if (live_user(peer)) {
            reserve_membership(peer, move.target);
            commit_membership(peer, move.target, allocation);
        }
    });
}
}  // namespace

void assign_task_cgroup(sched::Task& task, Cgroup* target) {
    Cgroup* allocation = nullptr;
    {
        sync::IrqLockGuard registry(g_ct_lock);
        if (!valid_cgroup_move_target_locked(target)) {
            return;
        }
        auto* const domain = cgroup_domain_locked(target);
        allocation = domain == &g_root_cgroup ? nullptr : domain;
        reserve_membership(task, target);
    }
    commit_membership(task, target, allocation);
    sched::wake_cgroup_freeze_waiters();
}

i64 cgroup_move_pid(const sched::Task& caller, Cgroup* target, u32 pid, bool threads_only) {
    CgroupMove move{caller, target, pid, threads_only};
    sched::for_each_task(migrate_visible_task, &move);
    if (!move.result) {
        sched::wake_cgroup_freeze_waiters();
    }
    return move.result;
}

usize format_proc_pid_cgroup(const sched::Task* task, char* out, usize capacity) {
    auto* const ns = task_cgroup_namespace(task);
    auto* const root = ns && ns->root ? ns->root : &g_root_cgroup;
    auto* const group = task && task->cgroup ? task->cgroup : &g_root_cgroup;
    char relative[512]{};
    if (!format_cgroup_relative_path(root, group, relative, sizeof(relative))) {
        return lib::ksnprintf(out, capacity, "0::/\n");
    }
    return lib::ksnprintf(out, capacity, "0::%s\n", relative);
}

usize format_proc_cgroups(char* buf, usize cap) {
    usize pos = 0;
    pos += lib::ksnprintf(buf + pos, cap - pos,
                          "#subsys_name  mem_cur/max(pg)  oom_rej  cpu_used/quota  "
                          "throttles  tasks\n");
    sync::IrqLockGuard g(g_ct_lock);
    for (usize i = 0; i < g_num_cgroups && pos < cap; ++i) {
        Cgroup* cg = g_cgroups[i];
        sync::IrqLockGuard group_guard(cg->lock);
        pos += lib::ksnprintf(buf + pos, cap - pos, "%-12s  %4lu / %-8lu  %7lu  %6lu / %-6lu  %9lu  %5u\n", cg->name,
                              cg->memory_current_pages, cg->memory_max_pages, cg->memory_oom_rejects,
                              cg->cpu_used_ticks, cg->cpu_quota_ticks, cg->cpu_throttles, cg->nr_tasks);
    }
    return pos;
}

u32 cgroup_mount_flags() {
    return g_cgroup_mount_flags.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

bool cgroup_nsdelegate_enabled() {
    return (cgroup_mount_flags() & MINIOS_PROC_CONTAINER_MOUNT_NSDELEGATE_FLAG) != 0;
}

void set_cgroup_mount_flags(u32 flags) {
    g_cgroup_mount_flags.store(flags, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

usize group_count() {
    sync::IrqLockGuard guard(g_ct_lock);
    return g_num_cgroups;
}

u64 swap_high_delay_ticks(u64 usage_pages, u64 high_pages, u64 charged_pages) {
    if (!charged_pages || usage_pages <= high_pages) {
        return 0;
    }
    const auto effective_high = high_pages ? high_pages : 1ULL;
    const auto excess = usage_pages > effective_high ? usage_pages - effective_high : 0ULL;
    const auto shifted = excess <= (UINT64_MAX >> MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_PRECISION_SHIFT)
                             ? excess << MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_PRECISION_SHIFT
                             : UINT64_MAX;
    const auto overage = shifted / effective_high;
    if (overage >= MINIOS_PROC_CONTAINER_SWAP_HIGH_OVERAGE_LIMIT) {
        return MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_MAX_TICKS;
    }
    auto penalty = overage * overage;
    penalty *= arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
    penalty >>= MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_PRECISION_SHIFT;
    penalty >>= MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_SCALING_SHIFT;
    if (penalty && charged_pages > UINT64_MAX / penalty) {
        return MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_MAX_TICKS;
    }
    penalty *= charged_pages;
    penalty /= MINIOS_PROC_CONTAINER_SWAP_HIGH_CHARGE_BATCH_PAGES;
    return penalty > MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_MAX_TICKS ? MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_MAX_TICKS
                                                                     : penalty;
}

u64 take_swap_high_delay_ticks(sched::Task& task) {
    const auto pending = task.swap_high_over_pages;
    task.swap_high_over_pages = 0;
    if (!pending) {
        return 0;
    }
    auto max_ticks = 0ULL;
    auto* cursor = task.allocation_group ? task.allocation_group : task.cgroup;
    usize depth = 0;
    while (cursor && cursor != &g_root_cgroup) {
        if (depth++ == MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT) {
            break;
        }
        u64 ticks = 0;
        {
            sync::IrqLockGuard guard(cursor->lock);
            if (cursor->memory_swap_high_set && cursor->memory_swap_current_pages > cursor->memory_swap_high_pages) {
                ticks =
                    swap_high_delay_ticks(cursor->memory_swap_current_pages, cursor->memory_swap_high_pages, pending);
            }
        }
        if (ticks > max_ticks) {
            max_ticks = ticks;
        }
        cursor = cursor->memory_parent;
    }
    return max_ticks;
}

u64 writeback_ready_us(const Cgroup& owner) {
    u64 deadline_us = 0;
    for (auto* cursor = &owner; cursor && cursor != &g_root_cgroup; cursor = cursor->memory_parent) {
        sync::IrqLockGuard guard(cursor->lock);
        const auto ready_us = cursor->io_limiter.writeback_ready_us();
        if (ready_us > deadline_us) {
            deadline_us = ready_us;
        }
    }
    return deadline_us;
}

void throttle_io(sched::Task& task) {
    if (!task.pending_io.reads && !task.pending_io.writes) {
        return;
    }
    // No borrowed group pointers survive a sleep. Keep this batch's position
    // in each ancestor's queue; later arrivals cannot extend its deadline.
    struct Reservation {
        u64 id;
        u64 generation;
        u64 until_us;
    };
    Reservation plan[MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT]{};
    const auto started_us = arch::timer::microseconds();
    {
        sync::IrqLockGuard membership(task.cgroup_membership_lock);
        auto* group = task.cgroup;
        for (auto& slot : plan) {
            if (!group || group == &g_root_cgroup) {
                break;
            }
            sync::IrqLockGuard guard(group->lock);
            auto& limiter = group->io_limiter;
            slot = {group->id, limiter.generation(), limiter.reserve(task.pending_io, started_us)};
            group = group->parent;
        }
        task.pending_io = {};
    }
    constexpr u64 MINIOS_PROC_CONTAINER_IO_TICK_US =
        arch::timer::MINIOS_ARCH_TIMER_MICROSECONDS_PER_SECOND / arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
    constexpr u64 MINIOS_PROC_CONTAINER_IO_RECHECK_TICKS = arch::timer::MINIOS_ARCH_TIMER_TICK_HZ / 10;
    bool slept = false;
    while (task.process && !task.io_canceled.load()) {
        if (task.group_leader().group_exit.load() != sched::MINIOS_SCHED_GROUP_RUNNING_STATUS) {
            break;
        }
        u64 deadline = 0;
        {
            sync::IrqLockGuard membership(task.cgroup_membership_lock);
            auto* group = task.cgroup;
            for (const auto& slot : plan) {
                if (!group || group->id != slot.id) {
                    break;
                }
                sync::IrqLockGuard guard(group->lock);
                if (slot.until_us > deadline && group->io_limiter.generation() == slot.generation) {
                    deadline = slot.until_us;
                }
                group = group->parent;
            }
        }
        const auto now_us = arch::timer::microseconds();
        const auto ticks = deadline > now_us ? (deadline - now_us) / MINIOS_PROC_CONTAINER_IO_TICK_US : 0;
        if (!ticks) {
            break;
        }
        const auto chunk =
            ticks < MINIOS_PROC_CONTAINER_IO_RECHECK_TICKS ? ticks : MINIOS_PROC_CONTAINER_IO_RECHECK_TICKS;
        sched::WaitEntry entry{};
        sched::prepare_to_wait(task.process->changes, &entry);
        if (!task.io_canceled.load()) {
            sched::schedule_sleep_until(arch::timer::ticks() + chunk);
            slept = true;
        }
        sched::finish_wait(task.process->changes, &entry);
    }
    if (slept) {
        const auto elapsed_us = arch::timer::microseconds() - started_us;
        cgroup_note_pressure(task, PressureResource::MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE, elapsed_us, elapsed_us);
    }
}

void throttle_swap_high(sched::Task& task) {
    const auto delay = take_swap_high_delay_ticks(task);
    if (delay <= MINIOS_PROC_CONTAINER_SWAP_HIGH_DELAY_SKIP_TICKS) {
        return;
    }
    if (!task.process || task.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }
    if (task.group_leader().group_exit.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) !=
        sched::MINIOS_SCHED_GROUP_RUNNING_STATUS) {
        return;
    }
    const auto deadline = arch::timer::ticks() + delay;
    while (arch::timer::ticks() < deadline) {
        if (task.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return;
        }
        const auto group_exit = task.group_leader().group_exit.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (group_exit != sched::MINIOS_SCHED_GROUP_RUNNING_STATUS) {
            return;
        }
        sched::WaitEntry entry{};
        sched::prepare_to_wait(task.process->changes, &entry);
        if (!task.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) &&
            arch::timer::ticks() < deadline) {
            sched::schedule_sleep_until(deadline);
        }
        sched::finish_wait(task.process->changes, &entry);
    }
}

u64 memory_high_delay_ticks(u64 usage_pages, u64 high_pages, u64 charged_pages) {
    return swap_high_delay_ticks(usage_pages, high_pages, charged_pages);
}

u64 take_memory_high_delay_ticks(sched::Task& task) {
    const auto pending = task.memory_high_over_pages;
    task.memory_high_over_pages = 0;
    if (!pending) {
        return 0;
    }
    auto max_ticks = 0ULL;
    auto* cursor = task.allocation_group ? task.allocation_group : task.cgroup;
    if (!cursor) {
        cursor = &g_root_cgroup;
    }
    usize depth = 0;
    while (cursor && cursor != &g_root_cgroup) {
        if (depth++ == MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT) {
            break;
        }
        u64 ticks = 0;
        {
            sync::IrqLockGuard guard(cursor->lock);
            if (cursor->memory_high_set && cursor->memory_current_pages > cursor->memory_high_pages) {
                ticks = memory_high_delay_ticks(cursor->memory_current_pages, cursor->memory_high_pages, pending);
            }
        }
        if (ticks > max_ticks) {
            max_ticks = ticks;
        }
        cursor = cursor->memory_parent;
    }
    return max_ticks;
}

void throttle_memory_high(sched::Task& task) {
    const auto delay = take_memory_high_delay_ticks(task);
    if (delay <= MINIOS_PROC_CONTAINER_MEMORY_HIGH_DELAY_SKIP_TICKS) {
        return;
    }
    if (!task.process || task.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }
    if (task.group_leader().group_exit.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) !=
        sched::MINIOS_SCHED_GROUP_RUNNING_STATUS) {
        return;
    }
    const auto started_us = arch::timer::microseconds();
    const auto deadline = arch::timer::ticks() + delay;
    while (arch::timer::ticks() < deadline) {
        if (task.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return;
        }
        const auto group_exit = task.group_leader().group_exit.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (group_exit != sched::MINIOS_SCHED_GROUP_RUNNING_STATUS) {
            return;
        }
        sched::WaitEntry entry{};
        sched::prepare_to_wait(task.process->changes, &entry);
        if (!task.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) &&
            arch::timer::ticks() < deadline) {
            sched::schedule_sleep_until(deadline);
        }
        sched::finish_wait(task.process->changes, &entry);
    }
    const auto finished_us = arch::timer::microseconds();
    if (finished_us > started_us) {
        cgroup_note_pressure(task, PressureResource::MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE,
                             finished_us - started_us, finished_us - started_us);
    }
}

}  // namespace container
}  // namespace proc
