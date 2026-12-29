#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <mm/slub.hpp>
#include <sync/mcs_lock.hpp>
#include <sync/mpmc_ring.hpp>
#include <sync/percpu_counter.hpp>
#include <sync/rcu.hpp>
#include <sync/seqlock.hpp>
#include <sync/spinlock.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::arch;
using namespace ::arch::smp;

// Phase 3 Multi-Core Concurrency Stress Tests
// ---------------------------------------------------------------------------

namespace {

// Test 1 & 2 state: TicketSpinLock & PerCpuCounter
sync::TicketSpinLock g_test_lock;
volatile u64 g_locked_counter = 0;
sync::PerCpuCounter g_pcpu_counter;
u64 g_lock_iters = 10'000;
constexpr u64 MINIOS_ARCH_SMP_COUNTER_ITERATIONS = 5'000;

void lock_worker(u64) {
    u64 iters = g_lock_iters;
    for (u64 i = 0; i < iters; ++i) {
        sync::SpinLockGuard guard(g_test_lock);
        g_locked_counter = g_locked_counter + 1;
    }
    for (u64 i = 0; i < MINIOS_ARCH_SMP_COUNTER_ITERATIONS; ++i) {
        g_pcpu_counter.add(1);
    }
}

// Test 3 state: SeqLock torn-read test
struct SeqPayload {
    u64 a;
    u64 b;
    u64 c;
};
sync::SeqLock g_seqlock;
SeqPayload g_seq_data{0, 7, 0x5A5A};
lib::Atomic<bool> g_seq_stop{false};
lib::Atomic<u64> g_seq_reads{0};
lib::Atomic<u64> g_seq_torn{0};

void seqlock_reader_worker(u64) {
    while (!g_seq_stop.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        SeqPayload snap{};
        u64 s;
        do {
            s = g_seqlock.read_begin();
            snap.a = g_seq_data.a;
            snap.b = g_seq_data.b;
            snap.c = g_seq_data.c;
        } while (g_seqlock.read_retry(s));

        if (snap.b != snap.a * 3 + 7 || snap.c != (snap.a ^ 0x5A5AULL)) {
            g_seq_torn.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
        g_seq_reads.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

// Test 4 state: RCU concurrent reader + writer + synchronize_rcu()
struct RcuConfig {
    u64 version;
    u64 checksum;
};
lib::Atomic<RcuConfig*> g_rcu_cfg{nullptr};
lib::Atomic<bool> g_rcu_stop{false};
lib::Atomic<u64> g_rcu_reads{0};
lib::Atomic<u64> g_rcu_corrupt{0};

// 所有次核先在两层读区内取得旧指针，退出内层后仍持有它。
// 主核替换指针，宽限期结束时必须看见每个次核在外层退出前发布的计数。
lib::Atomic<u32> g_rcu_entered{0};
lib::Atomic<u32> g_rcu_leaving{0};

void nested_reader(u64) {
    sync::rcu::ReadGuard outer;
    const auto* const old = sync::rcu::dereference(g_rcu_cfg);
    {
        sync::rcu::ReadGuard inner;
        g_rcu_entered.fetch_add(1);
    }
    KASSERT(!arch::irq_enabled(), "nested RCU enabled IRQ");
    while (sync::rcu::dereference(g_rcu_cfg) == old) {
        arch::cpu_relax();
    }
    KASSERT(old->version == 1, "early reader release");
    g_rcu_leaving.fetch_add(1);
}

void check_rcu_grace_period(u32 peers) {
    RcuConfig old{1, 0};
    g_rcu_entered.store(0);
    g_rcu_leaving.store(0);
    sync::rcu::assign_pointer(g_rcu_cfg, &old);
    dispatch_to_secondaries(nested_reader);
    while (g_rcu_entered.load() != peers) {
        arch::cpu_relax();
    }
    sync::rcu::assign_pointer<RcuConfig>(g_rcu_cfg, nullptr);
    sync::rcu::synchronize();
    KASSERT(g_rcu_leaving.load() == peers, "grace period missed a nested reader");
    wait_secondaries_idle();
}

void rcu_reader_worker(u64) {
    while (!g_rcu_stop.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        {
            sync::rcu::ReadGuard guard;
            RcuConfig* cfg = sync::rcu::dereference(g_rcu_cfg);
            if (cfg != nullptr) {
                if (cfg->checksum != (cfg->version ^ 0xCAFE12345678ULL)) {
                    g_rcu_corrupt.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
                }
                g_rcu_reads.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
        }
    }
}

// Test 5 state (Topic C2): MCS Queue SpinLock & Lock-Free MPMC Bounded Ring
sync::McsSpinLock g_mcs_lock;
volatile u64 g_mcs_counter = 0;
u64 g_mcs_iters = 5'000;
sync::MpmcRing<u64, 64> g_mpmc_ring;
lib::Atomic<u64> g_mpmc_pushed_sum{0};
lib::Atomic<u64> g_mpmc_popped_sum{0};
lib::Atomic<u64> g_mpmc_popped_cnt{0};
constexpr u64 MINIOS_ARCH_SMP_MPMC_ITEMS_PER_CPU = 256;

void mcs_worker(u64) {
    u64 iters = g_mcs_iters;
    for (u64 i = 0; i < iters; ++i) {
        sync::McsLockGuard guard(g_mcs_lock);
        g_mcs_counter = g_mcs_counter + 1;
    }
}

void mpmc_worker(u64 cpu_idx) {
    u64 base = (cpu_idx + 1ULL) * 10000ULL;
    u64 pushed = 0;
    u64 popped_sum = 0;
    u64 popped_cnt = 0;
    while (pushed < MINIOS_ARCH_SMP_MPMC_ITEMS_PER_CPU) {
        u64 val = base + pushed + 1ULL;
        if (g_mpmc_ring.try_push(val)) {
            g_mpmc_pushed_sum.fetch_add(val, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            ++pushed;
        }
        u64 out = 0;
        if (g_mpmc_ring.try_pop(out)) {
            popped_sum += out;
            ++popped_cnt;
        }
    }
    u64 out = 0;
    while (g_mpmc_ring.try_pop(out)) {
        popped_sum += out;
        ++popped_cnt;
    }
    g_mpmc_popped_sum.fetch_add(popped_sum, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_mpmc_popped_cnt.fetch_add(popped_cnt, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

}  // namespace

void check_smp() {
    // 大核数实验在进入耗时的锁竞争测试之前，先验证第二个 SBI 掩码字。
    if (online_cpus() > MINIOS_ARCH_SMP_WORD_BITS) {
        const auto self = arch::current_cpu().cpu_index;
        const auto end = arch::read_time() + 15 * arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ;
        broadcast_ipi();
        for (u32 cpu = 0; cpu < online_cpus(); ++cpu) {
            if (cpu == self) {
                continue;
            }
            while (!ipi_count(cpu) && arch::read_time() < end) {
                arch::cpu_relax();
            }
            KASSERT(ipi_count(cpu), "missing cross-word IPI");
        }
        lib::kprintf("[smp] cross-word IPI: PASS\n");
    }
    CpuSet<130> set;
    set.add(0);
    set.add(63);
    set.add(64);
    set.add(129);
    set.add(130);
    KASSERT(set.contains(0), "CPU set word boundary");
    KASSERT(set.contains(63), "CPU set word boundary");
    KASSERT(set.contains(64), "CPU set word boundary");
    KASSERT(set.contains(129), "CPU set word boundary");
    KASSERT(!set.contains(1), "CPU set alias");
    KASSERT(!set.contains(65), "CPU set alias");
    KASSERT(!set.contains(130), "CPU set alias");
    set.clear();
    KASSERT(!set.contains(64) && !set.contains(129), "CPU set clear");
    lib::kprintf("[smp] CPU set 0/63/64/129: PASS\n");
    u32 ncpus = online_cpus();

    // --- Test 1 & 2: TicketSpinLock & PerCpuCounter ---
    // Scale contended spin iterations for >4 vCPUs so 8-core TCG boots stay
    // snappy
    g_lock_iters = (ncpus <= 4) ? 10'000ULL : 1'000ULL;
    g_locked_counter = 0;
    g_pcpu_counter.init(0);
    u64 ticket_t0 = arch::read_time();
    dispatch_to_secondaries(lock_worker);
    lock_worker(arch::current_cpu().cpu_index);
    wait_secondaries_idle();
    u64 ticket_dt = arch::read_time() - ticket_t0;

    u64 expected_locked = static_cast<u64>(ncpus) * g_lock_iters;
    i64 expected_pcpu = static_cast<i64>(ncpus) * static_cast<i64>(MINIOS_ARCH_SMP_COUNTER_ITERATIONS);
    KASSERT(g_locked_counter == expected_locked, "TicketSpinLock lost updates!");
    KASSERT(g_pcpu_counter.sum() == expected_pcpu, "PerCpuCounter sum mismatch!");
    lib::kprintf("[phase3] TicketSpinLock (%u CPUs x %lu): PASS (total=%lu)\n", ncpus, g_lock_iters, g_locked_counter);
    lib::kprintf("[phase3] PerCpuCounter (%u CPUs x %lu): PASS (sum=%ld)\n", ncpus, MINIOS_ARCH_SMP_COUNTER_ITERATIONS,
                 g_pcpu_counter.sum());

    // --- Test 3: SeqLock concurrent reader/writer ---
    g_seq_stop.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_seq_reads.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_seq_torn.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    dispatch_to_secondaries(seqlock_reader_worker);

    for (u64 k = 1; k <= 2000; ++k) {
        sync::SeqWriteGuard wg(g_seqlock);
        g_seq_data.a = k;
        g_seq_data.b = k * 3 + 7;
        g_seq_data.c = k ^ 0x5A5AULL;
    }
    g_seq_stop.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    wait_secondaries_idle();

    KASSERT(g_seq_torn.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 0, "SeqLock torn read detected!");
    lib::kprintf("[phase3] SeqLock concurrent R/W: PASS (reads=%lu, torn=0)\n",
                 g_seq_reads.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER));

    // --- Test 4: RCU concurrent reader + updater + synchronize_rcu() ---
    check_rcu_grace_period(ncpus - 1);
    auto* init_cfg = new RcuConfig{1, 1ULL ^ 0xCAFE12345678ULL};
    KASSERT(init_cfg, "RCU initial configuration");
    sync::rcu::assign_pointer(g_rcu_cfg, init_cfg);
    g_rcu_stop.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_rcu_reads.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_rcu_corrupt.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    dispatch_to_secondaries(rcu_reader_worker);

    for (u64 ver = 2; ver <= 25; ++ver) {
        auto* next_cfg = new RcuConfig{ver, ver ^ 0xCAFE12345678ULL};
        KASSERT(next_cfg, "RCU configuration");
        RcuConfig* old_cfg = g_rcu_cfg.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        sync::rcu::assign_pointer(g_rcu_cfg, next_cfg);
        sync::rcu::synchronize();
        delete old_cfg;  // SLUB poisons freed memory with 0x6B — any UAF fails
                         // checksum!
    }
    g_rcu_stop.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    wait_secondaries_idle();

    RcuConfig* final_cfg = g_rcu_cfg.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    sync::rcu::assign_pointer<RcuConfig>(g_rcu_cfg, nullptr);
    delete final_cfg;

    KASSERT(g_rcu_corrupt.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 0, "RCU UAF/corruption detected!");
    lib::kprintf(
        "[phase3] RCU concurrent R/W + synchronize(): PASS (reads=%lu, "
        "corrupt=0)\n",
        g_rcu_reads.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER));

    // --- Test 5: Cross-CPU SBI IPI delivery ---
    if (ncpus > 1) {
        broadcast_ipi();
        constexpr u64 MINIOS_ARCH_SMP_IPI_TIMEOUT_SEC = 5;
        const auto deadline =
            arch::read_time() + arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ * MINIOS_ARCH_SMP_IPI_TIMEOUT_SEC;
        bool all_received = false;
        while (!all_received && arch::read_time() < deadline) {
            all_received = true;
            for (u32 c = 0; c < ncpus; ++c) {
                if (c != arch::current_cpu().cpu_index && ipi_count(c) == 0) {
                    all_received = false;
                    break;
                }
            }
            arch::cpu_relax();
        }
        KASSERT(all_received, "SBI IPI delivery timed out!");
        lib::kprintf("[phase3] Cross-CPU SBI IPI broadcast (%u peers): PASS\n", ncpus - 1);
    } else {
        lib::kprintf(
            "[phase3] Single-CPU mode (run with SMP=4 for full multi-core IPI "
            "test)\n");
    }

    // --- Topic C2: MCS Queue SpinLock vs TicketSpinLock Benchmark + Lock-Free
    // MPMC Ring ---
    g_mcs_iters = g_lock_iters;
    g_mcs_counter = 0;
    u64 mcs_t0 = arch::read_time();
    dispatch_to_secondaries(mcs_worker);
    mcs_worker(arch::current_cpu().cpu_index);
    wait_secondaries_idle();
    u64 mcs_dt = arch::read_time() - mcs_t0;

    KASSERT(g_mcs_counter == static_cast<u64>(ncpus) * g_mcs_iters, "MCS SpinLock lost updates!");

    g_mpmc_ring.init();
    g_mpmc_pushed_sum.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_mpmc_popped_sum.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_mpmc_popped_cnt.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    dispatch_to_secondaries(mpmc_worker);
    mpmc_worker(arch::current_cpu().cpu_index);
    wait_secondaries_idle();

    u64 leftover = 0;
    while (g_mpmc_ring.try_pop(leftover)) {
        g_mpmc_popped_sum.fetch_add(leftover, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_mpmc_popped_cnt.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    u64 expect_items = static_cast<u64>(ncpus) * MINIOS_ARCH_SMP_MPMC_ITEMS_PER_CPU;
    KASSERT(g_mpmc_popped_cnt.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == expect_items,
            "MPMC Ring item count mismatch!");
    KASSERT(g_mpmc_popped_sum.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) ==
                g_mpmc_pushed_sum.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
            "MPMC Ring checksum mismatch!");

    lib::kprintf(
        "[topic-c] C2 MCS Queue Lock (%lu ticks vs Ticket %lu ticks) + "
        "Lock-Free MPMC Ring (%lu items, 0 loss): PASS\n",
        mcs_dt, ticket_dt, expect_items);
}
}  // namespace tests
