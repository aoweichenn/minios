#include <arch/address.hpp>
#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/sbi.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <arch/trap.hpp>
#include <drivers/plic.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <mm/page.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>
#include <sync/mcs_lock.hpp>
#include <sync/mpmc_ring.hpp>
#include <sync/percpu_counter.hpp>
#include <sync/rcu.hpp>
#include <sync/seqlock.hpp>
#include <sync/spinlock.hpp>

extern "C" void secondary_entry();

namespace arch::smp {

namespace {

lib::Atomic<u32> g_online_count{1};
lib::Atomic<bool> g_cpu_online[arch::kMaxCpus];
lib::Atomic<u64> g_ipi_counts[arch::kMaxCpus];
lib::Atomic<u64> g_tlb_total_shootdowns{0};
lib::Atomic<u64> g_tlb_targeted_shootdowns{0};
lib::Atomic<u64> g_tlb_remote_ipis_sent{0};
lib::Atomic<u64> g_tlb_remote_ipis_saved{0};

// Simple work dispatch channel for secondary CPUs before the Phase 4 scheduler
// takes over
lib::Atomic<CpuTaskFn> g_secondary_fn{nullptr};
lib::Atomic<u64> g_dispatch_gen{0};
lib::Atomic<u32> g_done_count{0};

}  // namespace

extern "C" [[noreturn]] void secondary_main(u64 hartid, u64 cpu_index, u64 boot_stack_top) {
    // 1. Bind this hart's PerCpu block to `tp`
    arch::init_percpu(hartid, cpu_index, boot_stack_top);

    // 2. Join the shared Sv39 kernel address space
    mm::sv39::enable_kernel_paging();

    // 3. Install S-Mode trap vector, PLIC context, and enable IPI (SSIE)
    arch::trap::init();
    drivers::plic::init_hart(hartid);
    arch::write_sie(arch::read_sie() | arch::kSieSsie);
    arch::enable_irq();

    // 4. Mark online
    g_cpu_online[cpu_index].store(true, lib::MemoryOrder::Release);
    g_online_count.fetch_add(1, lib::MemoryOrder::AcqRel);

    // 5. Secondary idle / work dispatch loop (in Phase 4, scheduler enters
    // here)
    u64 last_gen = 0;
    for (;;) {
        sync::rcu::note_quiescent_state();
        u64 gen = g_dispatch_gen.load(lib::MemoryOrder::Acquire);
        if (gen != last_gen) {
            last_gen = gen;
            CpuTaskFn fn = g_secondary_fn.load(lib::MemoryOrder::Acquire);
            if (fn != nullptr) {
                fn(cpu_index);
            }
            g_done_count.fetch_add(1, lib::MemoryOrder::AcqRel);
        } else {
            arch::cpu_relax();
        }
    }
}

void init(u32 cpu_count, u64 boot_hartid) {
    if (cpu_count > arch::kMaxCpus) {
        cpu_count = arch::kMaxCpus;
    }

    for (usize i = 0; i < arch::kMaxCpus; ++i) {
        g_cpu_online[i].store(false, lib::MemoryOrder::Relaxed);
        g_ipi_counts[i].store(0, lib::MemoryOrder::Relaxed);
    }
    g_cpu_online[boot_hartid].store(true, lib::MemoryOrder::Release);
    g_online_count.store(1, lib::MemoryOrder::Release);

    // Enable Software Interrupt (IPI) on the boot hart too
    arch::write_sie(arch::read_sie() | arch::kSieSsie);

    sync::rcu::init();

    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf("[smp] Bringing up SMP cores via OpenSBI HSM (target=%u CPUs)\n", cpu_count);
    lib::kprintf("------------------------------------------------------------\n");

    paddr_t entry_pa = arch::physical_address(&secondary_entry);
    for (u32 hart = 0; hart < cpu_count; ++hart) {
        if (hart == boot_hartid) {
            continue;
        }
        sbi::Ret ret = sbi::hart_start(hart, entry_pa, hart);
        if (ret.error != sbi::kSuccess && ret.error != sbi::kErrAlreadyStarted) {
            lib::kprintf("[smp] WARNING: sbi::hart_start(%u) failed (err=%ld)\n", hart, ret.error);
        }
    }

    // 虚拟核超过宿主机并发数时，其他 hart 需要分批获得执行机会。
    constexpr u64 kBootTimeoutSec = 15;
    const auto deadline = arch::read_time() + arch::timer::kTimebaseHz * kBootTimeoutSec;
    while (g_online_count.load(lib::MemoryOrder::Acquire) < cpu_count && arch::read_time() < deadline) {
        arch::cpu_relax();
    }

    lib::kprintf("[smp] Online CPUs: %u / %u (boot hart=%lu)\n", g_online_count.load(lib::MemoryOrder::Acquire),
                 cpu_count, boot_hartid);
    // 调度器和 IPI 广播都要求 [0, cpu_count) 连续在线，不能带着空洞启动。
    KASSERT(online_cpus() == cpu_count, "等待次核上线超时");
}

u32 online_cpus() {
    return g_online_count.load(lib::MemoryOrder::Acquire);
}

bool is_online(u32 cpu_index) {
    return cpu_index < arch::kMaxCpus && g_cpu_online[cpu_index].load(lib::MemoryOrder::Acquire);
}

void send_ipi(u32 target_cpu) {
    if (target_cpu >= arch::kMaxCpus) {
        return;
    }
    sbi::send_ipi(1ULL << target_cpu, 0);
}

void broadcast_ipi() {
    u64 self = arch::current_cpu().cpu_index;
    u64 mask = 0;
    u32 n = online_cpus();
    for (u32 i = 0; i < n; ++i) {
        if (i != self && is_online(i)) {
            mask |= (1ULL << i);
        }
    }
    if (mask != 0) {
        sbi::send_ipi(mask, 0);
    }
}

void tlb_shootdown_all(vaddr_t start_va, u64 size) {
    if (size == mm::kPageSize) {
        arch::sfence_vma_addr(start_va);
    } else {
        arch::sfence_vma();
    }
    u64 self = arch::current_cpu().cpu_index;
    u64 mask = 0;
    u64 peers = 0;
    u32 n = online_cpus();
    for (u32 i = 0; i < n; ++i) {
        if (i != self && is_online(i)) {
            mask |= (1ULL << i);
            ++peers;
        }
    }
    g_tlb_total_shootdowns.fetch_add(1, lib::MemoryOrder::Relaxed);
    if (mask != 0) {
        g_tlb_remote_ipis_sent.fetch_add(peers, lib::MemoryOrder::Relaxed);
        sbi::remote_sfence_vma(mask, 0, start_va, size);
    }
}

void tlb_shootdown_mask(u64 cpu_mask, vaddr_t start_va, u64 size) {
    if (size == mm::kPageSize) {
        arch::sfence_vma_addr(start_va);
    } else {
        arch::sfence_vma();
    }
    u64 self = arch::current_cpu().cpu_index;
    u64 target_mask = 0;
    u64 all_peers = 0;
    u64 targets = 0;
    u32 n = online_cpus();
    for (u32 i = 0; i < n; ++i) {
        if (i != self && is_online(i)) {
            ++all_peers;
            if ((cpu_mask & (1ULL << i)) != 0) {
                target_mask |= (1ULL << i);
                ++targets;
            }
        }
    }
    g_tlb_total_shootdowns.fetch_add(1, lib::MemoryOrder::Relaxed);
    g_tlb_targeted_shootdowns.fetch_add(1, lib::MemoryOrder::Relaxed);
    if (targets > 0) {
        g_tlb_remote_ipis_sent.fetch_add(targets, lib::MemoryOrder::Relaxed);
    }
    if (all_peers > targets) {
        g_tlb_remote_ipis_saved.fetch_add(all_peers - targets, lib::MemoryOrder::Relaxed);
    }
    if (target_mask != 0) {
        sbi::remote_sfence_vma(target_mask, 0, start_va, size);
    }
}

TlbStats tlb_stats() {
    return TlbStats{
        .total_shootdowns = g_tlb_total_shootdowns.load(lib::MemoryOrder::Relaxed),
        .targeted_shootdowns = g_tlb_targeted_shootdowns.load(lib::MemoryOrder::Relaxed),
        .remote_ipis_sent = g_tlb_remote_ipis_sent.load(lib::MemoryOrder::Relaxed),
        .remote_ipis_saved = g_tlb_remote_ipis_saved.load(lib::MemoryOrder::Relaxed),
    };
}

void on_ipi() {
    // Clear Supervisor Software Interrupt Pending bit (sip.SSIP)
    asm volatile("csrc sip, %0" : : "r"(arch::kSieSsie) : "memory");
    u64 cpu = arch::current_cpu().cpu_index;
    g_ipi_counts[cpu].fetch_add(1, lib::MemoryOrder::Relaxed);
    sync::rcu::note_quiescent_state();
}

u64 ipi_count(u32 cpu_index) {
    return cpu_index < arch::kMaxCpus ? g_ipi_counts[cpu_index].load(lib::MemoryOrder::Acquire) : 0;
}

void dispatch_to_secondaries(CpuTaskFn fn) {
    u32 secondaries = online_cpus() > 1 ? online_cpus() - 1 : 0;
    if (secondaries == 0) {
        return;
    }
    g_done_count.store(0, lib::MemoryOrder::Release);
    g_secondary_fn.store(fn, lib::MemoryOrder::Release);
    g_dispatch_gen.fetch_add(1, lib::MemoryOrder::SeqCst);
}

void wait_secondaries_idle() {
    u32 secondaries = online_cpus() > 1 ? online_cpus() - 1 : 0;
    while (g_done_count.load(lib::MemoryOrder::Acquire) < secondaries) {
        arch::cpu_relax();
    }
}

// ---------------------------------------------------------------------------
// Phase 3 Multi-Core Concurrency Stress Tests
// ---------------------------------------------------------------------------

namespace {

// Test 1 & 2 state: TicketSpinLock & PerCpuCounter
sync::TicketSpinLock g_test_lock;
volatile u64 g_locked_counter = 0;
sync::PerCpuCounter g_pcpu_counter;
u64 g_lock_iters = 10'000;
constexpr u64 kPcpuIters = 5'000;

void lock_worker(u64) {
    u64 iters = g_lock_iters;
    for (u64 i = 0; i < iters; ++i) {
        sync::SpinLockGuard guard(g_test_lock);
        g_locked_counter = g_locked_counter + 1;
    }
    for (u64 i = 0; i < kPcpuIters; ++i) {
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
    while (!g_seq_stop.load(lib::MemoryOrder::Acquire)) {
        SeqPayload snap{};
        u64 s;
        do {
            s = g_seqlock.read_begin();
            snap.a = g_seq_data.a;
            snap.b = g_seq_data.b;
            snap.c = g_seq_data.c;
        } while (g_seqlock.read_retry(s));

        if (snap.b != snap.a * 3 + 7 || snap.c != (snap.a ^ 0x5A5AULL)) {
            g_seq_torn.fetch_add(1, lib::MemoryOrder::Relaxed);
        }
        g_seq_reads.fetch_add(1, lib::MemoryOrder::Relaxed);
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

void rcu_reader_worker(u64) {
    while (!g_rcu_stop.load(lib::MemoryOrder::Acquire)) {
        {
            sync::rcu::ReadGuard guard;
            RcuConfig* cfg = sync::rcu::dereference(g_rcu_cfg);
            if (cfg != nullptr) {
                if (cfg->checksum != (cfg->version ^ 0xCAFE12345678ULL)) {
                    g_rcu_corrupt.fetch_add(1, lib::MemoryOrder::Relaxed);
                }
                g_rcu_reads.fetch_add(1, lib::MemoryOrder::Relaxed);
            }
        }
        sync::rcu::note_quiescent_state();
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
constexpr u64 kMpmcPerCpu = 256;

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
    while (pushed < kMpmcPerCpu) {
        u64 val = base + pushed + 1ULL;
        if (g_mpmc_ring.try_push(val)) {
            g_mpmc_pushed_sum.fetch_add(val, lib::MemoryOrder::Relaxed);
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
    g_mpmc_popped_sum.fetch_add(popped_sum, lib::MemoryOrder::Relaxed);
    g_mpmc_popped_cnt.fetch_add(popped_cnt, lib::MemoryOrder::Relaxed);
}

}  // namespace

void run_selftests() {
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
    i64 expected_pcpu = static_cast<i64>(ncpus) * static_cast<i64>(kPcpuIters);
    KASSERT(g_locked_counter == expected_locked, "TicketSpinLock lost updates!");
    KASSERT(g_pcpu_counter.sum() == expected_pcpu, "PerCpuCounter sum mismatch!");
    lib::kprintf("[phase3] TicketSpinLock (%u CPUs x %lu): PASS (total=%lu)\n", ncpus, g_lock_iters, g_locked_counter);
    lib::kprintf("[phase3] PerCpuCounter (%u CPUs x %lu): PASS (sum=%ld)\n", ncpus, kPcpuIters, g_pcpu_counter.sum());

    // --- Test 3: SeqLock concurrent reader/writer ---
    g_seq_stop.store(false, lib::MemoryOrder::Release);
    g_seq_reads.store(0, lib::MemoryOrder::Relaxed);
    g_seq_torn.store(0, lib::MemoryOrder::Relaxed);
    dispatch_to_secondaries(seqlock_reader_worker);

    for (u64 k = 1; k <= 2000; ++k) {
        sync::SeqWriteGuard wg(g_seqlock);
        g_seq_data.a = k;
        g_seq_data.b = k * 3 + 7;
        g_seq_data.c = k ^ 0x5A5AULL;
    }
    g_seq_stop.store(true, lib::MemoryOrder::Release);
    wait_secondaries_idle();

    KASSERT(g_seq_torn.load(lib::MemoryOrder::Acquire) == 0, "SeqLock torn read detected!");
    lib::kprintf("[phase3] SeqLock concurrent R/W: PASS (reads=%lu, torn=0)\n",
                 g_seq_reads.load(lib::MemoryOrder::Acquire));

    // --- Test 4: RCU concurrent reader + updater + synchronize_rcu() ---
    auto* init_cfg = new RcuConfig{1, 1ULL ^ 0xCAFE12345678ULL};
    sync::rcu::assign_pointer(g_rcu_cfg, init_cfg);
    g_rcu_stop.store(false, lib::MemoryOrder::Release);
    g_rcu_reads.store(0, lib::MemoryOrder::Relaxed);
    g_rcu_corrupt.store(0, lib::MemoryOrder::Relaxed);
    dispatch_to_secondaries(rcu_reader_worker);

    for (u64 ver = 2; ver <= 25; ++ver) {
        auto* next_cfg = new RcuConfig{ver, ver ^ 0xCAFE12345678ULL};
        RcuConfig* old_cfg = g_rcu_cfg.load(lib::MemoryOrder::Relaxed);
        sync::rcu::assign_pointer(g_rcu_cfg, next_cfg);
        sync::rcu::synchronize();
        delete old_cfg;  // SLUB poisons freed memory with 0x6B — any UAF fails
                         // checksum!
    }
    g_rcu_stop.store(true, lib::MemoryOrder::Release);
    wait_secondaries_idle();

    RcuConfig* final_cfg = g_rcu_cfg.load(lib::MemoryOrder::Relaxed);
    sync::rcu::assign_pointer<RcuConfig>(g_rcu_cfg, nullptr);
    delete final_cfg;

    KASSERT(g_rcu_corrupt.load(lib::MemoryOrder::Acquire) == 0, "RCU UAF/corruption detected!");
    lib::kprintf(
        "[phase3] RCU concurrent R/W + synchronize(): PASS (reads=%lu, "
        "corrupt=0)\n",
        g_rcu_reads.load(lib::MemoryOrder::Acquire));

    // --- Test 5: Cross-CPU SBI IPI delivery ---
    if (ncpus > 1) {
        broadcast_ipi();
        constexpr u64 kIpiTimeoutSec = 5;
        const auto deadline = arch::read_time() + arch::timer::kTimebaseHz * kIpiTimeoutSec;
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
    g_mpmc_pushed_sum.store(0, lib::MemoryOrder::Relaxed);
    g_mpmc_popped_sum.store(0, lib::MemoryOrder::Relaxed);
    g_mpmc_popped_cnt.store(0, lib::MemoryOrder::Relaxed);
    dispatch_to_secondaries(mpmc_worker);
    mpmc_worker(arch::current_cpu().cpu_index);
    wait_secondaries_idle();

    u64 leftover = 0;
    while (g_mpmc_ring.try_pop(leftover)) {
        g_mpmc_popped_sum.fetch_add(leftover, lib::MemoryOrder::Relaxed);
        g_mpmc_popped_cnt.fetch_add(1, lib::MemoryOrder::Relaxed);
    }
    u64 expect_items = static_cast<u64>(ncpus) * kMpmcPerCpu;
    KASSERT(g_mpmc_popped_cnt.load(lib::MemoryOrder::Acquire) == expect_items, "MPMC Ring item count mismatch!");
    KASSERT(g_mpmc_popped_sum.load(lib::MemoryOrder::Acquire) == g_mpmc_pushed_sum.load(lib::MemoryOrder::Acquire),
            "MPMC Ring checksum mismatch!");

    lib::kprintf(
        "[topic-c] C2 MCS Queue Lock (%lu ticks vs Ticket %lu ticks) + "
        "Lock-Free MPMC Ring (%lu items, 0 loss): PASS\n",
        mcs_dt, ticket_dt, expect_items);
}

}  // namespace arch::smp
