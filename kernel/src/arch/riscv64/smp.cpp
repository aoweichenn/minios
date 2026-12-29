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
#include <sync/rcu.hpp>
#include <sync/spinlock.hpp>

extern "C" void secondary_entry();

namespace arch::smp {

namespace {

lib::Atomic<u32> g_online_count{1};
lib::Atomic<bool> g_cpu_online[arch::MINIOS_ARCH_SMP_CPU_LIMIT];
lib::Atomic<u64> g_ipi_counts[arch::MINIOS_ARCH_SMP_CPU_LIMIT];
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
    arch::write_sie(arch::read_sie() | arch::MINIOS_ARCH_SIE_SSIE_MASK);
    arch::enable_irq();

    // 4. Mark online
    g_cpu_online[cpu_index].store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_online_count.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);

    // 5. Secondary idle / work dispatch loop (in Phase 4, scheduler enters
    // here)
    u64 last_gen = 0;
    for (;;) {
        sync::rcu::note_quiescent_state();
        u64 gen = g_dispatch_gen.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (gen != last_gen) {
            last_gen = gen;
            CpuTaskFn fn = g_secondary_fn.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
            if (fn != nullptr) {
                fn(cpu_index);
            }
            g_done_count.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
        } else {
            arch::cpu_relax();
        }
    }
}

void init(u32 cpu_count, u64 boot_hartid) {
    if (cpu_count > arch::MINIOS_ARCH_SMP_CPU_LIMIT) {
        cpu_count = arch::MINIOS_ARCH_SMP_CPU_LIMIT;
    }

    for (usize i = 0; i < arch::MINIOS_ARCH_SMP_CPU_LIMIT; ++i) {
        g_cpu_online[i].store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_ipi_counts[i].store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    g_cpu_online[boot_hartid].store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_online_count.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    // Enable Software Interrupt (IPI) on the boot hart too
    arch::write_sie(arch::read_sie() | arch::MINIOS_ARCH_SIE_SSIE_MASK);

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
        if (ret.error != sbi::MINIOS_ARCH_SBI_SUCCESS_CODE && ret.error != sbi::MINIOS_ARCH_SBI_ALREADY_STARTED_CODE) {
            lib::kprintf("[smp] WARNING: sbi::hart_start(%u) failed (err=%ld)\n", hart, ret.error);
        }
    }

    // 虚拟核超过宿主机并发数时，其他 hart 需要分批获得执行机会。
    constexpr u64 MINIOS_ARCH_SMP_BOOT_TIMEOUT_SEC = 15;
    const auto deadline =
        arch::read_time() + arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ * MINIOS_ARCH_SMP_BOOT_TIMEOUT_SEC;
    while (g_online_count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) < cpu_count &&
           arch::read_time() < deadline) {
        arch::cpu_relax();
    }

    lib::kprintf("[smp] Online CPUs: %u / %u (boot hart=%lu)\n",
                 g_online_count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER), cpu_count, boot_hartid);
    // 调度器和 IPI 广播都要求 [0, cpu_count) 连续在线，不能带着空洞启动。
    KASSERT(online_cpus() == cpu_count, "等待次核上线超时");
}

u32 online_cpus() {
    return g_online_count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

bool is_online(u32 cpu_index) {
    return cpu_index < arch::MINIOS_ARCH_SMP_CPU_LIMIT &&
           g_cpu_online[cpu_index].load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

void send_ipi(u32 target_cpu) {
    if (target_cpu >= arch::MINIOS_ARCH_SMP_CPU_LIMIT) {
        return;
    }
    sbi::send_ipi(1, target_cpu);
}

// SBI 的掩码是一个机器字，hart_mask_base 给出这一组的起点。
template<typename Send>
static u64 send_groups(const CpuSet<>* selected, Send send) {
    const auto self = arch::current_cpu().cpu_index;
    const auto count = online_cpus();
    u64 sent = 0;
    for (usize base = 0; base < count; base += MINIOS_ARCH_SMP_WORD_BITS) {
        u64 bits = 0;
        for (usize bit = 0; bit < MINIOS_ARCH_SMP_WORD_BITS && base + bit < count; ++bit) {
            const auto cpu = base + bit;
            if (cpu == self || !is_online(cpu)) {
                continue;
            }
            if (!selected || selected->contains(cpu)) {
                bits |= 1ULL << bit;
                ++sent;
            }
        }
        if (bits) {
            send(bits, base);
        }
    }
    return sent;
}

void broadcast_ipi() {
    send_groups(nullptr, [](u64 bits, u64 base) { sbi::send_ipi(bits, base); });
}

static void shootdown(const CpuSet<>* selected, vaddr_t start_va, u64 size) {
    if (size == mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        arch::sfence_vma_addr(start_va);
    } else {
        arch::sfence_vma();
    }
    const auto sent =
        send_groups(selected, [&](u64 bits, u64 base) { sbi::remote_sfence_vma(bits, base, start_va, size); });
    g_tlb_total_shootdowns.fetch_add(1);
    g_tlb_remote_ipis_sent.fetch_add(sent);
    if (selected) {
        g_tlb_targeted_shootdowns.fetch_add(1);
        const auto peers = online_cpus();
        if (peers > sent + 1) {
            g_tlb_remote_ipis_saved.fetch_add(peers - 1 - sent);
        }
    }
}

void tlb_shootdown_mask(const CpuSet<>& cpu_mask, vaddr_t start_va, u64 size) {
    shootdown(&cpu_mask, start_va, size);
}

void tlb_shootdown_all(vaddr_t start_va, u64 size) {
    shootdown(nullptr, start_va, size);
}

TlbStats tlb_stats() {
    return TlbStats{
        .total_shootdowns = g_tlb_total_shootdowns.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
        .targeted_shootdowns = g_tlb_targeted_shootdowns.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
        .remote_ipis_sent = g_tlb_remote_ipis_sent.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
        .remote_ipis_saved = g_tlb_remote_ipis_saved.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
    };
}

void on_ipi() {
    // Clear Supervisor Software Interrupt Pending bit (sip.SSIP)
    asm volatile("csrc sip, %0" : : "r"(arch::MINIOS_ARCH_SIE_SSIE_MASK) : "memory");
    u64 cpu = arch::current_cpu().cpu_index;
    g_ipi_counts[cpu].fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    sync::rcu::note_quiescent_state();
}

u64 ipi_count(u32 cpu_index) {
    return cpu_index < arch::MINIOS_ARCH_SMP_CPU_LIMIT
               ? g_ipi_counts[cpu_index].load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)
               : 0;
}

void dispatch_to_secondaries(CpuTaskFn fn) {
    u32 secondaries = online_cpus() > 1 ? online_cpus() - 1 : 0;
    if (secondaries == 0) {
        return;
    }
    g_done_count.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_secondary_fn.store(fn, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_dispatch_gen.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER);
}

void wait_secondaries_idle() {
    u32 secondaries = online_cpus() > 1 ? online_cpus() - 1 : 0;
    while (g_done_count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) < secondaries) {
        arch::cpu_relax();
    }
}

}  // namespace arch::smp
