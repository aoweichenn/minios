#pragma once

#include <arch/cpu_set.hpp>
#include <lib/types.hpp>

namespace arch::smp {

using CpuTaskFn = void (*)(u64 cpu_index);

// Boot all secondary harts via OpenSBI HSM (0 .. cpu_count - 1).
void init(u32 cpu_count, u64 boot_hartid);

// Number of online CPUs (including boot hart)
u32 online_cpus();
bool is_online(u32 cpu_index);

// Send Software Interrupt (IPI) to a specific CPU or all other online CPUs
void send_ipi(u32 target_cpu);
void broadcast_ipi();

// Remote TLB shootdown across all other online CPUs
void tlb_shootdown_all(vaddr_t start_va = 0, u64 size = ~0ULL);

// Targeted remote TLB shootdown using MmStruct::cpu_mask (Linux mm_cpumask
// optimization: only interrupts CPUs that actually ran this address space!)
void tlb_shootdown_mask(const CpuSet<>& cpu_mask, vaddr_t start_va = 0, u64 size = ~0ULL);

struct TlbStats {
    u64 total_shootdowns;
    u64 targeted_shootdowns;
    u64 remote_ipis_sent;
    u64 remote_ipis_saved;
};
TlbStats tlb_stats();

// Called by trap_dispatch() on MINIOS_ARCH_IRQ_SOFTWARE_CODE (IPI)
void on_ipi();
u64 ipi_count(u32 cpu_index);

// Dispatch a function to run on all secondary CPUs in parallel (used for SMP
// stress tests & sched launch)
void dispatch_to_secondaries(CpuTaskFn fn);
void wait_secondaries_idle();

// Run Phase 3 multi-core concurrency stress tests (TicketSpinLock,
// PerCpuCounter, SeqLock, RCU, IPI)
void run_selftests();

}  // namespace arch::smp
