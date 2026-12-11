#pragma once

#include "arch/csr.hpp"
#include "lib/types.hpp"

namespace arch {

// Cache-line aligned per-CPU control block bound to the RISC-V `tp` register.
// Mirrors Linux's per-CPU area design to avoid false sharing across cores in SMP mode.
struct alignas(CACHE_LINE_SIZE) PerCpu {
    u64 hartid = 0;
    u64 cpu_index = 0;
    u64 boot_stack_top = 0;
    u64 irq_depth = 0;
    void* current_task = nullptr;
    u64 kernel_sp = 0;       // Top of current task's kernel stack (for Phase 5 U->S trap)
    bool need_resched = false;
};

static_assert(alignof(PerCpu) == CACHE_LINE_SIZE, "PerCpu must be cache-line aligned");

inline PerCpu g_percpus[MAX_CPUS]{};

inline PerCpu& init_percpu(u64 hartid, u64 cpu_index, u64 boot_stack_top) {
    PerCpu& cpu = g_percpus[cpu_index];
    cpu.hartid = hartid;
    cpu.cpu_index = cpu_index;
    cpu.boot_stack_top = boot_stack_top;
    cpu.irq_depth = 0;
    cpu.current_task = nullptr;
    write_tp(reinterpret_cast<u64>(&cpu));
    return cpu;
}

inline PerCpu& current_cpu() {
    return *reinterpret_cast<PerCpu*>(read_tp());
}

}  // namespace arch
