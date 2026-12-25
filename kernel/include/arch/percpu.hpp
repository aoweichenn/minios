#pragma once

#include <arch/config.hpp>
#include <lib/types.hpp>

namespace arch {

// Cache-line aligned per-CPU control block bound to the RISC-V `tp` register.
// Mirrors Linux's per-CPU area design to avoid false sharing across cores in SMP mode.
struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) PerCpu {
    u64 hartid = 0;
    u64 cpu_index = 0;
    u64 boot_stack_top = 0;
    u64 irq_depth = 0;
    void* current_task = nullptr;
    u64 kernel_sp = 0;  // Top of current task's kernel stack (for Phase 5 U->S trap)
    bool need_resched = false;
};

static_assert(alignof(PerCpu) == arch::MINIOS_ARCH_CACHE_LINE_BYTES, "PerCpu must be cache-line aligned");

// Bind tp on this hart once at boot. Requires a unique cpu_index < MINIOS_ARCH_SMP_CPU_LIMIT.
// References borrow static storage. Both operations are O(1) and allocate nothing.
PerCpu& init_percpu(u64 hartid, u64 cpu_index, u64 boot_stack_top);
// Only valid after binding. Do not retain the reference across CPU migration.
PerCpu& current_cpu();
}  // namespace arch
