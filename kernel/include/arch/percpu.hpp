#pragma once

#include <arch/config.hpp>
#include <lib/types.hpp>

namespace arch {

// Cache-line aligned per-CPU control block bound to the RISC-V `tp` register.
// Mirrors Linux's per-CPU area design to avoid false sharing across cores in
// SMP mode.
struct alignas(arch::kCacheLineSize) PerCpu {
    u64 hartid = 0;                // offset 0
    u64 cpu_index = 0;             // offset 8
    u64 boot_stack_top = 0;        // offset 16
    u64 irq_depth = 0;             // offset 24
    void* current_task = nullptr;  // offset 32
    u64 kernel_sp = 0;             // offset 40: top of current task's kernel stack
    u64 user_sp = 0;               // offset 48: scratch slot for U-Mode sp on trap entry
    bool need_resched = false;
};

static_assert(alignof(PerCpu) == arch::kCacheLineSize, "PerCpu must be cache-line aligned");
static_assert(offsetof(PerCpu, kernel_sp) == 40, "PerCpu::kernel_sp offset must match trap_entry.S");
static_assert(offsetof(PerCpu, user_sp) == 48, "PerCpu::user_sp offset must match trap_entry.S");

// Bind tp on this hart once at boot. Requires a unique cpu_index < kMaxCpus.
// References borrow static storage. Both operations are O(1) and allocate nothing.
PerCpu& init_percpu(u64 hartid, u64 cpu_index, u64 boot_stack_top);
// Only valid after binding. Do not retain the reference across CPU migration.
PerCpu& current_cpu();
}  // namespace arch
