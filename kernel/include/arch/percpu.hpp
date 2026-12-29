#pragma once

#include <arch/config.hpp>
#include <arch/trap_layout.hpp>
#include <lib/types.hpp>

namespace arch {

// Cache-line aligned per-CPU control block bound to the RISC-V `tp` register.
// Mirrors Linux's per-CPU area design to avoid false sharing across cores in
// SMP mode.
struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) PerCpu {
    u64 hartid = 0;                // offset 0
    u64 cpu_index = 0;             // offset 8
    u64 boot_stack_top = 0;        // offset 16
    u64 irq_depth = 0;             // offset 24
    void* current_task = nullptr;  // offset 32
    u64 kernel_sp = 0;             // offset 40: top of current task's kernel stack
    u64 user_sp = 0;               // offset 48: scratch slot for U-Mode sp on trap entry
    bool need_resched = false;
    u32 stack_bytes = MINIOS_ARCH_BOOT_STACK_BYTES;
};

static_assert(alignof(PerCpu) == arch::MINIOS_ARCH_CACHE_LINE_BYTES, "PerCpu must be cache-line aligned");
static_assert(offsetof(PerCpu, kernel_sp) == MINIOS_ARCH_PERCPU_KERNEL_SP_OFFSET,
              "PerCpu::kernel_sp offset must match trap_entry.S");
static_assert(offsetof(PerCpu, user_sp) == MINIOS_ARCH_PERCPU_USER_SP_OFFSET,
              "PerCpu::user_sp offset must match trap_entry.S");

// Bind tp on this hart once at boot. Requires a unique cpu_index < MINIOS_ARCH_SMP_CPU_LIMIT.
// References borrow static storage. Both operations are O(1) and allocate nothing.
PerCpu& init_percpu(u64 hartid, u64 cpu_index, u64 boot_stack_top);
// Only valid after binding. Do not retain the reference across CPU migration.
PerCpu& current_cpu();
}  // namespace arch
