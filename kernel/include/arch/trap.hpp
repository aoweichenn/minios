#pragma once

#include <arch/trap_layout.hpp>
#include <lib/types.hpp>

namespace arch::trap {

// Saved register state on kernel stack when taking an S-Mode trap.
// Layout MUST match kernel/src/arch/riscv64/trap/trap_entry.S exactly!
//
// Offset table (each field is 8 bytes):
//   regs[0..31] : offset   0 .. 248 (x0..x31; regs[2] holds pre-trap sp)
//   sstatus     : offset 256 (32 * 8)
//   sepc        : offset 264 (33 * 8)
//   stval       : offset 272 (34 * 8)
//   scause      : offset 280 (35 * 8)
// The final alignment word holds the original a0 on user ecalls.
struct TrapFrame {
    u64 regs[MINIOS_ARCH_TRAP_REGISTER_COUNT];
    u64 sstatus;
    u64 sepc;
    u64 stval;
    u64 scause;
    u64 fp[MINIOS_ARCH_TRAP_REGISTER_COUNT];
    u64 fcsr;
    u64 original_a0;
};

static_assert(sizeof(u64) == MINIOS_ARCH_TRAP_REGISTER_BYTES);
static_assert(sizeof(TrapFrame) == MINIOS_ARCH_TRAP_FRAME_BYTES);
static_assert(sizeof(TrapFrame) % MINIOS_ARCH_TRAP_STACK_ALIGNMENT == 0);
static_assert(offsetof(TrapFrame, regs) == 0);
static_assert(offsetof(TrapFrame, sstatus) == MINIOS_ARCH_TRAP_SSTATUS_OFFSET);
static_assert(offsetof(TrapFrame, sepc) == MINIOS_ARCH_TRAP_SEPC_OFFSET);
static_assert(offsetof(TrapFrame, stval) == MINIOS_ARCH_TRAP_STVAL_OFFSET);
static_assert(offsetof(TrapFrame, scause) == MINIOS_ARCH_TRAP_SCAUSE_OFFSET);
static_assert(offsetof(TrapFrame, fp) == MINIOS_ARCH_TRAP_FP_OFFSET);
static_assert(offsetof(TrapFrame, fcsr) == MINIOS_ARCH_TRAP_FCSR_OFFSET);

// Install S-Mode trap vector (stvec -> kernel_trap_entry in Direct mode).
void init();

// Return human-readable name for a given scause value.
const char* cause_name(u64 scause);

// Read how many breakpoint exceptions (ebreak) have been handled (for Phase 1
// test).
u64 breakpoint_count();

}  // namespace arch::trap

// C++ entry called by trap_entry.S with pointer to saved TrapFrame on stack.
extern "C" void trap_dispatch(arch::trap::TrapFrame* tf);
