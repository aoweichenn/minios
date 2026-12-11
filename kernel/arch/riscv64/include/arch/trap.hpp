#pragma once

#include <lib/types.hpp>

namespace arch::trap {

// Saved register state on kernel stack when taking an S-Mode trap.
// Layout MUST match kernel/arch/riscv64/trap/trap_entry.S exactly!
//
// Offset table (each field is 8 bytes):
//   regs[0..31] : offset   0 .. 248 (x0..x31; regs[2] holds pre-trap sp)
//   sstatus     : offset 256 (32 * 8)
//   sepc        : offset 264 (33 * 8)
//   stval       : offset 272 (34 * 8)
//   scause      : offset 280 (35 * 8)
// Total size = 288 bytes (16-byte aligned).
struct TrapFrame {
    u64 regs[32];
    u64 sstatus;
    u64 sepc;
    u64 stval;
    u64 scause;
};

static_assert(sizeof(TrapFrame) == 36 * 8,
              "TrapFrame must be 288 bytes (16-byte aligned)");
static_assert(offsetof(TrapFrame, sstatus) == 32 * 8);
static_assert(offsetof(TrapFrame, sepc) == 33 * 8);
static_assert(offsetof(TrapFrame, stval) == 34 * 8);
static_assert(offsetof(TrapFrame, scause) == 35 * 8);

// Install S-Mode trap vector (stvec -> kernel_trap_entry in Direct mode).
void init();

// Return human-readable name for a given scause value.
const char *cause_name(u64 scause);

// Read how many breakpoint exceptions (ebreak) have been handled (for Phase 1
// test).
u64 breakpoint_count();

} // namespace arch::trap

// C++ entry called by trap_entry.S with pointer to saved TrapFrame on stack.
extern "C" void trap_dispatch(arch::trap::TrapFrame *tf);
