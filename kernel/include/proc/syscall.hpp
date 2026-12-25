#pragma once

#include <arch/trap.hpp>
#include <lib/types.hpp>

namespace proc::syscall {

// System call numbers (a7 = syscall_nr, a0..a5 = args, return in a0)
constexpr u64 kSysWrite = 1;
constexpr u64 kSysRead = 2;
constexpr u64 kSysExit = 3;
constexpr u64 kSysYield = 4;
constexpr u64 kSysGetpid = 5;
constexpr u64 kSysFork = 6;
constexpr u64 kSysWait = 7;
constexpr u64 kSysMmap = 8;
constexpr u64 kSysMunmap = 9;
constexpr u64 kSysSleep = 10;

// Safe user<->kernel memory copy helpers (set/clear sstatus.SUM + validate user
// VA range)
bool copy_from_user(void* dst_kernel, vaddr_t src_user, usize len);
bool copy_to_user(vaddr_t dst_user, const void* src_kernel, usize len);

// Invoked by trap_dispatch() on EXC_ECALL_U
void dispatch(arch::trap::TrapFrame* tf);

// Phase 5 end-to-end test: load embedded ELF64 binary, run in U-Mode (mmap +
// COW fork + wait)
void run_phase5_selftest();

}  // namespace proc::syscall
