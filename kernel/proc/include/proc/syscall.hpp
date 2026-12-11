#pragma once

#include "arch/trap.hpp"
#include "lib/types.hpp"

namespace proc::syscall {

// System call numbers (a7 = syscall_nr, a0..a5 = args, return in a0)
constexpr u64 SYS_WRITE    = 1;
constexpr u64 SYS_READ     = 2;
constexpr u64 SYS_EXIT     = 3;
constexpr u64 SYS_YIELD    = 4;
constexpr u64 SYS_GETPID   = 5;
constexpr u64 SYS_FORK     = 6;
constexpr u64 SYS_WAIT     = 7;
constexpr u64 SYS_MMAP     = 8;
constexpr u64 SYS_MUNMAP   = 9;
constexpr u64 SYS_SLEEP    = 10;

// Safe user<->kernel memory copy helpers (set/clear sstatus.SUM + validate user VA range)
bool copy_from_user(void* dst_kernel, vaddr_t src_user, usize len);
bool copy_to_user(vaddr_t dst_user, const void* src_kernel, usize len);

// Invoked by trap_dispatch() on EXC_ECALL_U
void dispatch(arch::trap::TrapFrame* tf);

// Phase 5 end-to-end test: load embedded ELF64 binary, run in U-Mode (mmap + COW fork + wait)
void run_phase5_selftest();

}  // namespace proc::syscall
