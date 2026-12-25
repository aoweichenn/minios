#pragma once

#include <arch/trap.hpp>
#include <lib/types.hpp>

namespace proc::syscall {

// System call numbers (a7 = syscall_nr, a0..a5 = args, return in a0)
constexpr u64 MINIOS_PROC_SYSCALL_WRITE_NUMBER = 1;
constexpr u64 MINIOS_PROC_SYSCALL_READ_NUMBER = 2;
constexpr u64 MINIOS_PROC_SYSCALL_EXIT_NUMBER = 3;
constexpr u64 MINIOS_PROC_SYSCALL_YIELD_NUMBER = 4;
constexpr u64 MINIOS_PROC_SYSCALL_GETPID_NUMBER = 5;
constexpr u64 MINIOS_PROC_SYSCALL_FORK_NUMBER = 6;
constexpr u64 MINIOS_PROC_SYSCALL_WAIT_NUMBER = 7;
constexpr u64 MINIOS_PROC_SYSCALL_MMAP_NUMBER = 8;
constexpr u64 MINIOS_PROC_SYSCALL_MUNMAP_NUMBER = 9;
constexpr u64 MINIOS_PROC_SYSCALL_SLEEP_NUMBER = 10;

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
