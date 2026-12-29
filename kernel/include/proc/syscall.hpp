#pragma once
#include <abi/syscall.hpp>
#include <arch/trap.hpp>
#include <lib/types.hpp>

namespace proc::syscall {

// System call numbers (a7 = syscall_nr, a0..a5 = args, return in a0)
constexpr u64 MINIOS_PROC_SYSCALL_WRITE_NUMBER = abi::MINIOS_ABI_SYSCALL_WRITE_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_READ_NUMBER = abi::MINIOS_ABI_SYSCALL_READ_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_EXIT_NUMBER = abi::MINIOS_ABI_SYSCALL_EXIT_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_YIELD_NUMBER = abi::MINIOS_ABI_SYSCALL_YIELD_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_GETPID_NUMBER = abi::MINIOS_ABI_SYSCALL_GETPID_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_FORK_NUMBER = abi::MINIOS_ABI_SYSCALL_FORK_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_WAIT_NUMBER = abi::MINIOS_ABI_SYSCALL_WAIT_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_MMAP_NUMBER = abi::MINIOS_ABI_SYSCALL_MMAP_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_MUNMAP_NUMBER = abi::MINIOS_ABI_SYSCALL_MUNMAP_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_SLEEP_NUMBER = abi::MINIOS_ABI_SYSCALL_SLEEP_NUMBER;

// Safe user<->kernel memory copy helpers (set/clear sstatus.SUM + validate user
// VA range)
bool copy_from_user(void* dst_kernel, vaddr_t src_user, usize len);
bool copy_to_user(vaddr_t dst_user, const void* src_kernel, usize len);

// Invoked by trap_dispatch() on EXC_ECALL_U
void dispatch(arch::trap::TrapFrame* tf);

}  // namespace proc::syscall
