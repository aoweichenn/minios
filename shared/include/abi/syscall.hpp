#pragma once
#include <stdint.h>

namespace abi {
// minios 私有调用协议。a7 为调用号，a0 到 a3 传参，a0 接收结果。Linux ABI 独立维护。
inline constexpr uint64_t MINIOS_ABI_SYSCALL_WRITE_NUMBER = 1;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_READ_NUMBER = 2;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_EXIT_NUMBER = 3;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_YIELD_NUMBER = 4;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_GETPID_NUMBER = 5;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_FORK_NUMBER = 6;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_WAIT_NUMBER = 7;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_MMAP_NUMBER = 8;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_MUNMAP_NUMBER = 9;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_SLEEP_NUMBER = 10;
}  // namespace abi
