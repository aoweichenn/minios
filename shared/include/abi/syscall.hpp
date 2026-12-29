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
inline constexpr uint64_t MINIOS_ABI_SYSCALL_GETC_NB_NUMBER = 11;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_OPEN_NUMBER = 12;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_CLOSE_NUMBER = 13;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_FSYNC_NUMBER = 14;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_SEEK_NUMBER = 15;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_STAT_NUMBER = 16;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_MKDIR_NUMBER = 17;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_UNLINK_NUMBER = 18;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_READDIR_NUMBER = 19;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_EXECVE_NUMBER = 20;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_SYSINFO_NUMBER = 21;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_MPROTECT_NUMBER = 22;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_BRK_NUMBER = 23;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_MMAP_FILE_NUMBER = 24;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_MMAP_HUGE_NUMBER = 25;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_REPLACE_NUMBER = 26;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_COPY_NUMBER = 27;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_REDIRECT_NUMBER = 28;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_GETDENTS_NUMBER = 29;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_DISTINCT_TARGETS_NUMBER = 30;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_UNLINK_MATCHING_NUMBER = 31;
inline constexpr uint64_t MINIOS_ABI_SYSCALL_RENAME_NUMBER = 32;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_PS_OP = 0;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_DF_OP = 1;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_IFCONFIG_OP = 2;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_ARP_OP = 3;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_NETSTAT_OP = 4;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_PING_OP = 5;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_DNS_OP = 6;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_HTTP_GET_OP = 7;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_HTTPD_OP = 8;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_BPF_GET_OP = 9;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_UPTIME_OP = 10;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_POWEROFF_OP = 11;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_REBOOT_OP = 12;
inline constexpr uint64_t MINIOS_ABI_SYSINFO_CONTAINER_OP = 13;
}  // namespace abi
