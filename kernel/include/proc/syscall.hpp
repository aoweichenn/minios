#pragma once

#include <abi/dirent.hpp>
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
constexpr u64 MINIOS_PROC_SYSCALL_GETC_NB_NUMBER = 11;
constexpr u64 MINIOS_PROC_SYSCALL_OPEN_NUMBER = 12;
constexpr u64 MINIOS_PROC_SYSCALL_CLOSE_NUMBER = 13;
constexpr u64 MINIOS_PROC_SYSCALL_FSYNC_NUMBER = 14;
constexpr u64 MINIOS_PROC_SYSCALL_SEEK_NUMBER = 15;
constexpr u64 MINIOS_PROC_SYSCALL_STAT_NUMBER = 16;
constexpr u64 MINIOS_PROC_SYSCALL_MKDIR_NUMBER = 17;
constexpr u64 MINIOS_PROC_SYSCALL_UNLINK_NUMBER = 18;
constexpr u64 MINIOS_PROC_SYSCALL_READDIR_NUMBER = 19;
constexpr u64 MINIOS_PROC_SYSCALL_EXECVE_NUMBER = 20;
constexpr u64 MINIOS_PROC_SYSCALL_SYSINFO_NUMBER = 21;
constexpr u64 MINIOS_PROC_SYSCALL_MPROTECT_NUMBER = 22;
constexpr u64 MINIOS_PROC_SYSCALL_BRK_NUMBER = 23;
constexpr u64 MINIOS_PROC_SYSCALL_MMAP_FILE_NUMBER = 24;
constexpr u64 MINIOS_PROC_SYSCALL_MMAP_HUGE_NUMBER = 25;

// SYS_SYSINFO sub-commands (a0 = op)
constexpr u64 MINIOS_PROC_SYSINFO_PS_OP = 0;
constexpr u64 MINIOS_PROC_SYSINFO_DF_OP = 1;
constexpr u64 MINIOS_PROC_SYSINFO_IFCONFIG_OP = 2;
constexpr u64 MINIOS_PROC_SYSINFO_ARP_OP = 3;
constexpr u64 MINIOS_PROC_SYSINFO_NETSTAT_OP = 4;
constexpr u64 MINIOS_PROC_SYSINFO_PING_OP = 5;
constexpr u64 MINIOS_PROC_SYSINFO_DNS_OP = 6;
constexpr u64 MINIOS_PROC_SYSINFO_HTTP_GET_OP = 7;
constexpr u64 MINIOS_PROC_SYSINFO_HTTPD_OP = 8;
constexpr u64 MINIOS_PROC_SYSINFO_BPF_GET_OP = 9;
constexpr u64 MINIOS_PROC_SYSINFO_UPTIME_OP = 10;
constexpr u64 MINIOS_PROC_SYSINFO_POWEROFF_OP = 11;
constexpr u64 MINIOS_PROC_SYSINFO_REBOOT_OP = 12;
constexpr u64 MINIOS_PROC_SYSINFO_CONTAINER_OP = 13;

// ABI-shared structs between kernel and U-Mode user programs
struct UserStat {
    u64 ino;
    u64 size;
    u32 nlink;
    u32 type;  // 1=Regular, 2=Directory, 3=Pipe, 4=Socket
    char fs_type[16];
};

using UserDirEnt = abi::DirEntry;

struct UserUptime {
    u64 ticks;
    u32 cpus;
    u32 pad;
    u64 tasks;
};

// Safe user<->kernel memory copy helpers (set/clear sstatus.SUM + validate user
// VA range)
bool copy_from_user(void* dst_kernel, vaddr_t src_user, usize len);
bool copy_to_user(vaddr_t dst_user, const void* src_kernel, usize len);
bool copy_str_from_user(char* dst_kernel, vaddr_t src_user, usize max_len);

// Invoked by trap_dispatch() on EXC_ECALL_U
void dispatch(arch::trap::TrapFrame* tf);

// Phase 5 end-to-end test: load embedded ELF64 binary, run in U-Mode (mmap +
// COW fork + wait)
void run_phase5_selftest();

// Populate /bin/ush, /bin/hello, /bin/crash into VFS after fs::init()
void install_user_binaries();

// Verify U-Mode execve("/bin/hello") + U-Mode SIGSEGV isolation ("/bin/crash"
// -> -11)
void run_user_exec_selftest();

// Boot PID 1's interactive User-Mode Shell (/bin/ush) in genuine RISC-V U-Mode!
[[noreturn]] void launch_user_shell();

}  // namespace proc::syscall
