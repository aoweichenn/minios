#pragma once

#include <arch/trap.hpp>
#include <lib/types.hpp>

namespace proc::syscall {

// System call numbers (a7 = syscall_nr, a0..a5 = args, return in a0)
constexpr u64 SYS_WRITE = 1;
constexpr u64 SYS_READ = 2;
constexpr u64 SYS_EXIT = 3;
constexpr u64 SYS_YIELD = 4;
constexpr u64 SYS_GETPID = 5;
constexpr u64 SYS_FORK = 6;
constexpr u64 SYS_WAIT = 7;
constexpr u64 SYS_MMAP = 8;
constexpr u64 SYS_MUNMAP = 9;
constexpr u64 SYS_SLEEP = 10;
constexpr u64 SYS_GETC_NB = 11;
constexpr u64 SYS_OPEN = 12;
constexpr u64 SYS_CLOSE = 13;
constexpr u64 SYS_FSYNC = 14;
constexpr u64 SYS_SEEK = 15;
constexpr u64 SYS_STAT = 16;
constexpr u64 SYS_MKDIR = 17;
constexpr u64 SYS_UNLINK = 18;
constexpr u64 SYS_READDIR = 19;
constexpr u64 SYS_EXECVE = 20;
constexpr u64 SYS_SYSINFO = 21;
constexpr u64 SYS_MPROTECT = 22;
constexpr u64 SYS_BRK = 23;
constexpr u64 SYS_MMAP_FILE = 24;
constexpr u64 SYS_MMAP_HUGE = 25;

// SYS_SYSINFO sub-commands (a0 = op)
constexpr u64 SYSINFO_PS = 0;
constexpr u64 SYSINFO_DF = 1;
constexpr u64 SYSINFO_IFCONFIG = 2;
constexpr u64 SYSINFO_ARP = 3;
constexpr u64 SYSINFO_NETSTAT = 4;
constexpr u64 SYSINFO_PING = 5;
constexpr u64 SYSINFO_DNS = 6;
constexpr u64 SYSINFO_HTTP_GET = 7;
constexpr u64 SYSINFO_HTTPD = 8;
constexpr u64 SYSINFO_BPF_GET = 9;
constexpr u64 SYSINFO_UPTIME = 10;
constexpr u64 SYSINFO_POWEROFF = 11;
constexpr u64 SYSINFO_REBOOT = 12;
constexpr u64 SYSINFO_CONTAINER = 13;

// ABI-shared structs between kernel and U-Mode user programs
struct UserStat {
    u64 ino;
    u64 size;
    u32 nlink;
    u32 type; // 1=Regular, 2=Directory, 3=Pipe, 4=Socket
    char fs_type[16];
};

struct UserDirEnt {
    u64 ino;
    u64 size;
    u32 type;
    u32 pad;
    char name[64];
};

struct UserUptime {
    u64 ticks;
    u32 cpus;
    u32 pad;
    u64 tasks;
};

// Safe user<->kernel memory copy helpers (set/clear sstatus.SUM + validate user
// VA range)
bool copy_from_user(void *dst_kernel, vaddr_t src_user, usize len);
bool copy_to_user(vaddr_t dst_user, const void *src_kernel, usize len);
bool copy_str_from_user(char *dst_kernel, vaddr_t src_user, usize max_len);

// Invoked by trap_dispatch() on EXC_ECALL_U
void dispatch(arch::trap::TrapFrame *tf);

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

} // namespace proc::syscall
