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
constexpr u64 kSysGetcNb = 11;
constexpr u64 kSysOpen = 12;
constexpr u64 kSysClose = 13;
constexpr u64 kSysFsync = 14;
constexpr u64 kSysSeek = 15;
constexpr u64 kSysStat = 16;
constexpr u64 kSysMkdir = 17;
constexpr u64 kSysUnlink = 18;
constexpr u64 kSysReaddir = 19;
constexpr u64 kSysExecve = 20;
constexpr u64 kSysSysinfo = 21;
constexpr u64 kSysMprotect = 22;
constexpr u64 kSysBrk = 23;
constexpr u64 kSysMmapFile = 24;
constexpr u64 kSysMmapHuge = 25;

// SYS_SYSINFO sub-commands (a0 = op)
constexpr u64 kSysinfoPs = 0;
constexpr u64 kSysinfoDf = 1;
constexpr u64 kSysinfoIfconfig = 2;
constexpr u64 kSysinfoArp = 3;
constexpr u64 kSysinfoNetstat = 4;
constexpr u64 kSysinfoPing = 5;
constexpr u64 kSysinfoDns = 6;
constexpr u64 kSysinfoHttpGet = 7;
constexpr u64 kSysinfoHttpd = 8;
constexpr u64 kSysinfoBpfGet = 9;
constexpr u64 kSysinfoUptime = 10;
constexpr u64 kSysinfoPoweroff = 11;
constexpr u64 kSysinfoReboot = 12;
constexpr u64 kSysinfoContainer = 13;

// ABI-shared structs between kernel and U-Mode user programs
struct UserStat {
    u64 ino;
    u64 size;
    u32 nlink;
    u32 type;  // 1=Regular, 2=Directory, 3=Pipe, 4=Socket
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
