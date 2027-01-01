#pragma once
#include <abi/dirent.hpp>
#include <abi/stat.hpp>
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
constexpr u64 MINIOS_PROC_SYSCALL_GETC_NB_NUMBER = abi::MINIOS_ABI_SYSCALL_GETC_NB_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_OPEN_NUMBER = abi::MINIOS_ABI_SYSCALL_OPEN_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_CLOSE_NUMBER = abi::MINIOS_ABI_SYSCALL_CLOSE_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_FSYNC_NUMBER = abi::MINIOS_ABI_SYSCALL_FSYNC_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_REPLACE_NUMBER = abi::MINIOS_ABI_SYSCALL_REPLACE_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_COPY_NUMBER = abi::MINIOS_ABI_SYSCALL_COPY_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_REDIRECT_NUMBER = abi::MINIOS_ABI_SYSCALL_REDIRECT_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_SEEK_NUMBER = abi::MINIOS_ABI_SYSCALL_SEEK_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_STAT_NUMBER = abi::MINIOS_ABI_SYSCALL_STAT_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_MKDIR_NUMBER = abi::MINIOS_ABI_SYSCALL_MKDIR_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_UNLINK_NUMBER = abi::MINIOS_ABI_SYSCALL_UNLINK_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_READDIR_NUMBER = abi::MINIOS_ABI_SYSCALL_READDIR_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_EXECVE_NUMBER = abi::MINIOS_ABI_SYSCALL_EXECVE_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_SYSINFO_NUMBER = abi::MINIOS_ABI_SYSCALL_SYSINFO_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_MPROTECT_NUMBER = abi::MINIOS_ABI_SYSCALL_MPROTECT_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_BRK_NUMBER = abi::MINIOS_ABI_SYSCALL_BRK_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_MMAP_FILE_NUMBER = abi::MINIOS_ABI_SYSCALL_MMAP_FILE_NUMBER;
constexpr u64 MINIOS_PROC_SYSCALL_MMAP_HUGE_NUMBER = abi::MINIOS_ABI_SYSCALL_MMAP_HUGE_NUMBER;

// SYS_SYSINFO sub-commands (a0 = op)
constexpr u64 MINIOS_PROC_SYSINFO_PS_OP = abi::MINIOS_ABI_SYSINFO_PS_OP;
constexpr u64 MINIOS_PROC_SYSINFO_DF_OP = abi::MINIOS_ABI_SYSINFO_DF_OP;
constexpr u64 MINIOS_PROC_SYSINFO_IFCONFIG_OP = abi::MINIOS_ABI_SYSINFO_IFCONFIG_OP;
constexpr u64 MINIOS_PROC_SYSINFO_ARP_OP = abi::MINIOS_ABI_SYSINFO_ARP_OP;
constexpr u64 MINIOS_PROC_SYSINFO_NETSTAT_OP = abi::MINIOS_ABI_SYSINFO_NETSTAT_OP;
constexpr u64 MINIOS_PROC_SYSINFO_PING_OP = abi::MINIOS_ABI_SYSINFO_PING_OP;
constexpr u64 MINIOS_PROC_SYSINFO_DNS_OP = abi::MINIOS_ABI_SYSINFO_DNS_OP;
constexpr u64 MINIOS_PROC_SYSINFO_HTTP_GET_OP = abi::MINIOS_ABI_SYSINFO_HTTP_GET_OP;
constexpr u64 MINIOS_PROC_SYSINFO_HTTPD_OP = abi::MINIOS_ABI_SYSINFO_HTTPD_OP;
constexpr u64 MINIOS_PROC_SYSINFO_BPF_GET_OP = abi::MINIOS_ABI_SYSINFO_BPF_GET_OP;
constexpr u64 MINIOS_PROC_SYSINFO_UPTIME_OP = abi::MINIOS_ABI_SYSINFO_UPTIME_OP;
constexpr u64 MINIOS_PROC_SYSINFO_POWEROFF_OP = abi::MINIOS_ABI_SYSINFO_POWEROFF_OP;
constexpr u64 MINIOS_PROC_SYSINFO_REBOOT_OP = abi::MINIOS_ABI_SYSINFO_REBOOT_OP;
constexpr u64 MINIOS_PROC_SYSINFO_CONTAINER_OP = abi::MINIOS_ABI_SYSINFO_CONTAINER_OP;

// ABI-shared structs between kernel and U-Mode user programs
using UserStat = abi::UserStat;

using UserDirEnt = abi::DirEntry;

using UserUptime = abi::UserUptime;

// Safe user<->kernel memory copy helpers (set/clear sstatus.SUM + validate user
// VA range)
bool copy_from_user(void* dst_kernel, vaddr_t src_user, usize len);
// 在可能阻塞的流读取前准备目标页。预检不固定映射，实际复制仍须重新检查。
[[nodiscard]] bool prepare_user_write(vaddr_t dst_user, usize len);
// 仅限四字节对齐的用户地址。映射验证及原子访问期间持有地址空间锁。
// 缺页时可分配内存。映射失败或未对齐返回 false。
[[nodiscard]] bool load_user_word(vaddr_t address, u32& value);
[[nodiscard]] bool store_user_word(vaddr_t address, u32 value);
struct UserWord {
    vaddr_t address;
    u32 value;
};
// Borrowed kernel array of already prepared, aligned outputs. Skip zero
// addresses. Check all mappings under one mm lock before the first store.
// O(count), no allocation or fault handling. False leaves all words intact.
[[nodiscard]] bool store_present_words(const UserWord* words, usize count);
// 仅复制当前可写的页。持地址空间锁验证并复制，映射改变返回 false，绝不处理缺页或阻塞。
[[nodiscard]] bool copy_to_present_user(vaddr_t dst, const void* src, usize len);
bool copy_to_user(vaddr_t dst_user, const void* src_kernel, usize len);
// Copies at most max_len bytes including NUL. A false result with truncated
// set distinguishes an unterminated string from a user memory fault.
// Borrows both buffers; may fault in pages. Does not retain any user pointer.
bool copy_str_from_user(char* dst_kernel, vaddr_t src_user, usize max_len, bool* truncated = nullptr);

// Invoked by trap_dispatch() on EXC_ECALL_U
void dispatch(arch::trap::TrapFrame* tf);

// Populate /bin/ush, /bin/hello, /bin/crash into VFS after fs::init()
void install_user_binaries();

// Boot PID 1's interactive User-Mode Shell (/bin/ush) in genuine RISC-V U-Mode!
[[noreturn]] void launch_user_shell();

}  // namespace proc::syscall
