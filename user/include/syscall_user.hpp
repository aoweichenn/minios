#pragma once
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <abi/dirent.hpp>
#include <abi/file_result.hpp>
#include <abi/stat.hpp>
#include <abi/syscall.hpp>

namespace user {

// 保留用户程序的接口名。调用号只在 abi/syscall.hpp 定义。
constexpr uint64_t MINIOS_USER_SYSCALL_WRITE_NUMBER = abi::MINIOS_ABI_SYSCALL_WRITE_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_READ_NUMBER = abi::MINIOS_ABI_SYSCALL_READ_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_EXIT_NUMBER = abi::MINIOS_ABI_SYSCALL_EXIT_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_YIELD_NUMBER = abi::MINIOS_ABI_SYSCALL_YIELD_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_GETPID_NUMBER = abi::MINIOS_ABI_SYSCALL_GETPID_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_FORK_NUMBER = abi::MINIOS_ABI_SYSCALL_FORK_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_WAIT_NUMBER = abi::MINIOS_ABI_SYSCALL_WAIT_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_MMAP_NUMBER = abi::MINIOS_ABI_SYSCALL_MMAP_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_MUNMAP_NUMBER = abi::MINIOS_ABI_SYSCALL_MUNMAP_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_SLEEP_NUMBER = abi::MINIOS_ABI_SYSCALL_SLEEP_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_GETC_NB_NUMBER = abi::MINIOS_ABI_SYSCALL_GETC_NB_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_OPEN_NUMBER = abi::MINIOS_ABI_SYSCALL_OPEN_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_CLOSE_NUMBER = abi::MINIOS_ABI_SYSCALL_CLOSE_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_FSYNC_NUMBER = abi::MINIOS_ABI_SYSCALL_FSYNC_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_REPLACE_NUMBER = abi::MINIOS_ABI_SYSCALL_REPLACE_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_COPY_NUMBER = abi::MINIOS_ABI_SYSCALL_COPY_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_REDIRECT_NUMBER = abi::MINIOS_ABI_SYSCALL_REDIRECT_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_SEEK_NUMBER = abi::MINIOS_ABI_SYSCALL_SEEK_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_STAT_NUMBER = abi::MINIOS_ABI_SYSCALL_STAT_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_MKDIR_NUMBER = abi::MINIOS_ABI_SYSCALL_MKDIR_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_UNLINK_NUMBER = abi::MINIOS_ABI_SYSCALL_UNLINK_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_READDIR_NUMBER = abi::MINIOS_ABI_SYSCALL_READDIR_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_EXECVE_NUMBER = abi::MINIOS_ABI_SYSCALL_EXECVE_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_SYSINFO_NUMBER = abi::MINIOS_ABI_SYSCALL_SYSINFO_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_MPROTECT_NUMBER = abi::MINIOS_ABI_SYSCALL_MPROTECT_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_BRK_NUMBER = abi::MINIOS_ABI_SYSCALL_BRK_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_MMAP_FILE_NUMBER = abi::MINIOS_ABI_SYSCALL_MMAP_FILE_NUMBER;
constexpr uint64_t MINIOS_USER_SYSCALL_MMAP_HUGE_NUMBER = abi::MINIOS_ABI_SYSCALL_MMAP_HUGE_NUMBER;

constexpr uint64_t MINIOS_USER_SYSINFO_PS_OP = abi::MINIOS_ABI_SYSINFO_PS_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_DF_OP = abi::MINIOS_ABI_SYSINFO_DF_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_IFCONFIG_OP = abi::MINIOS_ABI_SYSINFO_IFCONFIG_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_ARP_OP = abi::MINIOS_ABI_SYSINFO_ARP_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_NETSTAT_OP = abi::MINIOS_ABI_SYSINFO_NETSTAT_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_PING_OP = abi::MINIOS_ABI_SYSINFO_PING_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_DNS_OP = abi::MINIOS_ABI_SYSINFO_DNS_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_HTTP_GET_OP = abi::MINIOS_ABI_SYSINFO_HTTP_GET_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_HTTPD_OP = abi::MINIOS_ABI_SYSINFO_HTTPD_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_BPF_GET_OP = abi::MINIOS_ABI_SYSINFO_BPF_GET_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_UPTIME_OP = abi::MINIOS_ABI_SYSINFO_UPTIME_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_POWEROFF_OP = abi::MINIOS_ABI_SYSINFO_POWEROFF_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_REBOOT_OP = abi::MINIOS_ABI_SYSINFO_REBOOT_OP;
constexpr uint64_t MINIOS_USER_SYSINFO_CONTAINER_OP = abi::MINIOS_ABI_SYSINFO_CONTAINER_OP;

constexpr uint32_t MINIOS_USER_PROT_READ_MASK = 1U << 0;
constexpr uint32_t MINIOS_USER_PROT_WRITE_MASK = 1U << 1;
constexpr uint32_t MINIOS_USER_PROT_EXEC_MASK = 1U << 2;
constexpr uint32_t MINIOS_USER_MAP_SHARED_MASK = 1U << 4;

// Must match kernel/include/fs/vfs.hpp (Linux-compatible open flags &
// InodeType)
constexpr uint32_t MINIOS_USER_OPEN_RDONLY_MODE = 0x000U;
constexpr uint32_t MINIOS_USER_OPEN_WRONLY_MODE = 0x001U;
constexpr uint32_t MINIOS_USER_OPEN_RDWR_MODE = 0x002U;
constexpr uint32_t MINIOS_USER_OPEN_CREATE_MASK = 0x040U;
constexpr uint32_t MINIOS_USER_OPEN_TRUNCATE_MASK = 0x200U;
constexpr uint32_t MINIOS_USER_OPEN_APPEND_MASK = 0x400U;

constexpr uint32_t MINIOS_USER_INODE_REG_TYPE = 1;
constexpr uint32_t MINIOS_USER_INODE_DIR_TYPE = 2;
constexpr uint32_t MINIOS_USER_INODE_CHAR_TYPE = 3;
constexpr uint32_t MINIOS_USER_INODE_PIPE_TYPE = 4;
constexpr uint32_t MINIOS_USER_INODE_SOCKET_TYPE = 5;

using UserStat = abi::UserStat;

using UserDirEnt = abi::DirEntry;

using UserUptime = abi::UserUptime;

using UserMiniFsStats = abi::UserMiniFsStats;

inline int64_t syscall4(uint64_t nr, uint64_t a0 = 0, uint64_t a1 = 0, uint64_t a2 = 0, uint64_t a3 = 0) {
    register uint64_t r_a0 asm("a0") = a0;
    register uint64_t r_a1 asm("a1") = a1;
    register uint64_t r_a2 asm("a2") = a2;
    register uint64_t r_a3 asm("a3") = a3;
    register uint64_t r_a7 asm("a7") = nr;
    asm volatile("ecall" : "+r"(r_a0) : "r"(r_a1), "r"(r_a2), "r"(r_a3), "r"(r_a7) : "memory");
    return static_cast<int64_t>(r_a0);
}

inline int64_t syscall3(uint64_t nr, uint64_t a0 = 0, uint64_t a1 = 0, uint64_t a2 = 0) {
    return syscall4(nr, a0, a1, a2, 0);
}

// ---------------------------------------------------------------------------
// Minimal Freestanding User-Space String & Memory Utilities
// ---------------------------------------------------------------------------

size_t ustrlen(const char* s);
int32_t ustrcmp(const char* a, const char* b);
int32_t ustrncmp(const char* a, const char* b, size_t n);
void ustrncpy(char* dst, const char* src, size_t n);
void umemcpy(void* dst, const void* src, size_t n);
void umemset(void* dst, int32_t v, size_t n);

// ---------------------------------------------------------------------------
// POSIX-like Syscall Wrappers
// ---------------------------------------------------------------------------

inline int64_t write(int32_t fd, const void* buf, size_t len) {
    return syscall3(MINIOS_USER_SYSCALL_WRITE_NUMBER, static_cast<uint64_t>(fd), reinterpret_cast<uint64_t>(buf), len);
}

inline int64_t read(int32_t fd, void* buf, size_t len) {
    return syscall3(MINIOS_USER_SYSCALL_READ_NUMBER, static_cast<uint64_t>(fd), reinterpret_cast<uint64_t>(buf), len);
}

// 标准输出按实际写入长度推进，零进度和负返回终止。
bool write_stdout(const char* data, size_t bytes);
inline bool putc(char c) {
    return write_stdout(&c, 1);
}

inline bool puts(const char* s) {
    return write_stdout(s, ustrlen(s));
}

inline int32_t getc_nb() {
    return static_cast<int32_t>(syscall3(MINIOS_USER_SYSCALL_GETC_NB_NUMBER));
}

inline int32_t open(const char* path, uint32_t flags = MINIOS_USER_OPEN_RDONLY_MODE) {
    return static_cast<int32_t>(syscall3(MINIOS_USER_SYSCALL_OPEN_NUMBER, reinterpret_cast<uint64_t>(path), flags));
}

inline int32_t close(int32_t fd) {
    return static_cast<int32_t>(syscall3(MINIOS_USER_SYSCALL_CLOSE_NUMBER, static_cast<uint64_t>(fd)));
}

// 内置命令的一次输出事务。开始后必须配对结束，空路径丢弃暂存数据。
inline bool begin_output() {
    return syscall3(MINIOS_USER_SYSCALL_REDIRECT_NUMBER, 0) == 0;
}
[[nodiscard]] inline abi::PublishResult finish_output(const char* path, bool append) {
    return static_cast<abi::PublishResult>(
        syscall3(MINIOS_USER_SYSCALL_REDIRECT_NUMBER, 1, reinterpret_cast<uint64_t>(path), append));
}

// 仅 PUBLISH_COMPLETE 可删除源。SYNC_PENDING 时目标已经更新，保留源并重试同步。
[[nodiscard]] inline abi::PublishResult copy_to_path(int32_t input, const char* path) {
    return static_cast<abi::PublishResult>(
        syscall3(MINIOS_USER_SYSCALL_COPY_NUMBER, static_cast<uint64_t>(input), reinterpret_cast<uint64_t>(path)));
}
[[nodiscard]] inline abi::PublishResult replace_contents(int32_t input, int32_t output) {
    return static_cast<abi::PublishResult>(
        syscall3(MINIOS_USER_SYSCALL_REPLACE_NUMBER, static_cast<uint64_t>(input), static_cast<uint64_t>(output)));
}

inline int32_t fsync(int32_t fd) {
    return static_cast<int32_t>(syscall3(MINIOS_USER_SYSCALL_FSYNC_NUMBER, static_cast<uint64_t>(fd)));
}

inline int32_t stat(const char* path, UserStat* st) {
    return static_cast<int32_t>(
        syscall3(MINIOS_USER_SYSCALL_STAT_NUMBER, reinterpret_cast<uint64_t>(path), reinterpret_cast<uint64_t>(st)));
}

inline int32_t mkdir(const char* path) {
    return static_cast<int32_t>(syscall3(MINIOS_USER_SYSCALL_MKDIR_NUMBER, reinterpret_cast<uint64_t>(path)));
}

// 检查重定向冲突，路径无效或无法确定也拒绝。检查不预留名字。
[[nodiscard]] inline bool distinct_targets(const char* first, const char* second) {
    return syscall3(abi::MINIOS_ABI_SYSCALL_DISTINCT_TARGETS_NUMBER, reinterpret_cast<uint64_t>(first),
                    reinterpret_cast<uint64_t>(second)) == 0;
}
// 仅删除仍指向 fd 所持对象的名字。调用方继续持有 fd。
[[nodiscard]] inline abi::RenameResult rename_matching(const char* source, const char* target, int32_t fd) {
    return static_cast<abi::RenameResult>(syscall3(abi::MINIOS_ABI_SYSCALL_RENAME_NUMBER,
                                                   reinterpret_cast<uint64_t>(source),
                                                   reinterpret_cast<uint64_t>(target), static_cast<uint64_t>(fd)));
}

[[nodiscard]] inline bool unlink_matching(const char* path, int32_t fd) {
    return syscall3(abi::MINIOS_ABI_SYSCALL_UNLINK_MATCHING_NUMBER, reinterpret_cast<uint64_t>(path),
                    static_cast<uint64_t>(fd)) == 0;
}

inline int32_t unlink(const char* path) {
    return static_cast<int32_t>(syscall3(MINIOS_USER_SYSCALL_UNLINK_NUMBER, reinterpret_cast<uint64_t>(path)));
}

// 按打开句柄的快照连续读取。成功返回记录数，零表示结束，失败返回负值。
inline int64_t getdents(int32_t fd, UserDirEnt* buf, size_t max_entries) {
    return syscall3(abi::MINIOS_ABI_SYSCALL_GETDENTS_NUMBER, static_cast<uint64_t>(fd), reinterpret_cast<uint64_t>(buf),
                    max_entries);
}

inline int64_t readdir(const char* path, UserDirEnt* buf, size_t max_entries) {
    return syscall3(MINIOS_USER_SYSCALL_READDIR_NUMBER, reinterpret_cast<uint64_t>(path),
                    reinterpret_cast<uint64_t>(buf), max_entries);
}

inline int32_t execve(const char* path, const char* const* argv, size_t argc) {
    return static_cast<int32_t>(syscall3(MINIOS_USER_SYSCALL_EXECVE_NUMBER, reinterpret_cast<uint64_t>(path),
                                         reinterpret_cast<uint64_t>(argv), argc));
}

inline int64_t sysinfo(uint64_t op, uint64_t a1 = 0, uint64_t a2 = 0, uint64_t a3 = 0) {
    return syscall4(MINIOS_USER_SYSCALL_SYSINFO_NUMBER, op, a1, a2, a3);
}

[[noreturn]] inline void exit(int32_t code) {
    syscall3(MINIOS_USER_SYSCALL_EXIT_NUMBER, static_cast<uint64_t>(code));
    for (;;) {
    }
}

inline int64_t getpid() {
    return syscall3(MINIOS_USER_SYSCALL_GETPID_NUMBER);
}
inline int64_t fork() {
    return syscall3(MINIOS_USER_SYSCALL_FORK_NUMBER);
}
inline int64_t wait(int64_t pid) {
    return syscall3(MINIOS_USER_SYSCALL_WAIT_NUMBER, static_cast<uint64_t>(pid));
}
inline void* mmap(void* hint, size_t len, uint32_t prot) {
    int64_t r = syscall3(MINIOS_USER_SYSCALL_MMAP_NUMBER, reinterpret_cast<uint64_t>(hint), len, prot);
    return r > 0 ? reinterpret_cast<void*>(r) : nullptr;
}
inline int64_t munmap(void* addr, size_t len) {
    return syscall3(MINIOS_USER_SYSCALL_MUNMAP_NUMBER, reinterpret_cast<uint64_t>(addr), len);
}
inline int64_t mprotect(void* addr, size_t len, uint32_t prot) {
    return syscall3(MINIOS_USER_SYSCALL_MPROTECT_NUMBER, reinterpret_cast<uint64_t>(addr), len, prot);
}
inline void* brk(void* addr) {
    int64_t r = syscall3(MINIOS_USER_SYSCALL_BRK_NUMBER, reinterpret_cast<uint64_t>(addr));
    return r > 0 ? reinterpret_cast<void*>(r) : nullptr;
}
inline void* mmap_file(int32_t fd, uint64_t offset, size_t len, uint32_t prot) {
    int64_t r = syscall4(MINIOS_USER_SYSCALL_MMAP_FILE_NUMBER, static_cast<uint64_t>(fd), offset, len, prot);
    return r > 0 ? reinterpret_cast<void*>(r) : nullptr;
}
inline void* mmap_huge(size_t len, uint32_t prot) {
    int64_t r = syscall3(MINIOS_USER_SYSCALL_MMAP_HUGE_NUMBER, len, prot);
    return r > 0 ? reinterpret_cast<void*>(r) : nullptr;
}
inline void yield() {
    syscall3(MINIOS_USER_SYSCALL_YIELD_NUMBER);
}
inline void sleep_ticks(uint64_t ticks) {
    syscall3(MINIOS_USER_SYSCALL_SLEEP_NUMBER, ticks);
}

// ---------------------------------------------------------------------------
// Minimal Buffered User-Space printf (`uprintf`, batches writes into 1 ecall!)
// ---------------------------------------------------------------------------

// 使用与 uprintf 相同的格式写到指定描述符。借用参数列表，失败返回 false，不分配。
bool vprint_fd(int32_t fd, const char* fmt, va_list args);
bool uprintf(const char* fmt, ...);
}  // namespace user
