#pragma once

#include <stddef.h>
#include <stdint.h>

#include <abi/dirent.hpp>

namespace user {

// Syscall numbers (MUST match kernel/include/proc/syscall.hpp)
constexpr uint64_t MINIOS_USER_SYSCALL_WRITE_NUMBER = 1;
constexpr uint64_t MINIOS_USER_SYSCALL_READ_NUMBER = 2;
constexpr uint64_t MINIOS_USER_SYSCALL_EXIT_NUMBER = 3;
constexpr uint64_t MINIOS_USER_SYSCALL_YIELD_NUMBER = 4;
constexpr uint64_t MINIOS_USER_SYSCALL_GETPID_NUMBER = 5;
constexpr uint64_t MINIOS_USER_SYSCALL_FORK_NUMBER = 6;
constexpr uint64_t MINIOS_USER_SYSCALL_WAIT_NUMBER = 7;
constexpr uint64_t MINIOS_USER_SYSCALL_MMAP_NUMBER = 8;
constexpr uint64_t MINIOS_USER_SYSCALL_MUNMAP_NUMBER = 9;
constexpr uint64_t MINIOS_USER_SYSCALL_SLEEP_NUMBER = 10;
constexpr uint64_t MINIOS_USER_SYSCALL_GETC_NB_NUMBER = 11;
constexpr uint64_t MINIOS_USER_SYSCALL_OPEN_NUMBER = 12;
constexpr uint64_t MINIOS_USER_SYSCALL_CLOSE_NUMBER = 13;
constexpr uint64_t MINIOS_USER_SYSCALL_FSYNC_NUMBER = 14;
constexpr uint64_t MINIOS_USER_SYSCALL_SEEK_NUMBER = 15;
constexpr uint64_t MINIOS_USER_SYSCALL_STAT_NUMBER = 16;
constexpr uint64_t MINIOS_USER_SYSCALL_MKDIR_NUMBER = 17;
constexpr uint64_t MINIOS_USER_SYSCALL_UNLINK_NUMBER = 18;
constexpr uint64_t MINIOS_USER_SYSCALL_READDIR_NUMBER = 19;
constexpr uint64_t MINIOS_USER_SYSCALL_EXECVE_NUMBER = 20;
constexpr uint64_t MINIOS_USER_SYSCALL_SYSINFO_NUMBER = 21;
constexpr uint64_t MINIOS_USER_SYSCALL_MPROTECT_NUMBER = 22;
constexpr uint64_t MINIOS_USER_SYSCALL_BRK_NUMBER = 23;
constexpr uint64_t MINIOS_USER_SYSCALL_MMAP_FILE_NUMBER = 24;
constexpr uint64_t MINIOS_USER_SYSCALL_MMAP_HUGE_NUMBER = 25;

constexpr uint64_t MINIOS_USER_SYSINFO_PS_OP = 0;
constexpr uint64_t MINIOS_USER_SYSINFO_DF_OP = 1;
constexpr uint64_t MINIOS_USER_SYSINFO_IFCONFIG_OP = 2;
constexpr uint64_t MINIOS_USER_SYSINFO_ARP_OP = 3;
constexpr uint64_t MINIOS_USER_SYSINFO_NETSTAT_OP = 4;
constexpr uint64_t MINIOS_USER_SYSINFO_PING_OP = 5;
constexpr uint64_t MINIOS_USER_SYSINFO_DNS_OP = 6;
constexpr uint64_t MINIOS_USER_SYSINFO_HTTP_GET_OP = 7;
constexpr uint64_t MINIOS_USER_SYSINFO_HTTPD_OP = 8;
constexpr uint64_t MINIOS_USER_SYSINFO_BPF_GET_OP = 9;
constexpr uint64_t MINIOS_USER_SYSINFO_UPTIME_OP = 10;
constexpr uint64_t MINIOS_USER_SYSINFO_POWEROFF_OP = 11;
constexpr uint64_t MINIOS_USER_SYSINFO_REBOOT_OP = 12;
constexpr uint64_t MINIOS_USER_SYSINFO_CONTAINER_OP = 13;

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

struct UserStat {
    uint64_t ino;
    uint64_t size;
    uint32_t nlink;
    uint32_t type;
    char fs_type[16];
};

using UserDirEnt = abi::DirEntry;

struct UserUptime {
    uint64_t ticks;
    uint32_t cpus;
    uint32_t pad;
    uint64_t tasks;
};

struct UserMiniFsStats {
    uint32_t version;
    uint32_t num_groups;
    uint32_t inodes_per_group;
    uint64_t total_blocks;
    uint64_t free_blocks;
    uint64_t total_inodes;
    uint64_t free_inodes;
    uint64_t ext_coalesces;
    uint64_t ext_tree_splits;
};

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

inline void putc(char c) {
    write(1, &c, 1);
}

inline void puts(const char* s) {
    write(1, s, ustrlen(s));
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

inline int32_t unlink(const char* path) {
    return static_cast<int32_t>(syscall3(MINIOS_USER_SYSCALL_UNLINK_NUMBER, reinterpret_cast<uint64_t>(path)));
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

void uprintf(const char* fmt, ...);
}  // namespace user
