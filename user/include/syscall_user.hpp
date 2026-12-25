#pragma once

#include <stddef.h>
#include <stdint.h>

namespace user {

// Syscall numbers (MUST match kernel/include/proc/syscall.hpp)
constexpr uint64_t kSysWrite = 1;
constexpr uint64_t kSysRead = 2;
constexpr uint64_t kSysExit = 3;
constexpr uint64_t kSysYield = 4;
constexpr uint64_t kSysGetpid = 5;
constexpr uint64_t kSysFork = 6;
constexpr uint64_t kSysWait = 7;
constexpr uint64_t kSysMmap = 8;
constexpr uint64_t kSysMunmap = 9;
constexpr uint64_t kSysSleep = 10;
constexpr uint64_t kSysGetcNb = 11;
constexpr uint64_t kSysOpen = 12;
constexpr uint64_t kSysClose = 13;
constexpr uint64_t kSysFsync = 14;
constexpr uint64_t kSysSeek = 15;
constexpr uint64_t kSysStat = 16;
constexpr uint64_t kSysMkdir = 17;
constexpr uint64_t kSysUnlink = 18;
constexpr uint64_t kSysReaddir = 19;
constexpr uint64_t kSysExecve = 20;
constexpr uint64_t kSysSysinfo = 21;
constexpr uint64_t kSysMprotect = 22;
constexpr uint64_t kSysBrk = 23;
constexpr uint64_t kSysMmapFile = 24;
constexpr uint64_t kSysMmapHuge = 25;

constexpr uint64_t kSysinfoPs = 0;
constexpr uint64_t kSysinfoDf = 1;
constexpr uint64_t kSysinfoIfconfig = 2;
constexpr uint64_t kSysinfoArp = 3;
constexpr uint64_t kSysinfoNetstat = 4;
constexpr uint64_t kSysinfoPing = 5;
constexpr uint64_t kSysinfoDns = 6;
constexpr uint64_t kSysinfoHttpGet = 7;
constexpr uint64_t kSysinfoHttpd = 8;
constexpr uint64_t kSysinfoBpfGet = 9;
constexpr uint64_t kSysinfoUptime = 10;
constexpr uint64_t kSysinfoPoweroff = 11;
constexpr uint64_t kSysinfoReboot = 12;
constexpr uint64_t kSysinfoContainer = 13;

constexpr uint32_t kProtRead = 1U << 0;
constexpr uint32_t kProtWrite = 1U << 1;
constexpr uint32_t kProtExec = 1U << 2;
constexpr uint32_t kMapShared = 1U << 4;

// Must match kernel/include/fs/vfs.hpp (Linux-compatible open flags &
// InodeType)
constexpr uint32_t kORdonly = 0x000U;
constexpr uint32_t kOWronly = 0x001U;
constexpr uint32_t kORdwr = 0x002U;
constexpr uint32_t kOCreat = 0x040U;
constexpr uint32_t kOTrunc = 0x200U;
constexpr uint32_t kOAppend = 0x400U;

constexpr uint32_t kInodeReg = 1;
constexpr uint32_t kInodeDir = 2;
constexpr uint32_t kInodeChar = 3;
constexpr uint32_t kInodePipe = 4;
constexpr uint32_t kInodeSocket = 5;

struct UserStat {
    uint64_t ino;
    uint64_t size;
    uint32_t nlink;
    uint32_t type;
    char fs_type[16];
};

struct UserDirEnt {
    uint64_t ino;
    uint64_t size;
    uint32_t type;
    uint32_t pad;
    char name[64];
};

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
    return syscall3(kSysWrite, static_cast<uint64_t>(fd), reinterpret_cast<uint64_t>(buf), len);
}

inline int64_t read(int32_t fd, void* buf, size_t len) {
    return syscall3(kSysRead, static_cast<uint64_t>(fd), reinterpret_cast<uint64_t>(buf), len);
}

inline void putc(char c) {
    write(1, &c, 1);
}

inline void puts(const char* s) {
    write(1, s, ustrlen(s));
}

inline int32_t getc_nb() {
    return static_cast<int32_t>(syscall3(kSysGetcNb));
}

inline int32_t open(const char* path, uint32_t flags = kORdonly) {
    return static_cast<int32_t>(syscall3(kSysOpen, reinterpret_cast<uint64_t>(path), flags));
}

inline int32_t close(int32_t fd) {
    return static_cast<int32_t>(syscall3(kSysClose, static_cast<uint64_t>(fd)));
}

inline int32_t fsync(int32_t fd) {
    return static_cast<int32_t>(syscall3(kSysFsync, static_cast<uint64_t>(fd)));
}

inline int32_t stat(const char* path, UserStat* st) {
    return static_cast<int32_t>(syscall3(kSysStat, reinterpret_cast<uint64_t>(path), reinterpret_cast<uint64_t>(st)));
}

inline int32_t mkdir(const char* path) {
    return static_cast<int32_t>(syscall3(kSysMkdir, reinterpret_cast<uint64_t>(path)));
}

inline int32_t unlink(const char* path) {
    return static_cast<int32_t>(syscall3(kSysUnlink, reinterpret_cast<uint64_t>(path)));
}

inline int64_t readdir(const char* path, UserDirEnt* buf, size_t max_entries) {
    return syscall3(kSysReaddir, reinterpret_cast<uint64_t>(path), reinterpret_cast<uint64_t>(buf), max_entries);
}

inline int32_t execve(const char* path, const char* const* argv, size_t argc) {
    return static_cast<int32_t>(
        syscall3(kSysExecve, reinterpret_cast<uint64_t>(path), reinterpret_cast<uint64_t>(argv), argc));
}

inline int64_t sysinfo(uint64_t op, uint64_t a1 = 0, uint64_t a2 = 0, uint64_t a3 = 0) {
    return syscall4(kSysSysinfo, op, a1, a2, a3);
}

[[noreturn]] inline void exit(int32_t code) {
    syscall3(kSysExit, static_cast<uint64_t>(code));
    for (;;) {
    }
}

inline int64_t getpid() {
    return syscall3(kSysGetpid);
}
inline int64_t fork() {
    return syscall3(kSysFork);
}
inline int64_t wait(int64_t pid) {
    return syscall3(kSysWait, static_cast<uint64_t>(pid));
}
inline void* mmap(void* hint, size_t len, uint32_t prot) {
    int64_t r = syscall3(kSysMmap, reinterpret_cast<uint64_t>(hint), len, prot);
    return r > 0 ? reinterpret_cast<void*>(r) : nullptr;
}
inline int64_t munmap(void* addr, size_t len) {
    return syscall3(kSysMunmap, reinterpret_cast<uint64_t>(addr), len);
}
inline int64_t mprotect(void* addr, size_t len, uint32_t prot) {
    return syscall3(kSysMprotect, reinterpret_cast<uint64_t>(addr), len, prot);
}
inline void* brk(void* addr) {
    int64_t r = syscall3(kSysBrk, reinterpret_cast<uint64_t>(addr));
    return r > 0 ? reinterpret_cast<void*>(r) : nullptr;
}
inline void* mmap_file(int32_t fd, uint64_t offset, size_t len, uint32_t prot) {
    int64_t r = syscall4(kSysMmapFile, static_cast<uint64_t>(fd), offset, len, prot);
    return r > 0 ? reinterpret_cast<void*>(r) : nullptr;
}
inline void* mmap_huge(size_t len, uint32_t prot) {
    int64_t r = syscall3(kSysMmapHuge, len, prot);
    return r > 0 ? reinterpret_cast<void*>(r) : nullptr;
}
inline void yield() {
    syscall3(kSysYield);
}
inline void sleep_ticks(uint64_t ticks) {
    syscall3(kSysSleep, ticks);
}

// ---------------------------------------------------------------------------
// Minimal Buffered User-Space printf (`uprintf`, batches writes into 1 ecall!)
// ---------------------------------------------------------------------------

void uprintf(const char* fmt, ...);
}  // namespace user
