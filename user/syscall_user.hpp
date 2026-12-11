#pragma once

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

extern "C" [[gnu::weak, gnu::used]] void *memset(void *dst, int v, size_t n) {
    auto *d = static_cast<uint8_t *>(dst);
    for (size_t i = 0; i < n; ++i)
        d[i] = static_cast<uint8_t>(v);
    return dst;
}

extern "C" [[gnu::weak, gnu::used]] void *memcpy(void *dst, const void *src,
                                                 size_t n) {
    auto *d = static_cast<uint8_t *>(dst);
    const auto *s = static_cast<const uint8_t *>(src);
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
    return dst;
}

namespace user {

// Syscall numbers (MUST match kernel/proc/include/proc/syscall.hpp)
constexpr uint64_t SYS_WRITE = 1;
constexpr uint64_t SYS_READ = 2;
constexpr uint64_t SYS_EXIT = 3;
constexpr uint64_t SYS_YIELD = 4;
constexpr uint64_t SYS_GETPID = 5;
constexpr uint64_t SYS_FORK = 6;
constexpr uint64_t SYS_WAIT = 7;
constexpr uint64_t SYS_MMAP = 8;
constexpr uint64_t SYS_MUNMAP = 9;
constexpr uint64_t SYS_SLEEP = 10;
constexpr uint64_t SYS_GETC_NB = 11;
constexpr uint64_t SYS_OPEN = 12;
constexpr uint64_t SYS_CLOSE = 13;
constexpr uint64_t SYS_FSYNC = 14;
constexpr uint64_t SYS_SEEK = 15;
constexpr uint64_t SYS_STAT = 16;
constexpr uint64_t SYS_MKDIR = 17;
constexpr uint64_t SYS_UNLINK = 18;
constexpr uint64_t SYS_READDIR = 19;
constexpr uint64_t SYS_EXECVE = 20;
constexpr uint64_t SYS_SYSINFO = 21;
constexpr uint64_t SYS_MPROTECT = 22;
constexpr uint64_t SYS_BRK = 23;
constexpr uint64_t SYS_MMAP_FILE = 24;
constexpr uint64_t SYS_MMAP_HUGE = 25;

constexpr uint64_t SYSINFO_PS = 0;
constexpr uint64_t SYSINFO_DF = 1;
constexpr uint64_t SYSINFO_IFCONFIG = 2;
constexpr uint64_t SYSINFO_ARP = 3;
constexpr uint64_t SYSINFO_NETSTAT = 4;
constexpr uint64_t SYSINFO_PING = 5;
constexpr uint64_t SYSINFO_DNS = 6;
constexpr uint64_t SYSINFO_HTTP_GET = 7;
constexpr uint64_t SYSINFO_HTTPD = 8;
constexpr uint64_t SYSINFO_BPF_GET = 9;
constexpr uint64_t SYSINFO_UPTIME = 10;
constexpr uint64_t SYSINFO_POWEROFF = 11;
constexpr uint64_t SYSINFO_REBOOT = 12;
constexpr uint64_t SYSINFO_CONTAINER = 13;

constexpr uint32_t PROT_READ = 1U << 0;
constexpr uint32_t PROT_WRITE = 1U << 1;
constexpr uint32_t PROT_EXEC = 1U << 2;
constexpr uint32_t MAP_SHARED = 1U << 4;

// Must match kernel/fs/include/fs/vfs.hpp (Linux-compatible open flags &
// InodeType)
constexpr uint32_t O_RDONLY = 0x000U;
constexpr uint32_t O_WRONLY = 0x001U;
constexpr uint32_t O_RDWR = 0x002U;
constexpr uint32_t O_CREAT = 0x040U;
constexpr uint32_t O_TRUNC = 0x200U;
constexpr uint32_t O_APPEND = 0x400U;

constexpr uint32_t INODE_REG = 1;
constexpr uint32_t INODE_DIR = 2;
constexpr uint32_t INODE_CHAR = 3;
constexpr uint32_t INODE_PIPE = 4;
constexpr uint32_t INODE_SOCKET = 5;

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

inline int64_t syscall4(uint64_t nr, uint64_t a0 = 0, uint64_t a1 = 0,
                        uint64_t a2 = 0, uint64_t a3 = 0) {
    register uint64_t r_a0 asm("a0") = a0;
    register uint64_t r_a1 asm("a1") = a1;
    register uint64_t r_a2 asm("a2") = a2;
    register uint64_t r_a3 asm("a3") = a3;
    register uint64_t r_a7 asm("a7") = nr;
    asm volatile("ecall"
                 : "+r"(r_a0)
                 : "r"(r_a1), "r"(r_a2), "r"(r_a3), "r"(r_a7)
                 : "memory");
    return static_cast<int64_t>(r_a0);
}

inline int64_t syscall3(uint64_t nr, uint64_t a0 = 0, uint64_t a1 = 0,
                        uint64_t a2 = 0) {
    return syscall4(nr, a0, a1, a2, 0);
}

// ---------------------------------------------------------------------------
// Minimal Freestanding User-Space String & Memory Utilities
// ---------------------------------------------------------------------------

inline size_t ustrlen(const char *s) {
    size_t n = 0;
    while (s && s[n] != '\0')
        ++n;
    return n;
}

inline int ustrcmp(const char *a, const char *b) {
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return static_cast<unsigned char>(*a) - static_cast<unsigned char>(*b);
}

inline int ustrncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (a[i] != b[i] || a[i] == '\0') {
            return static_cast<unsigned char>(a[i]) -
                   static_cast<unsigned char>(b[i]);
        }
    }
    return 0;
}

inline void ustrncpy(char *dst, const char *src, size_t n) {
    size_t i = 0;
    for (; i < n && src[i] != '\0'; ++i)
        dst[i] = src[i];
    for (; i < n; ++i)
        dst[i] = '\0';
}

inline void umemcpy(void *dst, const void *src, size_t n) {
    auto *d = static_cast<uint8_t *>(dst);
    const auto *s = static_cast<const uint8_t *>(src);
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
}

inline void umemset(void *dst, int v, size_t n) {
    auto *d = static_cast<uint8_t *>(dst);
    for (size_t i = 0; i < n; ++i)
        d[i] = static_cast<uint8_t>(v);
}

// ---------------------------------------------------------------------------
// POSIX-like Syscall Wrappers
// ---------------------------------------------------------------------------

inline int64_t write(int fd, const void *buf, size_t len) {
    return syscall3(SYS_WRITE, static_cast<uint64_t>(fd),
                    reinterpret_cast<uint64_t>(buf), len);
}

inline int64_t read(int fd, void *buf, size_t len) {
    return syscall3(SYS_READ, static_cast<uint64_t>(fd),
                    reinterpret_cast<uint64_t>(buf), len);
}

inline void putc(char c) { write(1, &c, 1); }

inline void puts(const char *s) { write(1, s, ustrlen(s)); }

inline int getc_nb() { return static_cast<int>(syscall3(SYS_GETC_NB)); }

inline int open(const char *path, uint32_t flags = O_RDONLY) {
    return static_cast<int>(
        syscall3(SYS_OPEN, reinterpret_cast<uint64_t>(path), flags));
}

inline int close(int fd) {
    return static_cast<int>(syscall3(SYS_CLOSE, static_cast<uint64_t>(fd)));
}

inline int fsync(int fd) {
    return static_cast<int>(syscall3(SYS_FSYNC, static_cast<uint64_t>(fd)));
}

inline int stat(const char *path, UserStat *st) {
    return static_cast<int>(syscall3(SYS_STAT, reinterpret_cast<uint64_t>(path),
                                     reinterpret_cast<uint64_t>(st)));
}

inline int mkdir(const char *path) {
    return static_cast<int>(
        syscall3(SYS_MKDIR, reinterpret_cast<uint64_t>(path)));
}

inline int unlink(const char *path) {
    return static_cast<int>(
        syscall3(SYS_UNLINK, reinterpret_cast<uint64_t>(path)));
}

inline int64_t readdir(const char *path, UserDirEnt *buf, size_t max_entries) {
    return syscall3(SYS_READDIR, reinterpret_cast<uint64_t>(path),
                    reinterpret_cast<uint64_t>(buf), max_entries);
}

inline int execve(const char *path, const char *const *argv, size_t argc) {
    return static_cast<int>(syscall3(SYS_EXECVE,
                                     reinterpret_cast<uint64_t>(path),
                                     reinterpret_cast<uint64_t>(argv), argc));
}

inline int64_t sysinfo(uint64_t op, uint64_t a1 = 0, uint64_t a2 = 0,
                       uint64_t a3 = 0) {
    return syscall4(SYS_SYSINFO, op, a1, a2, a3);
}

[[noreturn]] inline void exit(int code) {
    syscall3(SYS_EXIT, static_cast<uint64_t>(code));
    for (;;) {
    }
}

inline int64_t getpid() { return syscall3(SYS_GETPID); }
inline int64_t fork() { return syscall3(SYS_FORK); }
inline int64_t wait(int64_t pid) {
    return syscall3(SYS_WAIT, static_cast<uint64_t>(pid));
}
inline void *mmap(void *hint, size_t len, uint32_t prot) {
    int64_t r = syscall3(SYS_MMAP, reinterpret_cast<uint64_t>(hint), len, prot);
    return r > 0 ? reinterpret_cast<void *>(r) : nullptr;
}
inline int64_t munmap(void *addr, size_t len) {
    return syscall3(SYS_MUNMAP, reinterpret_cast<uint64_t>(addr), len);
}
inline int64_t mprotect(void *addr, size_t len, uint32_t prot) {
    return syscall3(SYS_MPROTECT, reinterpret_cast<uint64_t>(addr), len, prot);
}
inline void *brk(void *addr) {
    int64_t r = syscall3(SYS_BRK, reinterpret_cast<uint64_t>(addr));
    return r > 0 ? reinterpret_cast<void *>(r) : nullptr;
}
inline void *mmap_file(int fd, uint64_t offset, size_t len, uint32_t prot) {
    int64_t r =
        syscall4(SYS_MMAP_FILE, static_cast<uint64_t>(fd), offset, len, prot);
    return r > 0 ? reinterpret_cast<void *>(r) : nullptr;
}
inline void *mmap_huge(size_t len, uint32_t prot) {
    int64_t r = syscall3(SYS_MMAP_HUGE, len, prot);
    return r > 0 ? reinterpret_cast<void *>(r) : nullptr;
}
inline void yield() { syscall3(SYS_YIELD); }
inline void sleep_ticks(uint64_t ticks) { syscall3(SYS_SLEEP, ticks); }

// ---------------------------------------------------------------------------
// Minimal Buffered User-Space printf (`uprintf`, batches writes into 1 ecall!)
// ---------------------------------------------------------------------------

struct PrintBuf {
    char buf[512];
    size_t pos = 0;

    void flush() {
        if (pos > 0) {
            write(1, buf, pos);
            pos = 0;
        }
    }
    void emit(char c) {
        if (pos >= sizeof(buf))
            flush();
        buf[pos++] = c;
    }
};

inline void uprint_uint(PrintBuf &pb, uint64_t val, uint32_t base, int width,
                        char pad, bool upper, bool left) {
    const char *digs = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[32];
    int len = 0;
    if (val == 0) {
        tmp[len++] = '0';
    } else {
        while (val > 0) {
            tmp[len++] = digs[val % base];
            val /= base;
        }
    }
    if (!left) {
        for (int i = len; i < width; ++i)
            pb.emit(pad);
    }
    int orig = len;
    while (len > 0)
        pb.emit(tmp[--len]);
    if (left) {
        for (int i = orig; i < width; ++i)
            pb.emit(' ');
    }
}

inline void uprint_int(PrintBuf &pb, int64_t val, int width, char pad,
                       bool left) {
    if (val < 0) {
        pb.emit('-');
        uint64_t mag = static_cast<uint64_t>(-(val + 1)) + 1ULL;
        uprint_uint(pb, mag, 10, width > 0 ? width - 1 : 0, pad, false, left);
    } else {
        uprint_uint(pb, static_cast<uint64_t>(val), 10, width, pad, false,
                    left);
    }
}

inline void uprintf(const char *fmt, ...) {
    PrintBuf pb{};
    va_list args;
    va_start(args, fmt);
    for (const char *p = fmt; *p != '\0'; ++p) {
        if (*p != '%') {
            pb.emit(*p);
            continue;
        }
        ++p;
        if (*p == '\0')
            break;
        bool left = false;
        char pad = ' ';
        while (*p == '-' || *p == '0') {
            if (*p == '-')
                left = true;
            else
                pad = '0';
            ++p;
        }
        if (left)
            pad = ' ';
        int width = 0;
        while (*p >= '0' && *p <= '9') {
            width = width * 10 + (*p - '0');
            ++p;
        }
        bool is_long = false;
        while (*p == 'l') {
            is_long = true;
            ++p;
        }
        switch (*p) {
        case 'c':
            pb.emit(static_cast<char>(va_arg(args, int)));
            break;
        case 's': {
            const char *s = va_arg(args, const char *);
            if (!s)
                s = "(null)";
            int slen = static_cast<int>(ustrlen(s));
            if (!left) {
                for (int i = slen; i < width; ++i)
                    pb.emit(' ');
            }
            while (*s)
                pb.emit(*s++);
            if (left) {
                for (int i = slen; i < width; ++i)
                    pb.emit(' ');
            }
            break;
        }
        case 'd':
        case 'i': {
            int64_t v = is_long ? va_arg(args, int64_t)
                                : static_cast<int64_t>(va_arg(args, int32_t));
            uprint_int(pb, v, width, pad, left);
            break;
        }
        case 'u': {
            uint64_t v = is_long
                             ? va_arg(args, uint64_t)
                             : static_cast<uint64_t>(va_arg(args, uint32_t));
            uprint_uint(pb, v, 10, width, pad, false, left);
            break;
        }
        case 'x':
        case 'X': {
            uint64_t v = is_long
                             ? va_arg(args, uint64_t)
                             : static_cast<uint64_t>(va_arg(args, uint32_t));
            uprint_uint(pb, v, 16, width, pad, *p == 'X', left);
            break;
        }
        case '%':
            pb.emit('%');
            break;
        default:
            pb.emit('%');
            pb.emit(*p);
            break;
        }
    }
    va_end(args);
    pb.flush();
}

} // namespace user
