#pragma once

#include <stddef.h>
#include <stdint.h>

namespace user {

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

constexpr uint32_t PROT_READ = 1U << 0;
constexpr uint32_t PROT_WRITE = 1U << 1;
constexpr uint32_t PROT_EXEC = 1U << 2;

inline int64_t syscall3(uint64_t nr, uint64_t a0 = 0, uint64_t a1 = 0,
                        uint64_t a2 = 0) {
    register uint64_t r_a0 asm("a0") = a0;
    register uint64_t r_a1 asm("a1") = a1;
    register uint64_t r_a2 asm("a2") = a2;
    register uint64_t r_a7 asm("a7") = nr;
    asm volatile("ecall"
                 : "+r"(r_a0)
                 : "r"(r_a1), "r"(r_a2), "r"(r_a7)
                 : "memory");
    return static_cast<int64_t>(r_a0);
}

inline int64_t write(int fd, const char *buf, size_t len) {
    return syscall3(SYS_WRITE, static_cast<uint64_t>(fd),
                    reinterpret_cast<uint64_t>(buf), len);
}

inline void puts(const char *s) {
    size_t len = 0;
    while (s[len] != '\0')
        ++len;
    write(1, s, len);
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
inline void yield() { syscall3(SYS_YIELD); }

} // namespace user
