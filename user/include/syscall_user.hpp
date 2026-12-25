#pragma once

#include <stddef.h>
#include <stdint.h>

namespace user {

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

constexpr uint32_t kProtRead = 1U << 0;
constexpr uint32_t kProtWrite = 1U << 1;
constexpr uint32_t kProtExec = 1U << 2;

inline int64_t syscall3(uint64_t nr, uint64_t a0 = 0, uint64_t a1 = 0, uint64_t a2 = 0) {
    register uint64_t r_a0 asm("a0") = a0;
    register uint64_t r_a1 asm("a1") = a1;
    register uint64_t r_a2 asm("a2") = a2;
    register uint64_t r_a7 asm("a7") = nr;
    asm volatile("ecall" : "+r"(r_a0) : "r"(r_a1), "r"(r_a2), "r"(r_a7) : "memory");
    return static_cast<int64_t>(r_a0);
}

inline int64_t write(int32_t fd, const char* buf, size_t len) {
    return syscall3(kSysWrite, static_cast<uint64_t>(fd), reinterpret_cast<uint64_t>(buf), len);
}

inline void puts(const char* s) {
    size_t len = 0;
    while (s[len] != '\0') {
        ++len;
    }
    write(1, s, len);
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
inline void yield() {
    syscall3(kSysYield);
}

}  // namespace user
