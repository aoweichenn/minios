#pragma once
#include <stddef.h>
#include <stdint.h>

#include <abi/syscall.hpp>

namespace user {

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

constexpr uint32_t MINIOS_USER_PROT_READ_MASK = 1U << 0;
constexpr uint32_t MINIOS_USER_PROT_WRITE_MASK = 1U << 1;
constexpr uint32_t MINIOS_USER_PROT_EXEC_MASK = 1U << 2;

inline int64_t syscall3(uint64_t nr, uint64_t a0 = 0, uint64_t a1 = 0, uint64_t a2 = 0) {
    register uint64_t r_a0 asm("a0") = a0;
    register uint64_t r_a1 asm("a1") = a1;
    register uint64_t r_a2 asm("a2") = a2;
    register uint64_t r_a7 asm("a7") = nr;
    asm volatile("ecall" : "+r"(r_a0) : "r"(r_a1), "r"(r_a2), "r"(r_a7) : "memory");
    return static_cast<int64_t>(r_a0);
}

inline int64_t write(int32_t fd, const char* buf, size_t len) {
    return syscall3(MINIOS_USER_SYSCALL_WRITE_NUMBER, static_cast<uint64_t>(fd), reinterpret_cast<uint64_t>(buf), len);
}

inline void puts(const char* s) {
    size_t len = 0;
    while (s[len] != '\0') {
        ++len;
    }
    write(1, s, len);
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
inline void yield() {
    syscall3(MINIOS_USER_SYSCALL_YIELD_NUMBER);
}

}  // namespace user
