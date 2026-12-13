#include "syscall_user.hpp"

// No voluntary switch before both forks. Timer interrupts are masked in this lab.
extern "C" [[noreturn]] void _start() {
    auto* p = static_cast<volatile uint64_t*>(
        user::mmap(nullptr, 8192, user::PROT_READ | user::PROT_WRITE));
    if (!p) user::exit(1);
    p[0] = 41;
    long b = user::fork();
    if (b < 0) user::exit(2);
    if (b == 0) {
        if (p[0] != 41 || p[512] != 0) user::exit(3);
        p[0] = 71;
        p[512] = 81;
        user::exit(p[0] == 71 && p[512] == 81 ? 11 : 4);
    }
    long c = user::fork();
    if (c < 0) user::exit(5);
    if (c == 0) {
        if (p[0] != 41 || p[512] != 0) user::exit(6);
        p[0] = 72;
        p[512] = 82;
        user::exit(p[0] == 72 && p[512] == 82 ? 12 : 7);
    }
    if (user::wait(b) != 11 || user::wait(c) != 12) user::exit(8);
    if (p[0] != 41 || p[512] != 0) user::exit(9);
    p[0] = 99;
    user::exit(p[0] == 99 ? 0 : 10);
}
