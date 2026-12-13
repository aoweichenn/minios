#include <syscall_user.hpp>

extern "C" [[gnu::section(".text.entry")]] [[noreturn]] void _start() {
    using namespace user;
    auto *p = static_cast<volatile uint8_t *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE));
    if (!p) exit(1);
    for (size_t i = 0; i < 4096; ++i)
        p[i] = i == 0 ? 0xaa : (i == 4095 ? 0x55 : 0x5a);
    syscall3(80, 1); // age, then read without modifying
    if (p[201] != 0x5a) exit(2);
    syscall3(80, 2); // observe A again, demote
    if (p[202] != 0x5a) exit(3);
    syscall3(80, 3); // promote
    syscall3(80, 4); // explicitly reclaim
    for (size_t i = 0; i < 4096; ++i)
        if (p[i] != (i == 0 ? 0xaa : (i == 4095 ? 0x55 : 0x5a))) exit(4);
    syscall3(80, 5); // after real swap-in fault
    exit(0);
}
