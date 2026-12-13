#include <syscall_user.hpp>
extern "C" [[gnu::section(".text.entry")]] [[noreturn]] void _start() {
    using namespace user;
    auto *p=static_cast<volatile uint8_t *>(mmap(nullptr,4096,PROT_READ|PROT_WRITE));
    if(!p) exit(2);
    p[0]=9;
    syscall3(80,1);
    exit(42); // unreachable when the pending marker is handled on return
}
