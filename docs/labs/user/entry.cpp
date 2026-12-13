#include "syscall_user.hpp"

// A tiny static image. The assembly entry records the incoming stack before
// a compiler-generated prologue and installs a recognizable user tp.
asm(R"(
.section .text.entry,"ax",@progbits
.globl _start
_start:
    li tp, 0x345
    li a7, 5
    li a0, 0
    ecall
    li t0, 8192
    sub sp, sp, t0
    sd a0, 0(sp)
    ld a1, 0(sp)
    add sp, sp, t0
    mv a2, tp
    tail probe
.previous
)");

alignas(4096) volatile unsigned char initial[4101] = {0x71, 0x6b};
alignas(4096) volatile unsigned char zeros[8193];
extern "C" [[noreturn]] void probe(long pid, long again, long tp) {
    if (pid < 2 || again != pid || tp != 0x345) user::exit(1);
    if (initial[0] != 0x71 || initial[1] != 0x6b) user::exit(2);
    for (unsigned i = 0; i < sizeof(zeros); ++i)
        if (zeros[i]) user::exit(3);
    auto* buf = static_cast<char*>(user::mmap(nullptr, 8192, user::PROT_READ | user::PROT_WRITE));
    if (!buf) user::exit(4);
    for (unsigned i = 0; i < 300; ++i) buf[4096-300+i] = 'a'+(i%26);
    // The first 300 bytes are resident, the remaining 213 come from a fresh zero page.
    if (user::write(1, buf+4096-300, 513) != 513) user::exit(5);
    if (buf[4096] || buf[4308]) user::exit(6);
    if (user::write(1, buf, 0) != 0 || user::write(1, buf, 4097) != -1) user::exit(7);
    if (user::munmap(buf, 8192) != 0) user::exit(8);
    user::exit(0);
}
