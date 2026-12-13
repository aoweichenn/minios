// A private two-page mapping in a single-hart RV64 test guest.
// No runtime or user stack accesses. A second word in A is the copy witness.
.section .text.entry,"ax"
.option norvc
.globl _start, seed, seed_b, before_fork, child_write, child_done
.globl parent_write, parent_done
_start:
    li a0, 0
    li a1, 8192
    li a2, 3
#ifdef MINI
    li a7, 8
#else
    li a3, 0x22
    li a4, -1
    li a5, 0
    li a7, 222
#endif
    ecall
    blez a0, bad
    mv s0, a0
    li s1, 4096
    add s1, s0, s1
    li t0, 17
    li t1, 85
    li t2, 34
seed:
    sd t0, 0(s0)
    sd t1, 8(s0)
seed_b:
    sd t2, 0(s1)
#ifdef RING
    li a0, 4
    la a1, params
    li a7, 425
    ecall
    bltz a0, bad
    mv s2, a0
#ifdef REGISTER
    la a2, vec
    sd s0, 0(a2)
    li t0, 4096
    sd t0, 8(a2)
    li a1, 0
    li a3, 1
    li a7, 427
    ecall
    bnez a0, bad
#ifdef RELEASE
    call unregister
#endif
#endif
#endif
before_fork:
#ifdef MINI
    li a7, 6
#else
    li a0, 17             // SIGCHLD only. Separate address spaces.
    li a1, 0
    li a2, 0
    li a3, 0
    li a4, 0
    li a7, 220
#endif
    ecall
    bltz a0, bad
    beqz a0, child
#ifdef MINI
    li a7, 7
    ecall
    li t0, 55
    bne a0, t0, bad
#else
    mv s3, a0
    la a1, status
    li a2, 0
    li a3, 0
    li a7, 260
    ecall
    bne a0, s3, bad
    la t1, status
    lw t1, 0(t1)
    li t0, (55 << 8)
    bne t0, t1, bad
#endif
    li t0, 17
    ld t1, 0(s0)
    bne t0, t1, bad
    li t0, 68
parent_write:
    sd t0, 0(s0)
parent_done:
    ld t1, 0(s0)
    bne t0, t1, bad
    call witness
#if defined(REGISTER) && !defined(RELEASE)
    call unregister
#endif
#ifdef RING
    mv a0, s2
    li a7, 57
    ecall
    bnez a0, bad
#endif
    la a1, ok
    li a2, 10
    li s4, 0
    j report
child:
    li t0, 17
    ld t1, 0(s0)
    bne t0, t1, child_fail
#ifndef READ_ONLY
    li t0, 51
#endif
child_write:
#ifdef READ_ONLY
    ld t1, 0(s0)
#else
    sd t0, 0(s0)
#endif
child_done:
    ld t1, 0(s0)
    bne t0, t1, child_fail
    ld t1, 8(s0)
    li t0, 85
    bne t1, t0, child_fail
    ld t1, 0(s1)
    li t0, 34
    bne t1, t0, child_fail
    li a0, 55
    j leave
child_fail:
    li a0, 9
leave:
#ifdef MINI
    li a7, 3
#else
    li a7, 93
#endif
    ecall
    j .
witness:
    ld t1, 8(s0)
    li t0, 85
    bne t1, t0, bad
    ld t1, 0(s1)
    li t0, 34
    bne t1, t0, bad
    ret
#ifdef REGISTER
unregister:
    mv a0, s2
    li a1, 1
    li a2, 0
    li a3, 0
    li a7, 427
    ecall
    bnez a0, bad
    ret
#endif
bad:
    la a1, fail
    li a2, 12
    li s4, 1
report:
    li a0, 1
#ifdef MINI
    li a7, 1
    ecall
    mv a0, s4
    j leave
#else
    li a7, 64
    ecall
    li a0, 0xfee1dead
    li a1, 0x28121969
    li a2, 0x4321fedc
    li a3, 0
    li a7, 142
    ecall
    j .
#endif
.section .rodata
ok:    .ascii "[fork] OK\n"
fail:  .ascii "[fork] FAIL\n"
#ifndef MINI
.section .bss
.balign 8
params: .zero 120
vec:    .zero 16
status: .zero 4
#endif
