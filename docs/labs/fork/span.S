// Linux RV64 /init. The parent writes 4096 words. The child verifies every one.
.section .text.entry,"ax"
.option norvc
.globl _start, before_fork, child_scan, parent_back
_start:
    li a0, 0
    li a1, 32768
    li a2, 3
    li a3, 0x22
    li a4, -1
    li a5, 0
    li a7, 222
    ecall
    blez a0, bad
    mv s0, a0
    li s1, 32768
    add s1, s1, s0
    mv t0, s0
    li t1, 1
fill:
    sd t1, 0(t0)
    addi t1, t1, 1
    addi t0, t0, 8
    bltu t0, s1, fill

    li a0, 4
    la a1, params
    li a7, 425
    ecall
    bltz a0, bad
    mv s2, a0
    li t0, START_BYTE
    add t0, s0, t0
    li t1, NBYTES
    la a2, vec
    sd t0, 0(a2)
    sd t1, 8(a2)
    li a1, 0
    li a3, 1
    li a7, 427
    ecall
    bnez a0, bad
#ifdef RELEASE
    call unregister
#endif
before_fork:
    li a0, 17
    li a1, 0
    li a2, 0
    li a3, 0
    li a4, 0
    li a7, 220
    ecall
    bltz a0, bad
    beqz a0, child_scan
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
parent_back:
#ifndef RELEASE
    call unregister
#endif
    mv a0, s2
    li a7, 57
    ecall
    bnez a0, bad
    la a1, ok
    li a2, 10
    j report
child_scan:
    mv t0, s0
    li t1, 1
verify:
    ld t2, 0(t0)
    bne t2, t1, failed
    addi t1, t1, 1
    addi t0, t0, 8
    bltu t0, s1, verify
    li a0, 55
    j leave
failed:
    li a0, 9
leave:
    li a7, 93
    ecall
    j .
unregister:
    mv a0, s2
    li a1, 1
    li a2, 0
    li a3, 0
    li a7, 427
    ecall
    bnez a0, bad
    ret
bad:
    la a1, fail
    li a2, 12
report:
    li a0, 1
    li a7, 64
    ecall
    li a0, 0xfee1dead
    li a1, 0x28121969
    li a2, 0x4321fedc
    li a3, 0
    li a7, 142
    ecall
    j .
.section .rodata
ok:    .ascii "[span] OK\n"
fail:  .ascii "[span] FAIL\n"
.section .bss
.balign 8
params: .zero 120
vec:    .zero 16
status: .zero 4
