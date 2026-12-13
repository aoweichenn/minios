// A tiny RV64 user program. Same three stores on both kernels, distinct syscall ABIs.
.section .text.entry,"ax"
.globl _start, first, repeat, second, check_data
.option norvc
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
    li t0, 4096
    add s1, s0, t0
    li t1, 17
    li t2, 34
#ifdef READ_FIRST
.globl load_a, load_b
load_a:
    ld t3, 0(s0)
    bnez t3, bad
load_b:
    ld t3, 0(s1)
    bnez t3, bad
#endif
first:
    sd t1, 0(s0)
repeat:
    sd t2, 0(s0)
second:
    sd t1, 0(s1)
check_data:
    ld t3, 0(s0)
    bne t3, t2, bad
    ld t3, 0(s1)
    bne t3, t1, bad
#ifdef MINI
    // Preserve the lesson's parent COW assertion after the three measured stores.
    li a7, 6
    ecall
    bltz a0, bad
    beqz a0, child
    li a7, 7
    ecall
    bnez a0, bad
    li t0, 34
    ld t1, 0(s0)
    bne t0, t1, bad
    sd zero, 0(s0)
#endif
    la a1, good
    li a2, 18
    li s2, 0
    j report
bad:
    la a1, error
    li a2, 18
    li s2, 1
report:
    li a0, 1
#ifdef MINI
    li a7, 1
    ecall
    mv a0, s2
    j terminate
child:
    sd zero, 0(s0)
    li a0, 0
terminate:
    li a7, 3
    ecall
#else
    li a7, 64
    ecall
    // This executable is /init inside the disposable Linux guest only.
    li a0, 0xfee1dead
    li a1, 0x28121969
    li a2, 0x4321fedc
    li a3, 0
    li a7, 142
    ecall
#endif
    j .
.section .rodata
good:  .ascii "[touch] values OK\n"
error: .ascii "[touch] FAIL data\n"
