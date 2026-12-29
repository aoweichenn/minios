/* 直接使用 RV64 Linux 系统调用约定，故意返回非零值来验证退出状态。 */
.equ MINIOS_PROC_LINUX_WRITE_NUMBER, 64
.equ MINIOS_PROC_LINUX_EXIT_NUMBER, 93
.section .text
.global _start
_start:
    ld t0, 0(sp)
    li t1, 1
    bne t0, t1, .Lerror
    /* ecall 返回后，检查浮点寄存器和舍入模式。 */
    li t0, 42
    fmv.d.x ft0, t0
    fsrmi 1
    li a0, 1
    lla a1, message
    li a2, 9
    li a7, MINIOS_PROC_LINUX_WRITE_NUMBER
    ecall
    li t1, 9
    bne a0, t1, .Lerror
    fmv.x.d t0, ft0
    li t1, 42
    bne t0, t1, .Lerror
    frrm t0
    li t1, 1
    bne t0, t1, .Lerror
    li a0, 37
    j .Lexit
.Lerror:
    li a0, 1
.Lexit:
    li a7, MINIOS_PROC_LINUX_EXIT_NUMBER
    ecall
.section .rodata
message:
    .ascii "raw-rv64\n"
