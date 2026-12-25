/*
 * minios Phase 1 — S-Mode Trap Entry & Exit Assembly
 *
 * Compare with Linux: arch/riscv/kernel/entry.S (handle_exception / ret_from_exception)
 *
 * TrapFrame layout (288 bytes = 36 * 8, 16-byte aligned):
 *   offset   0 .. 248 : x0 .. x31  (regs[i] at i * 8; regs[2] = pre-trap sp)
 *   offset 256 (32*8) : sstatus
 *   offset 264 (33*8) : sepc
 *   offset 272 (34*8) : stval
 *   offset 280 (35*8) : scause
 */

.equ MINIOS_ARCH_TRAP_FRAME_BYTES, 288
.equ MINIOS_ARCH_TRAP_SSTATUS_OFFSET, 256
.equ MINIOS_ARCH_TRAP_SEPC_OFFSET, 264
.equ MINIOS_ARCH_TRAP_STVAL_OFFSET, 272
.equ MINIOS_ARCH_TRAP_SCAUSE_OFFSET, 280

.section .text
.align 2  /* RISC-V stvec Direct mode requires 4-byte alignment (low 2 bits = 00) */
.global kernel_trap_entry
kernel_trap_entry:
    /* 1. Allocate TrapFrame on the current kernel stack */
    addi sp, sp, -MINIOS_ARCH_TRAP_FRAME_BYTES

    /* 2. Save general-purpose registers x0, x1, x3..x31 */
    sd x0,   0*8(sp)   /* zero */
    sd x1,   1*8(sp)   /* ra */
    /* x2 (sp) is saved right below after t0 (x5) is preserved */
    sd x3,   3*8(sp)   /* gp */
    sd x4,   4*8(sp)   /* tp (PerCpu pointer) */
    sd x5,   5*8(sp)   /* t0 */
    sd x6,   6*8(sp)   /* t1 */
    sd x7,   7*8(sp)   /* t2 */
    sd x8,   8*8(sp)   /* s0 / fp */
    sd x9,   9*8(sp)   /* s1 */
    sd x10, 10*8(sp)   /* a0 */
    sd x11, 11*8(sp)   /* a1 */
    sd x12, 12*8(sp)   /* a2 */
    sd x13, 13*8(sp)   /* a3 */
    sd x14, 14*8(sp)   /* a4 */
    sd x15, 15*8(sp)   /* a5 */
    sd x16, 16*8(sp)   /* a6 */
    sd x17, 17*8(sp)   /* a7 */
    sd x18, 18*8(sp)   /* s2 */
    sd x19, 19*8(sp)   /* s3 */
    sd x20, 20*8(sp)   /* s4 */
    sd x21, 21*8(sp)   /* s5 */
    sd x22, 22*8(sp)   /* s6 */
    sd x23, 23*8(sp)   /* s7 */
    sd x24, 24*8(sp)   /* s8 */
    sd x25, 25*8(sp)   /* s9 */
    sd x26, 26*8(sp)   /* s10 */
    sd x27, 27*8(sp)   /* s11 */
    sd x28, 28*8(sp)   /* t3 */
    sd x29, 29*8(sp)   /* t4 */
    sd x30, 30*8(sp)   /* t5 */
    sd x31, 31*8(sp)   /* t6 */

    /* Save pre-trap sp = sp + MINIOS_ARCH_TRAP_FRAME_BYTES into regs[2] using now-saved t0 */
    addi t0, sp, MINIOS_ARCH_TRAP_FRAME_BYTES
    sd t0, 2*8(sp)

    /* 3. Save S-Mode trap CSRs */
    csrr t0, sstatus
    sd t0, MINIOS_ARCH_TRAP_SSTATUS_OFFSET(sp)
    csrr t0, sepc
    sd t0, MINIOS_ARCH_TRAP_SEPC_OFFSET(sp)
    csrr t0, stval
    sd t0, MINIOS_ARCH_TRAP_STVAL_OFFSET(sp)
    csrr t0, scause
    sd t0, MINIOS_ARCH_TRAP_SCAUSE_OFFSET(sp)

    /* 4. Dispatch into C++ handler: trap_dispatch(TrapFrame* tf) */
    mv a0, sp
    call trap_dispatch

    /* 5. Restore sstatus and sepc BEFORE restoring t0 (handler may advance sepc) */
    ld t0, MINIOS_ARCH_TRAP_SSTATUS_OFFSET(sp)
    csrw sstatus, t0
    ld t0, MINIOS_ARCH_TRAP_SEPC_OFFSET(sp)
    csrw sepc, t0

    /* 6. Restore general-purpose registers x1, x3..x31 */
    ld x1,   1*8(sp)
    ld x3,   3*8(sp)
    ld x4,   4*8(sp)
    ld x5,   5*8(sp)
    ld x6,   6*8(sp)
    ld x7,   7*8(sp)
    ld x8,   8*8(sp)
    ld x9,   9*8(sp)
    ld x10, 10*8(sp)
    ld x11, 11*8(sp)
    ld x12, 12*8(sp)
    ld x13, 13*8(sp)
    ld x14, 14*8(sp)
    ld x15, 15*8(sp)
    ld x16, 16*8(sp)
    ld x17, 17*8(sp)
    ld x18, 18*8(sp)
    ld x19, 19*8(sp)
    ld x20, 20*8(sp)
    ld x21, 21*8(sp)
    ld x22, 22*8(sp)
    ld x23, 23*8(sp)
    ld x24, 24*8(sp)
    ld x25, 25*8(sp)
    ld x26, 26*8(sp)
    ld x27, 27*8(sp)
    ld x28, 28*8(sp)
    ld x29, 29*8(sp)
    ld x30, 30*8(sp)
    ld x31, 31*8(sp)

    /* 7. Reclaim TrapFrame and return from S-Mode trap */
    addi sp, sp, MINIOS_ARCH_TRAP_FRAME_BYTES
    sret
