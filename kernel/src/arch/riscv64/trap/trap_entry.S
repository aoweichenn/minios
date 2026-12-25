/*
 * minios Phase 5 — Unified S-Mode & U-Mode Trap Entry/Exit (Linux sscratch convention)
 *
 * Invariant:
 *   - While in S-Mode: sscratch == 0,       tp == PerCpu*
 *   - While in U-Mode: sscratch == PerCpu*, tp == user_tp
 *
 * TrapFrame layout (560 bytes = 70 * 8, 16-byte aligned):
 *   offset   0 .. 248 : x0 .. x31  (regs[2] = saved sp, regs[4] = saved tp)
 *   offset 256 (32*8) : sstatus
 *   offset 264 (33*8) : sepc
 *   offset 272 (34*8) : stval
 *   offset 280 (35*8) : scause
 */

.equ MINIOS_ARCH_TRAP_FRAME_BYTES, 560
.equ MINIOS_ARCH_TRAP_FP_OFFSET, 288
.equ MINIOS_ARCH_TRAP_FCSR_OFFSET, 544
.equ MINIOS_ARCH_TRAP_FS_MASK, 0x6000
.equ MINIOS_ARCH_TRAP_SSTATUS_OFFSET, 256
.equ MINIOS_ARCH_TRAP_SEPC_OFFSET, 264
.equ MINIOS_ARCH_TRAP_STVAL_OFFSET, 272
.equ MINIOS_ARCH_TRAP_SCAUSE_OFFSET, 280

.equ MINIOS_ARCH_PERCPU_KERNEL_SP_OFFSET, 40
.equ MINIOS_ARCH_PERCPU_USER_SP_OFFSET, 48
.equ MINIOS_ARCH_TRAP_SPP_MASK, 0x100

.section .text
.align 2
.global kernel_trap_entry
kernel_trap_entry:
    /* Swap tp and sscratch: non-zero result means we trapped from U-Mode! */
    csrrw tp, sscratch, tp
    bnez  tp, .Lfrom_user

    /* --- Trapped from S-Mode --- */
    /* Swap back so tp == PerCpu* and sscratch == 0 */
    csrrw tp, sscratch, tp
    addi  sp, sp, -MINIOS_ARCH_TRAP_FRAME_BYTES
    sd    x5, 5*8(sp)        /* Save t0 before using it */
    addi  x5, sp, MINIOS_ARCH_TRAP_FRAME_BYTES
    sd    x5, 2*8(sp)        /* regs[2] = pre-trap kernel sp */
    sd    tp, 4*8(sp)        /* regs[4] = kernel tp */
    j     .Lsave_rest

.Lfrom_user:
    /* --- Trapped from U-Mode --- */
    /* tp == PerCpu*, sscratch == user_tp, sp == user_sp */
    sd    sp, MINIOS_ARCH_PERCPU_USER_SP_OFFSET(tp)
    ld    sp, MINIOS_ARCH_PERCPU_KERNEL_SP_OFFSET(tp)
    addi  sp, sp, -MINIOS_ARCH_TRAP_FRAME_BYTES
    sd    x5, 5*8(sp)        /* Save user t0 */
    ld    x5, MINIOS_ARCH_PERCPU_USER_SP_OFFSET(tp)
    sd    x5, 2*8(sp)        /* regs[2] = user sp */
    csrrw x5, sscratch, zero /* x5 = user_tp; sscratch = 0 (now in S-Mode!) */
    sd    x5, 4*8(sp)        /* regs[4] = user tp */

.Lsave_rest:
    sd x0,   0*8(sp)
    sd x1,   1*8(sp)
    sd x3,   3*8(sp)
    /* x2, x4, x5 already saved above */
    sd x6,   6*8(sp)
    sd x7,   7*8(sp)
    sd x8,   8*8(sp)
    sd x9,   9*8(sp)
    sd x10, 10*8(sp)
    sd x11, 11*8(sp)
    sd x12, 12*8(sp)
    sd x13, 13*8(sp)
    sd x14, 14*8(sp)
    sd x15, 15*8(sp)
    sd x16, 16*8(sp)
    sd x17, 17*8(sp)
    sd x18, 18*8(sp)
    sd x19, 19*8(sp)
    sd x20, 20*8(sp)
    sd x21, 21*8(sp)
    sd x22, 22*8(sp)
    sd x23, 23*8(sp)
    sd x24, 24*8(sp)
    sd x25, 25*8(sp)
    sd x26, 26*8(sp)
    sd x27, 27*8(sp)
    sd x28, 28*8(sp)
    sd x29, 29*8(sp)
    sd x30, 30*8(sp)
    sd x31, 31*8(sp)

    csrr t0, sstatus
    sd   t0, MINIOS_ARCH_TRAP_SSTATUS_OFFSET(sp)
    /* 浮点状态随任务内核栈保存，内核本身不使用浮点。 */
    li t1, MINIOS_ARCH_TRAP_FS_MASK
    and t2, t0, t1
    beqz t2, .Lfp_saved
    frcsr t2
    sd t2, MINIOS_ARCH_TRAP_FCSR_OFFSET(sp)
    .irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    fsd f\reg, MINIOS_ARCH_TRAP_FP_OFFSET+8*\reg(sp)
    .endr
    csrc sstatus, t1
.Lfp_saved:
    csrr t0, sepc
    sd   t0, MINIOS_ARCH_TRAP_SEPC_OFFSET(sp)
    csrr t0, stval
    sd   t0, MINIOS_ARCH_TRAP_STVAL_OFFSET(sp)
    csrr t0, scause
    sd   t0, MINIOS_ARCH_TRAP_SCAUSE_OFFSET(sp)

    mv   a0, sp
    call trap_dispatch

/*
 * Common trap exit (also jumped to by ret_from_fork / enter_user_mode with sp = TrapFrame*)
 */
.global ret_from_trap
ret_from_trap:
    /* Disable interrupts while restoring TrapFrame and sscratch */
    csrci sstatus, 2

    ld   t0, MINIOS_ARCH_TRAP_SSTATUS_OFFSET(sp)
    csrw sstatus, t0
    li t1, MINIOS_ARCH_TRAP_FS_MASK
    and t1, t0, t1
    beqz t1, .Lfp_restored
    .irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    fld f\reg, MINIOS_ARCH_TRAP_FP_OFFSET+8*\reg(sp)
    .endr
    ld t1, MINIOS_ARCH_TRAP_FCSR_OFFSET(sp)
    fscsr t1
.Lfp_restored:
    ld   t1, MINIOS_ARCH_TRAP_SEPC_OFFSET(sp)
    csrw sepc, t1

    /* Check SPP bit (bit 8): 0 => returning to U-Mode, 1 => returning to S-Mode */
    andi t0, t0, MINIOS_ARCH_TRAP_SPP_MASK
    bnez t0, .Lret_to_kernel

    /* --- Returning to U-Mode --- */
    /* Record kernel stack top in PerCpu->kernel_sp for the next U-Mode trap */
    addi t0, sp, MINIOS_ARCH_TRAP_FRAME_BYTES
    sd   t0, MINIOS_ARCH_PERCPU_KERNEL_SP_OFFSET(tp)
    /* Stash PerCpu* into sscratch so next U-Mode trap swaps it back into tp */
    csrw sscratch, tp

    /* Restore all user GPRs (restore sp LAST!) */
    ld x1,   1*8(sp)
    ld x3,   3*8(sp)
    ld x4,   4*8(sp)   /* user tp */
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
    ld x2,   2*8(sp)   /* user sp */
    sret

.Lret_to_kernel:
    /* --- Returning to S-Mode --- */
    /* Keep sscratch = 0 and preserve kernel tp (x4) */
    csrw sscratch, zero
    ld x1,   1*8(sp)
    ld x3,   3*8(sp)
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
    addi sp, sp, MINIOS_ARCH_TRAP_FRAME_BYTES
    sret

/*
 * Entry trampoline for newly spawned / forked user-mode processes.
 * `sp` already points to the prepared TrapFrame at top of the child's kernel stack.
 */
.global ret_from_fork_trampoline
ret_from_fork_trampoline:
    call finish_task_switch_c
    j    ret_from_trap
