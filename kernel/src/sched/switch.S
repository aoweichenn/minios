/*
 * minios Phase 4 — RISC-V 64 Voluntary / Preemptive Context Switch
 *
 * Compare with Linux: arch/riscv/kernel/entry.S (__switch_to)
 *
 * void context_switch(CalleeContext* prev [a0], CalleeContext* next [a1]);
 */

.section .text
.global context_switch
context_switch:
    /* Save callee-saved registers into prev->ctx (a0) */
    sd ra,   0*8(a0)
    sd sp,   1*8(a0)
    sd s0,   2*8(a0)
    sd s1,   3*8(a0)
    sd s2,   4*8(a0)
    sd s3,   5*8(a0)
    sd s4,   6*8(a0)
    sd s5,   7*8(a0)
    sd s6,   8*8(a0)
    sd s7,   9*8(a0)
    sd s8,  10*8(a0)
    sd s9,  11*8(a0)
    sd s10, 12*8(a0)
    sd s11, 13*8(a0)

    /* Restore callee-saved registers from next->ctx (a1) */
    ld ra,   0*8(a1)
    ld sp,   1*8(a1)
    ld s0,   2*8(a1)
    ld s1,   3*8(a1)
    ld s2,   4*8(a1)
    ld s3,   5*8(a1)
    ld s4,   6*8(a1)
    ld s5,   7*8(a1)
    ld s6,   8*8(a1)
    ld s7,   9*8(a1)
    ld s8,  10*8(a1)
    ld s9,  11*8(a1)
    ld s10, 12*8(a1)
    ld s11, 13*8(a1)

    /* Jump to next task's saved return address (or kthread_trampoline for new tasks) */
    ret

/*
 * First-time entry trampoline for newly created kernel threads.
 * `s0` holds the Task* pointer (set during kthread_create).
 */
.global kthread_trampoline
kthread_trampoline:
    mv a0, s0
    call kthread_start_wrapper
    /* Never returns */
1:
    wfi
    j 1b
