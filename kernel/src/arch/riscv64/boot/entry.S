/*
 * minios RISC-V 64 S-Mode boot entry
 *
 * OpenSBI transfers control here at 0x80200000 in Supervisor Mode (S-Mode):
 *   a0 = hartid (hardware thread / CPU core ID)
 *   a1 = physical address of the Flattened Device Tree (DTB)
 */

#include <arch/config.hpp>
.equ BOOT_STACK_SIZE, 16384  /* 16 KiB per hart */

.section .text.entry, "ax"
.global _start
_start:
    /* Disable all S-Mode interrupts and clear sscratch (= 0 while in S-Mode) */
    csrw sie, zero
    csrw sip, zero
    csrw sscratch, zero

    /* Preserve boot arguments (a0 = hartid, a1 = dtb_pa) across early setup */
    mv s1, a0
    mv s2, a1

    /* Reject hart IDs beyond MNOS_MAX_CPUS */
    li t0, MNOS_MAX_CPUS
    bgeu s1, t0, .Lpark

    /*
     * Zero out .bss [__bss_start, __bss_end).
     * Under OpenSBI HSM, only the primary boot hart enters _start directly;
     * secondary harts will enter a dedicated secondary_entry in Phase 3.
     */
    la t0, __bss_start
    la t1, __bss_end
.Lbss_zero_loop:
    bgeu t0, t1, .Lbss_zero_done
    sd zero, 0(t0)
    addi t0, t0, 8
    j .Lbss_zero_loop
.Lbss_zero_done:

    /*
     * Compute per-hart boot stack top:
     *   sp = __boot_stack_bottom + (hartid + 1) * BOOT_STACK_SIZE
     * RISC-V ABI requires 16-byte stack alignment.
     */
    la t0, __boot_stack_bottom
    addi t1, s1, 1
    li t2, BOOT_STACK_SIZE
    mul t1, t1, t2
    add sp, t0, t1

    /* Clear frame pointer so stack backtraces terminate cleanly */
    mv fp, zero

    /* Jump into Freestanding C++20 kernel entry: kmain(hartid, dtb_pa, stack_top) */
    mv a0, s1
    mv a1, s2
    mv a2, sp
    call kmain

.Lpark:
    wfi
    j .Lpark

/*
 * Secondary hart entry point invoked via OpenSBI HSM `hart_start(hartid, secondary_entry, opaque)`:
 *   a0 = hartid
 *   a1 = opaque (cpu_index)
 * Hardware starts in S-Mode with MMU off (satp = 0) and interrupts disabled.
 */
.global secondary_entry
secondary_entry:
    csrw sie, zero
    csrw sip, zero
    csrw sscratch, zero

    mv s1, a0
    mv s2, a1

    li t0, MNOS_MAX_CPUS
    bgeu s1, t0, .Lpark

    /* Compute per-hart boot stack top: __boot_stack_bottom + (hartid + 1) * BOOT_STACK_SIZE */
    la t0, __boot_stack_bottom
    addi t1, s1, 1
    li t2, BOOT_STACK_SIZE
    mul t1, t1, t2
    add sp, t0, t1

    mv fp, zero

    mv a0, s1
    mv a1, s2
    mv a2, sp
    call secondary_main
    j .Lpark

/* Reserve per-hart boot stacks in NOBITS section */
.section .boot_stack, "aw", @nobits
.align 12
.global boot_stacks
boot_stacks:
    .space MNOS_MAX_CPUS * BOOT_STACK_SIZE
