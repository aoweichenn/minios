/*
 * minios RISC-V 64 S-Mode boot entry
 *
 * OpenSBI transfers control here at 0x80200000 in Supervisor Mode (S-Mode):
 *   a0 = hartid (hardware thread / CPU core ID)
 *   a1 = physical address of the Flattened Device Tree (DTB)
 */

#include <arch/address.hpp>
.global MINIOS_ARCH_LINK_DIRECT_OFFSET
.equ MINIOS_ARCH_LINK_DIRECT_OFFSET, MINIOS_ARCH_DIRECT_VIRTUAL_BASE

/* 临时根页表只读，主核与次核均可从物理入口使用。低地址仅保留当前指令所在的 1 GiB。
 * 高地址 RAM 在早期需要执行代码和写栈。mm::init 换用按段授权的最终页表。 */
.section .rodata.boot_pt, "a"
.balign 4096
.Lboot_root:
    .zero 2 * 8
    .quad (2 << 28) | 0x4b    /* V R X A */
    .zero 253 * 8
    .set bank, 0
    .rept MINIOS_ARCH_DIRECT_SIZE_GIB
        .if bank == 2
            .quad (bank << 28) | 0xcf
        .else
            .quad (bank << 28) | 0xc7
        .endif
        .set bank, bank + 1
    .endr
    .zero (256 - MINIOS_ARCH_DIRECT_SIZE_GIB) * 8

.macro enter_high_half
    /* la 使用 PC 相对寻址，开分页前得到物理地址。跳转之后 la 才会得到高地址。 */
    la t0, .Lboot_root
    srli t0, t0, 12
    li t1, (8 << 60)
    or t0, t0, t1
    la t1, .Lhigh\@
    li t2, MINIOS_ARCH_DIRECT_VIRTUAL_BASE
    add t1, t1, t2
    sfence.vma
    csrw satp, t0
    sfence.vma
    jr t1
.Lhigh\@:
.endm

#include <arch/config.hpp>
.equ MINIOS_ARCH_BOOT_STACK_BYTES, 16384  /* 16 KiB per hart */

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

    /* Reject hart IDs beyond MINIOS_ARCH_SMP_HART_LIMIT */
    li t0, MINIOS_ARCH_SMP_HART_LIMIT
    bgeu s1, t0, .Lpark
    enter_high_half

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
     *   sp = __boot_stack_bottom + (hartid + 1) * MINIOS_ARCH_BOOT_STACK_BYTES
     * RISC-V ABI requires 16-byte stack alignment.
     */
    la t0, __boot_stack_bottom
    addi t1, s1, 1
    li t2, MINIOS_ARCH_BOOT_STACK_BYTES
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

    li t0, MINIOS_ARCH_SMP_HART_LIMIT
    bgeu s1, t0, .Lpark
    enter_high_half

    /* Compute per-hart boot stack top: __boot_stack_bottom + (hartid + 1) * MINIOS_ARCH_BOOT_STACK_BYTES */
    la t0, __boot_stack_bottom
    addi t1, s1, 1
    li t2, MINIOS_ARCH_BOOT_STACK_BYTES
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
    .space MINIOS_ARCH_SMP_HART_LIMIT * MINIOS_ARCH_BOOT_STACK_BYTES
