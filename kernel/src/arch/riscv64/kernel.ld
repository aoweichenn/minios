/*
 * minios RISC-V 64 linker script
 *
 * QEMU virt + OpenSBI loads the S-Mode kernel payload at physical address 0x80200000
 * (OpenSBI reserves 0x80000000 - 0x801fffff for M-Mode firmware).
 *
 * Every major section is 4 KiB page-aligned from Phase 0 onward so Phase 2 (Sv39 paging)
 * can map .text (R+X), .rodata (R), and .data/.bss (R+W) with strict hardware permissions.
 */

OUTPUT_ARCH(riscv)
ENTRY(__entry_pa)
__entry_pa = _start - MINIOS_ARCH_LINK_DIRECT_OFFSET;

MINIOS_ARCH_LINK_PHYSICAL_BASE = 0x80200000;

SECTIONS {
    . = MINIOS_ARCH_LINK_DIRECT_OFFSET + MINIOS_ARCH_LINK_PHYSICAL_BASE;
    __kernel_start = .;

    /* Executable code: _start MUST be placed at the physical load address (0x80200000) */
    .text ALIGN(4096) : AT(ADDR(.text) - MINIOS_ARCH_LINK_DIRECT_OFFSET) {
        __text_start = .;
        KEEP(*(.text.entry))
        *(.text .text.*)
        . = ALIGN(4096);
        __text_end = .;
    }

    /* Read-only data and C++ static constructor array (.init_array) */
    .rodata ALIGN(4096) : AT(ADDR(.rodata) - MINIOS_ARCH_LINK_DIRECT_OFFSET) {
        __rodata_start = .;
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)

        . = ALIGN(8);
        __init_array_start = .;
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP(*(.init_array))
        __init_array_end = .;

        . = ALIGN(4096);
        __rodata_end = .;
    }

    /* Initialized read-write data */
    .data ALIGN(4096) : AT(ADDR(.data) - MINIOS_ARCH_LINK_DIRECT_OFFSET) {
        __data_start = .;
        *(.data .data.*)
        *(.sdata .sdata.*)
        . = ALIGN(4096);
        __data_end = .;
    }

    /* Zero-initialized data + per-hart boot stacks (NOBITS) */
    .bss ALIGN(4096) : AT(ADDR(.bss) - MINIOS_ARCH_LINK_DIRECT_OFFSET) {
        __bss_start = .;
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;

        . = ALIGN(4096);
        __boot_stack_bottom = .;
        KEEP(*(.boot_stack))
        . = ALIGN(4096);
        __boot_stack_top = .;
    }

    . = ALIGN(4096);
    __kernel_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.note.*)
    }
}
