/* Embed standalone RISC-V 64 user-mode ELF executable into kernel .rodata */
.section .rodata
.align 4
.global _binary_user_phase5_start
.global _binary_user_phase5_end
_binary_user_phase5_start:
    .incbin "build/user_phase5.elf"
_binary_user_phase5_end:
