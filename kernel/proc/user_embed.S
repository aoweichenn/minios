/* Embed standalone RISC-V 64 user-mode ELF64 executables into kernel .rodata */
.section .rodata

.align 4
.global _binary_user_phase5_start
.global _binary_user_phase5_end
_binary_user_phase5_start:
    .incbin "build/user_phase5.elf"
_binary_user_phase5_end:

.align 4
.global _binary_user_ush_start
.global _binary_user_ush_end
_binary_user_ush_start:
    .incbin "build/user_ush.elf"
_binary_user_ush_end:

.align 4
.global _binary_user_hello_start
.global _binary_user_hello_end
_binary_user_hello_start:
    .incbin "build/user_hello.elf"
_binary_user_hello_end:

.align 4
.global _binary_user_crash_start
.global _binary_user_crash_end
_binary_user_crash_start:
    .incbin "build/user_crash.elf"
_binary_user_crash_end:
