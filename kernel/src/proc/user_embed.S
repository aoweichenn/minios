/* Embed standalone RISC-V 64 user-mode ELF64 executables into kernel .rodata */
.section .rodata

.align 4
.global _binary_user_phase5_start
.global _binary_user_phase5_end
_binary_user_phase5_start:
    .incbin "user_phase5.elf"
_binary_user_phase5_end:

.align 4
.global _binary_user_container_start
.global _binary_user_container_end
_binary_user_container_start:
    .incbin "user_container.elf"
_binary_user_container_end:

.align 4
.global _binary_user_ush_start
.global _binary_user_ush_end
_binary_user_ush_start:
    .incbin "user_ush.elf"
_binary_user_ush_end:

.align 4
.global _binary_user_hello_start
.global _binary_user_hello_end
_binary_user_hello_start:
    .incbin "user_hello.elf"
_binary_user_hello_end:

.align 4
.global _binary_user_crash_start
.global _binary_user_crash_end
_binary_user_crash_start:
    .incbin "user_crash.elf"
_binary_user_crash_end:

.align 4
.global _binary_linux_raw_start
.global _binary_linux_raw_end
_binary_linux_raw_start:
    .incbin "linux_raw.elf"
_binary_linux_raw_end:
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED

.align 4
.global _binary_linux_musl_start
.global _binary_linux_musl_end
_binary_linux_musl_start:
    .incbin "linux_musl.elf"
_binary_linux_musl_end:
#endif
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED

.align 4
.global _binary_linux_busybox_start
.global _binary_linux_busybox_end
_binary_linux_busybox_start:
    .incbin "linux_busybox.elf"
_binary_linux_busybox_end:

.align 4
.global _binary_linux_dyn_start
.global _binary_linux_dyn_end
_binary_linux_dyn_start:
    .incbin "linux_dyn.elf"
_binary_linux_dyn_end:

.align 4
.global _binary_linux_dyn_missing_start
.global _binary_linux_dyn_missing_end
_binary_linux_dyn_missing_start:
    .incbin "linux_dyn_missing.elf"
_binary_linux_dyn_missing_end:

.align 4
.global _binary_linux_dyn_lib_start
.global _binary_linux_dyn_lib_end
_binary_linux_dyn_lib_start:
    .incbin "linux_dyn_lib.so"
_binary_linux_dyn_lib_end:

.align 4
.global _binary_linux_ld_musl_start
.global _binary_linux_ld_musl_end
_binary_linux_ld_musl_start:
    .incbin "linux_ld_musl.so"
_binary_linux_ld_musl_end:

.align 4
.global _binary_linux_sqlite_start
.global _binary_linux_sqlite_end
_binary_linux_sqlite_start:
    .incbin "linux_sqlite.elf"
_binary_linux_sqlite_end:
#endif
