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
.global _binary_linux_tcc_bin_start
.global _binary_linux_tcc_bin_end
_binary_linux_tcc_bin_start:
    .incbin "linux_tcc_bin"
_binary_linux_tcc_bin_end:

.align 4
.global _binary_linux_tcc_lib_start
.global _binary_linux_tcc_lib_end
_binary_linux_tcc_lib_start:
    .incbin "linux_tcc_lib"
_binary_linux_tcc_lib_end:

.align 4
.global _binary_linux_tcc_lib1_start
.global _binary_linux_tcc_lib1_end
_binary_linux_tcc_lib1_start:
    .incbin "linux_tcc_lib1"
_binary_linux_tcc_lib1_end:

.align 4
.global _binary_linux_tcc_libc_start
.global _binary_linux_tcc_libc_end
_binary_linux_tcc_libc_start:
    .incbin "linux_tcc_libc"
_binary_linux_tcc_libc_end:

.align 4
.global _binary_linux_tcc_crt1_start
.global _binary_linux_tcc_crt1_end
_binary_linux_tcc_crt1_start:
    .incbin "linux_tcc_crt1"
_binary_linux_tcc_crt1_end:

.align 4
.global _binary_linux_tcc_crti_start
.global _binary_linux_tcc_crti_end
_binary_linux_tcc_crti_start:
    .incbin "linux_tcc_crti"
_binary_linux_tcc_crti_end:

.align 4
.global _binary_linux_tcc_crtn_start
.global _binary_linux_tcc_crtn_end
_binary_linux_tcc_crtn_start:
    .incbin "linux_tcc_crtn"
_binary_linux_tcc_crtn_end:

.align 4
.global _binary_linux_tcc_unistd_h_start
.global _binary_linux_tcc_unistd_h_end
_binary_linux_tcc_unistd_h_start:
    .incbin "linux_tcc_unistd_h"
_binary_linux_tcc_unistd_h_end:

.align 4
.global _binary_linux_tcc_string_h_start
.global _binary_linux_tcc_string_h_end
_binary_linux_tcc_string_h_start:
    .incbin "linux_tcc_string_h"
_binary_linux_tcc_string_h_end:

.align 4
.global _binary_linux_tcc_strings_h_start
.global _binary_linux_tcc_strings_h_end
_binary_linux_tcc_strings_h_start:
    .incbin "linux_tcc_strings_h"
_binary_linux_tcc_strings_h_end:

.align 4
.global _binary_linux_tcc_features_h_start
.global _binary_linux_tcc_features_h_end
_binary_linux_tcc_features_h_start:
    .incbin "linux_tcc_features_h"
_binary_linux_tcc_features_h_end:

.align 4
.global _binary_linux_tcc_alltypes_h_start
.global _binary_linux_tcc_alltypes_h_end
_binary_linux_tcc_alltypes_h_start:
    .incbin "linux_tcc_alltypes_h"
_binary_linux_tcc_alltypes_h_end:

.align 4
.global _binary_linux_tcc_posix_h_start
.global _binary_linux_tcc_posix_h_end
_binary_linux_tcc_posix_h_start:
    .incbin "linux_tcc_posix_h"
_binary_linux_tcc_posix_h_end:
#endif

#if defined(MINIOS_PROC_LINUX_LAB_ENABLED) || defined(MINIOS_PROC_LINUX_SQLITE_LAB_ENABLED)
.align 4
.global _binary_linux_sqlite_start
.global _binary_linux_sqlite_end
_binary_linux_sqlite_start:
    .incbin "linux_sqlite.elf"
_binary_linux_sqlite_end:
#endif
