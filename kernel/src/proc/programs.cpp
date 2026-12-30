#include <arch/sbi.hpp>
#include <drivers/uart.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <mm/page.hpp>
#include <proc/elf.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>

extern "C" {
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
extern const u8 _binary_linux_musl_start[];
extern const u8 _binary_linux_musl_end[];
extern const u8 _binary_linux_busybox_start[];
extern const u8 _binary_linux_busybox_end[];
extern const u8 _binary_linux_dyn_start[];
extern const u8 _binary_linux_dyn_end[];
extern const u8 _binary_linux_dyn_missing_start[];
extern const u8 _binary_linux_dyn_missing_end[];
extern const u8 _binary_linux_dyn_lib_start[];
extern const u8 _binary_linux_dyn_lib_end[];
extern const u8 _binary_linux_ld_musl_start[];
extern const u8 _binary_linux_ld_musl_end[];
extern const u8 _binary_linux_tcc_bin_start[];
extern const u8 _binary_linux_tcc_bin_end[];
extern const u8 _binary_linux_tcc_lib_start[];
extern const u8 _binary_linux_tcc_lib_end[];
extern const u8 _binary_linux_tcc_lib1_start[];
extern const u8 _binary_linux_tcc_lib1_end[];
extern const u8 _binary_linux_tcc_libc_start[];
extern const u8 _binary_linux_tcc_libc_end[];
extern const u8 _binary_linux_tcc_crt1_start[];
extern const u8 _binary_linux_tcc_crt1_end[];
extern const u8 _binary_linux_tcc_crti_start[];
extern const u8 _binary_linux_tcc_crti_end[];
extern const u8 _binary_linux_tcc_crtn_start[];
extern const u8 _binary_linux_tcc_crtn_end[];
extern const u8 _binary_linux_tcc_unistd_h_start[];
extern const u8 _binary_linux_tcc_unistd_h_end[];
extern const u8 _binary_linux_tcc_string_h_start[];
extern const u8 _binary_linux_tcc_string_h_end[];
extern const u8 _binary_linux_tcc_strings_h_start[];
extern const u8 _binary_linux_tcc_strings_h_end[];
extern const u8 _binary_linux_tcc_features_h_start[];
extern const u8 _binary_linux_tcc_features_h_end[];
extern const u8 _binary_linux_tcc_alltypes_h_start[];
extern const u8 _binary_linux_tcc_alltypes_h_end[];
extern const u8 _binary_linux_tcc_posix_h_start[];
extern const u8 _binary_linux_tcc_posix_h_end[];
#endif
extern const u8 _binary_user_ush_start[];
extern const u8 _binary_user_ush_end[];
extern const u8 _binary_user_hello_start[];
extern const u8 _binary_user_hello_end[];
extern const u8 _binary_user_crash_start[];
extern const u8 _binary_user_crash_end[];
}

namespace proc::syscall {
namespace {
bool write_embedded_file(const char* vfs_path, const u8* start, const u8* end, u32 mode) {
    usize sz = static_cast<usize>(end - start);
    lib::ScopedOwner<fs::File, fs::close> f(fs::open(
        vfs_path, fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_TRUNCATE_MASK));
    if (!f) {
        return false;
    }
    usize written = 0;
    while (written < sz) {
        const auto chunk =
            (sz - written < mm::MINIOS_MM_PAGE_SIZE_BYTES) ? (sz - written) : mm::MINIOS_MM_PAGE_SIZE_BYTES;
        isize n = fs::write(f.get(), start + written, chunk);
        if (n <= 0) {
            return false;
        }
        written += static_cast<usize>(n);
    }
    const auto synced = fs::fsync(f.get());
    if (!synced) {
        return false;
    }
    return fs::change_mode(f->inode, mode);
}

bool write_embedded_bin(const char* vfs_path, const u8* start, const u8* end) {
    return write_embedded_file(vfs_path, start, end, fs::MINIOS_FS_MODE_DIRECTORY_DEFAULT);
}

}  // namespace
void install_user_binaries() {
    fs::mkdir("/bin");
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    const auto musl = write_embedded_bin("/musl", _binary_linux_musl_start, _binary_linux_musl_end);
    KASSERT(musl, "install Linux exec test");
    const auto installed = write_embedded_bin("/bin/cat", _binary_linux_busybox_start, _binary_linux_busybox_end);
    KASSERT(installed, "install Linux applet");
    const auto grep = fs::link("/bin/cat", "/bin/grep");
    const auto wc = fs::link("/bin/cat", "/bin/wc");
    KASSERT(grep && wc, "Linux applet links");
    const auto lib_dir = fs::mkdir("/lib");
    KASSERT(lib_dir, "Linux loader directory");
    const auto loader =
        write_embedded_bin("/lib/ld-musl-riscv64.so.1", _binary_linux_ld_musl_start, _binary_linux_ld_musl_end);
    const auto runtime = write_embedded_bin("/lib/libdyn.so", _binary_linux_dyn_lib_start, _binary_linux_dyn_lib_end);
    const auto dynamic = write_embedded_bin("/dyn", _binary_linux_dyn_start, _binary_linux_dyn_end);
    const auto missing =
        write_embedded_bin("/dyn_missing", _binary_linux_dyn_missing_start, _binary_linux_dyn_missing_end);
    KASSERT(loader, "install Linux dynamic loader");
    KASSERT(runtime, "install Linux dynamic library");
    KASSERT(dynamic, "install Linux dynamic program");
    KASSERT(missing, "install Linux dynamic missing program");
    const auto libc_link = fs::symlink("ld-musl-riscv64.so.1", "/lib/libc.musl-riscv64.so.1");
    KASSERT(libc_link, "install Linux libc symlink");
    KASSERT(fs::mkdir("/usr"), "install TinyCC usr directory");
    KASSERT(fs::mkdir("/usr/bin"), "install TinyCC bin directory");
    KASSERT(fs::mkdir("/usr/lib"), "install TinyCC lib directory");
    KASSERT(fs::mkdir("/usr/include"), "install TinyCC include directory");
    KASSERT(fs::mkdir("/usr/include/bits"), "install TinyCC bits directory");
    const auto tcc_bin = write_embedded_file("/usr/bin/tcc", _binary_linux_tcc_bin_start, _binary_linux_tcc_bin_end,
                                             fs::MINIOS_FS_MODE_DIRECTORY_DEFAULT);
    const auto tcc_lib = write_embedded_file("/usr/lib/libtcc.so", _binary_linux_tcc_lib_start,
                                             _binary_linux_tcc_lib_end, fs::MINIOS_FS_MODE_DIRECTORY_DEFAULT);
    const auto tcc_lib1 = write_embedded_file("/usr/lib/libtcc1.a", _binary_linux_tcc_lib1_start,
                                              _binary_linux_tcc_lib1_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    const auto tcc_libc = write_embedded_file("/usr/lib/libc.a", _binary_linux_tcc_libc_start,
                                              _binary_linux_tcc_libc_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    const auto tcc_crt1 = write_embedded_file("/usr/lib/crt1.o", _binary_linux_tcc_crt1_start,
                                              _binary_linux_tcc_crt1_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    const auto tcc_crti = write_embedded_file("/usr/lib/crti.o", _binary_linux_tcc_crti_start,
                                              _binary_linux_tcc_crti_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    const auto tcc_crtn = write_embedded_file("/usr/lib/crtn.o", _binary_linux_tcc_crtn_start,
                                              _binary_linux_tcc_crtn_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    const auto tcc_unistd = write_embedded_file("/usr/include/unistd.h", _binary_linux_tcc_unistd_h_start,
                                                _binary_linux_tcc_unistd_h_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    const auto tcc_string = write_embedded_file("/usr/include/string.h", _binary_linux_tcc_string_h_start,
                                                _binary_linux_tcc_string_h_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    const auto tcc_strings = write_embedded_file("/usr/include/strings.h", _binary_linux_tcc_strings_h_start,
                                                 _binary_linux_tcc_strings_h_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    const auto tcc_features = write_embedded_file("/usr/include/features.h", _binary_linux_tcc_features_h_start,
                                                  _binary_linux_tcc_features_h_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    const auto tcc_alltypes = write_embedded_file("/usr/include/bits/alltypes.h", _binary_linux_tcc_alltypes_h_start,
                                                  _binary_linux_tcc_alltypes_h_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    const auto tcc_posix = write_embedded_file("/usr/include/bits/posix.h", _binary_linux_tcc_posix_h_start,
                                               _binary_linux_tcc_posix_h_end, fs::MINIOS_FS_MODE_REGULAR_DEFAULT);
    KASSERT(tcc_bin && tcc_lib, "install TinyCC binary and library");
    KASSERT(tcc_lib1 && tcc_libc, "install TinyCC libraries");
    KASSERT(tcc_crt1 && tcc_crti, "install TinyCC startup objects");
    KASSERT(tcc_crtn, "install TinyCC final startup object");
    KASSERT(tcc_unistd && tcc_string, "install TinyCC standard headers");
    KASSERT(tcc_strings && tcc_features, "install TinyCC feature headers");
    KASSERT(tcc_alltypes && tcc_posix, "install TinyCC bits headers");
#endif
    KASSERT(write_embedded_bin("/bin/ush", _binary_user_ush_start, _binary_user_ush_end), "Failed to install /bin/ush");
    KASSERT(write_embedded_bin("/bin/hello", _binary_user_hello_start, _binary_user_hello_end),
            "Failed to install /bin/hello");
    KASSERT(write_embedded_bin("/bin/crash", _binary_user_crash_start, _binary_user_crash_end),
            "Failed to install /bin/crash");
    lib::kprintf(
        "[init] Installed U-Mode ELF64 binaries into /bin: ush (%lu B), hello "
        "(%lu B), crash (%lu B)\n",
        static_cast<u64>(_binary_user_ush_end - _binary_user_ush_start),
        static_cast<u64>(_binary_user_hello_end - _binary_user_hello_start),
        static_cast<u64>(_binary_user_crash_end - _binary_user_crash_start));
}

[[noreturn]] void launch_user_shell() {
    drivers::uart::enable_rx_irq();

    for (;;) {
        usize sz = static_cast<usize>(_binary_user_ush_end - _binary_user_ush_start);
        mm::MmStruct* mm = mm::mm_create();
        KASSERT(mm != nullptr, "ush mm_create failed");
        elf::LoadResult loaded = elf::load(mm, _binary_user_ush_start, sz);
        KASSERT(loaded.ok, "Failed to load /bin/ush ELF64");

        sched::Task* ush = sched::spawn_user_task("ush", mm, loaded.entry_pc, loaded.user_sp);
        KASSERT(ush != nullptr, "Failed to spawn U-Mode ush");

        i32 code = sched::wait_pid(ush->pid);
        if (code == 0) {
            lib::kprintf(
                "\n[init] U-Mode shell exited cleanly. Shutting down via "
                "OpenSBI SRST...\n");
            sbi::shutdown(false);
        }
        lib::kprintf(
            "\n[init] U-Mode shell exited abnormally (code=%d); respawning "
            "/bin/ush...\n",
            code);
    }
}

}  // namespace proc::syscall
