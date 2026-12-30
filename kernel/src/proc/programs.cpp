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
bool write_embedded_bin(const char* vfs_path, const u8* start, const u8* end) {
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
    return fs::change_mode(f->inode, fs::MINIOS_FS_MODE_DIRECTORY_DEFAULT);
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
