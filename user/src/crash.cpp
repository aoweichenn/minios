#include <syscall_user.hpp>

// Standalone U-Mode ELF64 program installed at /bin/crash
// Intentionally triggers a NULL-pointer Store Page Fault in U-Mode to prove
// hardware memory isolation: the kernel kills ONLY this process (SIGSEGV /
// -11), while the U-Mode Shell and kernel continue running completely unharmed!
extern "C" [[gnu::section(".text.entry")]] [[noreturn]] void _start(uint64_t argc, const char* const* argv) {
    (void)argc;
    (void)argv;
    user::uprintf(
        "\033[1;33m[crash.elf U-Mode]\033[0m pid=%ld intentionally "
        "dereferencing NULL (0x0) to test hardware isolation...\n",
        user::getpid());
    auto* null_ptr = reinterpret_cast<volatile uint64_t*>(0x0ULL);
    // NOLINTNEXTLINE(clang-analyzer-core.NullDereference) -- Intentional U-mode fault
    *null_ptr = 0xDEADBEEFCAFEBABEULL;  // Triggers EXC_STORE_PAGE_FAULT -> SIGSEGV!
    user::exit(0);
}
