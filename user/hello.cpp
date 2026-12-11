#include <syscall_user.hpp>

// Standalone U-Mode ELF64 program installed at /bin/hello
// Demonstrates genuine RISC-V U-Mode execution, execve argc/argv, and syscalls!
extern "C" [[gnu::section(".text.entry")]] [[noreturn]] void
_start(uint64_t argc, const char *const *argv) {
    int64_t pid = user::getpid();
    user::uprintf("\033[1;36m[hello.elf U-Mode]\033[0m Hello from standalone "
                  "RISC-V U-Mode ELF64! (pid=%ld, argc=%lu)\n",
                  pid, argc);
    for (uint64_t i = 0; i < argc && argv != nullptr; ++i) {
        user::uprintf("  argv[%lu] = '%s'\n", i, argv[i]);
    }
    user::exit(0);
}
