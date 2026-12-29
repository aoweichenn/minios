#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <shell/shell.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::shell;

void check_shell() {
    lib::kprintf("\n[phase9] Running Shell command dispatch self-test:\n");
    KASSERT(exec_line("mounts"), "shell mounts failed");
    KASSERT(exec_line("free"), "shell free failed");
    KASSERT(exec_line("df"), "shell df failed");
    KASSERT(exec_line("ps"), "shell ps failed");
    KASSERT(exec_line("write /tmp/sh_test.txt minios-shell-ok"), "shell write failed");
    KASSERT(exec_line("cat /tmp/sh_test.txt"), "shell cat failed");
    KASSERT(exec_line("cd /tmp; pwd; echo \"hello redirect\" > redir.txt; cat "
                      "redir.txt; rm redir.txt; cd /"),
            "shell cd/echo/redirect failed");
    KASSERT(exec_line("bpf"), "shell bpf failed");
    KASSERT(!exec_line("poweroff"), "shell poweroff should return false");
    lib::kprintf(
        "[phase9] Shell commands (mounts/free/ps/write/cat/bpf/poweroff): "
        "PASS\n");
}
}  // namespace tests
