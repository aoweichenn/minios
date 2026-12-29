#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <shell/shell.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::fs;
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

    KASSERT(exec_line("mkdir /tmp/sh_guard_dir"), "shell mkdir guard dir");
    KASSERT(exec_line("write /tmp/sh_guard_dir/child guard-child"), "shell write guard child");
    KASSERT(exec_line("rm /tmp/sh_guard_dir"), "shell rm nonempty directory");
    KASSERT(fs::path_lookup("/tmp/sh_guard_dir/child") != nullptr, "shell rm removed child");
    KASSERT(exec_line("mv /tmp/sh_guard_dir /tmp/sh_guard_file"), "shell mv directory");
    KASSERT(fs::path_lookup("/tmp/sh_guard_dir/child") != nullptr, "shell mv removed source directory");
    KASSERT(fs::path_lookup("/tmp/sh_guard_file") == nullptr, "shell mv created file from directory");
    KASSERT(exec_line("write /tmp/sh_guard_dst guard-target"), "shell write guard target");
    KASSERT(exec_line("cp /tmp/sh_guard_dir /tmp/sh_guard_dst"), "shell cp directory");
    File* guard = fs::open("/tmp/sh_guard_dst", fs::MINIOS_FS_OPEN_RDONLY_MODE);
    KASSERT(guard != nullptr, "shell guard target missing");
    constexpr char MINIOS_SHELL_TEST_TARGET_TEXT[] = "guard-target";
    constexpr usize MINIOS_SHELL_TEST_TARGET_BYTES = sizeof(MINIOS_SHELL_TEST_TARGET_TEXT) + 1;
    char guard_text[MINIOS_SHELL_TEST_TARGET_BYTES]{};
    // 末字节保留为零，确保短读或读到额外字符后仍能安全比较文本。
    const auto guard_read = fs::read(guard, guard_text, sizeof(guard_text) - 1);
    fs::close(guard);
    KASSERT(guard_read == static_cast<isize>(strlen(MINIOS_SHELL_TEST_TARGET_TEXT)), "shell guard target length");
    KASSERT(strcmp(guard_text, MINIOS_SHELL_TEST_TARGET_TEXT) == 0, "shell cp truncated target");
    KASSERT(exec_line("rm /tmp/sh_guard_dir/child"), "shell cleanup guard child");
    KASSERT(exec_line("rm /tmp/sh_guard_dir"), "shell cleanup guard dir");
    KASSERT(exec_line("rm /tmp/sh_guard_dst"), "shell cleanup guard dst");
    KASSERT(!exec_line("poweroff"), "shell poweroff should return false");
    lib::kprintf(
        "[phase9] Shell commands (mounts/free/ps/write/cat/bpf/poweroff): "
        "PASS\n");
}
}  // namespace tests
