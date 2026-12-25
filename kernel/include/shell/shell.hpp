#pragma once

namespace shell {

// Execute a single shell command line; returns false if user typed `poweroff` /
// `exit`.
bool exec_line(const char* line);

// Run automated smoke test verifying shell command dispatch (`ls`, `cat`,
// `write`, `ps`, `free`)
void run_selftests();

// Enter interactive serial console loop (`minios> `) — works in both QEMU
// terminal & UTM!
[[noreturn]] void run_interactive();

}  // namespace shell
