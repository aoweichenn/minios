#pragma once

#include <lib/types.hpp>

namespace fs {
struct File;
}

namespace proc::usermode_helper {

constexpr usize MINIOS_PROC_USERMODE_HELPER_ARG_LIMIT = 32;
constexpr u64 MINIOS_PROC_USERMODE_HELPER_TIMEOUT_TICKS = 500;

enum class WaitState : u8 {
    MINIOS_PROC_USERMODE_HELPER_RUNNING = 0,
    MINIOS_PROC_USERMODE_HELPER_EXITED = 1,
};

// Load a static or interpreter-backed RV64 ELF from the current mount namespace and
// spawn it with the caller's namespaces. argv[0] must be an absolute path. When
// stdin_file is non-null it becomes fd 0; session_keyring_serial, when non-zero,
// becomes the helper process's session keyring with an extra reference.
// A core pipe helper starts with both RLIMIT_CORE bounds set to one.
[[nodiscard]] bool spawn(const char* const* argv, usize argc, fs::File* stdin_file, u32 session_keyring_serial,
                         u32& helper_pid, bool core_pipe = false);
[[nodiscard]] WaitState poll(u32 helper_pid, i32& status);
void terminate(u32 helper_pid);
// Reap the helper, sending SIGKILL and waiting once the bounded timeout expires.
void finish(u32 helper_pid);

}  // namespace proc::usermode_helper
