#pragma once
#include <stddef.h>
#include <stdint.h>

namespace fs_tests {
// Format /proc/<pid><suffix> without pulling in the floating-point printf runtime.
[[nodiscard]] bool format_pid_subpath(char* out, size_t capacity, uint32_t pid, const char* suffix);
int32_t run(int32_t argc, char** argv);
}  // namespace fs_tests
