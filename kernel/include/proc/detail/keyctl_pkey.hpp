#pragma once

#include <lib/types.hpp>

namespace sched {
struct Task;
}

namespace proc::linux_abi {
// Copies a NUL-terminated user option into bounded caller storage.
[[nodiscard]] i64 copy_key_cstring(vaddr_t source, char* out, usize max_bytes);

namespace detail {
constexpr u64 MINIOS_PROC_KEYCTL_PKEY_QUERY = 24;
constexpr u64 MINIOS_PROC_KEYCTL_PKEY_ENCRYPT = 25;
constexpr u64 MINIOS_PROC_KEYCTL_PKEY_VERIFY = 28;

// RV64 keyctl public key operations. Caller is the current task. Uses a
// bounded temporary buffer, returns negative errno without publishing
// partial query results on input errors.
[[nodiscard]] i64 pkey_call(sched::Task& task, u64 option, u64 arg2, u64 arg3, u64 arg4, u64 arg5);
}  // namespace detail
}  // namespace proc::linux_abi
