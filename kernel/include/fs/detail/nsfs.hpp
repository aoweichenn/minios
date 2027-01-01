#pragma once

#include <fs/vfs.hpp>

namespace fs::nsfs {
// Resolve a procfs namespace link using the caller's PID and filesystem
// credentials. Returns one owned inode or null with a negative errno.
// Allocates before taking the task registry lock; scans the registry once.
[[nodiscard]] Inode* resolve(u32 pid, NamespaceFileKind kind, i64& error);

// Format a pinned nsfs inode, copying at most capacity bytes and no trailing
// NUL. Returns bytes copied. O(1), no locks or allocation.
[[nodiscard]] usize readlink(const Inode& inode, char* out, usize capacity);
}  // namespace fs::nsfs
