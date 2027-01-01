#pragma once

#include <lib/types.hpp>

namespace fs {
struct File;
}
namespace proc::container {
struct CloneNamespaces;
}

namespace proc::linux_abi {
constexpr u64 MINIOS_PROC_LINUX_CLONE_NEWTIME_FLAG = 0x00000080ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_NEWNS_FLAG = 0x00020000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_NEWUTS_FLAG = 0x04000000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_NEWIPC_FLAG = 0x08000000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_NEWNET_FLAG = 0x40000000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG = 0x10000000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_NEWPID_FLAG = 0x20000000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_NEWCGROUP_FLAG = 0x02000000ULL;

namespace detail {
// Populate one field of an empty selection with a borrowed reference.
// Caller pins the file; zero denotes an unrelated file. O(1), no allocation.
[[nodiscard]] u64 borrow_namespace(fs::File& file, container::CloneNamespaces& selection);
// Invoked with a pinned namespace file and no locks. Returns a value, an
// installed close-on-exec fd or negative errno. May allocate and fault when
// copying out. Parent and owner visibility walks the caller's namespace tree.
// PID translation scans the task table once under its lock, without allocation.
// Mount iteration walks the visible neighbors, returning a retained descriptor
// only after optional info copyout. No registry lock is held across user access.
[[nodiscard]] i64 namespace_ioctl(fs::File* file, u64 request, u64 argument);
// Linux listmount. Copies a bounded request and snapshots a pinned mount
// namespace before user copyout. Returns an ID count or negative errno.
// No allocation except user faults; O(namespaces + mounts squared).
[[nodiscard]] i64 listmount(vaddr_t request, vaddr_t destination, usize capacity, u32 flags);
// Linux statmount. Returns zero or negative errno. Borrows user buffers
// for the call. O(namespaces + mounts + returned bytes); requests for
// strings allocate one fixed-size kernel buffer before taking mount locks.
[[nodiscard]] i64 statmount(vaddr_t request, vaddr_t destination, usize bytes, u32 flags);
}  // namespace detail
}  // namespace proc::linux_abi
