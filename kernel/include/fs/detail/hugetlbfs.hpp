#pragma once

namespace mm::detail {
class SharedHugeRef;
}

namespace fs {
struct Inode;
namespace detail {
constexpr char MINIOS_FS_HUGETLB_MOUNT_TYPE[] = "hugetlbfs";

// A pinned regular hugetlbfs inode owns a stable backing reference.
// Returns null for every other inode. O(1), no locks or allocation.
[[nodiscard]] const mm::detail::SharedHugeRef* hugetlb_storage(const Inode& inode);
}  // namespace detail
}  // namespace fs
