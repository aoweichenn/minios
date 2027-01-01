#pragma once

#include <lib/types.hpp>

namespace fs {
struct Inode;
namespace detail {
constexpr usize MINIOS_FS_ELF_BUILD_ID_BYTES = 20;
struct BuildId {
    u8 bytes[MINIOS_FS_ELF_BUILD_ID_BYTES]{};
    u32 size = 0;
};

// Borrow a pinned mapping inode outside the mm lock. Inspect up to 256
// program headers and 256 notes through the verified page cache. May
// allocate cache pages and perform I/O. Missing or unreadable IDs and
// unsupported layouts return an empty result, never a partial descriptor.
[[nodiscard]] BuildId mapped_build_id(Inode& inode);
}  // namespace detail
}  // namespace fs
