#pragma once

#include <lib/owner.hpp>
#include <lib/types.hpp>

namespace mm {
struct MmStruct;
}

namespace fs::detail {
enum class MapReport : u8 {
    MINIOS_FS_MAPS_LIST,
    MINIOS_FS_MAPS_DETAILS,
    MINIOS_FS_MAPS_ROLLUP,
};
constexpr u64 MINIOS_FS_MAPS_QUERY_IOCTL = 0xc0686611;
// Linux PROCMAP_QUERY on an authorized, pinned address space. Bounded
// request and path storage, linear VMA search. May fault, allocate a path
// buffer and read ELF notes. No user access or file I/O under mm lock.
// Returns zero or negative errno; independent of the text read cursor.
[[nodiscard]] i64 query_map(mm::MmStruct& space, vaddr_t argument);
// One maps listing per open description. The caller serializes refresh
// and reads with the proc inode I/O lock, and supplies an authorized mm
// reference. No task or mm is retained between reads.
class MapSnapshot {
public:
    // Capture the complete listing, or return negative errno without
    // exposing a partial row. O(VMAs + output bytes), plus a sparse page
    // table walk and cache lookups for memory statistics. Up to 1 MiB of
    // retained text. Allocation and path resolution precede the mm walk.
    [[nodiscard]] i64 refresh(mm::MmStruct& space, MapReport report);
    void invalidate() { this->size_ = 0; }
    [[nodiscard]] const char* bytes() const { return this->text_.get(); }
    [[nodiscard]] usize size() const { return this->size_; }

private:
    static void destroy(char* text) { delete[] text; }
    lib::ScopedOwner<char, destroy> text_{nullptr};
    usize capacity_ = 0;
    usize size_ = 0;
};
}  // namespace fs::detail
