#pragma once

#include <lib/owner.hpp>
#include <lib/types.hpp>

namespace mm {
struct MmStruct;
}

namespace fs::detail {
// One maps listing per open description. The caller serializes refresh
// and reads with the proc inode I/O lock, and supplies an authorized mm
// reference. No task or mm is retained between reads.
class MapSnapshot {
public:
    // Capture the complete listing, or return negative errno without
    // exposing a partial row. O(VMAs + output bytes), up to 1 MiB of
    // retained text. Allocation and path resolution precede the mm lock.
    [[nodiscard]] i64 refresh(mm::MmStruct& space);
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
