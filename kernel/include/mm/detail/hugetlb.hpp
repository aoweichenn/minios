#pragma once

#include <lib/list.hpp>
#include <lib/types.hpp>

namespace fs {
struct Inode;
}

namespace mm {
struct HugeSubpool;
struct MmStruct;
struct VmArea;

namespace detail {
struct SharedHugeObject;
struct HugeFileUsage {
    u64 size_bytes;
    u64 allocated_bytes;
};
// One reference per VMA, copied on fork and range splits. A named object
// also has an inode reference. The last reference releases all blocks.
// Only create() allocates. Copying requires a live source VMA. Its address
// space lock protects the reference; the object serializes cross-mm faults.
class SharedHugeRef {
public:
    SharedHugeRef() = default;
    SharedHugeRef(const SharedHugeRef& other);
    SharedHugeRef& operator=(const SharedHugeRef& other);
    ~SharedHugeRef();
    // Named objects retain their optional mount quota through last release.
    [[nodiscard]] bool create(u64 size_bytes = UINT64_MAX, HugeSubpool* pool = nullptr);
    [[nodiscard]] SharedHugeObject* get() const { return this->object_; }
    // Named objects only. Reads copy at most length bytes into kernel
    // storage. Resize requires an aligned size and the inode mutation lock.
    // Both serialize with first touch and scan at most one pool of blocks.
    [[nodiscard]] usize read(u64 offset, void* out, usize length) const;
    // Snapshot logical EOF and resident backing, including KEEP_SIZE
    // allocations. Holds the object lock, scans one pool, no allocation.
    [[nodiscard]] HugeFileUsage usage() const;
    // Does the backing hold a non-PTE reference to this mapped block?
    // Caller pins the frame. Scans one pool under its lock, no allocation.
    [[nodiscard]] bool owns_block(paddr_t frame) const;
    void resize(u64 size_bytes);
    // Caller pins a named object and holds the inode mutation lock. Ranges
    // are nonempty byte intervals within the file system's size limit.
    // Allocate consumes reservations or obtains and zeroes huge blocks,
    // retaining completed blocks on failure. Growth is published only on
    // success. Punch removes whole blocks and zeroes partial edges in place.
    // Both are bounded by the global page pool; neither allocates heap memory.
    [[nodiscard]] bool allocate(MmStruct& space, u64 start, u64 end, bool keep_size);
    void punch(fs::Inode& inode, u64 start, u64 end);

private:
    SharedHugeObject* object_ = nullptr;
};

// Caller owns the address space or holds its lock. All ranges are 2 MiB
// aligned. Stage order-9 blocks separately from any reservations at the
// same address. Destruction rolls back a failed or abandoned request.
class HugeReservations {
public:
    HugeReservations() = default;
    HugeReservations(const HugeReservations&) = delete;
    HugeReservations& operator=(const HugeReservations&) = delete;
    ~HugeReservations();
    // Both private and shared file mappings draw from the backing pool.
    // Only shared aliases may reuse existing slots at the same file offset.
    [[nodiscard]] bool prepare(MmStruct& space, vaddr_t start, vaddr_t end, SharedHugeObject* backing, bool shared);
    void commit(MmStruct& space, SharedHugeObject* shared);

private:
    lib::ListHead pending_{};
};
void discard_hugetlb_locked(MmStruct& space, vaddr_t start, vaddr_t end);
// On success the level-1 leaf owns the block. On failure existing mappings
// and reservations are intact. A fault may allocate a page table and a block.
[[nodiscard]] bool install_hugetlb_locked(MmStruct& space, const VmArea& area, vaddr_t address, bool write);
[[nodiscard]] bool copy_hugetlb_locked(MmStruct& space, vaddr_t address, u64& pte, bool writable);
// Revoke the huge-page-aligned file interval in every address space.
// UINT64_MAX as end denotes truncation, which also drops unused private
// reservations. Caller pins the inode and holds its mutation lock only.
void invalidate_huge_mappings(fs::Inode& inode, u64 first, u64 end);
}  // namespace detail
}  // namespace mm
