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
    void resize(u64 size_bytes);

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
// After lowering the backing size, revoke affected translations in every
// address space. Caller pins the inode and holds its mutation lock only.
void truncate_huge_mappings(fs::Inode& inode, u64 size_bytes);
}  // namespace detail
}  // namespace mm
