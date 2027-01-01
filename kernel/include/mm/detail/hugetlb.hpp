#pragma once

#include <lib/list.hpp>
#include <lib/types.hpp>

namespace mm {
struct MmStruct;
struct VmArea;

namespace detail {
struct SharedHugeObject;
// One reference per VMA, copied on fork and range splits. The anonymous
// object retains reservations and contents until its last mapping is gone.
// Only create() allocates. Copying requires a live source VMA. Its address
// space lock protects the reference; the object serializes cross-mm faults.
class SharedHugeRef {
public:
    SharedHugeRef() = default;
    SharedHugeRef(const SharedHugeRef& other);
    SharedHugeRef& operator=(const SharedHugeRef& other);
    ~SharedHugeRef();
    [[nodiscard]] bool create();
    [[nodiscard]] SharedHugeObject* get() const { return this->object_; }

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
    [[nodiscard]] bool prepare(MmStruct& space, vaddr_t start, vaddr_t end);
    void commit(MmStruct& space, SharedHugeObject* shared);

private:
    lib::ListHead pending_{};
};
void discard_hugetlb_locked(MmStruct& space, vaddr_t start, vaddr_t end);
// On success the level-1 leaf owns the block. On failure existing mappings
// and reservations are intact. A fault may allocate a page table and a block.
[[nodiscard]] bool install_hugetlb_locked(MmStruct& space, const VmArea& area, vaddr_t address);
[[nodiscard]] bool copy_hugetlb_locked(MmStruct& space, vaddr_t address, u64& pte, bool writable);
}  // namespace detail
}  // namespace mm
