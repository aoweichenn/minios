#pragma once

#include <lib/types.hpp>

namespace mm {
struct MmStruct;
struct VmArea;

namespace detail {
// Caller owns the address space or holds its lock. All ranges are 2 MiB
// aligned. Reservations own a bounded list of order-9 blocks until the
// first fault; rollback and discard never allocate.
[[nodiscard]] bool reserve_hugetlb_locked(MmStruct& space, vaddr_t start, vaddr_t end);
void discard_hugetlb_locked(MmStruct& space, vaddr_t start, vaddr_t end);
// On success the level-1 leaf owns the block. On failure existing mappings
// and reservations are intact. A fault may allocate a page table and a block.
[[nodiscard]] bool install_hugetlb_locked(MmStruct& space, const VmArea& area, vaddr_t address);
[[nodiscard]] bool copy_hugetlb_locked(MmStruct& space, vaddr_t address, u64& pte, bool writable);
}  // namespace detail
}  // namespace mm
