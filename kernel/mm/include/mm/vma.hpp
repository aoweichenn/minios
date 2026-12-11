#pragma once

#include "lib/list.hpp"
#include "lib/types.hpp"
#include "mm/sv39.hpp"
#include "sync/spinlock.hpp"

namespace mm {

// User virtual address space layout (disjoint from kernel MMIO [0..1G) and RAM [2G..3G))
constexpr vaddr_t USER_SPACE_START = 0x40000000ULL;  // 1 GiB (Sv39 L2 index 1)
constexpr vaddr_t USER_MMAP_BASE   = 0x50000000ULL;
constexpr vaddr_t USER_STACK_TOP   = 0x7FFFF000ULL;
constexpr usize   USER_STACK_SIZE  = 64ULL * 1024ULL;
constexpr vaddr_t USER_SPACE_END   = 0x80000000ULL;  // 2 GiB

// VMA protection & type flags (analogous to Linux VM_* flags)
constexpr u32 VM_READ   = 1U << 0;
constexpr u32 VM_WRITE  = 1U << 1;
constexpr u32 VM_EXEC   = 1U << 2;
constexpr u32 VM_ANON   = 1U << 3;
constexpr u32 VM_SHARED = 1U << 4;

// Virtual Memory Area (analogous to Linux `struct vm_area_struct`)
struct VmArea {
    vaddr_t start = 0;  // Page-aligned inclusive
    vaddr_t end = 0;    // Page-aligned exclusive
    u32 flags = 0;
    lib::ListHead link{};
};

// Per-process address space descriptor (analogous to Linux `struct mm_struct`)
struct MmStruct {
    sync::IrqSpinLock lock;
    sv39::PageTable* page_table = nullptr;
    lib::ListHead vmas{};
    vaddr_t mmap_cursor = USER_MMAP_BASE;
    vaddr_t brk = 0;

    // Telemetry counters for Phase 5 verification
    u64 demand_faults = 0;
    u64 cow_faults = 0;
};

MmStruct* mm_create();
void mm_destroy(MmStruct* mm);
MmStruct* mm_clone_cow(MmStruct* src);

bool mm_add_vma(MmStruct* mm, vaddr_t start, vaddr_t end, u32 flags);
VmArea* mm_find_vma(MmStruct* mm, vaddr_t va);

// Anonymous mmap (lazy demand paging — only records VMA, allocates physical pages on fault!)
vaddr_t mm_mmap_anon(MmStruct* mm, vaddr_t hint, usize length, u32 prot_flags);
bool mm_munmap(MmStruct* mm, vaddr_t start, usize length);

// Core page fault handler (Demand Paging + Copy-on-Write)
// Returns true if fault was resolved and instruction should be retried; false if SIGSEGV.
bool do_page_fault(MmStruct* mm, vaddr_t fault_va, u64 scause);

}  // namespace mm
