#pragma once

#include <abi/limits.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/types.hpp>
#include <mm/sv39.hpp>
#include <sync/spinlock.hpp>

namespace fs {
struct File;
struct Inode;
}  // namespace fs

namespace mm {

// User virtual address space layout (disjoint from kernel MMIO [0..1G) and RAM
// [2G..3G))
constexpr vaddr_t kUserSpaceStart = 0x40000000ULL;  // 1 GiB (Sv39 L2 index 1)
constexpr vaddr_t kUserHeapBase = 0x48000000ULL;    // Default brk() heap base
constexpr vaddr_t kUserMmapBase = 0x50000000ULL;
constexpr vaddr_t kUserStackTop = abi::kUserStackTop;
constexpr usize kUserStackSize = abi::kUserStackBytes;
constexpr vaddr_t kUserSpaceEnd = 0x80000000ULL;  // 2 GiB

// VMA protection & type flags (analogous to Linux VM_* flags)
constexpr u32 kVmRead = 1U << 0;
constexpr u32 kVmWrite = 1U << 1;
constexpr u32 kVmExec = 1U << 2;
constexpr u32 kVmAnon = 1U << 3;
constexpr u32 kVmShared = 1U << 4;
constexpr u32 kVmHugepage = 1U << 5;  // 2 MiB Sv39 megapage mapping
constexpr u32 kVmFile = 1U << 6;      // File-backed Page Cache zero-copy mmap

// Virtual Memory Area (analogous to Linux `struct vm_area_struct`)
struct VmArea {
    vaddr_t start = 0;  // Page-aligned inclusive
    vaddr_t end = 0;    // Page-aligned exclusive
    u32 flags = 0;
    fs::Inode* vm_inode = nullptr;  // Backing VFS inode (when VM_FILE is set)
    u64 vm_pgoff = 0;               // Page offset within file (4 KiB units)
    lib::ListHead link{};
};

// Per-process address space descriptor (analogous to Linux `struct mm_struct`)
struct MmStruct {
    sync::IrqSpinLock lock;
    sv39::PageTable* page_table = nullptr;
    lib::ListHead vmas{};
    vaddr_t mmap_cursor = kUserMmapBase;
    vaddr_t brk_start = 0;
    vaddr_t brk = 0;

    // Bitmask of CPUs that have loaded this MmStruct's satp (Linux mm_cpumask)
    lib::Atomic<u64> cpu_mask{0};

    // Per-process RSS & Deep-MM telemetry counters
    u64 rss_pages = 0;
    u64 swap_pages = 0;
    u64 demand_faults = 0;
    u64 cow_faults = 0;
    u64 swap_ins = 0;
    u64 file_faults = 0;
    u64 huge_faults = 0;
    u64 huge_splits = 0;
    u64 mprotect_calls = 0;
};

MmStruct* mm_create();
void mm_destroy(MmStruct* mm);
MmStruct* mm_clone_cow(MmStruct* src);

bool mm_add_vma(MmStruct* mm, vaddr_t start, vaddr_t end, u32 flags);
VmArea* mm_find_vma(MmStruct* mm, vaddr_t va);

// Anonymous mmap (lazy demand paging — only records VMA, allocates physical
// pages on fault!)
vaddr_t mm_mmap_anon(MmStruct* mm, vaddr_t hint, usize length, u32 prot_flags);

// File-backed mmap (zero-copy Page Cache sharing for VM_SHARED, COW for
// MAP_PRIVATE)
vaddr_t mm_mmap_file(MmStruct* mm, fs::File* file, u64 file_offset, usize length, u32 prot_flags, bool shared);

// 2 MiB User-Space HugePage mmap (Sv39 Level-1 megapage on demand fault!)
vaddr_t mm_mmap_huge(MmStruct* mm, usize length, u32 prot_flags);

// Change memory protection on [start, start + length) with W^X enforcement,
// automatic VMA splitting, HugePage splitting, and mm_cpumask TLB shootdown
bool mm_mprotect(MmStruct* mm, vaddr_t start, usize length, u32 new_prot);

// Linux-style brk() heap grow/shrink (returns current/new brk address)
vaddr_t mm_brk(MmStruct* mm, vaddr_t new_brk);

bool mm_munmap(MmStruct* mm, vaddr_t start, usize length);

// Core page fault handler (Swap-In + COW + File Page Cache + 2 MiB HugePage +
// Anonymous Demand Paging) Returns true if fault was resolved and instruction
// should be retried; false if SIGSEGV.
bool do_page_fault(MmStruct* mm, vaddr_t fault_va, u64 scause);

}  // namespace mm
