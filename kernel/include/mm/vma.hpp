#pragma once

#include <abi/limits.hpp>
#include <lib/list.hpp>
#include <lib/types.hpp>
#include <mm/sv39.hpp>
#include <sync/spinlock.hpp>

namespace mm {

// Sv39 低 256 GiB 为各进程私有，底部 64 KiB 和栈下方一页不允许 mmap。
constexpr vaddr_t kUserSpaceStart = 64 * 1024;
constexpr vaddr_t kUserMmapBase = 4ULL << 30;
constexpr vaddr_t kUserStackTop = abi::kUserStackTop;
constexpr usize kUserStackSize = abi::kUserStackBytes;
constexpr vaddr_t kUserSpaceEnd = abi::kUserSpaceEnd;

// VMA protection & type flags (analogous to Linux VM_* flags)
constexpr u32 kVmRead = 1U << 0;
constexpr u32 kVmWrite = 1U << 1;
constexpr u32 kVmExec = 1U << 2;
constexpr u32 kVmAnon = 1U << 3;
constexpr u32 kVmShared = 1U << 4;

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
    vaddr_t brk = 0;

    // Telemetry counters for Phase 5 verification
    u64 demand_faults = 0;
    u64 cow_faults = 0;
};

MmStruct* mm_create();
void mm_destroy(MmStruct* mm);
MmStruct* mm_clone_cow(MmStruct* src);

bool mm_add_vma(MmStruct* mm, vaddr_t start, vaddr_t end, u32 flags);
// 调用方须持有地址空间锁，返回借用指针，解锁后不得使用。O(n)，无分配。
VmArea* mm_find_vma(MmStruct* mm, vaddr_t va);

// Anonymous mmap (lazy demand paging — only records VMA, allocates physical
// pages on fault!)
// 非零 hint 指定所需起点，冲突时返回 0。持锁线性查找，至多分配一个 VMA。
vaddr_t mm_mmap_anon(MmStruct* mm, vaddr_t hint, usize length, u32 prot_flags);
bool mm_munmap(MmStruct* mm, vaddr_t start, usize length);

// Core page fault handler (Demand Paging + Copy-on-Write)
// Returns true if fault was resolved and instruction should be retried; false
// if SIGSEGV.
bool do_page_fault(MmStruct* mm, vaddr_t fault_va, u64 scause);

}  // namespace mm
