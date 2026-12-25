#pragma once

#include <arch/address.hpp>
#include <lib/types.hpp>
#include <mm/dtb.hpp>
#include <mm/page.hpp>

namespace mm::sv39 {

// RISC-V Sv39 Page Table Entry (PTE) flags
constexpr u64 kPteV = 1ULL << 0;    // Valid
constexpr u64 kPteR = 1ULL << 1;    // Readable
constexpr u64 kPteW = 1ULL << 2;    // Writable
constexpr u64 kPteX = 1ULL << 3;    // Executable
constexpr u64 kPteU = 1ULL << 4;    // User-accessible (U-Mode)
constexpr u64 kPteG = 1ULL << 5;    // Global mapping
constexpr u64 kPteA = 1ULL << 6;    // Accessed
constexpr u64 kPteD = 1ULL << 7;    // Dirty
constexpr u64 kPteCow = 1ULL << 8;  // RSW bit 8: Copy-on-Write software marker
// bit 9 仅在 V=1 时表示共享文件页，在 V=0 时表示交换项。
constexpr u64 kPteSharedFile = 1ULL << 9;
constexpr u64 kPteSwap = 1ULL << 9;  // RSW bit 9: Swapped-out PTE (PTE_V == 0)

constexpr u64 kSatpModeSv39 = 8ULL << 60;
constexpr u64 kMegapageSize = 2ULL * 1024ULL * 1024ULL;     // 2 MiB Sv39 Level-1 leaf
constexpr u64 kGigapageSize = 1024ULL * 1024ULL * 1024ULL;  // 1 GiB Sv39 Level-2 leaf

// High kernel virtual mappings for QEMU virt PCIe ECAM & 32-bit MMIO window
constexpr paddr_t kPciEcamPa = 0x30000000ULL;
constexpr paddr_t kPciMmioPa = 0x40000000ULL;
constexpr vaddr_t kPciEcamVa = arch::direct_address(kPciEcamPa);
constexpr vaddr_t kPciMmioVa = arch::direct_address(kPciMmioPa);

inline u64 pte_to_pa(u64 pte) {
    return ((pte >> 10) & 0xFFFFFFFFFFFULL) << 12;
}

inline u64 pa_to_pte(paddr_t pa, u64 flags) {
    return ((pa >> 12) << 10) | flags;
}

inline bool pte_is_leaf(u64 pte) {
    return (pte & (kPteR | kPteW | kPteX)) != 0;
}

inline u64 make_swap_pte(u64 swap_slot) {
    return ((swap_slot + 1ULL) << 10) | kPteSwap;
}

inline bool is_swap_pte(u64 pte) {
    return (pte & kPteV) == 0 && (pte & kPteSwap) != 0;
}

inline u64 swap_pte_slot(u64 pte) {
    return (pte >> 10) - 1ULL;
}

struct alignas(mm::kPageSize) PageTable {
    u64 entries[512];
};

static_assert(sizeof(PageTable) == mm::kPageSize, "Sv39 PageTable must be exactly 4 KiB");

// Construct SATP register value for a given root page table and optional ASID
inline u64 make_satp(const PageTable* root, u16 asid = 0) {
    paddr_t root_pa = arch::physical_address(root);
    return kSatpModeSv39 | (static_cast<u64>(asid) << 44) | (root_pa >> 12);
}

// Allocate a zeroed root PageTable from Buddy allocator
PageTable* create_page_table();

// Create a new user PageTable with kernel half entries copied (so traps work
// seamlessly)
PageTable* create_user_page_table();

// 在已锁定的用户地址空间 [va,end) 查找下一个非空页表项，含交换项，无结果返回 end。
// 仅访问现有页表，不分配，输入需页对齐。
vaddr_t next_populated(PageTable* root, vaddr_t va, vaddr_t end);

// Destroy a user PageTable, freeing user leaf pages (via put_page) & user
// sub-tables
void destroy_user_page_table(PageTable* root);

// Map a 4 KiB page: va -> pa with given PTE flags (automatically sets V|A|D)
bool map_page(PageTable* root, vaddr_t va, paddr_t pa, u64 flags);

// Map a 2 MiB Sv39 megapage (Level-1 leaf PTE): va and pa must be 2 MiB aligned
bool map_megapage(PageTable* root, vaddr_t va, paddr_t pa, u64 flags);

// Map a 1 GiB Sv39 gigapage (Level-2 leaf PTE): va and pa must be 1 GiB aligned
bool map_gigapage(PageTable* root, vaddr_t va, paddr_t pa, u64 flags);

// Unmap a 4 KiB page (returns the previously mapped physical address, or 0 if
// unmapped)
paddr_t unmap_page(PageTable* root, vaddr_t va);

// Look up the pointer to a leaf PTE for `va` (returns nullptr if not mapped)
u64* lookup_pte(PageTable* root, vaddr_t va);

// Look up raw PTE pointer (including Swap PTEs with PTE_V == 0 and Level-1/2
// huge leaves); sets *out_level to 0 (4 KiB), 1 (2 MiB), or 2 (1 GiB).
u64* lookup_pte_raw(PageTable* root, vaddr_t va, i32* out_level = nullptr);

// Split a 2 MiB Level-1 user megapage leaf at `va` into 512 x 4 KiB Level-0
// PTEs (splitting the underlying order-9 compound page into 512 order-0 pages)
bool split_huge_page(PageTable* root, vaddr_t va);

// Software page-table walk: translate `va` -> `pa` (supports both 4 KiB and 2
// MiB leaves)
bool translate(const PageTable* root, vaddr_t va, paddr_t& out_pa, u64* out_flags = nullptr);

// Clone all user mappings (PTE_U) from `src` to `dst` using Copy-on-Write
// (COW): Writable pages lose PTE_W and gain PTE_COW in BOTH src and dst, and
// page refcounts increment.
bool clone_user_cow(PageTable* dst, PageTable* src);

// Initialize and enable the kernel Sv39 page table on the boot hart.
void init_kernel_mapping(const dtb::SystemInfo& info);

// Switch current hart's `satp` to the shared kernel Sv39 page table +
// sfence.vma.
void enable_kernel_paging();

// Accessors for the shared kernel root PageTable and SATP value
PageTable* kernel_root();
u64 kernel_satp();

}  // namespace mm::sv39
