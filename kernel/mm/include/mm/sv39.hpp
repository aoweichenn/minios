#pragma once

#include <lib/types.hpp>

namespace mm::sv39 {

// RISC-V Sv39 Page Table Entry (PTE) flags
constexpr u64 PTE_V = 1ULL << 0;    // Valid
constexpr u64 PTE_R = 1ULL << 1;    // Readable
constexpr u64 PTE_W = 1ULL << 2;    // Writable
constexpr u64 PTE_X = 1ULL << 3;    // Executable
constexpr u64 PTE_U = 1ULL << 4;    // User-accessible (U-Mode)
constexpr u64 PTE_G = 1ULL << 5;    // Global mapping
constexpr u64 PTE_A = 1ULL << 6;    // Accessed
constexpr u64 PTE_D = 1ULL << 7;    // Dirty
constexpr u64 PTE_COW = 1ULL << 8;  // RSW bit 8: Copy-on-Write software marker
constexpr u64 PTE_SWAP = 1ULL << 9; // RSW bit 9: Swapped-out PTE (PTE_V == 0)

constexpr u64 SATP_MODE_SV39 = 8ULL << 60;
constexpr u64 MEGAPAGE_SIZE =
    2ULL * 1024ULL * 1024ULL; // 2 MiB Sv39 Level-1 leaf
constexpr u64 GIGAPAGE_SIZE =
    1024ULL * 1024ULL * 1024ULL; // 1 GiB Sv39 Level-2 leaf

// High kernel virtual mappings for QEMU virt PCIe ECAM & 32-bit MMIO window
// (kept strictly above U-Mode VA space 0x4000_0000..0x8000_0000 and RAM)
constexpr paddr_t PCI_ECAM_PA = 0x30000000ULL;
constexpr paddr_t PCI_MMIO_PA = 0x40000000ULL;
constexpr vaddr_t PCI_ECAM_VA = 0x2030000000ULL;
constexpr vaddr_t PCI_MMIO_VA = 0x2040000000ULL;

inline u64 pte_to_pa(u64 pte) { return ((pte >> 10) & 0xFFFFFFFFFFFULL) << 12; }

inline u64 pa_to_pte(paddr_t pa, u64 flags) {
    return ((pa >> 12) << 10) | flags;
}

inline bool pte_is_leaf(u64 pte) {
    return (pte & (PTE_R | PTE_W | PTE_X)) != 0;
}

inline u64 make_swap_pte(u64 swap_slot) {
    return ((swap_slot + 1ULL) << 10) | PTE_SWAP;
}

inline bool is_swap_pte(u64 pte) {
    return (pte & PTE_V) == 0 && (pte & PTE_SWAP) != 0;
}

inline u64 swap_pte_slot(u64 pte) { return (pte >> 10) - 1ULL; }

struct alignas(PAGE_SIZE) PageTable {
    u64 entries[512];
};

static_assert(sizeof(PageTable) == PAGE_SIZE,
              "Sv39 PageTable must be exactly 4 KiB");

// Construct SATP register value for a given root page table and optional ASID
inline u64 make_satp(const PageTable *root, u16 asid = 0) {
    paddr_t root_pa = reinterpret_cast<paddr_t>(root);
    return SATP_MODE_SV39 | (static_cast<u64>(asid) << 44) | (root_pa >> 12);
}

// Allocate a zeroed root PageTable from Buddy allocator
PageTable *create_page_table();

// Create a new user PageTable with kernel half entries copied (so traps work
// seamlessly)
PageTable *create_user_page_table();

// Destroy a user PageTable, freeing user leaf pages (via put_page) & user
// sub-tables
void destroy_user_page_table(PageTable *root);

// Map a 4 KiB page: va -> pa with given PTE flags (automatically sets V|A|D)
bool map_page(PageTable *root, vaddr_t va, paddr_t pa, u64 flags);

// Map a 2 MiB Sv39 megapage (Level-1 leaf PTE): va and pa must be 2 MiB aligned
bool map_megapage(PageTable *root, vaddr_t va, paddr_t pa, u64 flags);

// Map a 1 GiB Sv39 gigapage (Level-2 leaf PTE): va and pa must be 1 GiB aligned
bool map_gigapage(PageTable *root, vaddr_t va, paddr_t pa, u64 flags);

// Unmap a 4 KiB page (returns the previously mapped physical address, or 0 if
// unmapped)
paddr_t unmap_page(PageTable *root, vaddr_t va);

// Look up the pointer to a leaf PTE for `va` (returns nullptr if not mapped)
u64 *lookup_pte(PageTable *root, vaddr_t va);

// Look up raw PTE pointer (including Swap PTEs with PTE_V == 0 and Level-1/2
// huge leaves); sets *out_level to 0 (4 KiB), 1 (2 MiB), or 2 (1 GiB).
u64 *lookup_pte_raw(PageTable *root, vaddr_t va, int *out_level = nullptr);

// Split a 2 MiB Level-1 user megapage leaf at `va` into 512 x 4 KiB Level-0
// PTEs (splitting the underlying order-9 compound page into 512 order-0 pages)
bool split_huge_page(PageTable *root, vaddr_t va);

// Software page-table walk: translate `va` -> `pa` (supports both 4 KiB and 2
// MiB leaves)
bool translate(const PageTable *root, vaddr_t va, paddr_t &out_pa,
               u64 *out_flags = nullptr);

// Clone all user mappings (PTE_U) from `src` to `dst` using Copy-on-Write
// (COW): Writable pages lose PTE_W and gain PTE_COW in BOTH src and dst, and
// page refcounts increment.
bool clone_user_cow(PageTable *dst, PageTable *src);

// Initialize and enable the kernel Sv39 page table on the boot hart.
void init_kernel_mapping(paddr_t ram_base, u64 ram_size);

// Switch current hart's `satp` to the shared kernel Sv39 page table +
// sfence.vma.
void enable_kernel_paging();

// Accessors for the shared kernel root PageTable and SATP value
PageTable *kernel_root();
u64 kernel_satp();

} // namespace mm::sv39
