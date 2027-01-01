#pragma once

#include <arch/address.hpp>
#include <lib/types.hpp>
#include <mm/layout.hpp>
#include <mm/page.hpp>

namespace mm::sv39 {

// 每级索引取 9 位，PTE 的低 10 位留给硬件标志和软件位。
constexpr usize MINIOS_MM_SV39_INDEX_BITS = 9;
constexpr usize MINIOS_MM_SV39_TABLE_ENTRIES = 1ULL << MINIOS_MM_SV39_INDEX_BITS;
constexpr usize MINIOS_MM_SV39_USER_ENTRIES = MINIOS_MM_SV39_TABLE_ENTRIES / 2;
constexpr usize MINIOS_MM_PTE_FLAG_BITS = 10;
constexpr u64 MINIOS_MM_PTE_FLAGS_MASK = (1ULL << MINIOS_MM_PTE_FLAG_BITS) - 1;
constexpr usize MINIOS_MM_PTE_PPN_BITS = 44;
constexpr u64 MINIOS_MM_PTE_PPN_MASK = (1ULL << MINIOS_MM_PTE_PPN_BITS) - 1;

// RISC-V Sv39 Page Table Entry (PTE) flags
constexpr u64 MINIOS_MM_PTE_VALID_MASK = 1ULL << 0;     // Valid
constexpr u64 MINIOS_MM_PTE_READ_MASK = 1ULL << 1;      // Readable
constexpr u64 MINIOS_MM_PTE_WRITE_MASK = 1ULL << 2;     // Writable
constexpr u64 MINIOS_MM_PTE_EXEC_MASK = 1ULL << 3;      // Executable
constexpr u64 MINIOS_MM_PTE_USER_MASK = 1ULL << 4;      // User-accessible (U-Mode)
constexpr u64 MINIOS_MM_PTE_GLOBAL_MASK = 1ULL << 5;    // Global mapping
constexpr u64 MINIOS_MM_PTE_ACCESSED_MASK = 1ULL << 6;  // Accessed
constexpr u64 MINIOS_MM_PTE_DIRTY_MASK = 1ULL << 7;     // Dirty
constexpr u64 MINIOS_MM_PTE_COW_MASK = 1ULL << 8;       // RSW bit 8: Copy-on-Write software marker
// bit 9 仅在 V=1 时表示共享文件页，在 V=0 时表示交换项。
constexpr u64 MINIOS_MM_PTE_SHARED_FILE_MASK = 1ULL << 9;
// A valid level-1 HugeTLB leaf uses the same software bit for shared
// inheritance. Unlike a level-0 file page it needs no dirty tracking trap.
constexpr u64 MINIOS_MM_PTE_SHARED_HUGE_MASK = MINIOS_MM_PTE_SHARED_FILE_MASK;
constexpr u64 MINIOS_MM_PTE_SWAP_MASK = 1ULL << 9;  // RSW bit 9: Swapped-out PTE (MINIOS_MM_PTE_VALID_MASK == 0)

constexpr u64 MINIOS_MM_SATP_SV39_MODE = 8ULL << 60;
constexpr u64 MINIOS_MM_SV39_MEGAPAGE_BYTES =
    MINIOS_MM_PAGE_SIZE_BYTES * MINIOS_MM_SV39_TABLE_ENTRIES;               // 2 MiB Sv39 Level-1 leaf
constexpr u64 MINIOS_MM_SV39_GIGAPAGE_BYTES = 1024ULL * 1024ULL * 1024ULL;  // 1 GiB Sv39 Level-2 leaf

// High kernel virtual mappings for QEMU virt PCIe ECAM & 32-bit MMIO window
constexpr paddr_t MINIOS_MM_PCI_ECAM_PA = 0x30000000ULL;
constexpr paddr_t MINIOS_MM_PCI_MMIO_PA = 0x40000000ULL;
constexpr vaddr_t MINIOS_MM_PCI_ECAM_VA = arch::direct_address(MINIOS_MM_PCI_ECAM_PA);
constexpr vaddr_t MINIOS_MM_PCI_MMIO_VA = arch::direct_address(MINIOS_MM_PCI_MMIO_PA);

[[nodiscard]] constexpr u64 pte_to_pa(u64 pte) {
    return ((pte >> MINIOS_MM_PTE_FLAG_BITS) & MINIOS_MM_PTE_PPN_MASK) << MINIOS_MM_PAGE_OFFSET_BITS;
}

[[nodiscard]] constexpr u64 pa_to_pte(paddr_t pa, u64 flags) {
    return ((pa >> MINIOS_MM_PAGE_OFFSET_BITS) << MINIOS_MM_PTE_FLAG_BITS) | flags;
}

[[nodiscard]] constexpr bool pte_is_leaf(u64 pte) {
    // User PROT_NONE leaves retain U/A/D. Hardware faults on that reserved
    // non-leaf encoding; software must never walk into the user's data.
    return (pte & (MINIOS_MM_PTE_READ_MASK | MINIOS_MM_PTE_WRITE_MASK | MINIOS_MM_PTE_EXEC_MASK |
                   MINIOS_MM_PTE_USER_MASK)) != 0;
}

[[nodiscard]] constexpr u64 make_swap_pte(u64 swap_slot) {
    return ((swap_slot + 1ULL) << MINIOS_MM_PTE_FLAG_BITS) | MINIOS_MM_PTE_SWAP_MASK;
}

[[nodiscard]] constexpr bool is_swap_pte(u64 pte) {
    return (pte & MINIOS_MM_PTE_VALID_MASK) == 0 && (pte & MINIOS_MM_PTE_SWAP_MASK) != 0;
}

[[nodiscard]] constexpr u64 swap_pte_slot(u64 pte) {
    return (pte >> MINIOS_MM_PTE_FLAG_BITS) - 1ULL;
}

struct alignas(mm::MINIOS_MM_PAGE_SIZE_BYTES) PageTable {
    u64 entries[MINIOS_MM_SV39_TABLE_ENTRIES];
};

static_assert(sizeof(PageTable) == mm::MINIOS_MM_PAGE_SIZE_BYTES, "Sv39 PageTable must be exactly 4 KiB");

// Construct SATP register value for a given root page table and optional ASID
inline u64 make_satp(const PageTable* root, u16 asid = 0) {
    paddr_t root_pa = arch::physical_address(root);
    return MINIOS_MM_SATP_SV39_MODE | (static_cast<u64>(asid) << MINIOS_MM_PTE_PPN_BITS) |
           (root_pa >> MINIOS_MM_PAGE_OFFSET_BITS);
}

// Allocate a zeroed root PageTable from Buddy allocator
PageTable* create_page_table();

// Create a new user PageTable with kernel half entries copied (so traps work
// seamlessly)
PageTable* create_user_page_table();

// Count private lower-level tables in the user half, excluding the root
// and all leaves. Caller holds the address space lock. No allocation;
// visits the user root slots and one level of allocated directories.
[[nodiscard]] usize user_table_pages(const PageTable& root);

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
// Caller holds the space lock and supplies a 2 MiB aligned user address.
// Allocates at most one intermediate table; refuses populated subtrees.
// On success the caller must flush stale translations before freeing retired.
[[nodiscard]] u64* prepare_megapage(PageTable* root, vaddr_t va, paddr_t& retired);

// Map a 1 GiB Sv39 gigapage (Level-2 leaf PTE): va and pa must be 1 GiB aligned
bool map_gigapage(PageTable* root, vaddr_t va, paddr_t pa, u64 flags);

// Unmap a 4 KiB page (returns the previously mapped physical address, or 0 if
// unmapped)
paddr_t unmap_page(PageTable* root, vaddr_t va);

// Look up the pointer to a leaf PTE for `va` (returns nullptr if not mapped)
u64* lookup_pte(PageTable* root, vaddr_t va);

// Look up raw PTE pointer (including Swap PTEs with MINIOS_MM_PTE_VALID_MASK == 0 and Level-1/2
// huge leaves); sets *out_level to 0 (4 KiB), 1 (2 MiB), or 2 (1 GiB).
u64* lookup_pte_raw(PageTable* root, vaddr_t va, i32* out_level = nullptr);

// Split a 2 MiB Level-1 user megapage leaf at `va` into 512 x 4 KiB Level-0
// PTEs (splitting the underlying order-9 compound page into 512 order-0 pages)
bool split_huge_page(PageTable* root, vaddr_t va);

// Software page-table walk: translate `va` -> `pa` (supports both 4 KiB and 2
// MiB leaves)
bool translate(const PageTable* root, vaddr_t va, paddr_t& out_pa, u64* out_flags = nullptr);

// Clone all user mappings (MINIOS_MM_PTE_USER_MASK) from `src` to `dst` using Copy-on-Write
// (COW): Writable pages lose MINIOS_MM_PTE_WRITE_MASK and gain MINIOS_MM_PTE_COW_MASK in BOTH src and dst, and
// page refcounts increment. Both spaces must be locked. On failure dst is
// partial; splits always reports the number of completed parent THP splits.
bool clone_user_cow(PageTable* dst, PageTable* src, usize& splits);

// Initialize and enable the kernel Sv39 page table on the boot hart.
void init_kernel_mapping(const MemoryMap& usable);

// Switch current hart's `satp` to the shared kernel Sv39 page table +
// sfence.vma.
void enable_kernel_paging();

// Accessors for the shared kernel root PageTable and SATP value
PageTable* kernel_root();
u64 kernel_satp();

}  // namespace mm::sv39
