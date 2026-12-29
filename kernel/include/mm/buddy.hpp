#pragma once

#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/types.hpp>
#include <mm/layout.hpp>

namespace mm {

constexpr usize MINIOS_MM_BUDDY_MAX_ORDER = 10;  // Up to 2^10 * 4 KiB = 4 MiB contiguous blocks

// Page flags (stored in struct Page::flags)
constexpr u8 MINIOS_MM_PAGE_FREE_MASK = 1U << 0;
constexpr u8 MINIOS_MM_PAGE_RESERVED_MASK = 1U << 1;
constexpr u8 MINIOS_MM_PAGE_SLAB_MASK = 1U << 2;
constexpr u8 MINIOS_MM_PAGE_DIRTY_MASK = 1U << 3;
constexpr u8 MINIOS_MM_PAGE_PINNED_MASK = 1U << 4;
constexpr u8 MINIOS_MM_PAGE_HUGE_MASK = 1U << 5;  // Head of a 2 MiB (order-9) HugePage

// Per-physical-page descriptor (analogous to Linux `struct page`).
struct SlabMetadata {
    u16 inuse = 0;
    u16 capacity = 0;
    void* freelist = nullptr;
    void* cache = nullptr;
};

struct Page {
    lib::ListHead link{};
    lib::Atomic<u32> refcount{0};
    u8 order = 0;
    u8 flags = 0;
    SlabMetadata slab{};
    bool is_free() const { return (this->flags & MINIOS_MM_PAGE_FREE_MASK) != 0; }
    bool is_reserved() const { return (this->flags & MINIOS_MM_PAGE_RESERVED_MASK) != 0; }
    bool is_slab() const { return (this->flags & MINIOS_MM_PAGE_SLAB_MASK) != 0; }
};

// RV64 每描述一个物理页消耗的字节数。布局改变时需明确评估元数据成本。
constexpr usize MINIOS_MM_PAGE_DESCRIPTOR_BYTES = 48;
static_assert(sizeof(Page) == MINIOS_MM_PAGE_DESCRIPTOR_BYTES);
struct BuddyStats {
    u64 metadata_bytes;
    u64 total_pages;
    u64 managed_pages;
    u64 free_pages;
    u64 free_blocks[MINIOS_MM_BUDDY_MAX_ORDER + 1];
};

namespace buddy {

// 仅由启动核调用。预留内核与页描述符，跳过固件、DTB 和内存空洞。
// 缺少足够的连续元数据空间时中止启动。
void init(const MemoryLayout& layout, paddr_t kernel_end_pa);

// Allocate 2^order contiguous physical pages (zero-initialized if zeroed=true).
// Returns 0 on OOM.
paddr_t alloc_pages(usize order = 0, bool zeroed = false);

// Free 2^order contiguous physical pages starting at `pa`, coalescing buddies
// recursively.
void free_pages(paddr_t pa, usize order = 0);

// Convenience single-page helpers
inline paddr_t alloc_page(bool zeroed = true) {
    return alloc_pages(0, zeroed);
}
inline void free_page(paddr_t pa) {
    free_pages(pa, 0);
}

// Physical address <-> struct Page descriptor conversion
Page* pa_to_page(paddr_t pa);
paddr_t page_to_pa(const Page* page);

// Page reference counting (used by COW fork, Page Cache & HugePages)
u32 get_page(paddr_t pa);
u32 put_page(paddr_t pa);       // Frees the page automatically when refcount drops to 0
u32 put_huge_page(paddr_t pa);  // Decrements order-9 2 MiB HugePage refcount
// Convert a single order-9 compound 2 MiB HugePage into 512 independent order-0
// 4 KiB pages (each inheriting the head page's refcount).
void split_compound_huge_page(paddr_t pa);

// Query physical RAM bounds and live allocator statistics
paddr_t ram_base();
u64 ram_size();
paddr_t reserved_end();  // End of kernel + Page[] metadata array
BuddyStats stats();

}  // namespace buddy
}  // namespace mm
