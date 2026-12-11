#include <mm/buddy.hpp>

#include <arch/csr.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>

namespace mm::buddy {

namespace {

// Lightweight internal ticket-like spinlock for Buddy free lists (IRQ-safe &
// SMP-safe)
class BuddyLock {
  public:
    void lock() {
        while (locked_.exchange(1, lib::MemoryOrder::Acquire) != 0) {
            arch::cpu_relax();
        }
    }
    void unlock() { locked_.store(0, lib::MemoryOrder::Release); }

  private:
    lib::Atomic<u32> locked_{0};
};

BuddyLock g_lock;
paddr_t g_ram_base = 0;
u64 g_ram_size = 0;
u64 g_total_pages = 0;
u64 g_managed_pages = 0;
u64 g_free_pages = 0;
paddr_t g_reserved_end = 0;
Page *g_pages = nullptr;

lib::ListHead g_free_lists[BUDDY_MAX_ORDER + 1];
u64 g_free_counts[BUDDY_MAX_ORDER + 1];

inline u64 align_up(u64 val, u64 align) {
    return (val + align - 1ULL) & ~(align - 1ULL);
}

inline u64 align_down(u64 val, u64 align) { return val & ~(align - 1ULL); }

inline void add_free_block_locked(u64 pfn, usize order) {
    Page *page = &g_pages[pfn];
    page->flags = PAGE_FLAG_FREE;
    page->order = static_cast<u8>(order);
    page->refcount.store(0, lib::MemoryOrder::Relaxed);
    page->link.init();
    g_free_lists[order].push_front(&page->link);
    ++g_free_counts[order];
    g_free_pages += (1ULL << order);
}

inline void free_block_coalesce_locked(u64 pfn, usize order) {
    while (order < BUDDY_MAX_ORDER) {
        u64 buddy_pfn = pfn ^ (1ULL << order);
        if (buddy_pfn >= g_total_pages) {
            break;
        }
        Page *buddy = &g_pages[buddy_pfn];
        if (!buddy->is_free() || buddy->order != order) {
            break;
        }

        // Coalesce with buddy
        buddy->link.unlink();
        buddy->flags &= ~PAGE_FLAG_FREE;
        --g_free_counts[order];
        g_free_pages -= (1ULL << order);

        if (buddy_pfn < pfn) {
            pfn = buddy_pfn;
        }
        ++order;
    }

    add_free_block_locked(pfn, order);
}

} // namespace

void init(paddr_t ram_base_pa, u64 ram_size_bytes, paddr_t kernel_end_pa,
          paddr_t dtb_pa, u64 dtb_size_bytes) {
    g_ram_base = ram_base_pa;
    g_ram_size = ram_size_bytes;
    g_total_pages = ram_size_bytes >> PAGE_SHIFT;
    g_managed_pages = 0;
    g_free_pages = 0;

    for (usize i = 0; i <= BUDDY_MAX_ORDER; ++i) {
        g_free_lists[i].init();
        g_free_counts[i] = 0;
    }

    // Place the struct Page[] array immediately after __kernel_end
    // (page-aligned)
    paddr_t pages_start = align_up(kernel_end_pa, PAGE_SIZE);
    u64 pages_bytes = align_up(g_total_pages * sizeof(Page), PAGE_SIZE);
    g_reserved_end = pages_start + pages_bytes;
    g_pages = reinterpret_cast<Page *>(pages_start);

    // Zero Page[] array once (64-bit word memset), then mark reserved regions
    // and bulk-insert usable spans at the largest aligned Buddy order (4 MiB
    // chunks
    // -> ~2048 ops for 8 GiB RAM!)
    memset(g_pages, 0, pages_bytes);

    paddr_t dtb_start = dtb_pa != 0 ? align_down(dtb_pa, PAGE_SIZE) : 0;
    paddr_t dtb_end =
        dtb_pa != 0 ? align_up(dtb_pa + dtb_size_bytes, PAGE_SIZE) : 0;

    u64 reserved_pfns = (g_reserved_end - g_ram_base) >> PAGE_SHIFT;
    u64 dtb_pfn_start = (dtb_start >= g_ram_base)
                            ? ((dtb_start - g_ram_base) >> PAGE_SHIFT)
                            : g_total_pages;
    u64 dtb_pfn_end = (dtb_end >= g_ram_base)
                          ? ((dtb_end - g_ram_base) >> PAGE_SHIFT)
                          : g_total_pages;
    if (dtb_pfn_start > g_total_pages)
        dtb_pfn_start = g_total_pages;
    if (dtb_pfn_end > g_total_pages)
        dtb_pfn_end = g_total_pages;

    for (u64 pfn = 0; pfn < reserved_pfns && pfn < g_total_pages; ++pfn) {
        g_pages[pfn].flags = PAGE_FLAG_RESERVED;
    }
    for (u64 pfn = dtb_pfn_start; pfn < dtb_pfn_end; ++pfn) {
        g_pages[pfn].flags = PAGE_FLAG_RESERVED;
    }

    auto add_free_range = [&](u64 start_pfn, u64 end_pfn) {
        u64 pfn = start_pfn;
        while (pfn < end_pfn) {
            usize order = BUDDY_MAX_ORDER;
            while (order > 0) {
                u64 block_pages = 1ULL << order;
                if ((pfn & (block_pages - 1ULL)) == 0 &&
                    pfn + block_pages <= end_pfn) {
                    break;
                }
                --order;
            }
            add_free_block_locked(pfn, order);
            u64 added = 1ULL << order;
            g_managed_pages += added;
            pfn += added;
        }
    };

    if (dtb_pfn_start > reserved_pfns && dtb_pfn_start < g_total_pages) {
        add_free_range(reserved_pfns, dtb_pfn_start);
        if (dtb_pfn_end < g_total_pages) {
            add_free_range(dtb_pfn_end, g_total_pages);
        }
    } else {
        u64 start = reserved_pfns;
        if (dtb_pfn_start <= start && dtb_pfn_end > start) {
            start = dtb_pfn_end;
        }
        if (start < g_total_pages) {
            add_free_range(start, g_total_pages);
        }
    }
}

paddr_t alloc_pages(usize order, bool zeroed) {
    if (order > BUDDY_MAX_ORDER) {
        return 0;
    }

    paddr_t result = 0;
    {
        arch::IrqGuard irq_guard;
        g_lock.lock();

        // Find smallest order >= requested that has an available block
        usize cur = order;
        while (cur <= BUDDY_MAX_ORDER && g_free_lists[cur].empty()) {
            ++cur;
        }

        if (cur <= BUDDY_MAX_ORDER) {
            lib::ListHead *node = g_free_lists[cur].pop_front();
            Page *page = lib::container_of(node, &Page::link);
            u64 pfn = static_cast<u64>(page - g_pages);

            page->flags &= ~PAGE_FLAG_FREE;
            --g_free_counts[cur];
            g_free_pages -= (1ULL << cur);

            // Split oversized block down to requested order
            while (cur > order) {
                --cur;
                u64 buddy_pfn = pfn + (1ULL << cur);
                add_free_block_locked(buddy_pfn, cur);
            }

            page->order = static_cast<u8>(order);
            page->flags = 0;
            page->refcount.store(1, lib::MemoryOrder::Release);
            result = g_ram_base + (pfn << PAGE_SHIFT);
        }

        g_lock.unlock();
    }

    if (result != 0 && zeroed) {
        memset(reinterpret_cast<void *>(result), 0, PAGE_SIZE << order);
    }
    return result;
}

void free_pages(paddr_t pa, usize order) {
    if (pa == 0 || order > BUDDY_MAX_ORDER) {
        return;
    }
    KASSERT((pa & (PAGE_SIZE - 1ULL)) == 0,
            "buddy::free_pages unaligned address");
    KASSERT(pa >= g_ram_base && pa < g_ram_base + g_ram_size,
            "buddy::free_pages out of RAM");

    u64 pfn = (pa - g_ram_base) >> PAGE_SHIFT;
    KASSERT((pfn & ((1ULL << order) - 1ULL)) == 0,
            "buddy::free_pages misaligned order");

    arch::IrqGuard irq_guard;
    g_lock.lock();

    Page *page = &g_pages[pfn];
    KASSERT(!page->is_free(), "buddy::free_pages double free detected");
    KASSERT(!page->is_reserved(),
            "buddy::free_pages attempted to free reserved page");

    page->flags = 0;
    page->slab_cache = nullptr;
    page->slab_freelist = nullptr;
    page->slab_inuse = 0;
    page->slab_capacity = 0;
    page->refcount.store(0, lib::MemoryOrder::Relaxed);

    free_block_coalesce_locked(pfn, order);

    g_lock.unlock();
}

Page *pa_to_page(paddr_t pa) {
    if (pa < g_ram_base || pa >= g_ram_base + g_ram_size) {
        return nullptr;
    }
    return &g_pages[(pa - g_ram_base) >> PAGE_SHIFT];
}

paddr_t page_to_pa(const Page *page) {
    u64 pfn = static_cast<u64>(page - g_pages);
    return g_ram_base + (pfn << PAGE_SHIFT);
}

u32 get_page(paddr_t pa) {
    Page *page = pa_to_page(pa);
    KASSERT(page != nullptr, "get_page invalid physical address");
    return page->refcount.fetch_add(1, lib::MemoryOrder::AcqRel) + 1;
}

u32 put_page(paddr_t pa) {
    Page *page = pa_to_page(pa);
    KASSERT(page != nullptr, "put_page invalid physical address");
    u32 prev = page->refcount.fetch_sub(1, lib::MemoryOrder::AcqRel);
    KASSERT(prev > 0, "put_page refcount underflow");
    if (prev == 1) {
        free_pages(pa, 0);
        return 0;
    }
    return prev - 1;
}

u32 put_huge_page(paddr_t pa) {
    Page *page = pa_to_page(pa);
    KASSERT(page != nullptr, "put_huge_page invalid physical address");
    u32 prev = page->refcount.fetch_sub(1, lib::MemoryOrder::AcqRel);
    KASSERT(prev > 0, "put_huge_page refcount underflow");
    if (prev == 1) {
        page->flags &= ~PAGE_FLAG_HUGE;
        free_pages(pa, 9);
        return 0;
    }
    return prev - 1;
}

void split_compound_huge_page(paddr_t pa) {
    Page *head = pa_to_page(pa);
    KASSERT(head != nullptr, "split_compound_huge_page invalid pa");
    arch::IrqGuard irq_guard;
    g_lock.lock();
    u32 refs = head->refcount.load(lib::MemoryOrder::Acquire);
    if (refs == 0) {
        refs = 1;
    }
    for (usize i = 0; i < 512; ++i) {
        Page *p = head + i;
        p->order = 0;
        p->flags &= ~PAGE_FLAG_HUGE;
        p->refcount.store(refs, lib::MemoryOrder::Release);
    }
    g_lock.unlock();
}

paddr_t ram_base() { return g_ram_base; }
u64 ram_size() { return g_ram_size; }
paddr_t reserved_end() { return g_reserved_end; }

BuddyStats stats() {
    BuddyStats st{};
    arch::IrqGuard irq_guard;
    g_lock.lock();
    st.total_pages = g_total_pages;
    st.managed_pages = g_managed_pages;
    st.free_pages = g_free_pages;
    for (usize i = 0; i <= BUDDY_MAX_ORDER; ++i) {
        st.free_blocks[i] = g_free_counts[i];
    }
    g_lock.unlock();
    return st;
}

} // namespace mm::buddy
