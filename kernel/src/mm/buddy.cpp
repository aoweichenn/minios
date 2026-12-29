#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>

namespace mm::buddy {

namespace {

// Lightweight internal ticket-like spinlock for Buddy free lists (IRQ-safe &
// SMP-safe)
class BuddyLock {
public:
    void lock() {
        while (this->locked_.exchange(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) != 0) {
            arch::cpu_relax();
        }
    }
    void unlock() { this->locked_.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER); }

private:
    lib::Atomic<u32> locked_{0};
};

BuddyLock g_lock;
paddr_t g_ram_base = 0;
u64 g_ram_size = 0;
u64 g_span_pages = 0;
u64 g_managed_pages = 0;
u64 g_free_pages = 0;
paddr_t g_reserved_end = 0;
Page* g_pages = nullptr;

lib::ListHead g_free_lists[MINIOS_MM_BUDDY_MAX_ORDER + 1];
u64 g_free_counts[MINIOS_MM_BUDDY_MAX_ORDER + 1];

inline u64 align_up(u64 val, u64 align) {
    return (val + align - 1ULL) & ~(align - 1ULL);
}

inline void add_free_block_locked(u64 pfn, usize order) {
    Page* page = &g_pages[pfn];
    page->flags = MINIOS_MM_PAGE_FREE_MASK;
    page->order = static_cast<u8>(order);
    page->refcount.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    page->link.init();
    g_free_lists[order].push_front(&page->link);
    ++g_free_counts[order];
    g_free_pages += (1ULL << order);
}

inline void free_block_coalesce_locked(u64 pfn, usize order) {
    while (order < MINIOS_MM_BUDDY_MAX_ORDER) {
        u64 buddy_pfn = pfn ^ (1ULL << order);
        if (buddy_pfn >= g_span_pages) {
            break;
        }
        Page* buddy = &g_pages[buddy_pfn];
        if (!buddy->is_free() || buddy->order != order) {
            break;
        }

        // Coalesce with buddy
        buddy->link.unlink();
        buddy->flags &= ~MINIOS_MM_PAGE_FREE_MASK;
        --g_free_counts[order];
        g_free_pages -= (1ULL << order);

        if (buddy_pfn < pfn) {
            pfn = buddy_pfn;
        }
        ++order;
    }

    add_free_block_locked(pfn, order);
}

}  // namespace

void init(const MemoryLayout& layout, paddr_t kernel_end_pa) {
    KASSERT(layout.ram.count != 0, "empty RAM layout");
    g_ram_base = layout.ram.ranges[0].start;
    g_ram_size = layout.ram.size_bytes();
    g_span_pages = (layout.ram.ranges[layout.ram.count - 1].end - g_ram_base) >> MINIOS_MM_PAGE_OFFSET_BITS;
    g_managed_pages = 0;
    g_free_pages = 0;

    for (usize i = 0; i <= MINIOS_MM_BUDDY_MAX_ORDER; ++i) {
        g_free_lists[i].init();
        g_free_counts[i] = 0;
    }

    // 描述符按物理页号索引，空洞也占索引，但它们不会进入空闲链表。
    auto available = layout.usable;
    const auto kernel_reserved = available.exclude(g_ram_base, kernel_end_pa);
    KASSERT(kernel_reserved, "invalid kernel reservation");
    const auto pages_bytes = align_up(g_span_pages * sizeof(Page), MINIOS_MM_PAGE_SIZE_BYTES);
    paddr_t pages_start = 0;
    for (usize i = 0; i < available.count; ++i) {
        const auto range = available.ranges[i];
        if (range.end - range.start >= pages_bytes) {
            pages_start = range.start;
            break;
        }
    }
    KASSERT(pages_start != 0, "no contiguous RAM for Page descriptors");
    g_reserved_end = pages_start + pages_bytes;
    const auto metadata_reserved = available.exclude(pages_start, g_reserved_end);
    KASSERT(metadata_reserved, "too many usable memory ranges");
    g_pages = arch::direct_ptr<Page>(pages_start);
    memset(g_pages, 0, pages_bytes);

    // 仅从完整区间中取块，伙伴合并时遇到保留页或空洞即止。
    u64 pfn = 0;
    for (usize i = 0; i < available.count; ++i) {
        const auto range = available.ranges[i];
        const auto first = (range.start - g_ram_base) >> MINIOS_MM_PAGE_OFFSET_BITS;
        const auto end = (range.end - g_ram_base) >> MINIOS_MM_PAGE_OFFSET_BITS;
        for (; pfn < first; ++pfn) {
            g_pages[pfn].flags = MINIOS_MM_PAGE_RESERVED_MASK;
        }
        g_managed_pages += end - first;
        while (pfn < end) {
            auto order = MINIOS_MM_BUDDY_MAX_ORDER;
            while (order > 0) {
                const auto pages = 1ULL << order;
                if ((pfn & (pages - 1)) == 0 && pages <= end - pfn) {
                    break;
                }
                --order;
            }
            add_free_block_locked(pfn, order);
            pfn += 1ULL << order;
        }
    }
    for (; pfn < g_span_pages; ++pfn) {
        g_pages[pfn].flags = MINIOS_MM_PAGE_RESERVED_MASK;
    }
}

paddr_t alloc_pages(usize order, bool zeroed) {
    if (order > MINIOS_MM_BUDDY_MAX_ORDER) {
        return 0;
    }

    paddr_t result = 0;
    {
        arch::IrqGuard irq_guard;
        g_lock.lock();

        // Find smallest order >= requested that has an available block
        usize cur = order;
        while (cur <= MINIOS_MM_BUDDY_MAX_ORDER && g_free_lists[cur].empty()) {
            ++cur;
        }

        if (cur <= MINIOS_MM_BUDDY_MAX_ORDER) {
            lib::ListHead* node = g_free_lists[cur].pop_front();
            Page* page = lib::container_of(node, &Page::link);
            u64 pfn = static_cast<u64>(page - g_pages);

            page->flags &= ~MINIOS_MM_PAGE_FREE_MASK;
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
            page->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
            result = g_ram_base + (pfn << mm::MINIOS_MM_PAGE_OFFSET_BITS);
        }

        g_lock.unlock();
    }

    if (result != 0 && zeroed) {
        memset(arch::direct_ptr<void>(result), 0, mm::MINIOS_MM_PAGE_SIZE_BYTES << order);
    }
    return result;
}

void free_pages(paddr_t pa, usize order) {
    if (pa == 0 || order > MINIOS_MM_BUDDY_MAX_ORDER) {
        return;
    }
    KASSERT((pa & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL)) == 0, "buddy::free_pages unaligned address");
    KASSERT(pa >= g_ram_base && pa < g_ram_base + (g_span_pages << MINIOS_MM_PAGE_OFFSET_BITS),
            "buddy::free_pages out of RAM");

    u64 pfn = (pa - g_ram_base) >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
    KASSERT((pfn & ((1ULL << order) - 1ULL)) == 0, "buddy::free_pages misaligned order");

    arch::IrqGuard irq_guard;
    g_lock.lock();

    Page* page = &g_pages[pfn];
    KASSERT(!page->is_free(), "buddy::free_pages double free detected");
    KASSERT(!page->is_reserved(), "buddy::free_pages attempted to free reserved page");

    page->flags = 0;
    page->slab = {};
    page->refcount.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);

    free_block_coalesce_locked(pfn, order);

    g_lock.unlock();
}

Page* pa_to_page(paddr_t pa) {
    if (pa < g_ram_base || pa >= g_ram_base + (g_span_pages << MINIOS_MM_PAGE_OFFSET_BITS)) {
        return nullptr;
    }
    auto* const page = &g_pages[(pa - g_ram_base) >> mm::MINIOS_MM_PAGE_OFFSET_BITS];
    return page->is_reserved() ? nullptr : page;
}

paddr_t page_to_pa(const Page* page) {
    u64 pfn = static_cast<u64>(page - g_pages);
    return g_ram_base + (pfn << mm::MINIOS_MM_PAGE_OFFSET_BITS);
}

u32 get_page(paddr_t pa) {
    Page* page = pa_to_page(pa);
    KASSERT(page != nullptr, "get_page invalid physical address");
    return page->refcount.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER) + 1;
}

u32 put_page(paddr_t pa) {
    Page* page = pa_to_page(pa);
    KASSERT(page != nullptr, "put_page invalid physical address");
    u32 prev = page->refcount.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    KASSERT(prev > 0, "put_page refcount underflow");
    if (prev == 1) {
        free_pages(pa, 0);
        return 0;
    }
    return prev - 1;
}

u32 put_huge_page(paddr_t pa) {
    Page* page = pa_to_page(pa);
    KASSERT(page != nullptr, "put_huge_page invalid physical address");
    u32 prev = page->refcount.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    KASSERT(prev > 0, "put_huge_page refcount underflow");
    if (prev == 1) {
        page->flags &= ~MINIOS_MM_PAGE_HUGE_MASK;
        free_pages(pa, 9);
        return 0;
    }
    return prev - 1;
}

void split_compound_huge_page(paddr_t pa) {
    Page* head = pa_to_page(pa);
    KASSERT(head != nullptr, "split_compound_huge_page invalid pa");
    arch::IrqGuard irq_guard;
    g_lock.lock();
    u32 refs = head->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (refs == 0) {
        refs = 1;
    }
    for (usize i = 0; i < 512; ++i) {
        Page* p = head + i;
        p->order = 0;
        p->flags &= ~MINIOS_MM_PAGE_HUGE_MASK;
        p->refcount.store(refs, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }
    g_lock.unlock();
}

paddr_t ram_base() {
    return g_ram_base;
}
u64 ram_size() {
    return g_ram_size;
}
paddr_t reserved_end() {
    return g_reserved_end;
}

BuddyStats stats() {
    BuddyStats st{};
    arch::IrqGuard irq_guard;
    g_lock.lock();
    st.metadata_bytes = g_span_pages * sizeof(Page);
    st.total_pages = g_ram_size >> MINIOS_MM_PAGE_OFFSET_BITS;
    st.managed_pages = g_managed_pages;
    st.free_pages = g_free_pages;
    for (usize i = 0; i <= MINIOS_MM_BUDDY_MAX_ORDER; ++i) {
        st.free_blocks[i] = g_free_counts[i];
    }
    g_lock.unlock();
    return st;
}

}  // namespace mm::buddy
