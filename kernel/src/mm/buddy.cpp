#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/detail/page_index.hpp>
#include <mm/detail/page_plan.hpp>
#include <mm/page.hpp>

namespace mm::buddy {
namespace {
// 持锁期间禁止本核中断。先释放自旋锁，再由 IrqGuard 恢复先前的中断状态。
lib::Atomic<u32> g_lock{0};

class BuddyGuard {
public:
    BuddyGuard() {
        while (g_lock.exchange(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) != 0) {
            arch::cpu_relax();
        }
    }
    ~BuddyGuard() { g_lock.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER); }
    BuddyGuard(const BuddyGuard&) = delete;
    BuddyGuard& operator=(const BuddyGuard&) = delete;

private:
    arch::IrqGuard interrupts_{};
};

struct FreeArea {
    lib::ListHead blocks{};
    u64 count = 0;
};

detail::PageIndex g_index;
FreeArea g_areas[MINIOS_MM_BUDDY_MAX_ORDER + 1];
u64 g_total_pages = 0;
u64 g_managed_pages = 0;
u64 g_free_pages = 0;
u64 g_metadata_bytes = 0;

void add_block(Page& page, usize order) {
    auto& area = g_areas[order];
    page.flags = MINIOS_MM_PAGE_FREE_MASK;
    page.order = static_cast<u8>(order);
    page.refcount.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    area.blocks.push_front(&page.link);
    ++area.count;
    g_free_pages += 1ULL << order;
}

void remove_block(Page& page) {
    page.link.unlink();
    page.flags &= ~MINIOS_MM_PAGE_FREE_MASK;
    --g_areas[page.order].count;
    g_free_pages -= 1ULL << page.order;
}

// XOR 使用真实物理地址。跳过空洞，也不能将两块不同描述符数组合并。
void coalesce(Page* page, paddr_t pa, usize order) {
    while (order < MINIOS_MM_BUDDY_MAX_ORDER) {
        const auto other_pa = pa ^ (MINIOS_MM_PAGE_SIZE_BYTES << order);
        auto* const other = g_index.find(other_pa);
        if (!other || other->bank != page->bank) {
            break;
        }
        if (!other->is_free() || other->order != order) {
            break;
        }
        remove_block(*other);
        if (other_pa < pa) {
            page = other;
            pa = other_pa;
        }
        ++order;
    }
    add_block(*page, order);
}

usize initial_order(paddr_t pa, u64 remaining_bytes) {
    for (auto order = MINIOS_MM_BUDDY_MAX_ORDER; order > 0; --order) {
        const auto bytes = MINIOS_MM_PAGE_SIZE_BYTES << order;
        if ((pa & (bytes - 1)) == 0 && bytes <= remaining_bytes) {
            return order;
        }
    }
    return 0;
}

void admit_range(Range range) {
    // 规划器保证区间完全落入一个物理段。先开放每个页，再挂入对齐的最大块。
    auto* const pages = g_index.find(range.start);
    KASSERT(pages != nullptr, "missing RAM descriptors");
    const auto count = (range.end - range.start) >> MINIOS_MM_PAGE_OFFSET_BITS;
    for (usize i = 0; i < count; ++i) {
        pages[i].flags = 0;
    }
    g_managed_pages += count;
    auto pa = range.start;
    while (pa < range.end) {
        const auto order = initial_order(pa, range.end - pa);
        const auto offset = (pa - range.start) >> MINIOS_MM_PAGE_OFFSET_BITS;
        add_block(pages[offset], order);
        pa += MINIOS_MM_PAGE_SIZE_BYTES << order;
    }
}

paddr_t take_block(usize order) {
    auto current = order;
    while (current <= MINIOS_MM_BUDDY_MAX_ORDER && g_areas[current].blocks.empty()) {
        ++current;
    }
    if (current > MINIOS_MM_BUDDY_MAX_ORDER) {
        return 0;
    }
    auto* const page = lib::container_of(g_areas[current].blocks.next, &Page::link);
    remove_block(*page);
    // 同一空闲块一定拥有连续的描述符。每次拆分只把右半边重新入队。
    while (current > order) {
        --current;
        add_block(page[1ULL << current], current);
    }
    page->order = static_cast<u8>(order);
    page->flags = 0;
    page->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return g_index.address(*page);
}

void require_plan(detail::PlanError error) {
    using detail::PlanError;
    switch (error) {
        case PlanError::MINIOS_MM_PLAN_BUILD_SUCCESS: {
            return;
        }
        case PlanError::MINIOS_MM_PLAN_INVALID_KERNEL: {
            KPANIC("kernel exceeds first RAM bank");
        }
        case PlanError::MINIOS_MM_PLAN_INVALID_RANGE: {
            KPANIC("invalid RAM candidate range");
        }
        case PlanError::MINIOS_MM_PLAN_MISSING_STORAGE: {
            KPANIC("no contiguous RAM for descriptor bank");
        }
        case PlanError::MINIOS_MM_PLAN_NO_FREE_PAGES: {
            KPANIC("no free RAM after reserving page descriptors");
        }
    }
}
}  // namespace

void init(const MemoryLayout& layout, paddr_t kernel_end_pa) {
    detail::PagePlan plan{};
    const auto error = detail::plan_pages(layout, kernel_end_pa, plan);
    require_plan(error);
    g_index.init(layout.ram, plan);
    g_total_pages = layout.ram.size_bytes() >> MINIOS_MM_PAGE_OFFSET_BITS;
    g_metadata_bytes = plan.metadata_bytes;
    for (usize i = 0; i < plan.available.count; ++i) {
        admit_range(plan.available.ranges[i]);
    }
    KASSERT(g_free_pages == g_managed_pages, "initial Buddy balance");
}

paddr_t alloc_pages(usize order, bool zeroed) {
    if (order > MINIOS_MM_BUDDY_MAX_ORDER) {
        return 0;
    }
    paddr_t result = 0;
    {
        BuddyGuard guard;
        result = take_block(order);
    }
    if (result != 0 && zeroed) {
        memset(arch::direct_ptr<void>(result), 0, MINIOS_MM_PAGE_SIZE_BYTES << order);
    }
    return result;
}

void free_pages(paddr_t pa, usize order) {
    if (pa == 0 || order > MINIOS_MM_BUDDY_MAX_ORDER) {
        return;
    }
    const auto size = MINIOS_MM_PAGE_SIZE_BYTES << order;
    KASSERT((pa & (size - 1)) == 0, "misaligned block address");
    BuddyGuard guard;
    auto* const page = g_index.find(pa);
    KASSERT(page != nullptr, "free outside RAM");
    KASSERT(!page->is_reserved(), "free of reserved page");
    KASSERT(!page->is_free(), "double free");
    KASSERT(page->order == order, "wrong Buddy order");

    page->flags = 0;
    page->slab = {};
    page->refcount.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    coalesce(page, pa, order);
}

Page* pa_to_page(paddr_t pa) {
    auto* const page = g_index.find(pa);
    if (!page || page->is_reserved()) {
        return nullptr;
    }
    return page;
}

paddr_t page_to_pa(const Page* page) {
    return g_index.address(*page);
}

bool has_managed_page(Range interval) {
    return g_index.has_managed_page(interval);
}

constexpr usize MINIOS_MM_BUDDY_HUGE_ORDER = 9;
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
        free_pages(pa, MINIOS_MM_BUDDY_HUGE_ORDER);
        return 0;
    }
    return prev - 1;
}

void split_compound_huge_page(paddr_t pa) {
    Page* head = pa_to_page(pa);
    KASSERT(head != nullptr, "split_compound_huge_page invalid pa");
    BuddyGuard guard;
    u32 refs = head->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (refs == 0) {
        refs = 1;
    }
    for (usize i = 0; i < (1ULL << MINIOS_MM_BUDDY_HUGE_ORDER); ++i) {
        Page* p = head + i;
        p->order = 0;
        p->flags &= ~MINIOS_MM_PAGE_HUGE_MASK;
        p->refcount.store(refs, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }
}

BuddyStats stats() {
    BuddyGuard guard;
    BuddyStats result{};
    result.metadata_bytes = g_metadata_bytes;
    result.total_pages = g_total_pages;
    result.managed_pages = g_managed_pages;
    result.free_pages = g_free_pages;
    for (usize i = 0; i <= MINIOS_MM_BUDDY_MAX_ORDER; ++i) {
        result.free_blocks[i] = g_areas[i].count;
    }
    return result;
}
}  // namespace mm::buddy
