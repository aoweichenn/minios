#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <lib/new.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/detail/page_index.hpp>
#include <mm/detail/page_plan.hpp>
#include <mm/page.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace mm {
// The mount, its backing objects and each loan hold independent references.
// The buddy lock protects used and the reserved list. Reserved blocks have
// no cgroup owner until assigned to a mapping or file.
struct HugeSubpool {
    lib::Atomic<u32> refs{1};
    u64 maximum = 0;
    u64 minimum = 0;
    u64 used = 0;
    lib::ListHead reserved{};
};
}  // namespace mm

namespace mm::buddy {
namespace {
constexpr usize MINIOS_MM_BUDDY_HUGE_ORDER = 9;
constinit sync::IrqSpinLock g_lock;

struct FreeArea {
    lib::ListHead blocks{};
    u64 count = 0;
};

constinit detail::PageIndex g_index;
constinit FreeArea g_areas[MINIOS_MM_BUDDY_MAX_ORDER + 1];
// All fields and the idle list are protected by g_lock. A retained block
// is outside the buddy free lists and carries no cgroup charge.
constinit HugePoolStats g_huge{.overcommit = MINIOS_MM_HUGETLB_POOL_LIMIT};
constinit lib::ListHead g_huge_idle{};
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
    const auto count = range.size_bytes() >> MINIOS_MM_PAGE_OFFSET_BITS;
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
    for (const auto range : plan.available) {
        admit_range(range);
    }
    KASSERT(g_free_pages == g_managed_pages, "initial Buddy balance");
}

paddr_t alloc_pages(usize order, bool zeroed, u64 floor_pages) {
    if (order > MINIOS_MM_BUDDY_MAX_ORDER) {
        return 0;
    }
    paddr_t result = 0;
    {
        sync::IrqLockGuard guard(g_lock);
        if (g_free_pages < floor_pages || g_free_pages - floor_pages < (1ULL << order)) {
            return 0;
        }
        result = take_block(order);
    }
    if (result != 0 && zeroed) {
        memset(arch::direct_ptr<void>(result), 0, MINIOS_MM_PAGE_SIZE_BYTES << order);
    }
    return result;
}

paddr_t alloc_kernel_pages(usize order, bool zeroed, KernelPageKind kind) {
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    if (auto* const task = sched::current()) {
        const auto reject = task->page_fault.reject();
        if (reject) {
            return 0;
        }
    }
#endif
    if (order > MINIOS_MM_BUDDY_MAX_ORDER) {
        return 0;
    }
    auto* const group = proc::container::allocation_group();
    if (!group) {
        return alloc_pages(order, zeroed);
    }
    const auto bytes = MINIOS_MM_PAGE_SIZE_BYTES << order;
    const auto charged = group->charge_kernel(bytes, kind);
    if (!charged) {
        return 0;
    }
    const auto pa = alloc_pages(order, zeroed);
    if (!pa) {
        group->release_kernel(bytes, kind);
        return 0;
    }
    auto* const page = pa_to_page(pa);
    page->flags |= MINIOS_MM_PAGE_CHARGED_MASK;
    page->slab.owner = group;
    page->slab.charge_kind = kind;
    return pa;
}

void free_pages(paddr_t pa, usize order) {
    if (pa == 0 || order > MINIOS_MM_BUDDY_MAX_ORDER) {
        return;
    }
    const auto size = MINIOS_MM_PAGE_SIZE_BYTES << order;
    KASSERT((pa & (size - 1)) == 0, "misaligned block address");
    auto* const page = g_index.find(pa);
    KASSERT(page != nullptr, "free outside RAM");
    // 当前调用者独占此块，在进入伙伴锁之前归还配额，避免最后一次引用释放重入。
    if (page->flags & MINIOS_MM_PAGE_CHARGED_MASK) {
        page->slab.owner->release_kernel(size, page->slab.charge_kind);
    }
    sync::IrqLockGuard guard(g_lock);
    KASSERT(!page->is_reserved(), "free of reserved page");
    KASSERT(!page->is_free(), "double free");
    KASSERT(page->order == order, "wrong Buddy order");

    page->flags = 0;
    new (&page->slab) SlabMetadata{};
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

u32 get_page(paddr_t pa) {
    auto* const page = pa_to_page(pa);
    KASSERT(page != nullptr, "get_page invalid physical address");
    return page->refcount.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER) + 1;
}

u32 put_page(paddr_t pa) {
    auto* const page = pa_to_page(pa);
    KASSERT(page != nullptr, "put_page invalid physical address");
    const auto prev = page->refcount.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    KASSERT(prev > 0, "put_page refcount underflow");
    if (prev == 1) {
        free_pages(pa, 0);
        return 0;
    }
    return prev - 1;
}

HugePoolStats hugetlb_pool() {
    sync::IrqLockGuard guard(g_lock);
    return g_huge;
}

bool set_hugetlb_overcommit(u64 pages) {
    if (pages > MINIOS_MM_HUGETLB_POOL_LIMIT) {
        return false;
    }
    sync::IrqLockGuard guard(g_lock);
    g_huge.overcommit = pages;
    return true;
}

bool set_hugetlb_persistent(u64 pages) {
    if (pages > MINIOS_MM_HUGETLB_POOL_LIMIT) {
        return false;
    }
    sync::IrqLockGuard guard(g_lock);
    while (g_huge.total < pages) {
        const auto pa = take_block(MINIOS_MM_BUDDY_HUGE_ORDER);
        if (!pa) {
            break;
        }
        auto* const page = g_index.find(pa);
        g_huge_idle.push_back(&page->link);
        ++g_huge.idle;
        ++g_huge.total;
    }
    while (g_huge.total > pages && g_huge.idle) {
        auto* const page = lib::container_of(g_huge_idle.pop_front(), &Page::link);
        --g_huge.idle;
        --g_huge.total;
        page->refcount.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        coalesce(page, g_index.address(*page), MINIOS_MM_BUDDY_HUGE_ORDER);
    }
    g_huge.persistent = pages < g_huge.total ? pages : g_huge.total;
    return true;
}

namespace {
Page* take_hugetlb_locked() {
    if (auto* const link = g_huge_idle.pop_front()) {
        --g_huge.idle;
        return lib::container_of(link, &Page::link);
    }
    if (g_huge.total >= MINIOS_MM_HUGETLB_POOL_LIMIT || g_huge.total >= g_huge.persistent + g_huge.overcommit) {
        return nullptr;
    }
    const auto pa = take_block(MINIOS_MM_BUDDY_HUGE_ORDER);
    if (!pa) {
        return nullptr;
    }
    ++g_huge.total;
    return g_index.find(pa);
}

void return_hugetlb_locked(Page& page) {
    if (g_huge.total > g_huge.persistent) {
        --g_huge.total;
        page.refcount.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        coalesce(&page, g_index.address(page), MINIOS_MM_BUDDY_HUGE_ORDER);
        return;
    }
    page.refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_huge_idle.push_back(&page.link);
    ++g_huge.idle;
}

void drain_subpool_locked(HugeSubpool& pool) {
    while (auto* const link = pool.reserved.pop_front()) {
        return_hugetlb_locked(*lib::container_of(link, &Page::link));
    }
}
}  // namespace

HugeSubpool* create_hugetlb_subpool(u64 maximum, u64 minimum) {
    if (minimum > maximum || minimum > MINIOS_MM_HUGETLB_POOL_LIMIT) {
        return nullptr;
    }
    lib::ScopedOwner<HugeSubpool> pool(new HugeSubpool{});
    if (!pool) {
        return nullptr;
    }
    pool->maximum = maximum;
    pool->minimum = minimum;
    sync::IrqLockGuard guard(g_lock);
    for (u64 i = 0; i < minimum; ++i) {
        auto* const page = take_hugetlb_locked();
        if (!page) {
            drain_subpool_locked(*pool);
            return nullptr;
        }
        pool->reserved.push_back(&page->link);
    }
    return pool.release();
}

HugeSubpool* retain_hugetlb_subpool(HugeSubpool* pool) {
    if (pool) {
        pool->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    return pool;
}

void put_hugetlb_subpool(HugeSubpool* pool) {
    if (!pool || pool->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER) != 1) {
        return;
    }
    lib::ScopedOwner<HugeSubpool> last(pool);
    sync::IrqLockGuard guard(g_lock);
    constexpr char MINIOS_MM_HUGETLB_OUTSTANDING_ERROR[] = "hugetlb mount still has outstanding blocks";
    KASSERT(!pool->used, MINIOS_MM_HUGETLB_OUTSTANDING_ERROR);
    drain_subpool_locked(*pool);
}

u64 hugetlb_subpool_used(const HugeSubpool& pool) {
    sync::IrqLockGuard guard(g_lock);
    return pool.used;
}

Page* take_hugetlb(HugeSubpool* pool) {
    sync::IrqLockGuard guard(g_lock);
    if (pool && pool->used >= pool->maximum) {
        return nullptr;
    }
    auto* const link = pool ? pool->reserved.pop_front() : nullptr;
    auto* const page = link ? lib::container_of(link, &Page::link) : take_hugetlb_locked();
    if (!page) {
        return nullptr;
    }
    if (pool) {
        ++pool->used;
    }
    page[1].subpool = retain_hugetlb_subpool(pool);
    return page;
}

void mark_hugetlb_resident() {
    sync::IrqLockGuard guard(g_lock);
    KASSERT(g_huge.resident < g_huge.total - g_huge.idle, "hugetlb charge without reservation");
    ++g_huge.resident;
}

static void recycle_hugetlb(Page& page) {
    const auto& charge = page.hugetlb;
    const auto resident = charge.resident != nullptr;
    auto& tail = (&page)[1];
    lib::ScopedOwner<HugeSubpool, put_hugetlb_subpool> pool(tail.subpool);
    new (&tail.slab) SlabMetadata{};
    proc::container::release_hugetlb(charge.reservation, charge.resident, resident && charge.accounted);
    // Releasing the charge can destroy a cgroup. Do it before g_lock.
    sync::IrqLockGuard guard(g_lock);
    if (resident) {
        KASSERT(g_huge.resident, "hugetlb resident underflow");
        --g_huge.resident;
    }
    page.flags = 0;
    new (&page.slab) SlabMetadata{};
    if (pool) {
        constexpr char MINIOS_MM_HUGETLB_QUOTA_ERROR[] = "hugetlb mount charge underflow";
        KASSERT(pool->used, MINIOS_MM_HUGETLB_QUOTA_ERROR);
        --pool->used;
        if (pool->used < pool->minimum) {
            page.refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            pool->reserved.push_back(&page.link);
            return;
        }
    }
    return_hugetlb_locked(page);
}

u32 put_huge_page(paddr_t pa) {
    auto* const page = pa_to_page(pa);
    KASSERT(page != nullptr, "put_huge_page invalid physical address");
    const auto prev = page->refcount.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    KASSERT(prev > 0, "put_huge_page refcount underflow");
    if (prev == 1) {
        if (page->is_hugetlb()) {
            recycle_hugetlb(*page);
            return 0;
        }
        page->flags &= ~MINIOS_MM_PAGE_HUGE_MASK;
        free_pages(pa, MINIOS_MM_BUDDY_HUGE_ORDER);
        return 0;
    }
    return prev - 1;
}

void split_compound_huge_page(paddr_t pa) {
    Page* head = pa_to_page(pa);
    KASSERT(head != nullptr, "split_compound_huge_page invalid pa");
    sync::IrqLockGuard guard(g_lock);
    u32 refs = head->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (refs == 0) {
        refs = 1;
    }
    for (usize i = 0; i < (1ULL << MINIOS_MM_BUDDY_HUGE_ORDER); ++i) {
        Page* p = head + i;
        p->order = 0;
        // 尾页描述符可能保留此前分配的用途，拆分后一律是独立匿名页。
        p->flags = 0;
        p->refcount.store(refs, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }
}

BuddyStats stats() {
    sync::IrqLockGuard guard(g_lock);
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
