#include <arch/percpu.hpp>
#include <lib/panic.hpp>
#include <mm/page.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>
#include <sched/task.hpp>
#include <sync/spinlock.hpp>

namespace proc {
namespace {
// The immutable owner chain is pinned by the leaf. No registry lock: faults
// and allocator calls can arrive with the registry already held. Acquire in
// root-to-leaf order, release in reverse, and never allocate while locked.
class MemoryPath {
public:
    explicit MemoryPath(Cgroup& owner) {
        for (auto* cursor = &owner; cursor; cursor = cursor->memory_parent) {
            KASSERT(this->count_ <= MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT, "memory hierarchy too deep");
            this->groups_[this->count_++] = cursor;
        }
        for (auto i = this->count_; i; --i) {
            (void)this->groups_[i - 1]->lock.lock_irqsave();
        }
    }

    ~MemoryPath() {
        for (usize i = 0; i < this->count_; ++i) {
            this->groups_[i]->lock.unlock_irqrestore(false);
        }
    }
    MemoryPath(const MemoryPath&) = delete;
    MemoryPath& operator=(const MemoryPath&) = delete;

private:
    arch::IrqGuard irq_{};
    Cgroup* groups_[MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT + 1]{};
    usize count_ = 0;
};

constexpr u64 pages_for(u64 bytes) {
    return bytes / mm::MINIOS_MM_PAGE_SIZE_BYTES + (bytes % mm::MINIOS_MM_PAGE_SIZE_BYTES != 0);
}

bool local_events() {
    return (container::cgroup_mount_flags() & MINIOS_PROC_CONTAINER_MOUNT_MEMORY_LOCALEVENTS_FLAG) != 0;
}

void note_excess(Cgroup& owner, u64 pages, bool memory, bool swap) {
    if (!pages || !(memory || swap)) {
        return;
    }
    auto* const task = sched::current();
    if (!task || task->allocation_group != &owner) {
        return;
    }
    if (!task->process || !task->mm) {
        return;
    }
    if (arch::current_cpu().irq_depth) {
        return;
    }
    constexpr u64 MINIOS_PROC_MEMORY_HIGH_BATCH_PAGES = 64;
    const auto batch = pages > MINIOS_PROC_MEMORY_HIGH_BATCH_PAGES ? pages : MINIOS_PROC_MEMORY_HIGH_BATCH_PAGES;
    const auto add = [batch](u64& pending) { pending = batch > UINT64_MAX - pending ? UINT64_MAX : pending + batch; };
    if (memory) {
        add(task->memory_high_over_pages);
    }
    if (swap) {
        add(task->swap_high_over_pages);
    }
}

void reject_memory(Cgroup& limiting) {
    ++limiting.memory_oom_rejects;
    const auto local = local_events();
    for (auto* cursor = &limiting; cursor; cursor = cursor->memory_parent) {
        ++cursor->memory_max_events;
        if (local) {
            break;
        }
    }
}

void update_peak(u64 usage, u64& lifetime, u64& since_reset) {
    if (usage > lifetime) {
        lifetime = usage;
    }
    if (usage > since_reset) {
        since_reset = usage;
    }
}

enum class ResidentKind : u8 {
    MINIOS_PROC_MEMORY_CHARGE_USER,
    MINIOS_PROC_MEMORY_CHARGE_KERNEL,
    MINIOS_PROC_MEMORY_CHARGE_HUGETLB,
    MINIOS_PROC_MEMORY_CHARGE_THP,
    MINIOS_PROC_MEMORY_CHARGE_ZSWAP,
};

u64& category_bytes(Cgroup& group, mm::KernelPageKind kind) {
    using enum mm::KernelPageKind;
    auto& classes = group.memory_classes;
    switch (kind) {
        case MINIOS_MM_KERNEL_PAGE_SLAB: {
            return group.memory_slab_bytes;
        }
        case MINIOS_MM_KERNEL_PAGE_STACK: {
            return classes.stack_bytes;
        }
        case MINIOS_MM_KERNEL_PAGE_TABLE: {
            return classes.table_bytes;
        }
        case MINIOS_MM_KERNEL_PAGE_CACHE: {
            return classes.cache_bytes;
        }
        case MINIOS_MM_KERNEL_PAGE_SHMEM_CACHE: {
            return classes.shmem_cache_bytes;
        }
        case MINIOS_MM_KERNEL_PAGE_SHMEM_BACKING: {
            return classes.shmem_backing_bytes;
        }
        case MINIOS_MM_KERNEL_PAGE_SHMEM_HUGE: {
            return classes.shmem_huge_bytes;
        }
    }
    KPANIC("unknown kernel charge category");
}

bool charge_resident(Cgroup& owner, u64 amount, ResidentKind kind,
                     mm::KernelPageKind category = mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_SLAB,
                     Cgroup** refused = nullptr) {
    const MemoryPath path(owner);
    auto pages = amount;
    const auto compressed = kind == ResidentKind::MINIOS_PROC_MEMORY_CHARGE_ZSWAP;
    const auto kernel = kind == ResidentKind::MINIOS_PROC_MEMORY_CHARGE_KERNEL;
    if (kernel || compressed) {
        if (amount > UINT64_MAX - owner.kernel_bytes) {
            reject_memory(owner);
            return false;
        }
        pages = pages_for(owner.kernel_bytes + amount) - pages_for(owner.kernel_bytes);
    }
    for (auto* cursor = &owner; cursor; cursor = cursor->memory_parent) {
        // Linux tests the pool size before accepting the next object. The
        // last compressed object may straddle the page-aligned threshold.
        if (compressed && cursor->zswap.current_bytes >= cursor->zswap.max_bytes) {
            return false;
        }
        const auto used = cursor->memory_current_pages;
        const auto limit = cursor->memory_max_pages;
        if (used > limit || pages > limit - used) {
            if (refused) {
                *refused = cursor;
            }
            if (!compressed && kind != ResidentKind::MINIOS_PROC_MEMORY_CHARGE_THP) {
                reject_memory(*cursor);
            }
            return false;
        }
        if (kernel || compressed) {
            const auto& classes = cursor->memory_classes;
            const auto total = cursor->memory_slab_bytes + classes.stack_bytes + classes.table_bytes +
                               classes.file_bytes() + cursor->zswap.current_bytes;
            if (amount > UINT64_MAX - total) {
                reject_memory(*cursor);
                return false;
            }
        }
    }
    if (kernel || compressed) {
        owner.kernel_bytes += amount;
    }
    if (kernel) {
        container::get_cgroup(&owner);
    }
    const auto local = local_events();
    u64 high_events = 0;
    bool swap_high = false;
    for (auto* cursor = &owner; cursor; cursor = cursor->memory_parent) {
        cursor->memory_current_pages += pages;
        if (compressed) {
            cursor->zswap.current_bytes += amount;
            ++cursor->zswap.pages;
            ++cursor->zswap.stores;
            cursor->memory_kernel_pages += pages;
        } else if (kernel) {
            category_bytes(*cursor, category) += amount;
            cursor->memory_kernel_pages += pages;
        } else if (kind == ResidentKind::MINIOS_PROC_MEMORY_CHARGE_HUGETLB) {
            cursor->memory_hugetlb_pages += pages;
        }
        const auto current = cursor->memory_current_pages;
        update_peak(current, cursor->memory_peak_pages, cursor->memory_peak_local_pages);
        const auto above = cursor->memory_high_set && current > cursor->memory_high_pages;
        if (pages && above) {
            ++cursor->memory_high_events_local;
            ++high_events;
        }
        cursor->memory_high_events += local ? static_cast<u64>(pages && above) : high_events;
        if (cursor->memory_swap_high_set && cursor->memory_swap_current_pages > cursor->memory_swap_high_pages) {
            swap_high = true;
        }
    }
    // A single allocation arms one batch even if multiple domains exceeded high.
    note_excess(owner, pages, high_events != 0, swap_high);
    return true;
}

void release_resident(Cgroup& owner, u64 amount, ResidentKind kind,
                      mm::KernelPageKind category = mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_SLAB) {
    const MemoryPath path(owner);
    auto pages = amount;
    if (kind == ResidentKind::MINIOS_PROC_MEMORY_CHARGE_KERNEL) {
        KASSERT(amount <= owner.kernel_bytes, "unbalanced kernel charge");
        pages = pages_for(owner.kernel_bytes) - pages_for(owner.kernel_bytes - amount);
        owner.kernel_bytes -= amount;
    }
    for (auto* cursor = &owner; cursor; cursor = cursor->memory_parent) {
        KASSERT(pages <= cursor->memory_current_pages, "unbalanced resident charge");
        cursor->memory_current_pages -= pages;
        if (kind == ResidentKind::MINIOS_PROC_MEMORY_CHARGE_KERNEL) {
            auto& bytes = category_bytes(*cursor, category);
            KASSERT(amount <= bytes, "unbalanced kernel charge category");
            KASSERT(pages <= cursor->memory_kernel_pages, "unbalanced kernel pages");
            bytes -= amount;
            cursor->memory_kernel_pages -= pages;
        } else if (kind == ResidentKind::MINIOS_PROC_MEMORY_CHARGE_HUGETLB) {
            KASSERT(pages <= cursor->memory_hugetlb_pages, "unbalanced hugetlb memory charge");
            cursor->memory_hugetlb_pages -= pages;
        }
    }
}

void swap_failure(Cgroup& owner, const Cgroup* limiting) {
    const auto local = local_events();
    bool over = false;
    for (auto* cursor = &owner; cursor; cursor = cursor->memory_parent) {
        over = over || cursor == limiting;
        if (!local || cursor == &owner) {
            ++cursor->memory_swap_fail_events;
        }
        if (local ? cursor == limiting : over) {
            ++cursor->memory_swap_max_events;
        }
    }
}
}  // namespace

bool Cgroup::charge_kernel(u64 bytes, mm::KernelPageKind kind) {
    return charge_resident(*this, bytes, ResidentKind::MINIOS_PROC_MEMORY_CHARGE_KERNEL, kind);
}

void Cgroup::release_kernel(u64 bytes, mm::KernelPageKind kind) {
    release_resident(*this, bytes, ResidentKind::MINIOS_PROC_MEMORY_CHARGE_KERNEL, kind);
    container::destroy_cgroup(this);
}

void Cgroup::change_cache_state(CacheState from, CacheState to) {
    using enum CacheState;
    const MemoryPath path(*this);
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        auto& classes = cursor->memory_classes;
        if (from != MINIOS_PROC_MEMORY_CACHE_CLEAN) {
            auto& bytes = from == MINIOS_PROC_MEMORY_CACHE_DIRTY ? classes.dirty_bytes : classes.writeback_bytes;
            KASSERT(bytes >= mm::MINIOS_MM_PAGE_SIZE_BYTES, "unbalanced cache state");
            bytes -= mm::MINIOS_MM_PAGE_SIZE_BYTES;
        }
        if (to != MINIOS_PROC_MEMORY_CACHE_CLEAN) {
            auto& bytes = to == MINIOS_PROC_MEMORY_CACHE_DIRTY ? classes.dirty_bytes : classes.writeback_bytes;
            bytes += mm::MINIOS_MM_PAGE_SIZE_BYTES;
        }
    }
}

void Cgroup::change_cache_lru(mm::CacheLru from, mm::CacheLru to) {
    using enum mm::CacheLru;
    const MemoryPath path(*this);
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        auto& classes = cursor->memory_classes;
        if (from != MINIOS_MM_CACHE_LRU_INACTIVE) {
            auto& bytes = from == MINIOS_MM_CACHE_LRU_ACTIVE ? classes.active_file_bytes : classes.unevictable_bytes;
            KASSERT(bytes >= mm::MINIOS_MM_PAGE_SIZE_BYTES, "unbalanced cache LRU charge");
            bytes -= mm::MINIOS_MM_PAGE_SIZE_BYTES;
        }
        if (to != MINIOS_MM_CACHE_LRU_INACTIVE) {
            auto& bytes = to == MINIOS_MM_CACHE_LRU_ACTIVE ? classes.active_file_bytes : classes.unevictable_bytes;
            bytes += mm::MINIOS_MM_PAGE_SIZE_BYTES;
        }
    }
}

void Cgroup::change_mapped_pages(const mm::MappedPages& pages, bool added) {
    if (!pages.cached() && !pages.thp_pages) {
        return;
    }
    const auto update = [added](u64& total, u64 delta) {
        if (added) {
            total += delta;
        } else {
            KASSERT(total >= delta, "unbalanced RSS classification");
            total -= delta;
        }
    };
    const MemoryPath path(*this);
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        update(cursor->mapped.file_pages, pages.file_pages);
        update(cursor->mapped.shmem_pages, pages.shmem_pages);
        update(cursor->mapped.thp_pages, pages.thp_pages);
    }
}

void Cgroup::change_inactive_anon(u64 pages, bool added) {
    const MemoryPath path(*this);
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        auto& inactive = cursor->inactive_anon_pages;
        if (added) {
            inactive += pages;
        } else {
            KASSERT(inactive >= pages, "unbalanced inactive anonymous charge");
            inactive -= pages;
        }
    }
}

u64 Cgroup::record_eviction(bool reclaimed_shadow_node) {
    const MemoryPath path(*this);
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        ++cursor->nonresident_age;
        if (reclaimed_shadow_node) {
            ++cursor->vm_events.shadow_reclaims;
        }
    }
    return this->nonresident_age;
}

bool Cgroup::record_refault(RefaultKind kind, u64 owner_id, u64 age, bool was_active) {
    const MemoryPath path(*this);
    const auto file = kind != RefaultKind::MINIOS_PROC_MEMORY_REFAULT_ANON;
    const auto& classes = this->memory_classes;
    const auto rss = this->memory_current_pages - this->memory_kernel_pages - this->memory_hugetlb_pages;
    const auto anonymous = rss - this->mapped.cached();
    const auto cache = classes.active_file_bytes + classes.inactive_file_bytes();
    // Count intervening evictions and reactivations, not wall time. The
    // faulting page is charged before publication. Uncharged root pages
    // still have an immediate refault window of one page.
    const auto window = anonymous + cache / mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto distance = this->nonresident_age - age;
    const auto eligible = owner_id == this->id && kind != RefaultKind::MINIOS_PROC_MEMORY_REFAULT_LOCKED_FILE;
    const auto recent = eligible && (!distance || distance < window);
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        auto& events = file ? cursor->vm_events.file : cursor->vm_events.anon;
        ++events.refaults;
        if (recent) {
            ++cursor->nonresident_age;
            ++events.activations;
            if (was_active) {
                ++events.restores;
            }
        }
    }
    return recent;
}

bool Cgroup::try_charge_memory(u64 pages, bool hugetlb, Cgroup** refused) {
    if (refused) {
        *refused = nullptr;
    }
    const auto kind =
        hugetlb ? ResidentKind::MINIOS_PROC_MEMORY_CHARGE_HUGETLB : ResidentKind::MINIOS_PROC_MEMORY_CHARGE_USER;
    return charge_resident(*this, pages, kind, mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_SLAB, refused);
}

bool Cgroup::try_charge_transparent_huge(u64 pages) {
    return charge_resident(*this, pages, ResidentKind::MINIOS_PROC_MEMORY_CHARGE_THP);
}

void Cgroup::uncharge_memory(u64 pages, bool hugetlb) {
    release_resident(*this, pages,
                     hugetlb ? ResidentKind::MINIOS_PROC_MEMORY_CHARGE_HUGETLB
                             : ResidentKind::MINIOS_PROC_MEMORY_CHARGE_USER);
}

bool Cgroup::try_charge_swap(u64 pages) {
    const MemoryPath path(*this);
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        const auto used = cursor->memory_swap_current_pages;
        const auto limit = cursor->memory_swap_max_set ? cursor->memory_swap_max_pages : UINT64_MAX;
        if (used > limit || pages > limit - used) {
            swap_failure(*this, cursor);
            return false;
        }
    }
    const auto local = local_events();
    u64 high_events = 0;
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        cursor->memory_swap_current_pages += pages;
        const auto current = cursor->memory_swap_current_pages;
        update_peak(current, cursor->memory_swap_peak_pages, cursor->memory_swap_peak_local_pages);
        const auto above = cursor->memory_swap_high_set && current > cursor->memory_swap_high_pages;
        if (pages && above) {
            ++high_events;
        }
        cursor->memory_swap_high_events += local ? static_cast<u64>(pages && above) : high_events;
    }
    note_excess(*this, pages, false, high_events != 0);
    return true;
}

bool Cgroup::try_charge_zswap(u64 compressed_bytes) {
    return compressed_bytes && charge_resident(*this, compressed_bytes, ResidentKind::MINIOS_PROC_MEMORY_CHARGE_ZSWAP);
}

bool Cgroup::swap_writeback_allowed() {
    const MemoryPath path(*this);
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        if (!cursor->zswap.writeback) {
            return false;
        }
    }
    return true;
}

void Cgroup::note_zswap_load() {
    const MemoryPath path(*this);
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        ++cursor->zswap.loads;
    }
}

void Cgroup::uncharge_swap(u64 swap_pages, u64 compressed_bytes) {
    const MemoryPath path(*this);
    KASSERT(!compressed_bytes || swap_pages == 1, "compressed slot release must be singular");
    KASSERT(compressed_bytes <= this->kernel_bytes, "unbalanced zswap allocation");
    const auto pages = pages_for(this->kernel_bytes) - pages_for(this->kernel_bytes - compressed_bytes);
    this->kernel_bytes -= compressed_bytes;
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        KASSERT(cursor->memory_swap_current_pages >= swap_pages, "unbalanced swap charge");
        cursor->memory_swap_current_pages -= swap_pages;
        if (compressed_bytes) {
            auto& state = cursor->zswap;
            KASSERT(state.pages && state.current_bytes >= compressed_bytes, "unbalanced compressed slot");
            KASSERT(cursor->memory_kernel_pages >= pages, "unbalanced zswap charge");
            --state.pages;
            state.current_bytes -= compressed_bytes;
            cursor->memory_kernel_pages -= pages;
            cursor->memory_current_pages -= pages;
        }
    }
}

void Cgroup::note_swap_fail() {
    const MemoryPath path(*this);
    swap_failure(*this, nullptr);
}

namespace container {
void note_page_fault(Cgroup* owner, PageFaultKind kind) {
    using enum PageFaultKind;
    auto* const group = owner ? owner : root_cgroup();
    const MemoryPath path(*group);
    for (auto* cursor = group; cursor; cursor = cursor->memory_parent) {
        auto& events = cursor->vm_events;
        ++events.faults;
        if (kind == MINIOS_PROC_MEMORY_FAULT_SWAP_IN) {
            ++events.swap_ins;
            ++events.major_faults;
        } else if (kind == MINIOS_PROC_MEMORY_FAULT_FILE_READ) {
            ++events.major_faults;
        } else if (kind == MINIOS_PROC_MEMORY_FAULT_THP) {
            ++events.thp_faults;
        }
    }
}

void note_swap_out(Cgroup* owner) {
    auto* const group = owner ? owner : root_cgroup();
    const MemoryPath path(*group);
    for (auto* cursor = group; cursor; cursor = cursor->memory_parent) {
        ++cursor->vm_events.swap_outs;
    }
}

ReclaimEvents& MemoryReclaim::counters(Cgroup& group) const {
    auto& events = group.vm_events;
    if (this->mode_ == mm::ReclaimMode::MINIOS_MM_RECLAIM_PROACTIVE_MODE) {
        return events.proactive;
    }
    return this->mode_ == mm::ReclaimMode::MINIOS_MM_RECLAIM_BACKGROUND_MODE ? events.background : events.direct;
}

void MemoryReclaim::note_scan(Cgroup* owner) const {
    auto* const group = owner ? owner : root_cgroup();
    const MemoryPath path(*group);
    for (auto* cursor = group; cursor; cursor = cursor->memory_parent) {
        ++this->counters(*cursor).scanned;
    }
}

void MemoryReclaim::note_eviction(Cgroup* owner) const {
    auto* const group = owner ? owner : root_cgroup();
    const MemoryPath path(*group);
    const auto local = this->reclaim_low_ && local_events();
    for (auto* cursor = group; cursor; cursor = cursor->memory_parent) {
        ++this->counters(*cursor).stolen;
        if (this->reclaim_low_ && (!local || cursor == group)) {
            ++cursor->memory_low_events;
        }
    }
    if (this->reclaim_low_) {
        ++group->memory_low_events_local;
    }
}
}  // namespace container
}  // namespace proc
