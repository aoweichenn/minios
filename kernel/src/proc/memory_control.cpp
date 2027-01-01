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
};

bool charge_resident(Cgroup& owner, u64 amount, ResidentKind kind) {
    const MemoryPath path(owner);
    auto pages = amount;
    const auto kernel = kind == ResidentKind::MINIOS_PROC_MEMORY_CHARGE_KERNEL;
    if (kernel) {
        if (amount > UINT64_MAX - owner.kernel_bytes) {
            reject_memory(owner);
            return false;
        }
        pages = pages_for(owner.kernel_bytes + amount) - pages_for(owner.kernel_bytes);
    }
    for (auto* cursor = &owner; cursor; cursor = cursor->memory_parent) {
        const auto used = cursor->memory_current_pages;
        const auto limit = cursor->memory_max_pages;
        if (used > limit || pages > limit - used) {
            if (kind != ResidentKind::MINIOS_PROC_MEMORY_CHARGE_THP) {
                reject_memory(*cursor);
            }
            return false;
        }
        if (kernel && amount > UINT64_MAX - cursor->memory_slab_bytes) {
            reject_memory(*cursor);
            return false;
        }
    }
    if (kernel) {
        owner.kernel_bytes += amount;
        container::get_cgroup(&owner);
    }
    const auto local = local_events();
    u64 high_events = 0;
    bool swap_high = false;
    for (auto* cursor = &owner; cursor; cursor = cursor->memory_parent) {
        cursor->memory_current_pages += pages;
        if (kernel) {
            cursor->memory_slab_bytes += amount;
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

void release_resident(Cgroup& owner, u64 amount, ResidentKind kind) {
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
            KASSERT(amount <= cursor->memory_slab_bytes, "unbalanced slab charge");
            KASSERT(pages <= cursor->memory_kernel_pages, "unbalanced kernel pages");
            cursor->memory_slab_bytes -= amount;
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

bool Cgroup::charge_kernel(u64 bytes) {
    return charge_resident(*this, bytes, ResidentKind::MINIOS_PROC_MEMORY_CHARGE_KERNEL);
}

void Cgroup::release_kernel(u64 bytes) {
    release_resident(*this, bytes, ResidentKind::MINIOS_PROC_MEMORY_CHARGE_KERNEL);
    container::destroy_cgroup(this);
}

bool Cgroup::try_charge_memory(u64 pages, bool hugetlb) {
    return charge_resident(*this, pages,
                           hugetlb ? ResidentKind::MINIOS_PROC_MEMORY_CHARGE_HUGETLB
                                   : ResidentKind::MINIOS_PROC_MEMORY_CHARGE_USER);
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

void Cgroup::uncharge_swap(u64 pages) {
    const MemoryPath path(*this);
    for (auto* cursor = this; cursor; cursor = cursor->memory_parent) {
        KASSERT(pages <= cursor->memory_swap_current_pages, "unbalanced swap charge");
        cursor->memory_swap_current_pages -= pages;
    }
}

void Cgroup::note_swap_fail() {
    const MemoryPath path(*this);
    swap_failure(*this, nullptr);
}
}  // namespace proc
