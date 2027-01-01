#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <lib/atomic.hpp>
#include <lib/new.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/detail/hugetlb.hpp>
#include <mm/detail/vma_flags.hpp>
#include <mm/vma.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>
#include <sched/task.hpp>
#include <sync/spinlock.hpp>

namespace mm::detail {
// Anonymous objects use inherited virtual addresses; named objects use
// file offsets. Only allocated blocks need a slot, even for sparse
// NORESERVE mappings. The global reservation budget bounds this table.
struct SharedHugeObject {
    struct Slot {
        vaddr_t base = 0;
        Page* page = nullptr;
    };
    lib::Atomic<u32> refs{1};
    lib::ScopedOwner<HugeSubpool, buddy::put_hugetlb_subpool> pool{nullptr};
    sync::IrqSpinLock lock;
    u64 size_bytes = UINT64_MAX;
    Slot slots[MINIOS_MM_HUGETLB_POOL_LIMIT]{};
    usize count = 0;
};

namespace {
constexpr usize MINIOS_MM_HUGETLB_BLOCK_BYTES = sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
constexpr u64 MINIOS_MM_HUGETLB_PRESENT_FLAGS =
    sv39::MINIOS_MM_PTE_VALID_MASK | sv39::MINIOS_MM_PTE_ACCESSED_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK;

sched::Task* charging_task(const MmStruct& space) {
    auto* const task = sched::current();
    return task && task->mm == &space ? task : nullptr;
}

Page* reserve_block(MmStruct& space, vaddr_t address, HugeSubpool* pool) {
    auto* const owner = proc::container::reserve_hugetlb(charging_task(space), space.group);
    if (!owner) {
        return nullptr;
    }
    auto* const page = buddy::take_hugetlb(pool);
    if (!page) {
        proc::container::release_hugetlb(owner, nullptr, false);
        return nullptr;
    }
    page->flags = MINIOS_MM_PAGE_HUGE_MASK | MINIOS_MM_PAGE_PINNED_MASK;
    new (&page->hugetlb) HugeTlbMetadata{owner, nullptr, {address}};
    return page;
}

void release_block(Page* page) {
    buddy::put_huge_page(buddy::page_to_pa(page));
}

void put_shared(SharedHugeObject* object) {
    if (!object || object->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER) != 1) {
        return;
    }
    for (usize index = 0; index < object->count; ++index) {
        release_block(object->slots[index].page);
    }
    delete object;
}

Page* activate(MmStruct& space, vaddr_t base, Page* reserved, HugeSubpool* pool) {
    lib::ScopedOwner<Page, release_block> fresh(reserved ? nullptr : reserve_block(space, base, pool));
    if (!reserved && !fresh) {
        return nullptr;
    }
    bool accounted = false;
    auto* const resident = proc::container::fault_hugetlb(charging_task(space), space.group, accounted);
    if (!resident) {
        return nullptr;
    }
    auto* const page = reserved ? reserved : fresh.release();
    page->hugetlb.resident = resident;
    page->hugetlb.accounted = accounted;
    buddy::mark_hugetlb_resident();
    return page;
}

Page* materialize(MmStruct& space, vaddr_t base, HugeSubpool* pool) {
    auto& list = space.hugetlb_reservations;
    for (auto* link = list.next; link != &list; link = link->next) {
        auto* const page = lib::container_of(link, &Page::link);
        if (page->hugetlb.address == base) {
            auto* const active = activate(space, base, page, pool);
            if (active) {
                link->unlink();
            }
            return active;
        }
    }
    // A private fork does not inherit unused reservations. Its first touch
    // and COW faults follow the same path as MAP_NORESERVE.
    return activate(space, base, nullptr, pool);
}

void add_slot(SharedHugeObject& object, vaddr_t base, Page* page) {
    KASSERT(object.count < MINIOS_MM_HUGETLB_POOL_LIMIT, "shared huge page budget");
    object.slots[object.count] = {base, page};
    ++object.count;
}

Page* find_slot(const SharedHugeObject& object, u64 base) {
    for (usize index = 0; index < object.count; ++index) {
        if (object.slots[index].base == base) {
            return object.slots[index].page;
        }
    }
    return nullptr;
}

// Lock order: address space, backing object, charge owner. Only the
// first successful fault charges and zeroes a block. The object owns one
// reference independently of any installed PTE, including after DONTNEED.
Page* ensure_shared_locked(MmStruct& space, SharedHugeObject& object, u64 base) {
    auto* page = find_slot(object, base);
    if (!page || !page->hugetlb.resident) {
        const auto fresh = !page;
        page = activate(space, base, page, object.pool.get());
        if (!page) {
            return nullptr;
        }
        if (fresh) {
            add_slot(object, base, page);
        }
        memset(arch::direct_ptr<u8>(buddy::page_to_pa(page)), 0, MINIOS_MM_HUGETLB_BLOCK_BYTES);
    }
    return page;
}

void remove_slot(SharedHugeObject& object, usize index) {
    release_block(object.slots[index].page);
    --object.count;
    object.slots[index] = object.slots[object.count];
    object.slots[object.count] = {};
}

Page* private_block(MmStruct& space, vaddr_t base, Page* source, HugeSubpool* pool) {
    auto* const page = materialize(space, base, pool);
    if (!page) {
        return nullptr;
    }
    auto* const data = arch::direct_ptr<u8>(buddy::page_to_pa(page));
    if (source) {
        memcpy(data, arch::direct_ptr<const u8>(buddy::page_to_pa(source)), MINIOS_MM_HUGETLB_BLOCK_BYTES);
    } else {
        memset(data, 0, MINIOS_MM_HUGETLB_BLOCK_BYTES);
    }
    return page;
}

Page* fault_block(MmStruct& space, const VmArea& area, vaddr_t base, bool write, u64& flags) {
    auto* const object = area.shared_huge.get();
    if (!object) {
        return private_block(space, base, nullptr, nullptr);
    }
    const auto file = (area.flags & MINIOS_MM_VMA_FILE_MASK) != 0;
    const auto offset = file ? area.vm_pgoff * MINIOS_MM_PAGE_SIZE_BYTES + (base - area.start) : base;
    sync::IrqLockGuard guard(object->lock);
    if (offset >= object->size_bytes) {
        return nullptr;
    }
    if (area.flags & MINIOS_MM_VMA_SHARED_MASK) {
        flags |= sv39::MINIOS_MM_PTE_SHARED_HUGE_MASK;
        auto* const page = ensure_shared_locked(space, *object, offset);
        if (page) {
            buddy::get_page(buddy::page_to_pa(page));
        }
        return page;
    }
    // A private read can borrow a resident file block. A write must
    // consume this mapping's own reservation, never the file's.
    auto* const slot = find_slot(*object, offset);
    auto* const source = slot && slot->hugetlb.resident ? slot : nullptr;
    if (source && !write) {
        flags = (flags & ~sv39::MINIOS_MM_PTE_WRITE_MASK) | sv39::MINIOS_MM_PTE_COW_MASK;
        buddy::get_page(buddy::page_to_pa(source));
        return source;
    }
    return private_block(space, base, source, object->pool.get());
}
}  // namespace

SharedHugeRef::SharedHugeRef(const SharedHugeRef& other) : object_(other.object_) {
    if (this->object_) {
        this->object_->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

SharedHugeRef& SharedHugeRef::operator=(const SharedHugeRef& other) {
    if (this->object_ != other.object_) {
        if (other.object_) {
            other.object_->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
        put_shared(this->object_);
        this->object_ = other.object_;
    }
    return *this;
}

SharedHugeRef::~SharedHugeRef() {
    put_shared(this->object_);
}

bool SharedHugeRef::create(u64 size_bytes, HugeSubpool* pool) {
    if (this->object_) {
        return false;
    }
    this->object_ = new SharedHugeObject{};
    if (!this->object_) {
        return false;
    }
    this->object_->size_bytes = size_bytes;
    this->object_->pool.reset(buddy::retain_hugetlb_subpool(pool));
    return true;
}

usize SharedHugeRef::read(u64 offset, void* out, usize length) const {
    auto& object = *this->object_;
    sync::IrqLockGuard guard(object.lock);
    if (offset >= object.size_bytes) {
        return 0;
    }
    const auto available = object.size_bytes - offset;
    const auto bytes = length < available ? length : available;
    usize copied = 0;
    while (copied < bytes) {
        const auto within = offset % MINIOS_MM_HUGETLB_BLOCK_BYTES;
        const auto remaining = MINIOS_MM_HUGETLB_BLOCK_BYTES - within;
        const auto chunk = bytes - copied < remaining ? bytes - copied : remaining;
        auto* const slot = find_slot(object, offset - within);
        auto* const dst = static_cast<u8*>(out) + copied;
        if (slot && slot->hugetlb.resident) {
            memcpy(dst, arch::direct_ptr<const u8>(buddy::page_to_pa(slot)) + within, chunk);
        } else {
            memset(dst, 0, chunk);
        }
        copied += chunk;
        offset += chunk;
    }
    return copied;
}

bool SharedHugeRef::owns_block(paddr_t frame) const {
    if (!this->object_) {
        return false;
    }
    auto& object = *this->object_;
    sync::IrqLockGuard guard(object.lock);
    for (usize index = 0; index < object.count; ++index) {
        if (buddy::page_to_pa(object.slots[index].page) == frame) {
            return true;
        }
    }
    return false;
}

HugeFileUsage SharedHugeRef::usage() const {
    auto& object = *this->object_;
    sync::IrqLockGuard guard(object.lock);
    HugeFileUsage result{object.size_bytes, 0};
    for (usize index = 0; index < object.count; ++index) {
        if (object.slots[index].page->hugetlb.resident) {
            result.allocated_bytes += MINIOS_MM_HUGETLB_BLOCK_BYTES;
        }
    }
    return result;
}

void SharedHugeRef::resize(u64 size_bytes) {
    auto& object = *this->object_;
    sync::IrqLockGuard guard(object.lock);
    object.size_bytes = size_bytes;
    for (usize index = 0; index < object.count;) {
        if (object.slots[index].base < size_bytes) {
            ++index;
            continue;
        }
        remove_slot(object, index);
    }
}

bool SharedHugeRef::allocate(MmStruct& space, u64 start, u64 end, bool keep_size) {
    auto& object = *this->object_;
    const auto first = start - start % MINIOS_MM_HUGETLB_BLOCK_BYTES;
    for (auto base = first; base < end; base += MINIOS_MM_HUGETLB_BLOCK_BYTES) {
        sync::IrqLockGuard guard(object.lock);
        if (!ensure_shared_locked(space, object, base)) {
            return false;
        }
    }
    if (!keep_size) {
        sync::IrqLockGuard guard(object.lock);
        if (end > object.size_bytes) {
            object.size_bytes = end;
        }
    }
    return true;
}

void SharedHugeRef::punch(fs::Inode& inode, u64 start, u64 end) {
    auto& object = *this->object_;
    {
        sync::IrqLockGuard guard(object.lock);
        for (usize index = 0; index < object.count;) {
            const auto& slot = object.slots[index];
            const auto next = slot.base + MINIOS_MM_HUGETLB_BLOCK_BYTES;
            if (start <= slot.base && next <= end) {
                remove_slot(object, index);
                continue;
            }
            const auto overlap = start < next && end > slot.base;
            if (overlap && slot.page->hugetlb.resident) {
                const auto from = start > slot.base ? start - slot.base : 0;
                const auto to = end < next ? end - slot.base : MINIOS_MM_HUGETLB_BLOCK_BYTES;
                auto* const bytes = arch::direct_ptr<u8>(buddy::page_to_pa(slot.page));
                memset(bytes + from, 0, to - from);
            }
            ++index;
        }
    }
    // Faults take the address space lock before the backing lock. Drop the
    // latter before walking aliases; the old PTEs pin each removed page.
    constexpr auto MINIOS_MM_HUGETLB_BLOCK_MASK = MINIOS_MM_HUGETLB_BLOCK_BYTES - 1;
    const auto first = (start + MINIOS_MM_HUGETLB_BLOCK_MASK) & ~MINIOS_MM_HUGETLB_BLOCK_MASK;
    const auto last = end - end % MINIOS_MM_HUGETLB_BLOCK_BYTES;
    if (first < last) {
        invalidate_huge_mappings(inode, first, last);
    }
}

HugeReservations::~HugeReservations() {
    while (auto* link = this->pending_.pop_front()) {
        release_block(lib::container_of(link, &Page::link));
    }
}

bool HugeReservations::prepare(MmStruct& space, vaddr_t start, vaddr_t end, SharedHugeObject* backing, bool shared) {
    auto* const pool = backing ? backing->pool.get() : nullptr;
    for (auto va = start; va < end; va += MINIOS_MM_HUGETLB_BLOCK_BYTES) {
        if (shared && backing) {
            sync::IrqLockGuard guard(backing->lock);
            if (find_slot(*backing, va)) {
                continue;
            }
        }
        auto* const page = reserve_block(space, va, pool);
        if (!page) {
            return false;
        }
        this->pending_.push_back(&page->link);
    }
    return true;
}

void HugeReservations::commit(MmStruct& space, SharedHugeObject* shared) {
    while (auto* link = this->pending_.pop_front()) {
        if (shared) {
            auto* const page = lib::container_of(link, &Page::link);
            sync::IrqLockGuard guard(shared->lock);
            // A NORESERVE alias may have faulted while preparing the VMA.
            if (find_slot(*shared, page->hugetlb.address)) {
                release_block(page);
            } else {
                add_slot(*shared, page->hugetlb.address, page);
            }
        } else {
            space.hugetlb_reservations.push_back(link);
        }
    }
}

void discard_hugetlb_locked(MmStruct& space, vaddr_t start, vaddr_t end) {
    auto& list = space.hugetlb_reservations;
    for (auto* link = list.next; link != &list;) {
        auto* const page = lib::container_of(link, &Page::link);
        link = link->next;
        if (page->hugetlb.address >= start && page->hugetlb.address < end) {
            page->link.unlink();
            release_block(page);
        }
    }
}

bool install_hugetlb_locked(MmStruct& space, const VmArea& area, vaddr_t address, bool write) {
    const auto base = address & ~(MINIOS_MM_HUGETLB_BLOCK_BYTES - 1);
    paddr_t retired = 0;
    auto* const slot = sv39::prepare_megapage(space.page_table, base, retired);
    if (!slot) {
        return false;
    }
    if (retired) {
        arch::smp::tlb_shootdown_mask(space.cpu_mask);
        buddy::free_page(retired);
    }
    auto flags = vma_to_pte_flags(area.flags) | MINIOS_MM_HUGETLB_PRESENT_FLAGS;
    auto* const page = fault_block(space, area, base, write, flags);
    if (!page) {
        return false;
    }
    const auto pa = buddy::page_to_pa(page);
    *slot = sv39::pa_to_pte(pa, flags);
    arch::sfence_vma();
    space.hugetlb_pages.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    ++space.huge_faults;
    return true;
}

bool copy_hugetlb_locked(MmStruct& space, vaddr_t address, u64& pte, bool writable) {
    const auto base = address & ~(MINIOS_MM_HUGETLB_BLOCK_BYTES - 1);
    const auto old_pa = sv39::pte_to_pa(pte);
    auto pa = old_pa;
    if (buddy::pa_to_page(old_pa)->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) > 1) {
        const auto* const area = mm_find_vma(&space, base);
        if (!area) {
            return false;
        }
        auto* const backing = area->shared_huge.get();
        auto* const copy = materialize(space, base, backing ? backing->pool.get() : nullptr);
        if (!copy) {
            return false;
        }
        pa = buddy::page_to_pa(copy);
        memcpy(arch::direct_ptr<u8>(pa), arch::direct_ptr<const u8>(old_pa), MINIOS_MM_HUGETLB_BLOCK_BYTES);
    }
    auto flags = pte & sv39::MINIOS_MM_PTE_FLAGS_MASK;
    flags &= ~(sv39::MINIOS_MM_PTE_COW_MASK | sv39::MINIOS_MM_PTE_WRITE_MASK);
    if (writable) {
        flags |= sv39::MINIOS_MM_PTE_WRITE_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK;
    }
    pte = sv39::pa_to_pte(pa, flags);
    arch::smp::tlb_shootdown_mask(space.cpu_mask, base, MINIOS_MM_HUGETLB_BLOCK_BYTES);
    if (pa != old_pa) {
        buddy::put_huge_page(old_pa);
    }
    return true;
}
}  // namespace mm::detail
