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
// A shared anonymous mapping inherits its addresses across fork and
// splits. Only allocated blocks need a slot, even for sparse NORESERVE
// mappings. The global reservation budget bounds this table.
struct SharedHugeObject {
    struct Slot {
        vaddr_t base = 0;
        Page* page = nullptr;
    };
    lib::Atomic<u32> refs{1};
    sync::IrqSpinLock lock;
    Slot slots[proc::MINIOS_PROC_CONTAINER_HUGETLB_POOL_PAGES]{};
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

Page* reserve_block(MmStruct& space, vaddr_t address) {
    auto* const owner = proc::container::reserve_hugetlb(charging_task(space), space.group);
    if (!owner) {
        return nullptr;
    }
    const auto pa = buddy::alloc_pages(sv39::MINIOS_MM_SV39_INDEX_BITS);
    if (!pa) {
        proc::container::release_hugetlb(owner, nullptr, false);
        return nullptr;
    }
    auto* const page = buddy::pa_to_page(pa);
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

Page* activate(MmStruct& space, vaddr_t base, Page* reserved) {
    lib::ScopedOwner<Page, release_block> fresh(reserved ? nullptr : reserve_block(space, base));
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
    return page;
}

Page* materialize(MmStruct& space, vaddr_t base) {
    auto& list = space.hugetlb_reservations;
    for (auto* link = list.next; link != &list; link = link->next) {
        auto* const page = lib::container_of(link, &Page::link);
        if (page->hugetlb.address == base) {
            auto* const active = activate(space, base, page);
            if (active) {
                link->unlink();
            }
            return active;
        }
    }
    // A private fork does not inherit unused reservations. Its first touch
    // and COW faults follow the same path as MAP_NORESERVE.
    return activate(space, base, nullptr);
}

void add_slot(SharedHugeObject& object, vaddr_t base, Page* page) {
    KASSERT(object.count < proc::MINIOS_PROC_CONTAINER_HUGETLB_POOL_PAGES, "shared huge page budget");
    object.slots[object.count] = {base, page};
    ++object.count;
}

// Lock order: address space, anonymous object, charge owner. Only the
// first successful fault charges and zeroes a block. The object owns one
// reference independently of any installed PTE, including after DONTNEED.
Page* map_shared(MmStruct& space, SharedHugeObject& object, vaddr_t base) {
    sync::IrqLockGuard guard(object.lock);
    Page* page = nullptr;
    for (usize index = 0; index < object.count; ++index) {
        if (object.slots[index].base == base) {
            page = object.slots[index].page;
            break;
        }
    }
    if (!page || !page->hugetlb.resident) {
        const auto fresh = !page;
        page = activate(space, base, page);
        if (!page) {
            return nullptr;
        }
        if (fresh) {
            add_slot(object, base, page);
        }
        memset(arch::direct_ptr<u8>(buddy::page_to_pa(page)), 0, MINIOS_MM_HUGETLB_BLOCK_BYTES);
    }
    buddy::get_page(buddy::page_to_pa(page));
    return page;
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

bool SharedHugeRef::create() {
    if (this->object_) {
        return false;
    }
    this->object_ = new SharedHugeObject{};
    return this->object_ != nullptr;
}

HugeReservations::~HugeReservations() {
    while (auto* link = this->pending_.pop_front()) {
        release_block(lib::container_of(link, &Page::link));
    }
}

bool HugeReservations::prepare(MmStruct& space, vaddr_t start, vaddr_t end) {
    for (auto va = start; va < end; va += MINIOS_MM_HUGETLB_BLOCK_BYTES) {
        auto* const page = reserve_block(space, va);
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
            add_slot(*shared, page->hugetlb.address, page);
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

bool install_hugetlb_locked(MmStruct& space, const VmArea& area, vaddr_t address) {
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
    auto* const shared = area.shared_huge.get();
    auto* const page = shared ? map_shared(space, *shared, base) : materialize(space, base);
    if (!page) {
        return false;
    }
    const auto pa = buddy::page_to_pa(page);
    auto flags = vma_to_pte_flags(area.flags) | MINIOS_MM_HUGETLB_PRESENT_FLAGS;
    if (shared) {
        flags |= sv39::MINIOS_MM_PTE_SHARED_HUGE_MASK;
    } else {
        memset(arch::direct_ptr<u8>(pa), 0, MINIOS_MM_HUGETLB_BLOCK_BYTES);
    }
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
        auto* const copy = materialize(space, base);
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
