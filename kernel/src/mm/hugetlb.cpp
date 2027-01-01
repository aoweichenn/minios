#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <lib/new.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/detail/hugetlb.hpp>
#include <mm/detail/vma_flags.hpp>
#include <mm/vma.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>
#include <sched/task.hpp>

namespace mm::detail {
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

Page* materialize(MmStruct& space, vaddr_t base) {
    auto& list = space.hugetlb_reservations;
    Page* reserved = nullptr;
    for (auto* link = list.next; link != &list; link = link->next) {
        auto* const page = lib::container_of(link, &Page::link);
        if (page->hugetlb.address == base) {
            reserved = page;
            break;
        }
    }
    // A private fork does not inherit unused reservations. Its first touch
    // and COW faults follow the same path as MAP_NORESERVE.
    lib::ScopedOwner<Page, release_block> fresh(reserved ? nullptr : reserve_block(space, base));
    if (!reserved && !fresh) {
        return nullptr;
    }
    bool accounted = false;
    auto* const resident = proc::container::fault_hugetlb(charging_task(space), space.group, accounted);
    if (!resident) {
        return nullptr;
    }
    if (reserved) {
        reserved->link.unlink();
    }
    auto* const page = reserved ? reserved : fresh.release();
    page->hugetlb.resident = resident;
    page->hugetlb.accounted = accounted;
    return page;
}
}  // namespace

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

void HugeReservations::commit(MmStruct& space) {
    while (auto* link = this->pending_.pop_front()) {
        space.hugetlb_reservations.push_back(link);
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
    auto* const page = materialize(space, base);
    if (!page) {
        return false;
    }
    const auto pa = buddy::page_to_pa(page);
    memset(arch::direct_ptr<u8>(pa), 0, MINIOS_MM_HUGETLB_BLOCK_BYTES);
    *slot = sv39::pa_to_pte(pa, vma_to_pte_flags(area.flags) | MINIOS_MM_HUGETLB_PRESENT_FLAGS);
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
