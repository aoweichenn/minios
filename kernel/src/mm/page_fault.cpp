#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/vma.hpp>

namespace mm {
namespace {
constexpr u64 vma_to_pte_flags(u32 vm_flags) {
    u64 pte = sv39::MINIOS_MM_PTE_USER_MASK;
    if (vm_flags & MINIOS_MM_VMA_READ_MASK) {
        pte |= sv39::MINIOS_MM_PTE_READ_MASK;
    }
    if (vm_flags & MINIOS_MM_VMA_WRITE_MASK) {
        pte |= sv39::MINIOS_MM_PTE_WRITE_MASK;
    }
    if (vm_flags & MINIOS_MM_VMA_EXEC_MASK) {
        pte |= sv39::MINIOS_MM_PTE_EXEC_MASK;
    }
    return pte;
}
constexpr u32 required_permission(u64 scause) {
    switch (scause & arch::MINIOS_ARCH_SCAUSE_CODE_MASK) {
        case arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE: {
            return MINIOS_MM_VMA_READ_MASK;
        }
        case arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE: {
            return MINIOS_MM_VMA_WRITE_MASK;
        }
        case arch::MINIOS_ARCH_EXC_INST_PAGE_FAULT_CODE: {
            return MINIOS_MM_VMA_EXEC_MASK;
        }
        default: {
            return 0;
        }
    }
}

bool resolve_cow_locked(MmStruct* mm, vaddr_t page_va, u64* pte) {
    if (!(*pte & sv39::MINIOS_MM_PTE_COW_MASK)) {
        return false;
    }
    paddr_t old_pa = sv39::pte_to_pa(*pte);
    Page* old_page = buddy::pa_to_page(old_pa);
    u32 refs = old_page->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);

    if (refs > 1) {
        // Allocate private copy for this process and decrement shared
        // refcount
        paddr_t new_pa = buddy::alloc_page(/*zeroed=*/false);
        if (new_pa == 0) {
            return false;
        }
        memcpy(arch::direct_ptr<void>(new_pa), arch::direct_ptr<const void>(old_pa), mm::MINIOS_MM_PAGE_SIZE_BYTES);
        u64 new_flags = (*pte & sv39::MINIOS_MM_PTE_FLAGS_MASK & ~sv39::MINIOS_MM_PTE_COW_MASK) |
                        sv39::MINIOS_MM_PTE_WRITE_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK;
        *pte = sv39::pa_to_pte(new_pa, new_flags);
        arch::smp::tlb_shootdown_all(page_va, MINIOS_MM_PAGE_SIZE_BYTES);
        buddy::put_page(old_pa);
    } else {
        // Sole owner remaining: upgrade PTE to writable in-place
        // without copying!
        *pte = (*pte & ~sv39::MINIOS_MM_PTE_COW_MASK) | sv39::MINIOS_MM_PTE_WRITE_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK;
    }
    arch::sfence_vma_addr(page_va);
    ++mm->cow_faults;
    return true;
}

bool map_anonymous_locked(MmStruct* mm, vaddr_t page_va, const VmArea* vma) {
    paddr_t pa = buddy::alloc_page(/*zeroed=*/true);
    if (pa == 0) {
        return false;
    }
    if (!sv39::map_page(mm->page_table, page_va, pa, vma_to_pte_flags(vma->flags))) {
        buddy::free_page(pa);
        return false;
    }
    arch::sfence_vma_addr(page_va);
    ++mm->demand_faults;
    return true;
}
}  // namespace

bool do_page_fault(MmStruct* mm, vaddr_t fault_va, u64 scause) {
    if (!mm) {
        return false;
    }
    if (fault_va < MINIOS_MM_USER_SPACE_START || fault_va >= MINIOS_MM_USER_SPACE_END) {
        return false;
    }
    const auto required = required_permission(scause);
    const auto write = required == MINIOS_MM_VMA_WRITE_MASK;
    const auto page_va = fault_va & ~(MINIOS_MM_PAGE_SIZE_BYTES - 1);

    sync::IrqLockGuard guard(mm->lock);
    const auto* vma = mm_find_vma(mm, page_va);
    if (!vma || !(vma->flags & required)) {
        return false;
    }
    auto* const pte = sv39::lookup_pte(mm->page_table, page_va);

    if (pte && (*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
        if (!write) {
            return false;
        }
        return resolve_cow_locked(mm, page_va, pte);
    }
    return map_anonymous_locked(mm, page_va, vma);
}
}  // namespace mm
