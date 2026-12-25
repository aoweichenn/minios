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

inline u64 align_up_page(u64 v) {
    return (v + mm::kPageSize - 1ULL) & ~(mm::kPageSize - 1ULL);
}

inline u64 align_down_page(u64 v) {
    return v & ~(mm::kPageSize - 1ULL);
}

u64 vma_to_pte_flags(u32 vm_flags) {
    u64 pte = sv39::kPteU;
    if (vm_flags & kVmRead) {
        pte |= sv39::kPteR;
    }
    if (vm_flags & kVmWrite) {
        pte |= sv39::kPteW;
    }
    if (vm_flags & kVmExec) {
        pte |= sv39::kPteX;
    }
    return pte;
}

}  // namespace

MmStruct* mm_create() {
    auto* mm = new MmStruct();
    if (!mm) {
        return nullptr;
    }
    mm->page_table = sv39::create_user_page_table();
    if (!mm->page_table) {
        delete mm;
        return nullptr;
    }
    mm->vmas.init();
    mm->mmap_cursor = kUserMmapBase;
    return mm;
}

void mm_destroy(MmStruct* mm) {
    if (!mm) {
        return;
    }
    while (!mm->vmas.empty()) {
        lib::ListHead* node = mm->vmas.pop_front();
        VmArea* vma = lib::container_of(node, &VmArea::link);
        delete vma;
    }
    if (mm->page_table) {
        sv39::destroy_user_page_table(mm->page_table);
        mm->page_table = nullptr;
    }
    delete mm;
}

MmStruct* mm_clone_cow(MmStruct* src) {
    MmStruct* dst = mm_create();
    if (!dst) {
        return nullptr;
    }

    sync::IrqLockGuard g(src->lock);
    dst->mmap_cursor = src->mmap_cursor;
    dst->brk = src->brk;

    // Clone all VMAs
    for (lib::ListHead* cur = src->vmas.next; cur != &src->vmas; cur = cur->next) {
        VmArea* svma = lib::container_of(cur, &VmArea::link);
        auto* dvma = new VmArea();
        dvma->start = svma->start;
        dvma->end = svma->end;
        dvma->flags = svma->flags;
        dvma->link.init();
        dst->vmas.push_back(&dvma->link);
    }

    // Clone Sv39 page table mappings with Copy-on-Write!
    if (!sv39::clone_user_cow(dst->page_table, src->page_table)) {
        mm_destroy(dst);
        return nullptr;
    }
    // Shoot down TLBs across all CPUs so parent sees the new read-only COW PTEs
    // immediately
    arch::smp::tlb_shootdown_all();
    return dst;
}

bool mm_add_vma(MmStruct* mm, vaddr_t start, vaddr_t end, u32 flags) {
    start = align_down_page(start);
    end = align_up_page(end);
    if (start >= end || start < kUserSpaceStart || end > kUserSpaceEnd) {
        return false;
    }
    auto* vma = new VmArea();
    if (!vma) {
        return false;
    }
    vma->start = start;
    vma->end = end;
    vma->flags = flags;
    vma->link.init();

    sync::IrqLockGuard g(mm->lock);
    mm->vmas.push_back(&vma->link);
    return true;
}

VmArea* mm_find_vma(MmStruct* mm, vaddr_t va) {
    for (lib::ListHead* cur = mm->vmas.next; cur != &mm->vmas; cur = cur->next) {
        VmArea* vma = lib::container_of(cur, &VmArea::link);
        if (va >= vma->start && va < vma->end) {
            return vma;
        }
    }
    return nullptr;
}

vaddr_t mm_mmap_anon(MmStruct* mm, vaddr_t hint, usize length, u32 prot_flags) {
    if (length == 0) {
        return 0;
    }
    usize aligned_len = align_up_page(length);

    sync::IrqLockGuard g(mm->lock);
    vaddr_t addr = (hint != 0) ? align_down_page(hint) : mm->mmap_cursor;
    if (addr < kUserSpaceStart || addr + aligned_len > kUserStackTop - kUserStackSize) {
        return 0;
    }
    if (hint == 0) {
        mm->mmap_cursor = addr + aligned_len;
    }

    auto* vma = new VmArea();
    if (!vma) {
        return 0;
    }
    vma->start = addr;
    vma->end = addr + aligned_len;
    vma->flags = prot_flags | kVmAnon;
    vma->link.init();
    mm->vmas.push_back(&vma->link);

    // Note: Intentionally do NOT allocate physical pages here — Demand Paging
    // allocates on fault!
    return addr;
}

bool mm_munmap(MmStruct* mm, vaddr_t start, usize length) {
    start = align_down_page(start);
    vaddr_t end = align_up_page(start + length);

    sync::IrqLockGuard g(mm->lock);
    for (vaddr_t va = start; va < end; va += mm::kPageSize) {
        paddr_t pa = sv39::unmap_page(mm->page_table, va);
        if (pa != 0) {
            buddy::put_page(pa);
        }
    }
    for (lib::ListHead* cur = mm->vmas.next; cur != &mm->vmas; cur = cur->next) {
        VmArea* vma = lib::container_of(cur, &VmArea::link);
        if (vma->start == start && vma->end == end) {
            vma->link.unlink();
            delete vma;
            break;
        }
    }
    arch::smp::tlb_shootdown_all(start, end - start);
    return true;
}

bool do_page_fault(MmStruct* mm, vaddr_t fault_va, u64 scause) {
    if (!mm || fault_va < kUserSpaceStart || fault_va >= kUserSpaceEnd) {
        return false;
    }

    u64 code = scause & arch::kScauseCodeMask;
    bool is_write = (code == arch::kExcStorePageFault);
    bool is_exec = (code == arch::kExcInstPageFault);
    vaddr_t page_va = align_down_page(fault_va);

    sync::IrqLockGuard g(mm->lock);
    VmArea* vma = mm_find_vma(mm, page_va);
    if (!vma) {
        return false;  // No VMA covers fault address -> segmentation fault
    }

    // Permission check against VMA flags
    if (is_write && !(vma->flags & kVmWrite)) {
        return false;
    }
    if (is_exec && !(vma->flags & kVmExec)) {
        return false;
    }

    u64* pte = sv39::lookup_pte(mm->page_table, page_va);

    // Case 1: Copy-on-Write (COW) write fault on an existing shared page
    if (pte != nullptr && (*pte & sv39::kPteV) != 0) {
        if (is_write && (*pte & sv39::kPteCow) != 0) {
            paddr_t old_pa = sv39::pte_to_pa(*pte);
            Page* old_page = buddy::pa_to_page(old_pa);
            u32 refs = old_page->refcount.load(lib::MemoryOrder::Acquire);

            if (refs > 1) {
                // Allocate private copy for this process and decrement shared
                // refcount
                paddr_t new_pa = buddy::alloc_page(/*zeroed=*/false);
                if (new_pa == 0) {
                    return false;
                }
                memcpy(reinterpret_cast<void*>(new_pa), reinterpret_cast<const void*>(old_pa), mm::kPageSize);
                u64 new_flags = (*pte & 0x3FFULL & ~sv39::kPteCow) | sv39::kPteW | sv39::kPteD;
                *pte = sv39::pa_to_pte(new_pa, new_flags);
                buddy::put_page(old_pa);
            } else {
                // Sole owner remaining: upgrade PTE to writable in-place
                // without copying!
                *pte = (*pte & ~sv39::kPteCow) | sv39::kPteW | sv39::kPteD;
            }
            arch::sfence_vma_addr(page_va);
            ++mm->cow_faults;
            return true;
        }
        return false;
    }

    // Case 2: Anonymous Demand Paging (allocate fresh zeroed physical page on
    // first access)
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

}  // namespace mm
