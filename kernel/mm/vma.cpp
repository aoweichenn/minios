#include <mm/vma.hpp>

#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/vmscan.hpp>

namespace mm {

namespace {

inline u64 align_up_page(u64 v) {
    return (v + PAGE_SIZE - 1ULL) & ~(PAGE_SIZE - 1ULL);
}

inline u64 align_down_page(u64 v) { return v & ~(PAGE_SIZE - 1ULL); }

inline u64 align_up_mega(u64 v) {
    return (v + sv39::MEGAPAGE_SIZE - 1ULL) & ~(sv39::MEGAPAGE_SIZE - 1ULL);
}

inline u64 align_down_mega(u64 v) { return v & ~(sv39::MEGAPAGE_SIZE - 1ULL); }

u64 vma_to_pte_flags(u32 vm_flags) {
    u64 pte = sv39::PTE_U;
    if (vm_flags & VM_READ)
        pte |= sv39::PTE_R;
    if (vm_flags & VM_WRITE)
        pte |= sv39::PTE_W;
    if (vm_flags & VM_EXEC)
        pte |= sv39::PTE_X;
    return pte;
}

void unmap_range_locked(MmStruct *mm, vaddr_t start, vaddr_t end) {
    vaddr_t va = start;
    while (va < end) {
        int level = 0;
        u64 *pte = sv39::lookup_pte_raw(mm->page_table, va, &level);
        if (!pte) {
            va += PAGE_SIZE;
            continue;
        }
        if (level == 1 && (*pte & sv39::PTE_V) && sv39::pte_is_leaf(*pte)) {
            vaddr_t mega_start = align_down_mega(va);
            vaddr_t mega_end = mega_start + sv39::MEGAPAGE_SIZE;
            if (va == mega_start && mega_end <= end) {
                // Unmap entire 2 MiB HugePage cleanly
                paddr_t mega_pa = sv39::pte_to_pa(*pte);
                *pte = 0;
                buddy::put_huge_page(mega_pa);
                if (mm->rss_pages >= 512)
                    mm->rss_pages -= 512;
                else
                    mm->rss_pages = 0;
                va = mega_end;
                continue;
            }
            // Partial unmap of a 2 MiB HugePage -> split into 512 x 4 KiB PTEs!
            if (sv39::split_huge_page(mm->page_table, va)) {
                ++mm->huge_splits;
                vmscan::note_huge_split();
                pte = sv39::lookup_pte_raw(mm->page_table, va, &level);
            } else {
                va += PAGE_SIZE;
                continue;
            }
        }
        if (pte && level == 0) {
            if (sv39::is_swap_pte(*pte)) {
                vmscan::swap_free_slot(sv39::swap_pte_slot(*pte));
                *pte = 0;
                if (mm->swap_pages > 0)
                    --mm->swap_pages;
            } else if ((*pte & sv39::PTE_V) != 0) {
                paddr_t pa = sv39::pte_to_pa(*pte);
                *pte = 0;
                vmscan::rmap_remove(pa, mm, va);
                buddy::put_page(pa);
                if (mm->rss_pages > 0)
                    --mm->rss_pages;
            }
        }
        va += PAGE_SIZE;
    }
}

} // namespace

MmStruct *mm_create() {
    auto *mm = new MmStruct();
    if (!mm)
        return nullptr;
    mm->page_table = sv39::create_user_page_table();
    if (!mm->page_table) {
        delete mm;
        return nullptr;
    }
    mm->vmas.init();
    mm->mmap_cursor = USER_MMAP_BASE;
    mm->brk_start = USER_HEAP_BASE;
    mm->brk = USER_HEAP_BASE;
    return mm;
}

void mm_destroy(MmStruct *mm) {
    if (!mm)
        return;

    // Remove all rmap references to `mm` BEFORE freeing page tables & MmStruct
    vmscan::rmap_remove_all_mm(mm);

    while (!mm->vmas.empty()) {
        lib::ListHead *node = mm->vmas.pop_front();
        VmArea *vma = lib::container_of(node, &VmArea::link);
        delete vma;
    }
    if (mm->page_table) {
        sv39::destroy_user_page_table(mm->page_table);
        mm->page_table = nullptr;
    }
    delete mm;
}

MmStruct *mm_clone_cow(MmStruct *src) {
    MmStruct *dst = mm_create();
    if (!dst)
        return nullptr;

    u64 src_cpu_mask = 0;
    {
        sync::IrqLockGuard g(src->lock);
        dst->mmap_cursor = src->mmap_cursor;
        dst->brk_start = src->brk_start;
        dst->brk = src->brk;
        dst->rss_pages = src->rss_pages;
        dst->swap_pages = src->swap_pages;
        src_cpu_mask = src->cpu_mask.load(lib::MemoryOrder::Acquire);

        // Clone all VMAs (including file backing metadata)
        for (lib::ListHead *cur = src->vmas.next; cur != &src->vmas;
             cur = cur->next) {
            VmArea *svma = lib::container_of(cur, &VmArea::link);
            auto *dvma = new VmArea();
            dvma->start = svma->start;
            dvma->end = svma->end;
            dvma->flags = svma->flags;
            dvma->vm_inode = svma->vm_inode;
            dvma->vm_pgoff = svma->vm_pgoff;
            dvma->link.init();
            dst->vmas.push_back(&dvma->link);
        }

        // Clone Sv39 page table mappings with Copy-on-Write!
        if (!sv39::clone_user_cow(dst->page_table, src->page_table)) {
            mm_destroy(dst);
            return nullptr;
        }

        // Register rmap entries for dst's anonymous 4 KiB pages so vmscan can
        // reverse-map both parent and child when reclaiming shared pages!
        for (lib::ListHead *cur = dst->vmas.next; cur != &dst->vmas;
             cur = cur->next) {
            VmArea *dvma = lib::container_of(cur, &VmArea::link);
            if (!(dvma->flags & VM_ANON) || (dvma->flags & VM_HUGEPAGE))
                continue;
            for (vaddr_t va = dvma->start; va < dvma->end; va += PAGE_SIZE) {
                int level = 0;
                u64 *pte = sv39::lookup_pte_raw(dst->page_table, va, &level);
                if (pte && level == 0 && (*pte & sv39::PTE_V)) {
                    vmscan::rmap_add(sv39::pte_to_pa(*pte), dst, va);
                }
            }
        }
    }

    // Targeted TLB shootdown using parent's mm_cpumask (only interrupts CPUs
    // that actually ran `src`!)
    arch::smp::tlb_shootdown_mask(src_cpu_mask);
    return dst;
}

bool mm_add_vma(MmStruct *mm, vaddr_t start, vaddr_t end, u32 flags) {
    start = align_down_page(start);
    end = align_up_page(end);
    if (start >= end || start < USER_SPACE_START || end > USER_SPACE_END) {
        return false;
    }
    auto *vma = new VmArea();
    if (!vma)
        return false;
    vma->start = start;
    vma->end = end;
    vma->flags = flags;
    vma->link.init();

    sync::IrqLockGuard g(mm->lock);
    mm->vmas.push_back(&vma->link);
    return true;
}

VmArea *mm_find_vma(MmStruct *mm, vaddr_t va) {
    for (lib::ListHead *cur = mm->vmas.next; cur != &mm->vmas;
         cur = cur->next) {
        VmArea *vma = lib::container_of(cur, &VmArea::link);
        if (va >= vma->start && va < vma->end) {
            return vma;
        }
    }
    return nullptr;
}

vaddr_t mm_mmap_anon(MmStruct *mm, vaddr_t hint, usize length, u32 prot_flags) {
    if (!mm || length == 0)
        return 0;
    // Enforce W^X: disallow simultaneous write + execute
    if ((prot_flags & VM_WRITE) && (prot_flags & VM_EXEC))
        return 0;

    usize aligned_len = align_up_page(length);

    sync::IrqLockGuard g(mm->lock);
    vaddr_t addr = (hint != 0) ? align_down_page(hint) : mm->mmap_cursor;
    if (addr < USER_SPACE_START ||
        addr + aligned_len > USER_STACK_TOP - USER_STACK_SIZE) {
        return 0;
    }
    if (hint == 0) {
        mm->mmap_cursor = addr + aligned_len;
    }

    auto *vma = new VmArea();
    if (!vma)
        return 0;
    vma->start = addr;
    vma->end = addr + aligned_len;
    vma->flags =
        (prot_flags & (VM_READ | VM_WRITE | VM_EXEC | VM_SHARED)) | VM_ANON;
    vma->link.init();
    mm->vmas.push_back(&vma->link);

    // Lazy Demand Paging: physical frames allocated on first page fault!
    return addr;
}

vaddr_t mm_mmap_file(MmStruct *mm, fs::File *file, u64 file_offset,
                     usize length, u32 prot_flags, bool shared) {
    if (!mm || !file || !file->inode || length == 0)
        return 0;
    if ((file_offset & (PAGE_SIZE - 1ULL)) != 0)
        return 0;
    if ((prot_flags & VM_WRITE) && (prot_flags & VM_EXEC))
        return 0;

    usize aligned_len = align_up_page(length);

    sync::IrqLockGuard g(mm->lock);
    vaddr_t addr = mm->mmap_cursor;
    if (addr < USER_SPACE_START ||
        addr + aligned_len > USER_STACK_TOP - USER_STACK_SIZE) {
        return 0;
    }
    mm->mmap_cursor = addr + aligned_len;

    auto *vma = new VmArea();
    if (!vma)
        return 0;
    vma->start = addr;
    vma->end = addr + aligned_len;
    vma->flags = (prot_flags & (VM_READ | VM_WRITE | VM_EXEC)) | VM_FILE |
                 (shared ? VM_SHARED : 0U);
    vma->vm_inode = file->inode;
    vma->vm_pgoff = file_offset >> PAGE_SHIFT;
    vma->link.init();
    mm->vmas.push_back(&vma->link);
    return addr;
}

vaddr_t mm_mmap_huge(MmStruct *mm, usize length, u32 prot_flags) {
    if (!mm || length == 0)
        return 0;
    if ((prot_flags & VM_WRITE) && (prot_flags & VM_EXEC))
        return 0;

    usize aligned_len = align_up_mega(length);

    sync::IrqLockGuard g(mm->lock);
    vaddr_t addr = align_up_mega(mm->mmap_cursor);
    if (addr < USER_SPACE_START ||
        addr + aligned_len > USER_STACK_TOP - USER_STACK_SIZE) {
        return 0;
    }
    mm->mmap_cursor = addr + aligned_len;

    auto *vma = new VmArea();
    if (!vma)
        return 0;
    vma->start = addr;
    vma->end = addr + aligned_len;
    vma->flags =
        (prot_flags & (VM_READ | VM_WRITE | VM_EXEC)) | VM_ANON | VM_HUGEPAGE;
    vma->link.init();
    mm->vmas.push_back(&vma->link);
    return addr;
}

bool mm_mprotect(MmStruct *mm, vaddr_t start, usize length, u32 new_prot) {
    if (!mm || length == 0)
        return false;
    // Strict W^X enforcement
    if ((new_prot & VM_WRITE) && (new_prot & VM_EXEC))
        return false;

    start = align_down_page(start);
    vaddr_t end = align_up_page(start + length);
    if (start >= end || start < USER_SPACE_START || end > USER_SPACE_END) {
        return false;
    }

    u32 prot_bits = new_prot & (VM_READ | VM_WRITE | VM_EXEC);
    u64 cpu_mask = 0;

    {
        sync::IrqLockGuard g(mm->lock);

        // 1. Update/split any VMA overlapping [start, end)
        bool matched = false;
        lib::ListHead *cur = mm->vmas.next;
        while (cur != &mm->vmas) {
            lib::ListHead *next = cur->next;
            VmArea *vma = lib::container_of(cur, &VmArea::link);

            if (vma->end <= start || vma->start >= end) {
                cur = next;
                continue;
            }
            matched = true;

            // Split leading prefix [vma->start, start) if needed
            if (vma->start < start) {
                auto *left = new VmArea();
                left->start = vma->start;
                left->end = start;
                left->flags = vma->flags;
                left->vm_inode = vma->vm_inode;
                left->vm_pgoff = vma->vm_pgoff;
                left->link.init();
                mm->vmas.push_back(&left->link);

                if (vma->flags & VM_FILE) {
                    vma->vm_pgoff += (start - vma->start) >> PAGE_SHIFT;
                }
                vma->start = start;
            }
            // Split trailing suffix [end, vma->end) if needed
            if (vma->end > end) {
                auto *right = new VmArea();
                right->start = end;
                right->end = vma->end;
                right->flags = vma->flags;
                right->vm_inode = vma->vm_inode;
                right->vm_pgoff =
                    (vma->flags & VM_FILE)
                        ? (vma->vm_pgoff + ((end - vma->start) >> PAGE_SHIFT))
                        : 0;
                right->link.init();
                mm->vmas.push_back(&right->link);
                vma->end = end;
            }

            vma->flags =
                (vma->flags & ~(VM_READ | VM_WRITE | VM_EXEC)) | prot_bits;
            cur = next;
        }

        if (!matched) {
            return false;
        }

        // 2. Update mapped Sv39 PTEs (splitting 2 MiB HugePages if needed!)
        u64 new_rwx = 0;
        if (prot_bits & VM_READ)
            new_rwx |= sv39::PTE_R;
        if (prot_bits & VM_WRITE)
            new_rwx |= sv39::PTE_W;
        if (prot_bits & VM_EXEC)
            new_rwx |= sv39::PTE_X;

        vaddr_t va = start;
        while (va < end) {
            int level = 0;
            u64 *pte = sv39::lookup_pte_raw(mm->page_table, va, &level);
            if (!pte || (*pte & sv39::PTE_V) == 0) {
                va += PAGE_SIZE;
                continue;
            }
            if (level == 1 && sv39::pte_is_leaf(*pte)) {
                vaddr_t mega_start = align_down_mega(va);
                vaddr_t mega_end = mega_start + sv39::MEGAPAGE_SIZE;
                if (va == mega_start && mega_end <= end) {
                    u64 rw_apply = new_rwx;
                    if ((*pte & sv39::PTE_COW) != 0)
                        rw_apply &= ~sv39::PTE_W;
                    *pte = (*pte & ~(sv39::PTE_R | sv39::PTE_W | sv39::PTE_X)) |
                           rw_apply;
                    va = mega_end;
                    continue;
                }
                // Partial mprotect inside a 2 MiB HugePage -> split into 4 KiB!
                if (!sv39::split_huge_page(mm->page_table, va)) {
                    return false;
                }
                ++mm->huge_splits;
                vmscan::note_huge_split();
                pte = sv39::lookup_pte_raw(mm->page_table, va, &level);
            }
            if (pte && level == 0 && (*pte & sv39::PTE_V) != 0) {
                u64 rw_apply = new_rwx;
                // Never bypass Copy-on-Write by setting PTE_W on a shared COW
                // page!
                if ((*pte & sv39::PTE_COW) != 0) {
                    rw_apply &= ~sv39::PTE_W;
                }
                *pte = (*pte & ~(sv39::PTE_R | sv39::PTE_W | sv39::PTE_X)) |
                       rw_apply;
            }
            va += PAGE_SIZE;
        }

        ++mm->mprotect_calls;
        cpu_mask = mm->cpu_mask.load(lib::MemoryOrder::Acquire);
    }

    vmscan::note_mprotect();
    arch::smp::tlb_shootdown_mask(cpu_mask, start, end - start);
    return true;
}

vaddr_t mm_brk(MmStruct *mm, vaddr_t new_brk) {
    if (!mm)
        return 0;

    u64 cpu_mask = 0;
    vaddr_t unmap_start = 0;
    vaddr_t unmap_end = 0;
    vaddr_t result = 0;

    {
        sync::IrqLockGuard g(mm->lock);
        if (mm->brk_start == 0) {
            mm->brk_start = USER_HEAP_BASE;
            mm->brk = USER_HEAP_BASE;
        }
        if (new_brk == 0) {
            return mm->brk;
        }
        if (new_brk < mm->brk_start || new_brk >= USER_MMAP_BASE) {
            return mm->brk; // Clamp / reject out-of-bounds brk
        }

        vaddr_t old_end = align_up_page(mm->brk);
        vaddr_t new_end = align_up_page(new_brk);

        // Locate existing heap VMA (starts at brk_start)
        VmArea *heap_vma = nullptr;
        for (lib::ListHead *cur = mm->vmas.next; cur != &mm->vmas;
             cur = cur->next) {
            VmArea *v = lib::container_of(cur, &VmArea::link);
            if (v->start == mm->brk_start) {
                heap_vma = v;
                break;
            }
        }

        if (new_end > old_end) {
            if (!heap_vma) {
                heap_vma = new VmArea();
                heap_vma->start = mm->brk_start;
                heap_vma->end = new_end;
                heap_vma->flags = VM_READ | VM_WRITE | VM_ANON;
                heap_vma->link.init();
                mm->vmas.push_back(&heap_vma->link);
            } else {
                heap_vma->end = new_end;
            }
        } else if (new_end < old_end) {
            unmap_range_locked(mm, new_end, old_end);
            unmap_start = new_end;
            unmap_end = old_end;
            cpu_mask = mm->cpu_mask.load(lib::MemoryOrder::Acquire);
            if (heap_vma) {
                if (new_end <= mm->brk_start) {
                    heap_vma->link.unlink();
                    delete heap_vma;
                } else {
                    heap_vma->end = new_end;
                }
            }
        }

        mm->brk = new_brk;
        result = mm->brk;
    }

    if (unmap_end > unmap_start) {
        arch::smp::tlb_shootdown_mask(cpu_mask, unmap_start,
                                      unmap_end - unmap_start);
    }
    return result;
}

bool mm_munmap(MmStruct *mm, vaddr_t start, usize length) {
    if (!mm || length == 0)
        return false;
    start = align_down_page(start);
    vaddr_t end = align_up_page(start + length);
    u64 cpu_mask = 0;

    {
        sync::IrqLockGuard g(mm->lock);
        unmap_range_locked(mm, start, end);

        lib::ListHead *cur = mm->vmas.next;
        while (cur != &mm->vmas) {
            lib::ListHead *next = cur->next;
            VmArea *vma = lib::container_of(cur, &VmArea::link);
            if (vma->start >= start && vma->end <= end) {
                vma->link.unlink();
                delete vma;
            } else if (vma->start < start && vma->end > end) {
                auto *right = new VmArea();
                right->start = end;
                right->end = vma->end;
                right->flags = vma->flags;
                right->vm_inode = vma->vm_inode;
                right->vm_pgoff =
                    (vma->flags & VM_FILE)
                        ? (vma->vm_pgoff + ((end - vma->start) >> PAGE_SHIFT))
                        : 0;
                right->link.init();
                mm->vmas.push_back(&right->link);
                vma->end = start;
            } else if (vma->start < end && vma->end > end) {
                if (vma->flags & VM_FILE) {
                    vma->vm_pgoff += (end - vma->start) >> PAGE_SHIFT;
                }
                vma->start = end;
            } else if (vma->start < start && vma->end > start) {
                vma->end = start;
            }
            cur = next;
        }
        cpu_mask = mm->cpu_mask.load(lib::MemoryOrder::Acquire);
    }

    arch::smp::tlb_shootdown_mask(cpu_mask, start, end - start);
    return true;
}

bool do_page_fault(MmStruct *mm, vaddr_t fault_va, u64 scause) {
    if (!mm || fault_va < USER_SPACE_START || fault_va >= USER_SPACE_END) {
        return false;
    }

    u64 code = scause & arch::SCAUSE_CODE_MASK;
    bool is_write = (code == arch::EXC_STORE_PAGE_FAULT);
    bool is_exec = (code == arch::EXC_INST_PAGE_FAULT);
    vaddr_t page_va = align_down_page(fault_va);

    // Check if this is a File-Backed VMA first (so we can release mm->lock
    // around potentially blocking Page Cache / VirtIO-Blk I/O!)
    fs::Inode *file_inode = nullptr;
    u64 file_pgoff = 0;
    u32 file_vma_flags = 0;

    {
        sync::IrqLockGuard g(mm->lock);
        VmArea *vma = mm_find_vma(mm, page_va);
        if (!vma) {
            return false; // No VMA covers fault address -> SIGSEGV
        }

        // Permission check against VMA flags
        if (is_write && !(vma->flags & VM_WRITE))
            return false;
        if (is_exec && !(vma->flags & VM_EXEC))
            return false;

        int level = 0;
        u64 *pte = sv39::lookup_pte_raw(mm->page_table, page_va, &level);

        // -------------------------------------------------------------------
        // Case 1: Swap-In Fault (PTE_V == 0 && PTE_SWAP != 0)
        // -------------------------------------------------------------------
        if (pte != nullptr && level == 0 && sv39::is_swap_pte(*pte)) {
            u64 slot = sv39::swap_pte_slot(*pte);
            paddr_t pa = buddy::alloc_page(/*zeroed=*/false);
            if (pa == 0)
                return false;
            if (!vmscan::swap_read(slot, pa)) {
                buddy::free_page(pa);
                return false;
            }
            u64 flags = vma_to_pte_flags(vma->flags) | sv39::PTE_V |
                        sv39::PTE_A | sv39::PTE_D;
            *pte = sv39::pa_to_pte(pa, flags);
            vmscan::swap_free_slot(slot);
            vmscan::rmap_add(pa, mm, page_va);
            arch::sfence_vma_addr(page_va);
            ++mm->swap_ins;
            ++mm->rss_pages;
            if (mm->swap_pages > 0)
                --mm->swap_pages;
            vmscan::note_swap_in();
            return true;
        }

        // -------------------------------------------------------------------
        // Case 2: Copy-on-Write (COW) write fault on an existing shared page
        // -------------------------------------------------------------------
        if (pte != nullptr && (*pte & sv39::PTE_V) != 0) {
            if (is_write && (*pte & sv39::PTE_COW) != 0) {
                // If COW fault hits a shared 2 MiB HugePage, split it to 4 KiB
                // first!
                if (level == 1 && sv39::pte_is_leaf(*pte)) {
                    if (!sv39::split_huge_page(mm->page_table, page_va)) {
                        return false;
                    }
                    ++mm->huge_splits;
                    vmscan::note_huge_split();
                    pte = sv39::lookup_pte_raw(mm->page_table, page_va, &level);
                    if (!pte || level != 0)
                        return false;
                }

                paddr_t old_pa = sv39::pte_to_pa(*pte);
                Page *old_page = buddy::pa_to_page(old_pa);
                u32 refs = old_page->refcount.load(lib::MemoryOrder::Acquire);

                if (refs > 1) {
                    paddr_t new_pa = buddy::alloc_page(/*zeroed=*/false);
                    if (new_pa == 0)
                        return false;
                    memcpy(reinterpret_cast<void *>(new_pa),
                           reinterpret_cast<const void *>(old_pa), PAGE_SIZE);
                    u64 new_flags = (*pte & 0x3FFULL & ~sv39::PTE_COW) |
                                    sv39::PTE_W | sv39::PTE_D;
                    *pte = sv39::pa_to_pte(new_pa, new_flags);
                    vmscan::rmap_remove(old_pa, mm, page_va);
                    buddy::put_page(old_pa);
                    vmscan::rmap_add(new_pa, mm, page_va);
                } else {
                    *pte = (*pte & ~sv39::PTE_COW) | sv39::PTE_W | sv39::PTE_D;
                }
                arch::sfence_vma_addr(page_va);
                ++mm->cow_faults;
                return true;
            }
            return false;
        }

        // -------------------------------------------------------------------
        // Case 3: File-Backed mmap Fault (defer Page Cache I/O outside lock)
        // -------------------------------------------------------------------
        if ((vma->flags & VM_FILE) != 0 && vma->vm_inode != nullptr) {
            file_inode = vma->vm_inode;
            file_pgoff = vma->vm_pgoff + ((page_va - vma->start) >> PAGE_SHIFT);
            file_vma_flags = vma->flags;
        } else {
            // ---------------------------------------------------------------
            // Case 4: 2 MiB User HugePage Demand Fault (VM_HUGEPAGE)
            // ---------------------------------------------------------------
            if ((vma->flags & VM_HUGEPAGE) != 0) {
                vaddr_t mega_va = align_down_mega(page_va);
                if (mega_va >= vma->start &&
                    mega_va + sv39::MEGAPAGE_SIZE <= vma->end) {
                    paddr_t mega_pa = buddy::alloc_pages(9, /*zeroed=*/true);
                    if (mega_pa != 0) {
                        buddy::pa_to_page(mega_pa)->flags |= PAGE_FLAG_HUGE;
                        if (sv39::map_megapage(mm->page_table, mega_va, mega_pa,
                                               vma_to_pte_flags(vma->flags))) {
                            arch::sfence_vma();
                            ++mm->huge_faults;
                            mm->rss_pages += 512;
                            vmscan::note_huge_alloc();
                            return true;
                        }
                        buddy::put_huge_page(mega_pa);
                    }
                }
            }

            // ---------------------------------------------------------------
            // Case 5: 4 KiB Anonymous Demand Paging + rmap/Active LRU tracking
            // ---------------------------------------------------------------
            paddr_t pa = buddy::alloc_page(/*zeroed=*/true);
            if (pa == 0) {
                return false;
            }
            if (!sv39::map_page(mm->page_table, page_va, pa,
                                vma_to_pte_flags(vma->flags))) {
                buddy::free_page(pa);
                return false;
            }
            vmscan::rmap_add(pa, mm, page_va);
            arch::sfence_vma_addr(page_va);
            ++mm->demand_faults;
            ++mm->rss_pages;
            return true;
        }
    }

    // Complete Case 3 (File-Backed Page Cache Fault) outside mm->lock for I/O
    fs::CachedPage *cp = fs::page_cache::get_page(file_inode, file_pgoff,
                                                  /*create_zero_if_eof=*/true);
    if (!cp) {
        return false;
    }

    bool ok = false;
    {
        sync::IrqLockGuard g(mm->lock);
        VmArea *vma = mm_find_vma(mm, page_va);
        if (vma && (vma->flags & VM_FILE) && vma->vm_inode == file_inode) {
            if ((file_vma_flags & VM_SHARED) != 0) {
                // Zero-copy shared mapping: directly map the Page Cache's
                // physical 4 KiB frame!
                buddy::get_page(cp->data_pa);
                if (sv39::map_page(mm->page_table, page_va, cp->data_pa,
                                   vma_to_pte_flags(file_vma_flags))) {
                    if (is_write || (file_vma_flags & VM_WRITE)) {
                        fs::page_cache::mark_dirty(cp);
                    }
                    arch::sfence_vma_addr(page_va);
                    ++mm->file_faults;
                    ++mm->rss_pages;
                    vmscan::note_file_fault();
                    ok = true;
                } else {
                    buddy::put_page(cp->data_pa);
                }
            } else {
                // MAP_PRIVATE file mapping: read shares Page Cache zero-copy
                // with PTE_COW; write copies into a private anonymous frame!
                if (is_write) {
                    paddr_t priv_pa = buddy::alloc_page(/*zeroed=*/false);
                    if (priv_pa != 0) {
                        memcpy(reinterpret_cast<void *>(priv_pa),
                               reinterpret_cast<const void *>(cp->data_pa),
                               PAGE_SIZE);
                        if (sv39::map_page(mm->page_table, page_va, priv_pa,
                                           vma_to_pte_flags(file_vma_flags))) {
                            vmscan::rmap_add(priv_pa, mm, page_va);
                            arch::sfence_vma_addr(page_va);
                            ++mm->file_faults;
                            ++mm->rss_pages;
                            vmscan::note_file_fault();
                            ok = true;
                        } else {
                            buddy::free_page(priv_pa);
                        }
                    }
                } else {
                    buddy::get_page(cp->data_pa);
                    u64 ro_flags =
                        vma_to_pte_flags(file_vma_flags) & ~sv39::PTE_W;
                    if (file_vma_flags & VM_WRITE) {
                        ro_flags |= sv39::PTE_COW;
                    }
                    if (sv39::map_page(mm->page_table, page_va, cp->data_pa,
                                       ro_flags)) {
                        arch::sfence_vma_addr(page_va);
                        ++mm->file_faults;
                        ++mm->rss_pages;
                        vmscan::note_file_fault();
                        ok = true;
                    } else {
                        buddy::put_page(cp->data_pa);
                    }
                }
            }
        }
    }

    fs::page_cache::release_page(cp);
    return ok;
}

} // namespace mm
