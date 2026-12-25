#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>

namespace mm {

namespace {

inline u64 align_up_page(u64 v) {
    return (v + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL) & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}

inline u64 align_down_page(u64 v) {
    return v & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}

inline u64 align_down_mega(u64 v) {
    return v & ~(sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES - 1ULL);
}

u64 vma_to_pte_flags(u32 vm_flags) {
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
    if ((vm_flags & (MINIOS_MM_VMA_FILE_MASK | MINIOS_MM_VMA_SHARED_MASK)) ==
        (MINIOS_MM_VMA_FILE_MASK | MINIOS_MM_VMA_SHARED_MASK)) {
        pte |= sv39::MINIOS_MM_PTE_SHARED_FILE_MASK;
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
    mm->brk_start = MINIOS_MM_USER_HEAP_BASE;
    mm->brk = MINIOS_MM_USER_HEAP_BASE;
    return mm;
}

void mm_destroy(MmStruct* mm) {
    if (!mm) {
        return;
    }

    // Remove all rmap references to `mm` BEFORE freeing page tables & MmStruct
    vmscan::rmap_remove_all_mm(mm);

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
    {
        sync::IrqLockGuard g(src->lock);
        dst->brk_start = src->brk_start;
        dst->brk = src->brk;
        dst->rss_pages = src->rss_pages;
        dst->swap_pages = src->swap_pages;

        // Clone all VMAs (including file backing metadata)
        for (lib::ListHead* cur = src->vmas.next; cur != &src->vmas; cur = cur->next) {
            VmArea* svma = lib::container_of(cur, &VmArea::link);
            auto* dvma = new VmArea();
            if (!dvma) {
                mm_destroy(dst);
                return nullptr;
            }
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
        for (lib::ListHead* cur = dst->vmas.next; cur != &dst->vmas; cur = cur->next) {
            VmArea* dvma = lib::container_of(cur, &VmArea::link);
            if (!(dvma->flags & MINIOS_MM_VMA_ANON_MASK)) {
                continue;
            }
            for (auto va = dvma->start; (va = sv39::next_populated(dst->page_table, va, dvma->end)) < dvma->end;
                 va += MINIOS_MM_PAGE_SIZE_BYTES) {
                i32 level = 0;
                u64* pte = sv39::lookup_pte_raw(dst->page_table, va, &level);
                if (pte && level == 0 && (*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
                    vmscan::rmap_add(sv39::pte_to_pa(*pte), dst, va);
                }
            }
        }
    }

    // Targeted TLB shootdown using parent's mm_cpumask (only interrupts CPUs
    // that actually ran `src`!)
    arch::smp::tlb_shootdown_mask(src->cpu_mask);
    return dst;
}

namespace {
constexpr u32 MINIOS_MM_VMA_PERMISSION_MASK =
    MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK | MINIOS_MM_VMA_EXEC_MASK;
constexpr vaddr_t MINIOS_MM_VMA_MAP_END =
    MINIOS_MM_USER_STACK_TOP - MINIOS_MM_USER_STACK_BYTES - MINIOS_MM_PAGE_SIZE_BYTES;

bool valid_permissions(u32 flags) {
    // Sv39 不允许只写页，且课程不支持 PROT_NONE 的特殊页表编码。
    return (flags & (MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_EXEC_MASK)) != 0 &&
           ((flags & MINIOS_MM_VMA_WRITE_MASK) == 0 ||
            ((flags & MINIOS_MM_VMA_READ_MASK) && !(flags & MINIOS_MM_VMA_EXEC_MASK)));
}

bool valid_range(vaddr_t start, usize bytes) {
    return start >= MINIOS_MM_USER_SPACE_START && start < MINIOS_MM_USER_SPACE_END && start == align_down_page(start) &&
           bytes != 0 && bytes <= MINIOS_MM_USER_SPACE_END - start;
}

// vmas 按起点升序，不重叠。持有 mm->lock 才能保存或使用迭代位置。
VmArea* area_of(lib::ListHead* link) {
    return lib::container_of(link, &VmArea::link);
}

bool mergeable(const VmArea& left, const VmArea& right) {
    if (left.end != right.start || left.flags != right.flags) {
        return false;
    }
    if (left.flags & MINIOS_MM_VMA_FILE_MASK) {
        return left.vm_inode == right.vm_inode &&
               left.vm_pgoff + ((left.end - left.start) >> MINIOS_MM_PAGE_OFFSET_BITS) == right.vm_pgoff;
    }
    return (left.flags & MINIOS_MM_VMA_ANON_MASK) != 0;
}

void merge_neighbors(MmStruct* mm) {
    auto* cur = mm->vmas.next;
    while (cur != &mm->vmas && cur->next != &mm->vmas) {
        auto* const left = area_of(cur);
        auto* const right = area_of(cur->next);
        if (mergeable(*left, *right)) {
            left->end = right->end;
            right->link.unlink();
            delete right;
        } else {
            cur = cur->next;
        }
    }
}

// 显式地址必须可用，不覆盖旧映射。自动分配从头找第一个能放下的空隙。
// 找到可用区间后才分配描述符，失败时不改变原地址空间。
vaddr_t insert_locked(MmStruct* mm, const VmArea& area, vaddr_t hint, usize bytes, usize alignment, vaddr_t limit) {
    auto start = hint ? hint : MINIOS_MM_USER_MMAP_BASE;
    auto* pos = mm->vmas.next;
    for (; pos != &mm->vmas; pos = pos->next) {
        const auto* const next = area_of(pos);
        if (next->end <= start) {
            continue;
        }
        if (next->start >= start && bytes <= next->start - start) {
            break;
        }
        if (hint) {
            return 0;
        }
        start = (next->end + alignment - 1) & ~(alignment - 1);
    }
    if (!valid_range(start, bytes) || start >= limit || bytes > limit - start) {
        return 0;
    }
    auto* const node = new VmArea(area);
    if (!node) {
        return 0;
    }
    node->start = start;
    node->end = start + bytes;
    mm->lookup_root = nullptr;
    pos->push_back(&node->link);
    // 插入只改变两条相邻边，无需重新扫描整张链表。
    auto* joined = node;
    if (node->link.prev != &mm->vmas) {
        auto* const left = area_of(node->link.prev);
        if (mergeable(*left, *node)) {
            left->end = node->end;
            node->link.unlink();
            delete node;
            joined = left;
        }
    }
    if (pos != &mm->vmas) {
        auto* const right = area_of(pos);
        if (mergeable(*joined, *right)) {
            joined->end = right->end;
            right->link.unlink();
            delete right;
        }
    }
    return start;
}

vaddr_t map_area(MmStruct* mm, const VmArea& area, vaddr_t hint, usize length, usize alignment) {
    if (!mm || !length || length > MINIOS_MM_VMA_MAP_END || !valid_permissions(area.flags) ||
        (hint && (hint < MINIOS_MM_USER_SPACE_START || hint >= MINIOS_MM_VMA_MAP_END))) {
        return 0;
    }
    const auto bytes = (length + alignment - 1) & ~(alignment - 1);
    sync::IrqLockGuard guard(mm->lock);
    return insert_locked(mm, area, align_down_page(hint), bytes, alignment, MINIOS_MM_VMA_MAP_END);
}

void unmap_range_locked(MmStruct* mm, vaddr_t start, vaddr_t end) {
    // 在旧翻译从相关 CPU 失效之前不能把物理页交还分配器。
    for (auto va = start; (va = sv39::next_populated(mm->page_table, va, end)) < end;) {
        i32 level = 0;
        auto* const pte = sv39::lookup_pte_raw(mm->page_table, va, &level);
        KASSERT(pte != nullptr, "populated PTE disappeared");
        const auto old = *pte;
        *pte = 0;
        const auto bytes = level == 1 ? sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES : MINIOS_MM_PAGE_SIZE_BYTES;
        if (sv39::is_swap_pte(old)) {
            vmscan::swap_free_slot(sv39::swap_pte_slot(old));
            if (mm->swap_pages) {
                --mm->swap_pages;
            }
        } else {
            arch::smp::tlb_shootdown_mask(mm->cpu_mask, va, bytes);
            const auto pa = sv39::pte_to_pa(old);
            if (level == 1) {
                buddy::put_huge_page(pa);
            } else {
                vmscan::rmap_remove(pa, mm, va);
                buddy::put_page(pa);
            }
            const auto pages = bytes >> MINIOS_MM_PAGE_OFFSET_BITS;
            mm->rss_pages = mm->rss_pages >= pages ? mm->rss_pages - pages : 0;
        }
        va += bytes;
    }
}

bool prepare_boundary(MmStruct* mm, vaddr_t va) {
    if (align_down_mega(va) == va) {
        return true;
    }
    i32 level = 0;
    auto* const pte = sv39::lookup_pte_raw(mm->page_table, va, &level);
    if (!pte || level != 1 || !sv39::pte_is_leaf(*pte)) {
        return true;
    }
    if (!sv39::split_huge_page(mm->page_table, va)) {
        return false;
    }
    ++mm->huge_splits;
    vmscan::note_huge_split();
    arch::smp::tlb_shootdown_mask(mm->cpu_mask, align_down_mega(va), sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES);
    return true;
}

// 一个范围最多切开两条边界。先备齐两份描述符再改链表，避免内存不足时只改一半。
void split_area(VmArea* left, vaddr_t boundary, VmArea* right) {
    right->start = boundary;
    right->end = left->end;
    right->flags = left->flags;
    right->vm_inode = left->vm_inode;
    if (left->flags & MINIOS_MM_VMA_FILE_MASK) {
        right->vm_pgoff = left->vm_pgoff + ((boundary - left->start) >> MINIOS_MM_PAGE_OFFSET_BITS);
    }
    left->end = boundary;
    left->link.push_front(&right->link);
}

bool isolate_locked(MmStruct* mm, vaddr_t start, vaddr_t end) {
    auto* const first = mm_find_vma(mm, start);
    auto* const last = mm_find_vma(mm, end - 1);
    const bool cut_left = first && first->start < start;
    const bool cut_right = last && last->end > end;
    auto* const left = cut_left ? new VmArea() : nullptr;
    auto* const right = cut_right ? new VmArea() : nullptr;
    if ((cut_left && !left) || (cut_right && !right) || !prepare_boundary(mm, start) || !prepare_boundary(mm, end)) {
        delete left;
        delete right;
        return false;
    }
    // 先切右边，让两条边界落在同一 VMA 的情况也保留原 first。
    mm->lookup_root = nullptr;
    if (right) {
        split_area(last, end, right);
    }
    if (left) {
        split_area(first, start, left);
    }
    return true;
}

bool erase_locked(MmStruct* mm, vaddr_t start, vaddr_t end) {
    if (!isolate_locked(mm, start, end)) {
        return false;
    }
    unmap_range_locked(mm, start, end);
    auto* cur = mm->vmas.next;
    while (cur != &mm->vmas) {
        auto* const vma = area_of(cur);
        cur = cur->next;
        if (vma->start >= start && vma->end <= end) {
            vma->link.unlink();
            delete vma;
        }
    }
    return true;
}
}  // namespace

bool mm_add_vma(MmStruct* mm, vaddr_t start, vaddr_t end, u32 flags) {
    if (!mm || start >= end || end > MINIOS_MM_USER_STACK_TOP || !valid_permissions(flags)) {
        return false;
    }
    VmArea area{};
    area.flags = flags;
    start = align_down_page(start);
    if (start < MINIOS_MM_USER_SPACE_START) {
        return false;
    }
    sync::IrqLockGuard guard(mm->lock);
    return insert_locked(mm, area, start, align_up_page(end) - start, MINIOS_MM_PAGE_SIZE_BYTES,
                         MINIOS_MM_USER_STACK_TOP) != 0;
}

// 按中序读取已排序的链表，递归深度由地址空间页数的对数限定。
static VmArea* build_index(lib::ListHead*& next, usize count) {
    if (!count) {
        return nullptr;
    }
    auto* const left = build_index(next, count / 2);
    auto* const node = area_of(next);
    next = next->next;
    node->lower = left;
    node->higher = build_index(next, count - count / 2 - 1);
    return node;
}

VmArea* mm_find_vma(MmStruct* mm, vaddr_t va) {
    if (!mm->lookup_root) {
        usize count = 0;
        for (auto* it = mm->vmas.next; it != &mm->vmas; it = it->next) {
            ++count;
        }
        auto* next = mm->vmas.next;
        mm->lookup_root = build_index(next, count);
    }
    auto* node = mm->lookup_root;
    while (node) {
        if (va < node->start) {
            node = node->lower;
        } else if (va >= node->end) {
            node = node->higher;
        } else {
            return node;
        }
    }
    return nullptr;
}

vaddr_t mm_mmap_anon(MmStruct* mm, vaddr_t hint, usize length, u32 prot_flags) {
    VmArea area{};
    area.flags = (prot_flags & (MINIOS_MM_VMA_PERMISSION_MASK | MINIOS_MM_VMA_SHARED_MASK)) | MINIOS_MM_VMA_ANON_MASK;
    return map_area(mm, area, hint, length, MINIOS_MM_PAGE_SIZE_BYTES);
}

bool mm_munmap(MmStruct* mm, vaddr_t start, usize length) {
    if (!mm || !valid_range(start, length)) {
        return false;
    }
    sync::IrqLockGuard guard(mm->lock);
    return erase_locked(mm, start, align_up_page(start + length));
}

vaddr_t mm_mmap_file(MmStruct* mm, fs::File* file, u64 file_offset, usize length, u32 prot_flags, bool shared) {
    if (!file || !file->inode || file_offset != align_down_page(file_offset) || length > ~0ULL - file_offset) {
        return 0;
    }
    VmArea area{};
    area.flags = (prot_flags & MINIOS_MM_VMA_PERMISSION_MASK) | MINIOS_MM_VMA_FILE_MASK |
                 (shared ? MINIOS_MM_VMA_SHARED_MASK : 0U);
    area.vm_inode = file->inode;
    area.vm_pgoff = file_offset >> MINIOS_MM_PAGE_OFFSET_BITS;
    return map_area(mm, area, 0, length, MINIOS_MM_PAGE_SIZE_BYTES);
}

vaddr_t mm_mmap_huge(MmStruct* mm, usize length, u32 prot_flags) {
    VmArea area{};
    area.flags = (prot_flags & MINIOS_MM_VMA_PERMISSION_MASK) | MINIOS_MM_VMA_ANON_MASK | MINIOS_MM_VMA_HUGEPAGE_MASK;
    return map_area(mm, area, 0, length, sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES);
}

bool mm_mprotect(MmStruct* mm, vaddr_t start, usize length, u32 new_prot) {
    if (!mm || !valid_range(start, length) || !valid_permissions(new_prot)) {
        return false;
    }
    const auto end = align_up_page(start + length);
    const auto prot = new_prot & MINIOS_MM_VMA_PERMISSION_MASK;
    sync::IrqLockGuard guard(mm->lock);
    // 整段必须已映射，跨空洞时保留原权限。
    auto covered = start;
    for (auto* cur = mm->vmas.next; cur != &mm->vmas && covered < end; cur = cur->next) {
        const auto* const area = area_of(cur);
        if (area->start > covered) {
            return false;
        }
        if (area->end > covered) {
            covered = area->end;
        }
    }
    if (covered < end || !isolate_locked(mm, start, end)) {
        return false;
    }
    for (auto* cur = mm->vmas.next; cur != &mm->vmas; cur = cur->next) {
        auto* const area = area_of(cur);
        if (area->start >= start && area->end <= end) {
            area->flags = (area->flags & ~MINIOS_MM_VMA_PERMISSION_MASK) | prot;
        }
    }
    merge_neighbors(mm);
    for (auto va = start; (va = sv39::next_populated(mm->page_table, va, end)) < end;) {
        i32 level = 0;
        auto* const pte = sv39::lookup_pte_raw(mm->page_table, va, &level);
        if (pte && (*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
            auto flags = vma_to_pte_flags(prot);
            if (*pte & sv39::MINIOS_MM_PTE_COW_MASK) {
                flags &= ~sv39::MINIOS_MM_PTE_WRITE_MASK;
            }
            *pte = (*pte &
                    ~(sv39::MINIOS_MM_PTE_READ_MASK | sv39::MINIOS_MM_PTE_WRITE_MASK | sv39::MINIOS_MM_PTE_EXEC_MASK)) |
                   flags;
        }
        va += level == 1 ? sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES : MINIOS_MM_PAGE_SIZE_BYTES;
    }
    ++mm->mprotect_calls;
    vmscan::note_mprotect();
    arch::smp::tlb_shootdown_mask(mm->cpu_mask, start, end - start);
    return true;
}

vaddr_t mm_brk(MmStruct* mm, vaddr_t new_brk) {
    if (!mm) {
        return 0;
    }
    sync::IrqLockGuard guard(mm->lock);
    if (new_brk < mm->brk_start || new_brk >= MINIOS_MM_VMA_MAP_END) {
        return mm->brk;
    }
    const auto old_end = align_up_page(mm->brk);
    const auto new_end = align_up_page(new_brk);
    if (new_end > old_end) {
        VmArea heap{};
        heap.flags = MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK | MINIOS_MM_VMA_ANON_MASK;
        if (!insert_locked(mm, heap, old_end, new_end - old_end, MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_MAP_END)) {
            return mm->brk;
        }
    } else if (new_end < old_end && !erase_locked(mm, new_end, old_end)) {
        return mm->brk;
    }
    mm->brk = new_brk;
    return new_brk;
}

bool do_page_fault(MmStruct* mm, vaddr_t fault_va, u64 scause) {
    if (!mm || fault_va < MINIOS_MM_USER_SPACE_START || fault_va >= MINIOS_MM_USER_SPACE_END) {
        return false;
    }

    u64 code = scause & arch::MINIOS_ARCH_SCAUSE_CODE_MASK;
    bool is_write = (code == arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    bool is_exec = (code == arch::MINIOS_ARCH_EXC_INST_PAGE_FAULT_CODE);
    vaddr_t page_va = align_down_page(fault_va);

    // Check if this is a File-Backed VMA first (so we can release mm->lock
    // around potentially blocking Page Cache / VirtIO-Blk I/O!)
    fs::Inode* file_inode = nullptr;
    u64 file_pgoff = 0;
    u32 file_vma_flags = 0;

    {
        sync::IrqLockGuard g(mm->lock);
        VmArea* vma = mm_find_vma(mm, page_va);
        if (!vma) {
            return false;  // No VMA covers fault address -> SIGSEGV
        }

        // Permission check against VMA flags
        if (is_write && !(vma->flags & MINIOS_MM_VMA_WRITE_MASK)) {
            return false;
        }
        if (!is_exec && !is_write && !(vma->flags & MINIOS_MM_VMA_READ_MASK)) {
            return false;
        }
        if (is_exec && !(vma->flags & MINIOS_MM_VMA_EXEC_MASK)) {
            return false;
        }

        i32 level = 0;
        u64* pte = sv39::lookup_pte_raw(mm->page_table, page_va, &level);

        // -------------------------------------------------------------------
        // Case 1: Swap-In Fault (MINIOS_MM_PTE_VALID_MASK == 0 && MINIOS_MM_PTE_SWAP_MASK != 0)
        // -------------------------------------------------------------------
        if (pte != nullptr && level == 0 && sv39::is_swap_pte(*pte)) {
            u64 slot = sv39::swap_pte_slot(*pte);
            paddr_t pa = buddy::alloc_page(/*zeroed=*/false);
            if (pa == 0) {
                return false;
            }
            if (!vmscan::swap_read(slot, pa)) {
                buddy::free_page(pa);
                return false;
            }
            u64 flags = vma_to_pte_flags(vma->flags) | sv39::MINIOS_MM_PTE_VALID_MASK |
                        sv39::MINIOS_MM_PTE_ACCESSED_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK;
            *pte = sv39::pa_to_pte(pa, flags);
            vmscan::swap_free_slot(slot);
            vmscan::rmap_add(pa, mm, page_va);
            arch::sfence_vma_addr(page_va);
            ++mm->swap_ins;
            ++mm->rss_pages;
            if (mm->swap_pages > 0) {
                --mm->swap_pages;
            }
            vmscan::note_swap_in();
            return true;
        }

        // -------------------------------------------------------------------
        // Case 2: Copy-on-Write (COW) write fault on an existing shared page
        // -------------------------------------------------------------------
        if (pte != nullptr && (*pte & sv39::MINIOS_MM_PTE_VALID_MASK) != 0) {
            if (is_write && (*pte & sv39::MINIOS_MM_PTE_COW_MASK) != 0) {
                // If COW fault hits a shared 2 MiB HugePage, split it to 4 KiB
                // first!
                if (level == 1 && sv39::pte_is_leaf(*pte)) {
                    if (!sv39::split_huge_page(mm->page_table, page_va)) {
                        return false;
                    }
                    ++mm->huge_splits;
                    vmscan::note_huge_split();
                    pte = sv39::lookup_pte_raw(mm->page_table, page_va, &level);
                    if (!pte || level != 0) {
                        return false;
                    }
                }

                paddr_t old_pa = sv39::pte_to_pa(*pte);
                Page* old_page = buddy::pa_to_page(old_pa);
                u32 refs = old_page->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);

                if (refs > 1) {
                    paddr_t new_pa = buddy::alloc_page(/*zeroed=*/false);
                    if (new_pa == 0) {
                        return false;
                    }
                    memcpy(arch::direct_ptr<void>(new_pa), arch::direct_ptr<const void>(old_pa),
                           mm::MINIOS_MM_PAGE_SIZE_BYTES);
                    u64 new_flags = (*pte & 0x3FFULL & ~sv39::MINIOS_MM_PTE_COW_MASK) | sv39::MINIOS_MM_PTE_WRITE_MASK |
                                    sv39::MINIOS_MM_PTE_DIRTY_MASK;
                    *pte = sv39::pa_to_pte(new_pa, new_flags);
                    vmscan::rmap_remove(old_pa, mm, page_va);
                    arch::smp::tlb_shootdown_mask(mm->cpu_mask, page_va, MINIOS_MM_PAGE_SIZE_BYTES);
                    buddy::put_page(old_pa);
                    vmscan::rmap_add(new_pa, mm, page_va);
                } else {
                    *pte = (*pte & ~sv39::MINIOS_MM_PTE_COW_MASK) | sv39::MINIOS_MM_PTE_WRITE_MASK |
                           sv39::MINIOS_MM_PTE_DIRTY_MASK;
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
        if ((vma->flags & MINIOS_MM_VMA_FILE_MASK) != 0 && vma->vm_inode != nullptr) {
            file_inode = vma->vm_inode;
            file_pgoff = vma->vm_pgoff + ((page_va - vma->start) >> mm::MINIOS_MM_PAGE_OFFSET_BITS);
            file_vma_flags = vma->flags;
        } else {
            // ---------------------------------------------------------------
            // Case 4: 2 MiB User HugePage Demand Fault (VM_HUGEPAGE)
            // ---------------------------------------------------------------
            if ((vma->flags & MINIOS_MM_VMA_HUGEPAGE_MASK) != 0) {
                vaddr_t mega_va = align_down_mega(page_va);
                if (mega_va >= vma->start && mega_va + sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES <= vma->end) {
                    paddr_t mega_pa = buddy::alloc_pages(9, /*zeroed=*/true);
                    if (mega_pa != 0) {
                        buddy::pa_to_page(mega_pa)->flags |= MINIOS_MM_PAGE_HUGE_MASK;
                        if (sv39::map_megapage(mm->page_table, mega_va, mega_pa, vma_to_pte_flags(vma->flags))) {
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
            if (!sv39::map_page(mm->page_table, page_va, pa, vma_to_pte_flags(vma->flags))) {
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
    fs::CachedPage* cp = fs::page_cache::get_page(file_inode, file_pgoff,
                                                  /*create_zero_if_eof=*/true);
    if (!cp) {
        return false;
    }

    bool ok = false;
    {
        sync::IrqLockGuard g(mm->lock);
        VmArea* vma = mm_find_vma(mm, page_va);
        if (vma && (vma->flags & MINIOS_MM_VMA_FILE_MASK) && vma->vm_inode == file_inode &&
            vma->flags == file_vma_flags &&
            vma->vm_pgoff + ((page_va - vma->start) >> MINIOS_MM_PAGE_OFFSET_BITS) == file_pgoff) {
            if ((file_vma_flags & MINIOS_MM_VMA_SHARED_MASK) != 0) {
                // Zero-copy shared mapping: directly map the Page Cache's
                // physical 4 KiB frame!
                buddy::get_page(cp->data_pa);
                if (sv39::map_page(mm->page_table, page_va, cp->data_pa, vma_to_pte_flags(file_vma_flags))) {
                    if (is_write || (file_vma_flags & MINIOS_MM_VMA_WRITE_MASK)) {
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
                // with MINIOS_MM_PTE_COW_MASK; write copies into a private anonymous frame!
                if (is_write) {
                    paddr_t priv_pa = buddy::alloc_page(/*zeroed=*/false);
                    if (priv_pa != 0) {
                        memcpy(arch::direct_ptr<void>(priv_pa), arch::direct_ptr<const void>(cp->data_pa),
                               mm::MINIOS_MM_PAGE_SIZE_BYTES);
                        if (sv39::map_page(mm->page_table, page_va, priv_pa, vma_to_pte_flags(file_vma_flags))) {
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
                    u64 ro_flags = vma_to_pte_flags(file_vma_flags) & ~sv39::MINIOS_MM_PTE_WRITE_MASK;
                    ro_flags |= sv39::MINIOS_MM_PTE_COW_MASK;
                    if (sv39::map_page(mm->page_table, page_va, cp->data_pa, ro_flags)) {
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

}  // namespace mm
