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

inline u64 align_up_page(u64 v) {
    return (v + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL) & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}

inline u64 align_down_page(u64 v) {
    return v & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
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
    dst->brk = src->brk;

    // Clone all VMAs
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

    return (left.flags & MINIOS_MM_VMA_ANON_MASK) != 0;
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
        auto* const pte = sv39::lookup_pte(mm->page_table, va);
        KASSERT(pte != nullptr, "populated PTE disappeared");
        const auto old = *pte;
        *pte = 0;
        constexpr usize MINIOS_MM_VMA_UNMAP_BYTES = MINIOS_MM_PAGE_SIZE_BYTES;
        arch::smp::tlb_shootdown_all(va, MINIOS_MM_VMA_UNMAP_BYTES);
        buddy::put_page(sv39::pte_to_pa(old));
        va += MINIOS_MM_VMA_UNMAP_BYTES;
    }
}

// 一个范围最多切开两条边界。先备齐两份描述符再改链表，避免内存不足时只改一半。
void split_area(VmArea* left, vaddr_t boundary, VmArea* right) {
    right->start = boundary;
    right->end = left->end;
    right->flags = left->flags;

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
    if ((cut_left && !left) || (cut_right && !right)) {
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

bool do_page_fault(MmStruct* mm, vaddr_t fault_va, u64 scause) {
    if (!mm || fault_va < MINIOS_MM_USER_SPACE_START || fault_va >= MINIOS_MM_USER_SPACE_END) {
        return false;
    }

    u64 code = scause & arch::MINIOS_ARCH_SCAUSE_CODE_MASK;
    bool is_write = (code == arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    bool is_exec = (code == arch::MINIOS_ARCH_EXC_INST_PAGE_FAULT_CODE);
    vaddr_t page_va = align_down_page(fault_va);

    sync::IrqLockGuard g(mm->lock);
    VmArea* vma = mm_find_vma(mm, page_va);
    if (!vma) {
        return false;  // No VMA covers fault address -> segmentation fault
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

    u64* pte = sv39::lookup_pte(mm->page_table, page_va);

    // Case 1: Copy-on-Write (COW) write fault on an existing shared page
    if (pte != nullptr && (*pte & sv39::MINIOS_MM_PTE_VALID_MASK) != 0) {
        if (is_write && (*pte & sv39::MINIOS_MM_PTE_COW_MASK) != 0) {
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
                memcpy(arch::direct_ptr<void>(new_pa), arch::direct_ptr<const void>(old_pa),
                       mm::MINIOS_MM_PAGE_SIZE_BYTES);
                u64 new_flags = (*pte & 0x3FFULL & ~sv39::MINIOS_MM_PTE_COW_MASK) | sv39::MINIOS_MM_PTE_WRITE_MASK |
                                sv39::MINIOS_MM_PTE_DIRTY_MASK;
                *pte = sv39::pa_to_pte(new_pa, new_flags);
                arch::smp::tlb_shootdown_all(page_va, MINIOS_MM_PAGE_SIZE_BYTES);
                buddy::put_page(old_pa);
            } else {
                // Sole owner remaining: upgrade PTE to writable in-place
                // without copying!
                *pte = (*pte & ~sv39::MINIOS_MM_PTE_COW_MASK) | sv39::MINIOS_MM_PTE_WRITE_MASK |
                       sv39::MINIOS_MM_PTE_DIRTY_MASK;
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
