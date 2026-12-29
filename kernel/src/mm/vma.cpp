#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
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

}  // namespace

MmStruct* mm_create() {
    lib::ScopedOwner<MmStruct> mm(new MmStruct());
    if (!mm) {
        return nullptr;
    }
    mm->page_table = sv39::create_user_page_table();
    if (!mm->page_table) {
        return nullptr;
    }
    mm->vmas.init();
    return mm.release();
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
    lib::ScopedOwner<MmStruct, mm_destroy> dst(mm_create());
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
        return nullptr;
    }
    // Shoot down TLBs across all CPUs so parent sees the new read-only COW PTEs
    // immediately
    arch::smp::tlb_shootdown_all();
    return dst.release();
}

namespace {
constexpr u32 MINIOS_MM_VMA_PERMISSION_MASK =
    MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK | MINIOS_MM_VMA_EXEC_MASK;
constexpr vaddr_t MINIOS_MM_VMA_MAP_END =
    MINIOS_MM_USER_STACK_TOP - MINIOS_MM_USER_STACK_BYTES - MINIOS_MM_PAGE_SIZE_BYTES;

bool valid_permissions(u32 flags) {
    const auto readable = (flags & MINIOS_MM_VMA_READ_MASK) != 0;
    const auto executable = (flags & MINIOS_MM_VMA_EXEC_MASK) != 0;
    if (flags & MINIOS_MM_VMA_WRITE_MASK) {
        // Sv39 要求写页可读，课程禁止同时写入和执行。
        return readable && !executable;
    }
    return readable || executable;
}

bool valid_range(vaddr_t start, usize bytes) {
    if (start < MINIOS_MM_USER_SPACE_START || start >= MINIOS_MM_USER_SPACE_END) {
        return false;
    }
    if (start != align_down_page(start)) {
        return false;
    }
    return bytes != 0 && bytes <= MINIOS_MM_USER_SPACE_END - start;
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
    if (!valid_range(start, bytes)) {
        return 0;
    }
    if (start >= limit) {
        return 0;
    }
    if (bytes > limit - start) {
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
    if (!mm) {
        return 0;
    }
    if (!length || length > MINIOS_MM_VMA_MAP_END) {
        return 0;
    }
    if (!valid_permissions(area.flags)) {
        return 0;
    }
    if (hint && hint < MINIOS_MM_USER_SPACE_START) {
        return 0;
    }
    if (hint >= MINIOS_MM_VMA_MAP_END) {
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
    VmArea* left = nullptr;
    VmArea* right = nullptr;
    if (cut_left) {
        left = new VmArea();
        if (!left) {
            return false;
        }
    }
    if (cut_right) {
        right = new VmArea();
        if (!right) {
            delete left;
            return false;
        }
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
    if (!mm) {
        return false;
    }
    if (start >= end) {
        return false;
    }
    if (end > MINIOS_MM_USER_STACK_TOP) {
        return false;
    }
    if (!valid_permissions(flags)) {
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

}  // namespace mm
