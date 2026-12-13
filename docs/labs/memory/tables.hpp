#pragma once
#include "common.hpp"
namespace lab {
constexpr vaddr_t base = 0x40000000;
inline void pattern(u64 stride) {
    auto start = buddy::stats();
    auto* pt = create_user_page_table();
    KASSERT(pt && !pt->entries[1], "need private window");
    u64 expected = stride == PAGE_SIZE ? 2 : 513;
    for (int pass = 1; pass <= 2; ++pass) {
        for (u64 i = 0; i < 512; ++i) {
            auto va = base + i * stride;
            auto pa = data_page();
            KASSERT(map_page(pt, va, pa, PTE_R | PTE_W | PTE_U), "mapping");
            paddr_t out;
            KASSERT(translate(pt, va+137, out) && out == pa+137, "translation");
        }
        u64 peak = start.free_pages - free_count();
        for (u64 i = 0; i < 512; ++i) {
            auto va = base + i * stride;
            auto pa = unmap_page(pt, va);
            KASSERT(pa && buddy::put_page(pa) == 0, "release");
        }
        u64 left = start.free_pages - free_count();
        kprintf("[pattern] stride=%lu pass=%d peak=%lu left=%lu\n", stride, pass, peak, left);
        KASSERT(peak == 513 + expected && left == 1 + expected, "table footprint");
    }
    destroy_user_page_table(pt);
    restored(start);
}
inline void run(paddr_t) {
    pattern(PAGE_SIZE);
    pattern(MEGAPAGE_SIZE);
    auto start = buddy::stats();
    auto* pt = create_user_page_table();
    auto pa = buddy::alloc_pages(9);
    KASSERT(pa && pt && map_megapage(pt, base, pa, PTE_R | PTE_U), "large mapping");
    auto* first = lookup_pte(pt, base);
    auto* last = lookup_pte(pt, base+MEGAPAGE_SIZE-PAGE_SIZE);
    KASSERT(first && first == last, "shared L1 slot");
    paddr_t out;
    KASSERT(translate(pt, base+0x123456, out) && out == pa+0x123456, "large translation");
    kprintf("[mega] peak=%lu pa=%lx addr=%lx pte=%lx same_slot=%u\n", start.free_pages-free_count(),
            pa, out, *first, unsigned(first==last));
    // Inactive test root. The lesson destructor does not release L1 data blocks.
    *first = 0;
    buddy::free_pages(pa, 9);
    destroy_user_page_table(pt);
    restored(start);
    // Demonstrate sharing only by comparing pointers in an inactive root.
    KASSERT(kernel_root()->entries[1] == 0, "expected empty window");
    auto page = data_page();
    KASSERT(map_page(kernel_root(), base, page, PTE_R), "alias");
    arch::sfence_vma();
    KASSERT(unmap_page(kernel_root(), base) == page, "alias removal");
    buddy::free_page(page);
    auto* clone = create_user_page_table();
    KASSERT(clone && clone->entries[1] == kernel_root()->entries[1] && clone->entries[1],
            "expected shallow copy");
    kprintf("[shared] same=1 root_cost=%lu\n", start.free_pages-free_count());
    destroy_user_page_table(clone);
    KASSERT(start.free_pages - free_count() == 2, "parent tables lost");
}
}  // namespace lab
