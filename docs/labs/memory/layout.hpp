#pragma once
#include "common.hpp"
namespace lab {
inline void run(paddr_t dtb_pa) {
    const u64 lo = buddy::ram_base(), hi = lo + buddy::ram_size();
    const u64 end = reinterpret_cast<u64>(__kernel_end);
    const u64 first = (end + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    const u64 meta_end = buddy::reserved_end();
    const u64 blob = dtb::blob_size(dtb_pa);
    const u64 dtb_lo = dtb_pa & ~(PAGE_SIZE - 1);
    const u64 dtb_hi = (dtb_pa + blob + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    KASSERT(first < meta_end && meta_end <= dtb_lo && dtb_hi <= hi, "unexpected intervals");
    auto b = buddy::stats();
    reconcile(b);
    const u64 meta_pages = (b.total_pages * sizeof(Page) + PAGE_SIZE - 1) / PAGE_SIZE;
    KASSERT(first + meta_pages * PAGE_SIZE == meta_end, "page metadata mismatch");
    kprintf("[ram] lo=%lx end=%lx meta_end=%lx dtb=%lx size=%lu hi=%lx\n",
            lo, end, meta_end, dtb_pa, blob, hi);
    kprintf("[page] size=%lu offsets=%lu,%lu,%lu,%lu,%lu,%lu,%lu\n",
            u64(sizeof(Page)), u64(offsetof(Page, link)), u64(offsetof(Page, refcount)),
            u64(offsetof(Page, order)), u64(offsetof(Page, flags)), u64(offsetof(Page, slab_inuse)),
            u64(offsetof(Page, slab_freelist)), u64(offsetof(Page, slab_cache)));
    u64 reserved = 0;
    for (paddr_t p = lo; p < hi; p += PAGE_SIZE) {
        Page* desc = buddy::pa_to_page(p);
        KASSERT(buddy::page_to_pa(desc) == p && desc == buddy::pa_to_page(p+4095), "PFN mapping");
        bool exclude = p < meta_end || (p >= dtb_lo && p < dtb_hi);
        KASSERT(desc->is_reserved() == exclude, "reservation mismatch");
        if (exclude) ++reserved;
    }
    KASSERT(b.managed_pages + reserved == b.total_pages, "unaccounted memory");
    kprintf("[budget] total=%lu image=%lu meta=%lu dtb=%lu managed=%lu free=%lu\n",
            b.total_pages, (first-lo)/PAGE_SIZE, meta_pages, (dtb_hi-dtb_lo)/PAGE_SIZE,
            b.managed_pages, b.free_pages);
    auto* root = kernel_root();
    const u64 pa = reinterpret_cast<u64>(root);
    kprintf("[root] satp=%lx pa=%lx idx=%lu desc=%lx\n", arch::read_satp(), pa,
            (pa-lo)/PAGE_SIZE, reinterpret_cast<u64>(buddy::pa_to_page(pa)));
    u64 tables = 1, small = 0, large = 0;
    for (u64 e2 : root->entries) {
        if (!(e2 & PTE_V)) continue;
        KASSERT(!pte_is_leaf(e2), "unexpected L2 leaf");
        ++tables;
        auto* mid = reinterpret_cast<PageTable*>(pte_to_pa(e2));
        for (u64 e1 : mid->entries) {
            if (!(e1 & PTE_V)) continue;
            if (pte_is_leaf(e1)) { ++large; continue; }
            ++tables;
            auto* bottom = reinterpret_cast<PageTable*>(pte_to_pa(e1));
            for (u64 e0 : bottom->entries) if (e0 & PTE_V) ++small;
        }
    }
    KASSERT(tables == b.managed_pages - b.free_pages, "boot table count");
    kprintf("[map] tables=%lu small=%lu large=%lu\n", tables, small, large);
    const u64 sample[] = {lo, reinterpret_cast<u64>(__text_start), reinterpret_cast<u64>(__rodata_start),
                          reinterpret_cast<u64>(__data_start), first, pa, dtb_pa, hi - 1, hi};
    for (auto va : sample) {
        paddr_t phys = 0;
        u64 flags = 0;
        bool ok = translate(root, va, phys, &flags);
        kprintf("[at] va=%lx valid=%u pa=%lx flags=%lx\n", va, unsigned(ok), phys, flags);
        KASSERT((ok && phys == va) || (!ok && (va == lo || va == hi)), "unexpected identity map");
    }
}
}  // namespace lab
