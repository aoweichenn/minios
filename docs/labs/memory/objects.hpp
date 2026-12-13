#pragma once
#include "common.hpp"
namespace lab {
inline Page* page_of(void* p) {
    auto* page = buddy::pa_to_page(reinterpret_cast<paddr_t>(p));
    KASSERT(page && page->is_slab(), "expected slab page");
    return page;
}
inline void report(const char* when, Page* p, u64 live, u64 slabs, u64 used) {
    auto stats = slub::stats();
    KASSERT(stats.live_objects == live && stats.active_slabs == slabs, "object accounting");
    KASSERT(p->is_slab() && p->slab_capacity == 64 && p->slab_inuse == used, "page accounting");
    kprintf("[slab] %s live=%lu slabs=%lu inuse=%u shared=%u\n", when, live, slabs,
            unsigned(p->slab_inuse), unsigned(p->slab_freelist != nullptr));
}
inline void run(paddr_t) {
    const u64 start = free_count();
    KASSERT(slub::stats().active_slabs == 0, "cold SLUB required");
    void* x[65]{};
    for (usize i = 0; i <= 64; ++i) {
        x[i] = slub::kmalloc(48);
        KASSERT(x[i], "small allocation");
        if (i == 0) report("first", page_of(x[0]), 1, 1, 64);
    }
    Page* a = page_of(x[0]);
    Page* b = page_of(x[64]);
    KASSERT(a != b && page_of(x[63]) == a, "slab boundary");
    report("spill", a, 65, 2, 64);
    slub::kfree(x[0]);
    report("inactive", a, 64, 2, 63);
    KASSERT(a->slab_freelist != nullptr, "missing partial slab");
    for (usize i = 1; i < 64; ++i) slub::kfree(x[i]);
    report("retired", b, 1, 1, 64);
    slub::kfree(x[64]);
    report("empty", b, 0, 1, 64);
    KASSERT(start - free_count() == 1, "expected one cached page");
    auto* obj = static_cast<u8*>(slub::kzalloc(48));
    KASSERT(obj && page_of(obj) == b, "cold page unexpectedly allocated");
    for (usize i = 0; i < 48; ++i) KASSERT(obj[i] == 0, "kzalloc data");
    slub::kfree(obj);
    const usize sizes[] = {1, 16, 17, 48, 64, 65, 2048, 2049, 4096, 4097, 8193};
    for (usize requested : sizes) {
        const auto before = free_count();
        void* ptr = slub::kmalloc(requested);
        KASSERT(ptr, "size test");
        auto* page = buddy::pa_to_page(reinterpret_cast<paddr_t>(ptr));
        u64 bytes = page->is_slab() ? PAGE_SIZE / page->slab_capacity : PAGE_SIZE << page->order;
        const auto during = free_count();
        KASSERT(bytes >= requested && (bytes == 16 || bytes/2 < requested) &&
                page->is_slab() == (requested <= 2048), "rounding");
        slub::kfree(ptr);
        kprintf("[size] n=%lu slot=%lu borrowed=%lu left=%lu\n", u64(requested), bytes,
                before - during, before - free_count());
    }
    const auto final = slub::stats();
    KASSERT(final.live_objects == 0 && final.active_slabs == 5 &&
            start - free_count() == final.active_slabs, "retention mismatch");
    kprintf("[end] allocs=%lu frees=%lu retained=%lu\n", final.total_allocs, final.total_frees,
            start - free_count());
}
}  // namespace lab
