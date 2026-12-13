#pragma once
#include "common.hpp"
namespace lab {
// Only used while both private roots are inactive. The experiment does not
// schedule a child or make the partial destination visible to other harts.
inline unsigned stop_at;
inline unsigned attempts;
inline bool deny_table() {
    if (!stop_at) return false;
    return ++attempts == stop_at;
}
inline void exercise(unsigned cut) {
    const auto start = buddy::stats();
    auto* src = create_user_page_table();
    auto* dst = create_user_page_table();
    KASSERT(src && dst && !src->entries[1] && !dst->entries[1], "private roots needed");
    constexpr u64 a = 0x40000000, b = a + MEGAPAGE_SIZE;
    const auto left = data_page(), right = data_page();
    constexpr u64 rw = PTE_R | PTE_W | PTE_U;
    KASSERT(map_page(src, a, left, rw) && map_page(src, b, right, rw), "source setup");
    const auto ready = free_count();
    KASSERT(start.free_pages - ready == 7, "bad setup balance");
    attempts = 0;
    stop_at = cut;
    const bool ok = clone_user_cow(dst, src);
    stop_at = 0;
    const u64 extra = ready - free_count();
    auto common = [](u64* p) { return unsigned(p && (*p & PTE_COW) && !(*p & PTE_W)); };
    const auto c1 = common(lookup_pte(src, a)), c2 = common(lookup_pte(src, b));
    const auto d1 = common(lookup_pte(dst, a)), d2 = common(lookup_pte(dst, b));
    const auto r1 = buddy::pa_to_page(left)->refcount.load();
    const auto r2 = buddy::pa_to_page(right)->refcount.load();
    auto verify_slot = [](PageTable* root, u64 va, paddr_t pa, bool cow) {
        const u64* slot = lookup_pte(root, va);
        if (!pa) {
            KASSERT(!slot, "unexpected destination mapping");
            return;
        }
        KASSERT(slot && pte_to_pa(*slot) == pa &&
                (*slot & (PTE_COW | PTE_W)) == (cow ? PTE_COW : PTE_W),
                "wrong physical page or write policy");
    };
    verify_slot(src, a, left, true);
    verify_slot(src, b, right, cut >= 3);
    verify_slot(dst, a, cut >= 3 ? left : 0, true);
    verify_slot(dst, b, ok ? right : 0, true);
    kprintf("[clone] cut=%u ok=%u tables=%lu src=%u%u dst=%u%u refs=%u,%u\n",
            cut, unsigned(ok), extra, c1, c2, d1, d2, r1, r2);
    KASSERT(ok == (cut == 4) && extra == cut - 1 && c1 && c2 == (cut >= 3) &&
            d1 == (cut >= 3) && d2 == ok && r1 == 1 + d1 && r2 == 1 + d2, "partial state");
    destroy_user_page_table(dst);
    KASSERT(buddy::pa_to_page(left)->refcount.load() == 1 &&
            buddy::pa_to_page(right)->refcount.load() == 1, "clone ref leak");
    KASSERT(start.free_pages-free_count() == 6, "destination tables leaked");
    destroy_user_page_table(src);
    restored(start);
    kprintf("[cleanup] cut=%u delta=0 orders=restored\n", cut);
}
inline void run(paddr_t) {
    for (unsigned cut = 1; cut <= 4; ++cut) exercise(cut);
}
}  // namespace lab
