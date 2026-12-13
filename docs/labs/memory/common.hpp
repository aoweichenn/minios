#pragma once
// All probes run after mm::init, before the original self-tests, on hart 0.
#include "arch/csr.hpp"
#include "arch/trap.hpp"
#include "lib/kprintf.hpp"
#include "lib/panic.hpp"
#include "lib/string.hpp"
#include "mm/buddy.hpp"
#include "mm/dtb.hpp"
#include "mm/slub.hpp"
#include "mm/sv39.hpp"

extern "C" char __kernel_end[], __text_start[], __rodata_start[], __data_start[];
namespace lab {
using namespace mm;
using namespace mm::sv39;
inline u64 free_count() { return buddy::stats().free_pages; }
inline void reconcile(const BuddyStats& a) {
    u64 total = 0;
    for (usize i = 0; i <= BUDDY_MAX_ORDER; ++i) total += a.free_blocks[i] << i;
    KASSERT(total == a.free_pages && total <= a.managed_pages, "free-list accounting");
}
inline void restored(const BuddyStats& a) {
    auto b = buddy::stats();
    reconcile(b);
    KASSERT(a.free_pages == b.free_pages, "page balance");
    for (usize i = 0; i <= BUDDY_MAX_ORDER; ++i)
        KASSERT(a.free_blocks[i] == b.free_blocks[i], "order imbalance");
}
inline paddr_t data_page() {
    paddr_t pa = buddy::alloc_page();
    KASSERT(pa, "data allocation");
    return pa;
}
inline void activate(PageTable* root) {
    arch::sfence_vma();
    arch::write_satp(make_satp(root));
    arch::sfence_vma();
}
}  // namespace lab
