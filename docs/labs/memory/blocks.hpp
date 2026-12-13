#pragma once
#include "common.hpp"
namespace lab {
inline void histogram(const char* name) {
    auto b = buddy::stats();
    reconcile(b);
    kprintf("[orders] %s free=%lu blocks=", name, b.free_pages);
    for (usize i = 0; i <= BUDDY_MAX_ORDER; ++i)
        kprintf("%lu%c", b.free_blocks[i], i == BUDDY_MAX_ORDER ? '\n' : ',');
}
inline void run(paddr_t) {
    auto initial = buddy::stats();
    histogram("start");
    constexpr usize k = 5;
    paddr_t parked[32]{};
    const auto npark = initial.free_blocks[k];
    KASSERT(npark <= 32 && initial.free_blocks[k+1] > 0, "unexpected boot inventory");
    for (usize i = 0; i < npark; ++i) parked[i] = buddy::alloc_pages(k);
    histogram("park");
    auto a = buddy::alloc_pages(k), b = buddy::alloc_pages(k);
    KASSERT(a && b == a + (PAGE_SIZE << k), "two halves");
    kprintf("[split] order=%lu a=%lx b=%lx\n", u64(k), a, b);
    histogram("both");
    buddy::free_pages(a, k);
    histogram("one");
    buddy::free_pages(b, k);
    for (usize i = 0; i < npark; ++i) buddy::free_pages(parked[i], k);
    restored(initial);
    // Allocate every available order-9 block. Keep the lower half of each
    // order-10 pair. Any unpaired block can be returned immediately.
    paddr_t halves[128]{};
    usize n = 0, pairs = 0;
    while (n < 128 && (halves[n] = buddy::alloc_pages(9)) != 0) ++n;
    KASSERT(n < 128 && n == initial.free_blocks[9] + 2 * initial.free_blocks[10], "half inventory");
    histogram("drain");
    paddr_t held[64]{};
    for (usize i = 0; i < n; ++i) {
        bool pair = false;
        for (usize j = 0; j < n; ++j)
            if (halves[j] == (halves[i] ^ (PAGE_SIZE << 9))) pair = true;
        if (pair && !(halves[i] & (PAGE_SIZE << 9))) held[pairs++] = halves[i];
        else buddy::free_pages(halves[i], 9);
    }
    KASSERT(pairs && pairs == initial.free_blocks[10], "pair count");
    histogram("striped");
    KASSERT(free_count() > 1024 && !buddy::alloc_pages(10), "expected fragmentation");
    const u64 before = free_count();
    const auto released = held[--pairs];
    buddy::free_pages(released, 9);
    histogram("join");
    auto full = buddy::alloc_pages(10);
    KASSERT(full == released, "newly formed order 10");
    kprintf("[repair] denied_free=%lu released=%lx full=%lx\n", before, released, full);
    buddy::free_pages(full, 10);
    while (pairs) buddy::free_pages(held[--pairs], 9);
    restored(initial);
    histogram("restored");
}
}  // namespace lab
