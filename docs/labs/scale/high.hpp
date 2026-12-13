// Test only. Preserve the device protocol, change which order-1 pair it receives.
static paddr_t held[1024];
static usize held_count = 0;
auto high_pair = []() {
    while (held_count < 1024) {
        paddr_t pa = mm::buddy::alloc_pages(1, true);
        KASSERT(pa, "pair allocation");
        if (pa >> 32) return pa;
        held[held_count++] = pa;
    }
    KPANIC("no high pair in first 1024 allocations");
};
