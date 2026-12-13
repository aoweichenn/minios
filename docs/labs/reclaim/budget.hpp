extern "C" void book_probe() {
    auto *m = fresh(5);
    auto show = [&](const char *step, usize n) {
        auto s = stats();
        u32 accessed = 0, swapped = 0;
        for (usize i=0; i<5; ++i) {
            const u64 x = leaf(m, B+i*P);
            if (x & sv39::PTE_A) accessed |= 1U<<i;
            if (sv39::is_swap_pte(x)) swapped |= 1U<<i;
        }
        kprintf("[vm] %s n=%lu active=%lu cold=%lu hit=%lu A=%x swap=%x\n",
                step,n,s.active_pages,s.inactive_pages,s.pte_a_refreshes,accessed,swapped);
    };
    show("before",0);
    show("one",reclaim_pages(1));
    show("two",reclaim_pages(1));
    show("three",reclaim_pages(1));
    show("four",reclaim_pages(1));
    mm_destroy(m);
    audit();
}
