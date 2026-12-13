extern "C" void book_tick(u64 step) {
    auto *m = sched::current()->mm;
    u64 &pte = leaf(m, B);
    auto show = [&](const char *name) {
        const auto s = stats();
        kprintf("[vm] %s bits=%lx active=%lu inactive=%lu rmap=%lu rss=%lu swap=%lu "
                "hit=%lu down=%lu up=%lu out=%lu in=%lu bytes=%lu\n",
                name, sv39::is_swap_pte(pte) ? pte : (pte & 1023), s.active_pages,
                s.inactive_pages, s.rmap_entries, m->rss_pages, m->swap_pages,
                s.pte_a_refreshes, s.lru_demotions, s.lru_promotions, s.swap_outs,
                s.swap_ins, s.zswap_stored_bytes);
    };
    if (step == 1) {
        show("filled");
        shrink_active_list(1);
        show("clear");
    } else if (step == 2) {
        show("read");
        shrink_active_list(1);
        shrink_active_list(1);
        show("demote");
    } else if (step == 3) {
        show("read2");
        KASSERT(shrink_inactive_list(1) == 0, "expected promotion");
        show("promote");
    } else if (step == 4) {
        shrink_active_list(1);
        KASSERT(shrink_inactive_list(1) == 1, "expected swap");
        show("evict");
    } else {
        show("restored");
        KASSERT(m->swap_ins == 1 && m->demand_faults == 1, "book: user faults");
    }
}
