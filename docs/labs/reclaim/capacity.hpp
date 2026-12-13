extern "C" void book_probe() {
    auto *m = fresh(34);
    for (usize j=0; j<33; ++j) {
        auto p = reinterpret_cast<u8 *>(physical(m,B+j*P));
        for (usize i=0; i<P; ++i) p[i] = (i+j)&255;
    }
    shrink_active_list(34);
    KASSERT(shrink_active_list(34)==34,"book: 34 cold");
    auto sample = [&](const char *name) {
        const auto n = shrink_inactive_list(34);
        const auto s = stats();
        kprintf("[vm] %s reclaimed=%lu rss=%lu cold=%lu used=%lu compressed=%lu "
                "tail_swap=%d/%d\n", name, n,m->rss_pages,s.inactive_pages,
                s.swap_used_slots,s.zswap_compressed_pages,sv39::is_swap_pte(leaf(m,B+32*P)),
                sv39::is_swap_pte(leaf(m,B+33*P)));
    };
    sample("full");
    sample("again");
    KASSERT(do_page_fault(m,B,READ),"book: release raw");
    auto q = reinterpret_cast<const u8 *>(physical(m,B));
    for (usize i=0; i<P; ++i) KASSERT(q[i]==(i&255),"raw content");
    sample("after_read");
    KASSERT(leaf(m,B+32*P)==sv39::make_swap_pte(0),"slot reused");
    mm_destroy(m);
    audit();
}
