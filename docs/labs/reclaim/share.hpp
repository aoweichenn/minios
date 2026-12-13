extern "C" void book_probe() {
    auto *a = fresh(1);
    const auto pa = physical(a, B);
    memset(reinterpret_cast<void *>(pa), 0x35, P);
    rmap_add(pa, a, B + 77); // same page and same mm
    KASSERT(stats().rmap_entries == 1 && refs(pa) == 1, "duplicate");
    auto *b = mm_clone_cow(a);
    KASSERT(b && physical(b, B) == pa, "shared");
    auto s = stats();
    kprintf("[vm] fork physical=%lu rmap=%lu refs=%u bits=%lx/%lx\n", s.active_pages,
            s.rmap_entries, refs(pa), leaf(a,B)&1023, leaf(b,B)&1023);
    // Parent alone appears cold. Child's accessed bit must protect the page.
    leaf(a,B) &= ~sv39::PTE_A;
    shrink_active_list(1);
    s = stats();
    kprintf("[vm] second hit=%lu active=%lu A=%d/%d\n", s.pte_a_refreshes, s.active_pages,
            !!(leaf(a,B)&sv39::PTE_A), !!(leaf(b,B)&sv39::PTE_A));
    KASSERT(shrink_active_list(1)==1 && shrink_inactive_list(1)==1, "shared eviction");
    u64 slot = sv39::swap_pte_slot(leaf(a,B));
    KASSERT(leaf(a,B)==leaf(b,B) && sv39::is_swap_pte(leaf(a,B)), "same slot");
    kprintf("[vm] cold pte=%lx slot_refs=%u out=%lu swap=%lu/%lu\n", leaf(a,B),
            g_swap_slots[slot].refcount, stats().swap_outs, a->swap_pages, b->swap_pages);
    auto *c = mm_clone_cow(b);
    KASSERT(c && leaf(c,B)==leaf(b,B), "clone swap");
    kprintf("[vm] third slot_refs=%u slots=%lu\n",g_swap_slots[slot].refcount,stats().swap_used_slots);
    mm_destroy(c);
    KASSERT(g_swap_slots[slot].refcount == 2, "third released");
    KASSERT(do_page_fault(a, B, READ), "first return");
    auto p = reinterpret_cast<u8 *>(physical(a, B));
    KASSERT(p[0]==0x35 && (leaf(a,B)&sv39::PTE_W), "first bytes");
    p[0] = 0x36;
    kprintf("[vm] first slot_refs=%u rmap=%lu rss=%lu/%lu\n",
            g_swap_slots[slot].refcount,stats().rmap_entries,a->rss_pages,b->rss_pages);
    KASSERT(do_page_fault(b, B, READ), "second return");
    auto q = reinterpret_cast<u8 *>(physical(b, B));
    for (usize i=0; i<P; ++i) KASSERT(q[i]==0x35, "second bytes");
    s = stats();
    kprintf("[vm] both separate=%d first=%x second=%x out=%lu in=%lu slots=%lu rmap=%lu\n",
            p!=q, static_cast<u32>(p[0]), static_cast<u32>(q[0]),s.swap_outs,s.swap_ins,
            s.swap_used_slots,s.rmap_entries);
    mm_destroy(a);
    mm_destroy(b);
    audit();
}
