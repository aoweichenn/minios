extern "C" void book_probe() {
    auto *m=fresh(1);
    auto *n=mm_clone_cow(m);
    KASSERT(n,"clone");
    auto show = [&](const char *label,usize done) {
        auto s=stats();
        kprintf("[vm] %s done=%lu A=%d/%d active=%lu cold=%lu refreshed=%lu\n",
                label,done,!!(leaf(m,B)&sv39::PTE_A),!!(leaf(n,B)&sv39::PTE_A),
                s.active_pages,s.inactive_pages,s.pte_a_refreshes);
    };
    show("start",0);
    // Deterministically select the try-lock failure branch without another CPU.
    bool irq=n->lock.lock_irqsave();
    auto d=shrink_active_list(1);
    n->lock.unlock_irqrestore(irq);
    show("held",d);
    show("retry",shrink_active_list(1));
    show("next",shrink_active_list(1));
    mm_destroy(n);
    mm_destroy(m);
    audit();
}
