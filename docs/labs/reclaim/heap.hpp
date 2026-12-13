extern "C" void book_probe() {
    auto *m = mm_create();
    const auto h = mm_brk(m,0);
    auto sample = [&](const char *name, vaddr_t ask) {
        auto result = mm_brk(m, ask);
        auto *v = mm_find_vma(m,h);
        kprintf("[vm] %s result=%lx end=%lx rss=%lu faults=%lu\n",name,result,v?v->end:0,
                m->rss_pages,m->demand_faults);
    };
    sample("grow",h+P+1);
    KASSERT(do_page_fault(m,h,WRITE) && do_page_fault(m,h+P,WRITE),"touch");
    sample("same",h+P+17);
    sample("trim",h+P);
    sample("reject",B);
    sample("empty",h);
    mm_destroy(m);
    audit();
}
