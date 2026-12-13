extern "C" void book_probe() {
    auto *f = fs::open("/tmp/twenty",fs::O_CREAT|fs::O_RDWR|fs::O_TRUNC);
    KASSERT(f,"file");
    fs::page_cache::shrink_lru(0);
    static u8 page[P];
    memset(page, '#',P);
    for (usize i=0; i<20; ++i)
        KASSERT(fs::write(f,page,P)==static_cast<isize>(P),"cache fill");
    auto *m=fresh(1);
    auto sample = [&](usize target) {
        auto a=fs::page_cache::stats();
        auto n=reclaim_pages(target);
        auto b=fs::page_cache::stats();
        kprintf("[vm] target=%lu returned=%lu cached=%lu->%lu dirty=%lu->%lu wb=%lu rss=%lu swap=%lu\n",
                target,n,a.cached_pages,b.cached_pages,a.dirty_pages,b.dirty_pages,
                b.writebacks-a.writebacks,m->rss_pages,m->swap_pages);
    };
    sample(8);
    sample(8);
    mm_destroy(m);
    fs::close(f);
    audit();
}
