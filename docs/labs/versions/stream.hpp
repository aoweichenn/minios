extern "C" void book_probe() {
    auto *f=cold(8);
    auto a=page_cache::stats();
    usize total=0,io=0;
    for(usize i=0;i<8;++i) {
        sample(f,i);
        total+=calls;
        io+=blocks;
    }
    auto b=page_cache::stats();
    kprintf("[version] sum hits=%lu miss=%lu ahead=%lu pages=%lu reads=%lu evict=%lu\n",
            b.hits-a.hits,b.misses-a.misses,b.readahead_pages-a.readahead_pages,
            total,io,b.evictions-a.evictions);
    close(f);
}
