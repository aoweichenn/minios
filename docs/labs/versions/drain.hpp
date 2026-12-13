extern "C" void book_probe() {
    auto *f=cold(8);
    for(usize i=0;i<4;++i) sample(f,i);
    auto a=page_cache::stats();
    close(f);
    kprintf("[version] stop cached=%lu\n",a.cached_pages);
    auto n=page_cache::shrink_lru(0);
    auto b=page_cache::stats();
    kprintf("[version] evicted=%lu writebacks=%lu\n",n,b.writebacks-a.writebacks);
}
