extern "C" void book_probe() {
    auto *f=cold(8);
    reset();
    auto a=page_cache::stats();
    auto n=read(f,out,2*P+1);
    auto b=page_cache::stats();
    KASSERT(n==2*P+1 && !memcmp(data,out,n),"book: prefix");
    kprintf("[version] n=%ld last=%lu window=%u hit=%lu miss=%lu ahead=%lu pages=%lu reads=%lu mask=%lx\n",
            n,f->ra_last_page,f->ra_window,b.hits-a.hits,b.misses-a.misses,
            b.readahead_pages-a.readahead_pages,calls,blocks,mask(f->inode));
    sample(f,2);
    sample(f,3);
    close(f);
}
