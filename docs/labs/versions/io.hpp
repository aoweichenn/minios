// Single guest CPU, hooks count calls, not completed device operations.
constexpr const char *path="/mnt/sample";
static usize calls=0, blocks=0;
static u64 fail_at=~0ULL;
static void *previous=nullptr;
[[maybe_unused]] static bool same=true;
extern "C" void book_block() { ++blocks; }
extern "C" bool book_page(u64 idx, void *buf) {
    if(calls && previous!=buf) same=false;
    ++calls;
    previous=buf;
    return idx!=fail_at;
}
[[maybe_unused]] static File *cold(usize pages, u32 flags=O_RDONLY) {
    auto *w=must(path);
    fill(w,pages);
    KASSERT(fsync(w),"book: disk seed");
    page_cache::invalidate_inode(w->inode);
    auto *f=must(path,flags);
    KASSERT(w->inode==f->inode,"book: cache key");
    close(w);
    return f;
}
[[maybe_unused]] static u64 mask(Inode *ino) {
    u64 seen=0;
    for(auto *p=ino->cached_pages.next;p!=&ino->cached_pages;p=p->next) {
        auto *cp=lib::container_of(p,&CachedPage::inode_link);
        KASSERT(cp->page_index<64 && !(seen&(1ULL<<cp->page_index)),"book: page identity");
        seen|=1ULL<<cp->page_index;
    }
    return seen;
}
[[maybe_unused]] static void reset() {
    calls=blocks=0;
    previous=nullptr;
    same=true;
}
[[maybe_unused]] static void sample(File *f, usize i) {
    auto a=page_cache::stats();
    reset();
    KASSERT(byte(f,i*P)=='A'+static_cast<int>(i),"book: sample");
    auto b=page_cache::stats();
    kprintf("[version] i=%lu window=%u hit=%lu miss=%lu ahead=%lu pages=%lu reads=%lu evict=%lu mask=%lx\n",
            i,f->ra_window,b.hits-a.hits,b.misses-a.misses,b.readahead_pages-a.readahead_pages,
            calls,blocks,b.evictions-a.evictions,mask(f->inode));
}
