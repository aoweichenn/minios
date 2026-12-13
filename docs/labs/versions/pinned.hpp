extern "C" void book_probe() {
    auto *f=cold(4);
    auto *a=page_cache::get_page(f->inode,0);
    auto *b=page_cache::get_page(f->inode,1);
    KASSERT(a && b,"book: borrow");
    auto n=page_cache::readahead(f->inode,2,2);
    kprintf("[version] borrowed=%u/%u ahead=%lu resident=%lu mask=%lx\n",
            a->refcount,b->refcount,n,page_cache::stats().cached_pages,mask(f->inode));
    auto removed=page_cache::shrink_lru(0);
    kprintf("[version] removed=%lu mask=%lx\n",removed,mask(f->inode));
    page_cache::release_page(a);
    page_cache::release_page(b);
    KASSERT(page_cache::shrink_lru(0)==2 && !mask(f->inode),"book: release");
    close(f);
}
