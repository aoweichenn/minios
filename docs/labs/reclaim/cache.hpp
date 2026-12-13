extern "C" void book_probe() {
    auto *f = fs::open("/tmp/window", fs::O_CREAT|fs::O_RDWR|fs::O_TRUNC);
    KASSERT(f && fs::write(f,"R",1)==1 && fs::fsync(f),"cache seed");
    auto *m = mm_create();
    auto va = mm_mmap_file(m,f,0,P,RW,true);
    KASSERT(va && do_page_fault(m,va,READ),"shared");
    auto *cp = fs::page_cache::get_page(f->inode,0);
    auto pa = physical(m,va);
    KASSERT(cp && pa==cp->data_pa,"file page");
    kprintf("[vm] held cache_refs=%u frame_refs=%u dirty_after_read=%d\n",
            cp->refcount,refs(pa),cp->dirty);
    fs::page_cache::shrink_lru(0);
    KASSERT(fs::page_cache::stats().cached_pages==1,"held page");
    fs::page_cache::release_page(cp);
    auto n = fs::page_cache::shrink_lru(0);
    kprintf("[vm] evict removed=%lu cached=%lu frame_refs=%u mapped=%d\n",n,
            fs::page_cache::stats().cached_pages,refs(pa),physical(m,va)==pa);
    auto *again = fs::page_cache::get_page(f->inode,0);
    KASSERT(again, "reload");
    auto p = reinterpret_cast<const u8 *>(pa);
    auto q = reinterpret_cast<const u8 *>(again->data_pa);
    kprintf("[vm] reload separate=%d mapped=%c cache=%c\n", p!=q,p[0],q[0]);
    fs::page_cache::release_page(again);
    mm_destroy(m);
    fs::close(f);
    audit();
}
