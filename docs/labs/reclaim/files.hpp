extern "C" void book_probe() {
    auto *f = fs::open("/tmp/folio", fs::O_CREAT|fs::O_RDWR|fs::O_TRUNC);
    KASSERT(f, "open");
    static u8 buf[P];
    for (usize i=0; i<5; ++i) {
        memset(buf, 'A'+i, P);
        KASSERT(fs::write(f,buf,P)==static_cast<isize>(P),"file fill");
    }
    KASSERT(fs::fsync(f), "sync");
    auto *m = mm_create();
    auto a = mm_mmap_file(m,f,P,3*P,RW,true);
    auto b = mm_mmap_file(m,f,2*P,P,RW,false);
    auto c = mm_mmap_file(m,f,2*P,P,RW,false);
    KASSERT(a==B && b && c && !mm_mmap_file(m,f,7,P,RW,true),"offset");
    KASSERT(mm_mprotect(m,a+P,P,VM_READ),"protect middle");
    for (usize i=0; i<3; ++i) {
        auto va=a+i*P;
        auto *v = mm_find_vma(m,va);
        KASSERT(v && do_page_fault(m,va,READ),"section");
        kprintf("[vm] i=%lu pgoff=%lu bits=%lx byte=%c\n",
                i,v->vm_pgoff,leaf(m,va)&1023,*reinterpret_cast<u8 *>(physical(m,va)));
    }
    KASSERT(do_page_fault(m,b,READ),"private read");
    paddr_t pa = physical(m,a+P);
    auto *cp = fs::page_cache::get_page(f->inode,2);
    KASSERT(cp && cp->data_pa==pa && physical(m,b)==pa,"common file page");
    fs::page_cache::release_page(cp);
    kprintf("[vm] common private=%lx cache_refs=%u frame_refs=%u dirty=%d\n",
            leaf(m,b)&1023,cp->refcount,refs(pa),cp->dirty);
    KASSERT(do_page_fault(m,b,WRITE) && do_page_fault(m,c,WRITE),"private writes");
    auto q = reinterpret_cast<u8 *>(physical(m,b));
    auto r = reinterpret_cast<u8 *>(physical(m,c));
    KASSERT(q!=r && q[0]=='C' && r[0]=='C',"private copies");
    q[0]='x'; r[0]='y';
    kprintf("[vm] private file=%c first=%c second=%c refs=%u file_faults=%lu cow=%lu rss=%lu rmap=%lu\n",
            *reinterpret_cast<u8 *>(pa),q[0],r[0],refs(pa),m->file_faults,m->cow_faults,
            m->rss_pages,stats().rmap_entries);
    KASSERT(mm_munmap(m,a,P) && !mm_find_vma(m,a),"unmap");
    mm_destroy(m);
    fs::close(f);
    audit();
}
