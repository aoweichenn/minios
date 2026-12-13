extern "C" void book_probe() {
    auto *m = mm_create();
    auto base = mm_mmap_huge(m,1,RW);
    KASSERT(base==B && do_page_fault(m,base+0x123456,WRITE),"huge");
    auto pa = physical(m,B);
    kprintf("[vm] huge level=1 bits=%lx offset=%lx rss=%lu rmap=%lu\n",
            leaf(m,B,1)&1023,physical(m,B+0x123456)-pa,m->rss_pages,stats().rmap_entries);
    KASSERT(!mm_mprotect(m,B,M,VM_WRITE|VM_EXEC),"wx");
    KASSERT(mm_mprotect(m,B,M,VM_READ),"all");
    kprintf("[vm] all bits=%lx splits=%lu\n",leaf(m,B,1)&1023,m->huge_splits);
    u64 before = buddy::stats().free_pages;
    KASSERT(mm_mprotect(m,B+291*P,P,RW),"inside");
    usize count = 0;
    for (usize j=0; j<512; ++j) {
        vaddr_t va = B+j*P;
        KASSERT(physical(m,va)==pa+j*P && refs(pa+j*P)==1,"subpage");
        if (leaf(m,va)&sv39::PTE_W) ++count;
    }
    auto v = mm_find_vma(m,B+291*P);
    kprintf("[vm] split same=512 write=%lu bits=%lx/%lx/%lx rss=%lu splits=%lu "
            "rmap=%lu extra=%ld\n",count,leaf(m,B+290*P)&1023,leaf(m,B+291*P)&1023,
            leaf(m,B+292*P)&1023,m->rss_pages,m->huge_splits,stats().rmap_entries,
            static_cast<i64>(before-buddy::stats().free_pages));
    KASSERT(v && v->start==B+291*P && v->end==B+292*P,"vma");
    KASSERT(mm_munmap(m,v->start,P),"hole");
    paddr_t test=0;
    for (usize j=290; j<=292; j+=2) {
        auto a = B+j*P;
        KASSERT(mm_find_vma(m,a) && physical(m,a)==pa+j*P &&
                (leaf(m,a)&1023)==0xd3 && refs(pa+j*P)==1, "hole boundary");
    }
    kprintf("[vm] hole mapped=%d vma=%d rss=%lu prev_same=1 next_same=%d\n",
            sv39::translate(m->page_table,B+291*P,test),mm_find_vma(m,B+291*P)!=nullptr,
            m->rss_pages,physical(m,B+292*P)==pa+292*P);
    mm_destroy(m);
    audit();
}
