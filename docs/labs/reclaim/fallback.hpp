extern "C" void book_probe() {
    auto *m = mm_create();
    KASSERT(mm_mmap_huge(m,2*M,RW)==B, "region");
    // One VMA cut before any pages have been instantiated.
    KASSERT(mm_mprotect(m,B+P,P,VM_READ), "split");
    KASSERT(do_page_fault(m,B,WRITE) && do_page_fault(m,B+P,READ)
            && do_page_fault(m,B+2*P,WRITE) && do_page_fault(m,B+M,WRITE),"load");
    auto *v=mm_find_vma(m,B+2*P);
    kprintf("[vm] levels=0/0/0/1 bits=%lx/%lx/%lx/%lx hint=%d demand=%lu huge=%lu "
            "splits=%lu rss=%lu rmap=%lu\n",
            leaf(m,B)&1023,leaf(m,B+P)&1023,leaf(m,B+2*P)&1023,leaf(m,B+M,1)&1023,
            !!(v->flags&VM_HUGEPAGE),m->demand_faults,m->huge_faults,m->huge_splits,
            m->rss_pages,stats().rmap_entries);
    mm_destroy(m);
    audit();
}
