extern "C" void book_probe() {
    auto *a = fresh(1);
    auto pa = physical(a,B);
    memset(reinterpret_cast<void *>(pa),0x39,P);
    auto *b = mm_clone_cow(a);
    KASSERT(mm_mprotect(b,B,P,VM_READ) && mm_mprotect(b,B,P,RW), "toggle");
    kprintf("[vm] before refs=%u bits=%lx/%lx writable_vma=%d\n",refs(pa),
            leaf(a,B)&1023,leaf(b,B)&1023,!!(mm_find_vma(b,B)->flags&VM_WRITE));
    KASSERT(do_page_fault(b,B,WRITE),"copy");
    auto q = reinterpret_cast<u8 *>(physical(b,B));
    for (usize i=0; i<P; ++i) KASSERT(q[i]==0x39, "copy bytes");
    q[0]=0x40;
    kprintf("[vm] child copied=%d old_refs=%u new_refs=%u active=%lu rmap=%lu\n",
            physical(b,B)!=pa,refs(pa),refs(physical(b,B)),stats().active_pages,stats().rmap_entries);
    KASSERT(do_page_fault(a,B,WRITE),"upgrade");
    kprintf("[vm] parent original=%d first=%x bits=%lx/%lx faults=%lu/%lu\n",
            physical(a,B)==pa,static_cast<u32>(*reinterpret_cast<u8 *>(pa)),
            leaf(a,B)&1023,leaf(b,B)&1023,a->cow_faults,b->cow_faults);
    mm_destroy(b);
    mm_destroy(a);
    audit();
}
