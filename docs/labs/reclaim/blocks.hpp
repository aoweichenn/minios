extern "C" void book_probe() {
    auto *m=mm_create();
    KASSERT(mm_mmap_huge(m,M,RW)==B && do_page_fault(m,B,WRITE),"huge");
    auto before=buddy::stats();
    auto report = [&](const char *name) {
        auto now=buddy::stats();
        u64 count=0,large=0;
        for (usize i=0; i<=BUDDY_MAX_ORDER; ++i) {
            count += now.free_blocks[i] << i;
            if (i>=9) large+=now.free_blocks[i]<<(i-9);
        }
        KASSERT(count==now.free_pages,"buddy accounting");
        kprintf("[vm] %s free_delta=%ld large_units=%lu rss=%lu\n",name,
                static_cast<i64>(now.free_pages)-static_cast<i64>(before.free_pages),
                large,m->rss_pages);
    };
    report("original");
    KASSERT(mm_munmap(m,B+P,M-P),"trim");
    report("one_left");
    KASSERT(mm_munmap(m,B,P),"return");
    report("complete");
    mm_destroy(m);
    audit();
}
