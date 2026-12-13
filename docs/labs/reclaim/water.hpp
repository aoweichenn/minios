extern "C" void book_probe() {
    static paddr_t held[32768];
    auto *m = fresh(1);
    const auto s = stats();
    u64 initial = buddy::stats().free_pages;
    KASSERT(initial<32768 && s.wmark_low>64 && initial>s.wmark_low,"book: bounds");
    const usize count=initial-s.wmark_low;
    kprintf("[vm] managed=%lu low=%lu held=%lu\n",buddy::stats().managed_pages,s.wmark_low,count);
    for(usize i=0;i<=count;++i) {
        held[i]=buddy::alloc_page(false);
        KASSERT(held[i],"book: hold");
        if(i+1>=count) {
            i64 diff=static_cast<i64>(buddy::stats().free_pages)-static_cast<i64>(s.wmark_low);
            kprintf("[vm] delta=%ld below=%d out=%lu rss=%lu\n",diff,below_low_watermark(),
                    stats().swap_outs,m->rss_pages);
        }
    }
    for(usize i=0;i<=count;++i) buddy::free_page(held[i]);
    KASSERT(initial==buddy::stats().free_pages, "book: return all");
    kprintf("[vm] returned=%lu below=%d out=%lu\n",count+1,below_low_watermark(),stats().swap_outs);
    mm_destroy(m);
    audit();
}
