static usize dma_copies=0;
extern "C" void book_dma() { ++dma_copies; }
extern "C" void book_probe() {
    auto *f=cold(3,O_RDONLY|O_DIRECT);
    auto trial=[&](usize off,usize n) {
        f->offset=off;
        auto before=page_cache::stats();
        auto avail=mm::buddy::stats().free_pages;
        reset();
        dma_copies=0;
        auto r=read(f,out+1,n);
        auto after=page_cache::stats();
        KASSERT(r>=0 && !memcmp(out+1,data+off,r),"book: bytes");
        KASSERT(before.hits==after.hits && before.misses==after.misses && mask(f->inode)==0,"book: bypass");
        KASSERT(mm::buddy::stats().free_pages==avail,"book: scratch returned");
        kprintf("[version] off=%lu n=%lu ret=%ld end=%lu pages=%lu reads=%lu same=%d mask=%lx window=%u dma_bytes=%lu\n",
                off,n,r,f->offset,calls,blocks,same,mask(f->inode),f->ra_window,dma_copies*P);
        KASSERT(dma_copies==blocks,"book: completed reads");
    };
    trial(4094,2);
    trial(4095,2);
    trial(4095,2);
    trial(3*P-3,8);
    trial(3*P,1);
    close(f);
}
