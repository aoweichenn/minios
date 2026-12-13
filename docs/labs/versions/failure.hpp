extern "C" void book_probe() {
    auto *f=cold(3);
    auto *d=must(path,O_RDONLY|O_DIRECT);
    auto trial=[&](const char *tag,File *which) {
        reset();
        out[0]=0x7e;
        which->offset=P;
        auto n=read(which,out,1);
        kprintf("[version] %s returned=%ld byte=%x pages=%lu reads=%lu mask=%lx\n",
                tag,n,static_cast<u32>(out[0]),calls,blocks,mask(f->inode));
    };
    fail_at=1;
    trial("direct",d);
    trial("demand",f);
    fail_at=~0ULL;
    trial("retry",f);
    page_cache::invalidate_inode(f->inode);
    trial("reload",f);
    KASSERT(out[0]=='B',"book: backing");
    close(d);
    close(f);
}
