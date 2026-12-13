extern "C" void book_probe() {
    auto *m = fresh(2);
    auto *f = fs::open("/proc/vmstat", fs::O_RDONLY);
    KASSERT(f,"vmstat");
    static char buf[1536];
    auto show = [&](const char *name){
        f->offset=0;
        memset(buf,0,sizeof(buf));
        isize n=fs::read(f,buf,sizeof(buf)-1);
        KASSERT(n>511 && n<1535,"vmstat read");
        kprintf("[vm] %s n=%ld\n%s",name,n,buf);
    };
    show("before");
    KASSERT(reclaim_pages(2)==2,"out");
    show("during");
    KASSERT(do_page_fault(m,B,READ) && do_page_fault(m,B+P,READ),"in");
    show("after");
    mm_destroy(m);
    fs::close(f);
    audit();
}
