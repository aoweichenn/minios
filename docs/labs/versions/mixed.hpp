extern "C" void book_probe() {
    auto *d=cold(1,O_RDWR|O_DIRECT);
    auto *c=must(path,O_RDWR);
    auto trial=[&](const char *where) {
        reset();
        auto cached=byte(c);
        auto direct=byte(d);
        kprintf("[version] %s cache=%c direct=%c dirty=%lu pages=%lu reads=%lu\n",
                where,cached,direct,page_cache::stats().dirty_pages,calls,blocks);
    };
    trial("clean");
    put(c,0,"X",1);
    trial("cached_write");
    KASSERT(fsync(c),"book: sync");
    trial("sync");
    put(d,0,"Y",1);
    trial("flagged_write");
    KASSERT(fsync(d),"book: sync");
    trial("end");
    close(d);
    close(c);
}
