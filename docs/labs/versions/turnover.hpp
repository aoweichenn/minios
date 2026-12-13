extern "C" void book_probe() {
    auto *f=must("/cow/rewrite");
    for(usize i=0;i<6;++i) {
        const char value='a'+i;
        put(f,0,&value,1);
        KASSERT(byte(f)==value,"book: update");
        audit("rewrite");
        auto *r=active_root_locked();
        kprintf("[version] live=%c index=%d\n",value,r->files[0]->blocks[0]);
    }
    close(f);
}
