extern "C" void book_probe() {
    auto *f=must("/cow/edges");
    fill(f,2);
    KASSERT(create_snapshot("s"),"book: snapshot");
    auto run=[&](usize off,usize n) {
        auto before=stats();
        auto copied=book_copied;
        memset(out,'x',n);
        put(f,off,out,n);
        memset(data+off,'x',n);
        f->offset=0;
        KASSERT(read(f,out,2*P)==2*P && !memcmp(data,out,2*P),"book: live");
        KASSERT(read_snapshot_file("s","edges",out,2*P)==2*P,"book: old");
        for(usize i=0;i<2*P;++i) KASSERT(out[i]==(i<P?'A':'B'),"book: snapshot byte");
        auto after=stats();
        kprintf("[version] off=%lu n=%lu copied=%lu split=%lu blocks=%lu gen=%lu\n",
                off,n,book_copied-copied,after.cow_splits-before.cow_splits,after.allocated_blocks,after.generation);
        audit();
    };
    run(4094,2);
    run(4095,2);
    run(4096,4096);
    close(f);
}
