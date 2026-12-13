extern "C" void book_probe() {
    auto *f=open("/mnt/marker",O_RDONLY);
    if(!f) {
        auto *m=must("/mnt/marker");
        auto *c=must("/cow/marker");
        put(m,0,"M",1);
        put(c,0,"C",1);
        KASSERT(create_snapshot("s"),"book: snapshot");
        KASSERT(fsync(m) && fsync(c),"book: fsync");
        kprintf("[version] first disk=%c cow=%c cow_sync_callback=%d gen=%lu snaps=%lu\n",
                byte(m),byte(c),c->fops->sync!=nullptr,stats().generation,stats().snapshots);
        close(m);
        close(c);
    } else {
        auto *c=open("/cow/marker",O_RDONLY);
        kprintf("[version] second disk=%c cow_present=%d gen=%lu snaps=%lu\n",
                byte(f),c!=nullptr,stats().generation,stats().snapshots);
        KASSERT(!c && byte(f)=='M',"book: second boot");
        close(f);
    }
    audit();
}
