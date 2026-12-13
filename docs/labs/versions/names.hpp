extern "C" void book_probe() {
    auto *src=must("/cow/base");
    put(src,0,"A",1);
    KASSERT(create_snapshot("s"),"book: snapshot");
    KASSERT(!open("/cow/negative",O_RDONLY),"book: prime negative");
    KASSERT(reflink("base","negative") && reflink("base","positive"),"book: two links");
    auto *neg=open("/cow/negative",O_RDONLY);
    auto *pos=must("/cow/positive",O_RDWR);
    DirEntryInfo list[4]{};
    auto before=readdir("/cow",list,4);
    kprintf("[version] listed=%lu last=%s/%s negative_open=%d positive=%c\n",
            before,list[1].name,list[2].name,neg!=nullptr,byte(pos));
    KASSERT(rollback_snapshot("s"),"book: rollback");
    auto *again=open("/cow/positive",O_RDONLY);
    pos->offset=0;
    kprintf("[version] listed=%lu cached_open=%d held_read=%ld held_write=%ld\n",
            readdir("/cow",list,4),again!=nullptr,read(pos,out,1),write(pos,"X",1));
    if(again) close(again);
    if(neg) close(neg);
    close(pos);
    close(src);
    audit();
}
