extern "C" void book_probe() {
    auto *f=must("/cow/a");
    auto g=stats().generation;
    auto n=write(f,"x",0);
    KASSERT(n==0 && stats().generation==g,"book: zero");
    f->offset=16*P-1;
    auto one=write(f,"ab",2);
    auto next=write(f,"b",1);
    kprintf("[version] empty=%ld last=%ld next=%ld offset=%lu size=%lu gen_delta=%lu\n",
            n,one,next,f->offset,f->inode->size,stats().generation-g);
    KASSERT(byte(f,16*P-1)=='a',"book: final byte");
    for (usize i=0;i<16;++i) {
        char name[]={'s',static_cast<char>('a'+i),0};
        KASSERT(create_snapshot(name),"book: slot");
    }
    KASSERT(!create_snapshot("sa") && !create_snapshot("extra") && !create_snapshot(""),"book: limit");
    audit("full");
    for(usize i=1;i<32;++i) {
        char name[]={'c',static_cast<char>('A'+i/10),static_cast<char>('0'+i%10),0};
        KASSERT(reflink("a",name),"book: link");
    }
    KASSERT(!reflink("a","overflow") && !reflink("missing","b") && !reflink("a","a"),"book: reject");
    audit("directory");
    kprintf("[version] snapshots=%lu reflinks=%lu\n",stats().snapshots,stats().reflinks);
    close(f);
}
