extern "C" void book_probe() {
    audit("empty");
    auto *f=must("/cow/a");
    audit("create");
    fill(f,2);
    audit("data");
    KASSERT(create_snapshot("s"),"book: snapshot");
    audit("pin");
    put(f,0,"X",1);
    audit("patch");
    KASSERT(reflink("a","b"),"book: reflink");
    audit("clone");
    auto *b=must("/cow/b",O_RDWR);
    put(b,0,"Y",1);
    audit("branch");
    KASSERT(f->inode->ino!=b->inode->ino,"book: independent names");
    KASSERT(byte(f)=='X' && byte(b)=='Y',"book: contents");
    KASSERT(read_snapshot_file("s","a",out,2*P)==2*P && !memcmp(out,data,2*P),"book: snapshot bytes");
    KASSERT(rollback_snapshot("s"),"book: rollback");
    audit("back");
    f->offset=0;
    KASSERT(read(f,out,2*P)==2*P && !memcmp(out,data,2*P),"book: rollback bytes");
    KASSERT(rollback_snapshot("s"),"book: second rollback");
    audit("again");
    kprintf("[version] restored=8192 ino=%lu/%lu object_sizes=%lu/%lu/%lu\n",
            f->inode->ino,b->inode->ino,sizeof(CowRoot),sizeof(CowFileNode),sizeof(CowBlock));
    close(b);
    close(f);
}
