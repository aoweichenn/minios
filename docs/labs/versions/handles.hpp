extern "C" void book_probe() {
    auto *f=must("/cow/log");
    put(f,0,"ABC",3);
    KASSERT(create_snapshot("s"),"book: snapshot");
    auto *a=must("/cow/log",O_RDWR|O_APPEND);
    auto *b=must("/cow/log",O_RDWR|O_APPEND);
    put(a,0,"D",1);
    put(b,0,"E",1);
    f->offset=0;
    KASSERT(read(f,out,5)==5 && !memcmp(out,"ABCDE",5),"book: append");
    kprintf("[version] appended=ABCDE offsets=%lu/%lu/%lu same_inode=%d\n",f->offset,a->offset,b->offset,
            f->inode==a->inode && f->inode==b->inode);
    KASSERT(rollback_snapshot("s"),"book: rollback");
    auto cached=f->inode->size;
    auto n=read(f,out,1);
    kprintf("[version] cached=%lu returned=%ld offset=%lu refreshed=%lu\n",cached,n,f->offset,f->inode->size);
    KASSERT(write(b,"!",1)==1,"book: append after rollback");
    f->offset=0;
    KASSERT(read(f,out,5)==4 && !memcmp(out,"ABC!",4),"book: next");
    kprintf("[version] current=ABC! offset=%lu\n",b->offset);
    close(a);
    close(b);
    close(f);
    audit();
}
