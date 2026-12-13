extern "C" void book_probe() {
    auto *f=must("/cow/existing");
    put(f,0,"abc",3);
    KASSERT(create_snapshot("s"),"book: snapshot");
    auto gen=stats().generation;
    auto *t=must("/cow/existing",O_RDWR|O_TRUNC);
    kprintf("[version] trunc_callback=%d gen_delta=%lu size=%lu\n",
            t->inode->iops && t->inode->iops->truncate,stats().generation-gen,t->inode->size);
    put(t,0,"x",1);
    f->offset=0;
    memset(out,0,8);
    auto n=read(f,out,3);
    kprintf("[version] live=%s n=%ld\n",reinterpret_cast<char *>(out),n);
    KASSERT(read_snapshot_file("s","existing",out,3)==3 && !memcmp(out,"abc",3),"book: old");
    close(t);
    close(f);
    audit("end");
}
