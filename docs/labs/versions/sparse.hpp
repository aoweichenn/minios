extern "C" void book_probe() {
    auto *f=must("/cow/gap");
    put(f,2*P+3,"Z",1);
    KASSERT(create_snapshot("s"),"book: snapshot");
    f->offset=0;
    auto n=read(f,out,sizeof(out));
    KASSERT(n==8196 && out[n-1]=='Z',"book: length");
    for(isize i=0;i<n-1;++i) KASSERT(out[i]==0,"book: hole");
    kprintf("[version] size=%ld zeros=%ld blocks=%lu eof=%ld\n",n,n-1,stats().allocated_blocks,read(f,out,1));
    put(f,P-1,"xy",2);
    audit("cross");
    KASSERT(byte(f,P-1)=='x' && byte(f,P)=='y',"book: new bytes");
    KASSERT(read_snapshot_file("s","gap",out,2,P-1)==2 && !out[0] && !out[1],"book: old holes");
    kprintf("[version] live=xy old=00 size=%lu\n",f->inode->size);
    close(f);
}
