extern "C" void book_probe() {
    auto *d=cold(4,O_RDONLY|O_DIRECT);
    auto *f=must(path,O_RDONLY);
    fail_at=1;
    reset();
    d->offset=P-2;
    auto n=read(d,out,6);
    KASSERT(n==2 && !memcmp(out,"AA",2),"book: prefix");
    kprintf("[version] direct n=%ld off=%lu pages=%lu reads=%lu\n",n,d->offset,calls,blocks);
    fail_at=2;
    sample(f,0);
    sample(f,1);
    fail_at=~0ULL;
    sample(f,2);
    close(d);
    close(f);
}
