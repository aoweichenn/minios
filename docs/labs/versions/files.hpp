extern "C" void book_probe() {
    auto *a=cold(8);
    auto *b=must(path,O_RDONLY);
    file_get(a);
    auto *alias=a;
    sample(a,0);
    sample(b,1);
    kprintf("[version] before windows=%u/%u offsets=%lu/%lu\n",a->ra_window,b->ra_window,a->offset,b->offset);
    sample(alias,1);
    sample(b,2);
    sample(a,2);
    kprintf("[version] after windows=%u/%u offsets=%lu/%lu alias_offset=%lu shared_inode=%d\n",
            a->ra_window,b->ra_window,a->offset,b->offset,alias->offset,a->inode==b->inode);
    close(alias);
    close(a);
    close(b);
}
