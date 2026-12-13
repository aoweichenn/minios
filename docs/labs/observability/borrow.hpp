namespace io {
static void probe() {
    auto *r = uring_setup();
    auto *f = source();
    char a[] = "12345", b[] = "67890", read[6]{};
    FixedBuffer vec{a, 5};
    u64 pages = mm::buddy::stats().free_pages;
    KASSERT(uring_register_buffers(r, &vec, 1), "register");
    auto after = mm::buddy::stats().free_pages;
    vec = {b, 3};
    auto refs = f->refcount.load();
    send(r, f, 41, 0, 5, 0, 0, IORING_OP_WRITE_FIXED, b);
    a[2] = 'x';
    auto queued = f->refcount.load();
    uring_enter(r, 1);
    KASSERT(take(r, 41) == 5, "write");
    f->offset = 0;
    KASSERT(fs::read(f, read, 5) == 5, "read");
    kprintf("[obs] data=%s original=%d len=%lu free_delta=%lu refs=%u/%u\n",
            read, r->fixed_bufs[0].base == a, r->fixed_bufs[0].len,
            pages - after, refs, queued);
    fs::close(f);
    uring_destroy(r);
}
} // namespace io
