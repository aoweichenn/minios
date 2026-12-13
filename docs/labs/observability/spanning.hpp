namespace io {
alignas(4096) static char area[8192];
static void probe() {
    auto *r = uring_setup();
    auto *f = source();
    memset(area, '.', sizeof(area));
    FixedBuffer v{area + 4093, 7};
    auto pages = mm::buddy::stats().free_pages;
    KASSERT(uring_register_buffers(r, &v, 1), "register");
    auto held = pages - mm::buddy::stats().free_pages;
    send(r, f, 1, 0, 9, 3);
    uring_enter(r, 1);
    area[4101] = 0;
    kprintf("[obs] spans=2 pages_delta=%lu result=%ld guard=%s\n", held,
            take(r, 1), area + 4092);
    fs::close(f);
    uring_destroy(r);
}
} // namespace io
