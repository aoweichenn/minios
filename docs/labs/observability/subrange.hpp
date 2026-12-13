namespace io {
static void probe() {
    auto *r = uring_setup();
    auto *f = source();
    char area[12] = "..+++++++..";
    FixedBuffer vec{area + 3, 5};
    KASSERT(uring_register_buffers(r, &vec, 1), "register");
    send(r, f, 701);
    u32 n = uring_enter(r, 1);
    i64 res = take(r, 701);
    kprintf("[obs] processed=%u result=%ld text=%s pos=%lu\n", n, res, area,
            f->offset);
    fs::close(f);
    uring_destroy(r);
}
} // namespace io
