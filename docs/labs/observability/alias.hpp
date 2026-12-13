namespace io {
static void probe() {
    auto *r = uring_setup();
    auto *f = source();
    char buf[] = "........";
    FixedBuffer v[] = {{buf + 1, 4}, {buf + 3, 4}};
    KASSERT(uring_register_buffers(r, v, 2), "register");
    send(r, f, 21, 0, 4, 0, IOSQE_IO_LINK);
    send(r, f, 22, 1, 4, 6);
    uring_enter(r, 2);
    auto a = take(r, 21), b = take(r, 22);
    kprintf("[obs] first=%ld second=%ld merged=%s\n", a, b, buf);
    fs::close(f);
    uring_destroy(r);
}
} // namespace io
