namespace io {
static void probe() {
    auto *r = uring_setup();
    char buf[9]{};
    FixedBuffer v[9];
    for (usize i = 0; i < 9; ++i)
        v[i] = {buf + i, 1};
    bool zero = uring_register_buffers(r, v, 0),
         nine = uring_register_buffers(r, v, 9);
    bool all = uring_register_buffers(r, v, 8);
    auto *f = source();
    send(r, f, 7, 7);
    send(r, f, 8, 8);
    uring_enter(r, 2);
    auto a = take(r, 7), b = take(r, 8);
    bool shrink = uring_register_buffers(r, v, 1);
    send(r, f, 9, 7);
    uring_enter(r, 1);
    kprintf("[obs] zero=%d nine=%d eight=%d results=%ld/%ld last=%c shrink=%d "
            "old=%ld\n",
            zero, nine, all, a, b, buf[7], shrink, take(r, 9));
    fs::close(f);
    uring_destroy(r);
}
} // namespace io
