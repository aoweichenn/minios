namespace io {
static void probe() {
    auto *f = source();
    for (u64 pass = 0; pass < 2; pass++) {
        auto *r = uring_setup();
        char old[] = "-----", now[] = ".....";
        FixedBuffer a{old, 5}, b{now, 5};
        KASSERT(uring_register_buffers(r, &a, 1), "old");
        send(r, f, pass);
        if (pass)
            uring_enter(r, 1);
        KASSERT(uring_register_buffers(r, &b, 1), "update");
        if (!pass)
            uring_enter(r, 1);
        auto res = take(r, pass);
        kprintf("[obs] early=%lu old=%s new=%s res=%ld\n", pass, old, now, res);
        uring_destroy(r);
    }
    fs::close(f);
}
} // namespace io
