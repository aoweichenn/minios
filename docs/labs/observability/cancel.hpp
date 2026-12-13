namespace io {
static void probe() {
    auto *f = source();
    attach(10);
    for (u64 pass = 0; pass < 2; ++pass) {
        auto *r = uring_setup();
        char buf[] = ".....";
        FixedBuffer v{buf, 5};
        KASSERT(uring_register_buffers(r, &v, 1), "register");
        auto count = hits();
        send(r, f, 1, 1, 5, 0, IOSQE_IO_LINK);
        if (pass)
            uring_enter(r, 1);
        send(r, f, 2, 0, 4, 0, IOSQE_IO_LINK);
        send(r, f, 3, 0, 1, 4);
        send(r, f, 4, 0, 1, 13);
        uring_enter(r, 4);
        auto a = take(r, 1), b = take(r, 2), c = take(r, 3), d = take(r, 4);
        kprintf("[obs] split=%lu results=%ld/%ld/%ld/%ld events=%lu text=%s\n",
                pass, a, b, c, d, hits() - count, buf);
        uring_destroy(r);
    }
    bpf::detach_tracepoint(bpf::TracePoint::VfsRead);
    fs::close(f);
}
} // namespace io
