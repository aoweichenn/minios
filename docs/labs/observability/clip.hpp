namespace io {
static void probe() {
    auto *r = uring_setup();
    auto *f = source();
    char buf[] = ".....";
    FixedBuffer v{buf + 1, 3};
    KASSERT(uring_register_buffers(r, &v, 1), "register");
    send(r, f, 1, 0, 7, 2, IOSQE_IO_LINK);
    send(r, f, 2, 0, 1, ~0ULL, IOSQE_IO_LINK);
    send(r, f, 3, 0, 7, 13, IOSQE_IO_LINK);
    send(r, f, 4, 0, 1, ~0ULL, IOSQE_IO_LINK);
    send(r, f, 5, 0, 0, 9, IOSQE_IO_LINK);
    send(r, f, 6, 0, 3, ~0ULL);
    uring_enter(r, 6);
    i64 results[6]{};
    for (u64 i = 0; i < 6; ++i)
        results[i] = take(r, i + 1);
    kprintf("[obs] results=%ld/%ld/%ld/%ld/%ld/%ld cursor=%lu final=%s\n",
            results[0], results[1], results[2], results[3], results[4],
            results[5], f->offset, buf);
    fs::close(f);
    uring_destroy(r);
}
} // namespace io
