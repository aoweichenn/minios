namespace io {
static void probe() {
    auto *r = uring_setup(IORING_SETUP_SQPOLL);
    fs::File *rd = nullptr, *wr = nullptr;
    KASSERT(fs::create_pipe(rd, wr), "pipe");
    char a[] = "-----", b[] = ".....";
    FixedBuffer first{a, 5}, next{b, 5};
    attach(10);
    KASSERT(uring_register_buffers(r, &first, 1), "register");
    send(r, rd, 1, 0, 2, ~0ULL);
    send(r, rd, 2, 0, 2, ~0ULL);
    while (r->sq_head.load() != 1)
        sched::yield();
    kprintf("[obs] waiting head=%u ready=%u hits=%lu\n", r->sq_head.load(),
            r->cq_ready(), hits());
    KASSERT(uring_register_buffers(r, &next, 1), "update");
    KASSERT(fs::write(wr, "ABCD", 4) == 4, "feed");
    u32 n = uring_enter(r, 2);
    KASSERT(take(r, 1) == 2 && take(r, 2) == 2, "read");
    kprintf("[obs] entered=%u old=%s new=%s hits=%lu\n", n, a, b, hits());
    bpf::detach_tracepoint(bpf::TracePoint::VfsRead);
    uring_destroy(r);
    fs::close(wr);
    fs::close(rd);
}
} // namespace io
