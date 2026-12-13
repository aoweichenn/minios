namespace io {
static void probe() {
    auto *f = source();
    auto *r = uring_setup(IORING_SETUP_SQPOLL);
    char buf[] = "-----";
    FixedBuffer v{buf, 5};
    KASSERT(uring_register_buffers(r, &v, 1), "register");
    attach(10);
    for (u32 i = 0; i < 32; ++i)
        send(r, nullptr, i, 0, 0, 0, 0, IORING_OP_NOP);
    while (r->cq_ready() != 32)
        sched::yield();
    send(r, f, 32);
    while (!hits())
        sched::yield();
    kprintf("[obs] head=%u cq_tail=%u cq_ready=%u hits=%lu bytes=%s\n",
            r->sq_head.load(), r->cq_tail.load(), r->cq_ready(), hits(), buf);
    KASSERT(take(r, 0) == 0, "free one");
    while (r->cq_ready() != 32)
        sched::yield();
    for (u64 i = 1; i < 32; ++i)
        KASSERT(take(r, i) == 0, "nop");
    kprintf("[obs] resumed tail=%u result=%ld\n", r->cq_tail.load(),
            take(r, 32));
    bpf::detach_tracepoint(bpf::TracePoint::VfsRead);
    uring_destroy(r);
    fs::close(f);
}
} // namespace io
