namespace book {
void blocked() {
    auto* r = make_ring(true);
    fs::File *rd = nullptr, *wr = nullptr;
    KASSERT(fs::create_pipe(rd, wr), "pipe");
    char buf[2]{};
    post(r, {IORING_OP_READ, 0, rd, buf, 1, ~0ULL, 10});
    post(r, nop(11));
    state("posted", r);
    while (!r->sq_head.load()) sched::yield();
    state("waiting", r);
    KASSERT(fs::write(wr, "Q", 1) == 1, "wake");
    u32 n = uring_enter(r, 2);
    state("released", r);
    auto a = reap(r, 10);
    auto b = reap(r, 11);
    kprintf("[book] blocked enter=%u res=%ld/%ld text=%s\n", n, a, b, buf);
    fs::close(wr);
    fs::close(rd);
    uring_destroy(r);
}

void pressure() {
    auto* r = make_ring(true);
    for (u32 i = 0; i < 32; ++i) post(r, nop(i));
    while (r->cq_ready() < 32) sched::yield();
    auto* f = file("/tmp/back");
    char text[] = "go";
    post(r, {IORING_OP_WRITE, 0, f, text, 2, 0, 32});
    while (r->sq_head.load() != 33) sched::yield();
    for (u32 i = 33; i <= 64; ++i) post(r, nop(i));
    state("saturated", r);
    kprintf("[book] pressure size=%lu accept=%u\n", f->inode->size,
            unsigned(r->submit_sqe(nop(65))));
    KASSERT(reap(r, 0) == 0, "first");
    while (r->cq_tail.load() != 33) sched::yield();
    state("after-one", r);
    for (u32 i = 1; i <= 64; ++i) {
        while (!r->cq_ready()) sched::yield();
        KASSERT(reap(r, i) == (i == 32 ? 2 : 0), "fifo");
    }
    state("finished", r);
    fs::close(f);
    uring_destroy(r);
}

void credit() {
    auto* r = make_ring();
    constexpr u32 count = 257;
    constexpr u32 limit = 24;
    u32 sent = 0, got = 0, calls = 0, high = 0;
    while (got < count) {
        while (sent < count && sent - got < limit) {
            post(r, nop(sent));
            ++sent;
        }
        uring_enter(r);
        ++calls;
        if (r->cq_ready() > high) high = r->cq_ready();
        for (u32 i = 0; i < 7 && got < count; ++i) {
            KASSERT(reap(r, got) == 0, "credit");
            ++got;
        }
    }
    kprintf("[book] credit sent=%u got=%u high=%u calls=%u\n", sent, got, high, calls);
    state("credit", r);
    uring_destroy(r);
}

void stop() {
    for (u32 mode = 0; mode < 3; ++mode) {
        auto* f = file("/tmp/stop");
        auto* r = make_ring(mode != 0);
        char text[] = "ok";
        post(r, {IORING_OP_WRITE, 0, f, text, 2, 0, 90});
        if (mode == 2) {
            uring_enter(r, 1);
            KASSERT(reap(r, 90) == 2, "finish");
        }
        uring_destroy(r);
        kprintf("[book] stop mode=%u size=%lu\n", mode, f->inode->size);
        fs::close(f);
    }
}
}  // namespace book
