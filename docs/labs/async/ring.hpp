namespace book {
void layout() {
    auto* r = make_ring();
    auto base = reinterpret_cast<usize>(r);
    auto offset = [base](const void* p) { return reinterpret_cast<usize>(p) - base; };
    kprintf("[book] layout sqe=%lu cqe=%lu bytes=%lu align=%lu page_off=%lu\n",
            sizeof(Sqe), sizeof(Cqe), sizeof(*r), alignof(IoUring), base % PAGE_SIZE);
    kprintf("[book] offsets %lu %lu %lu %lu %lu %lu %lu\n", offset(&r->sq_head),
            offset(&r->sq_tail), offset(&r->cq_head), offset(&r->cq_tail),
            offset(r->sqes), offset(r->cqes), offset(&r->sqpoll_enabled));
    uring_destroy(r);
}

void wrap() {
    auto* r = make_ring();
    u32 seed = 0xfffffffeu;
    r->sq_head.store(seed);
    r->sq_tail.store(seed);
    r->cq_head.store(seed);
    r->cq_tail.store(seed);
    for (u32 i = 0; i < 32; ++i) post(r, nop(100 + i));
    state("full", r);
    kprintf("[book] wrap ids=%lu/%lu/%lu last=%lu accept=%u\n", r->sqes[30].user_data,
            r->sqes[31].user_data, r->sqes[0].user_data, r->sqes[29].user_data,
            unsigned(r->submit_sqe(nop(132))));
    KASSERT(uring_enter(r, 32) == 32, "full batch");
    state("drained", r);
    for (u32 i = 0; i < 32; ++i) KASSERT(reap(r, 100 + i) == 0, "fifo");
    post(r, nop(132));
    uring_enter(r);
    KASSERT(reap(r, 132) == 0, "reuse");
    state("reused", r);
    uring_destroy(r);
}

void borrow() {
    auto* r = make_ring();
    auto* f = file("/tmp/borrow");
    char msg[] = "cat", out[4]{};
    Sqe s{IORING_OP_WRITE, 0, f, msg, 3, 0, 70};
    u32 before = f->refcount.load();
    post(r, s);
    s.user_data = 71;
    s.len = 1;
    msg[0] = 'b';
    kprintf("[book] borrow refs=%u/%u size=%lu id=%lu len=%lu\n", before,
            f->refcount.load(), f->inode->size, r->sqes[0].user_data, r->sqes[0].len);
    post(r, {IORING_OP_READ, 0, f, out, 3, 0, 72});
    u32 n = uring_enter(r, 1);
    auto w = reap(r, 70);
    auto rd = reap(r, 72);
    kprintf("[book] borrow enter=%u write=%ld read=%ld text=%s\n", n, w, rd, out);
    fs::close(f);
    uring_destroy(r);
}

void cursor() {
    auto* r = make_ring();
    auto* f = file("/tmp/cursor");
    KASSERT(fs::write(f, "abcdef", 6) == 6, "seed");
    auto* other = fs::open("/tmp/cursor", fs::O_RDONLY);
    KASSERT(other && other->inode == f->inode, "same inode");
    char buf[4]{};
    for (u32 i = 0; i < 4; ++i) {
        fs::File* x = i == 2 ? other : f;
        u64 pos = i == 0 ? 2 : (i == 3 ? 0 : ~0ULL);
        memset(buf, 0, sizeof(buf));
        post(r, {IORING_OP_READ, 0, x, buf, 3, pos, i});
        uring_enter(r);
        auto n = reap(r, i);
        kprintf("[book] cursor %u res=%ld text=%s f=%lu other=%lu\n", i, n, buf,
                f->offset, other->offset);
    }
    fs::close(other);
    fs::close(f);
    uring_destroy(r);
}

void chain() {
    auto* r = make_ring();
    auto* f = file("/tmp/chain");
    char buf[4] = "ok";
    post(r, {IORING_OP_WRITE, link, f, buf, 2, 0, 1});
    post(r, {IORING_OP_WRITE, link, nullptr, buf, 2, 0, 2});
    post(r, {IORING_OP_WRITE, link, f, buf, 2, 2, 3});
    post(r, nop(4));
    post(r, nop(5));
    post(r, {IORING_OP_READ, link, f, buf, 4, 0, 6});
    post(r, {IORING_OP_READ, link, f, buf, 4, ~0ULL, 7});
    post(r, {IORING_OP_FSYNC, 0, f, nullptr, 0, 0, 8});
    u32 n = uring_enter(r);
    kprintf("[book] chain done=%u size=%lu\n", n, f->inode->size);
    for (u32 i = 1; i <= 8; ++i) kprintf("[book] id=%u res=%ld\n", i, reap(r, i));
    fs::close(f);
    uring_destroy(r);
}

void split() {
    for (u32 cut = 0; cut < 2; ++cut) {
        auto* r = make_ring();
        post(r, {IORING_OP_READ, link, nullptr, nullptr, 0, 0, 1});
        if (cut) uring_enter(r);
        post(r, nop(2));
        u32 n = uring_enter(r, 2);
        auto a = reap(r, 1);
        auto b = reap(r, 2);
        kprintf("[book] split=%u last=%u res=%ld/%ld\n", cut, n, a, b);
        uring_destroy(r);
    }
}

void ready() {
    auto* r = make_ring();
    post(r, nop(8));
    u32 n = uring_enter(r, 1);
    u32 m = uring_enter(r, 1);
    kprintf("[book] ready first=%u second=%u cq=%u\n", n, m, r->cq_ready());
    KASSERT(reap(r, 8) == 0, "nop");
    Cqe c{};
    kprintf("[book] ready after=%u peek=%u\n", r->cq_ready(), unsigned(r->peek_cqe(c)));
    uring_destroy(r);
}
}  // namespace book
