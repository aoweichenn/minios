namespace book {
// Single producer. The midpoint call is a test hook on an initially empty,
// ordinary ring. It checks that a half-filled batch is still invisible.
bool publish(IoUring* r, const Sqe* entries, u32 n, bool probe = false) {
    if (!entries || !n || n > RING_ENTRIES || (entries[n - 1].flags & link)) return false;
    u32 t = r->sq_tail.load(lib::MemoryOrder::Relaxed);
    u32 h = r->sq_head.load(lib::MemoryOrder::Acquire);
    if (t - h > RING_ENTRIES - n) return false;
    for (u32 i = 0; i < n; ++i) {
        r->sqes[(t + i) & RING_MASK] = entries[i];
        if (probe && !i) {
            KASSERT(!r->sqpoll_enabled && t == h, "probe precondition");
            u32 done = uring_enter(r);
            kprintf("[book] midpoint done=%u ready=%u\n", done, r->cq_ready());
        }
    }
    r->sq_tail.store(t + n, lib::MemoryOrder::Release);
    return true;
}

void batch() {
    Sqe pair[] = {{IORING_OP_READ, link, nullptr, nullptr, 0, 0, 31}, nop(32)};
    auto* r = make_ring();
    for (u32 i = 0; i < 31; ++i) post(r, nop(i));
    KASSERT(!publish(r, pair, 2) && !publish(r, pair, 1), "reject");
    state("rejected", r);
    uring_enter(r);
    for (u32 i = 0; i < 31; ++i) KASSERT(reap(r, i) == 0, "prefix");
    KASSERT(publish(r, pair, 2, true), "cross boundary");
    state("published", r);
    KASSERT(uring_enter(r, 2) == 2, "pair");
    auto a = reap(r, 31);
    auto b = reap(r, 32);
    kprintf("[book] batch res=%ld/%ld\n", a, b);
    uring_destroy(r);
    r = make_ring(true);
    for (u32 i = 0; i < 64; ++i) {
        pair[0].user_data = i * 2;
        pair[1].user_data = i * 2 + 1;
        KASSERT(publish(r, pair, 2), "publish");
        uring_enter(r, 2);
        KASSERT(reap(r, i * 2) == -1 && reap(r, i * 2 + 1) == -125, "linked");
    }
    state("polled", r);
    uring_destroy(r);
}

struct Sink {
    fs::File* target;
    bool stall;
};

isize capped(fs::File* f, const void* src, usize n) {
    auto* sink = static_cast<Sink*>(f->priv);
    if (sink->stall && sink->target->offset == 26) return 0;
    return fs::write(sink->target, src, n > 13 ? 13 : n);
}

void pump() {
    static char source[4179], out[4179];
    for (usize i = 0; i < sizeof(source); ++i) source[i] = static_cast<char>(i * 37 + i / 256);
    auto* input = file("/tmp/source");
    KASSERT(fs::write(input, source, sizeof(source)) == sizeof(source), "seed");
    fs::FileOps ops{};
    ops.write = capped;
    for (u32 pass = 0; pass < 2; ++pass) {
        auto* r = make_ring(true);
        auto* target = file(pass ? "/tmp/stall" : "/tmp/dest");
        Sink sink{target, pass != 0};
        fs::File adapter{};
        adapter.fops = &ops;
        adapter.priv = &sink;
        char buf[256]{};
        usize copied = 0;
        u32 id = 0, reads = 0, writes = 0;
        auto issue = [&](u8 op, fs::File* f, void* data, usize len, u64 pos) {
            post(r, {op, 0, f, data, len, pos, ++id});
            uring_enter(r, 1);
            return reap(r, id);
        };
        bool stalled = false;
        while (!stalled) {
            ++reads;
            i64 n = issue(IORING_OP_READ, input, buf, sizeof(buf), copied);
            KASSERT(n >= 0 && n <= static_cast<i64>(sizeof(buf)), "read");
            if (!n) break;
            usize cursor = 0;
            while (cursor < static_cast<usize>(n)) {
                usize left = static_cast<usize>(n) - cursor;
                ++writes;
                i64 m = issue(IORING_OP_WRITE, &adapter, buf + cursor, left, ~0ULL);
                KASSERT(m >= 0 && static_cast<u64>(m) <= left, "write");
                if (!m) {
                    stalled = true;
                    break;
                }
                cursor += m;
                copied += m;
            }
        }
        KASSERT(stalled == sink.stall && copied == (pass ? 26 : sizeof(source)), "extent");
        KASSERT(target->inode->size == copied, "file length");
        target->offset = 0;
        KASSERT(fs::read(target, out, sizeof(out)) == static_cast<isize>(copied), "read back");
        KASSERT(memcmp(source, out, copied) == 0, "bytes");
        kprintf("[book] pump stall=%u bytes=%lu reads=%u writes=%u total=%u\n",
                unsigned(stalled), copied, reads, writes, id);
        uring_destroy(r);
        fs::close(target);
    }
    fs::close(input);
}
}  // namespace book
