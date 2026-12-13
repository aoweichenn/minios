namespace io {
// Alternative contract under exclusive access: quiesce the ring before calling.
static bool replace_table(IoUring *r, const FixedBuffer *v, usize n) {
    if (!r || !v || !n || n > MAX_FIXED_BUFFERS || r->sqpoll_enabled ||
        r->sq_head.load() != r->sq_tail.load() || r->cq_ready())
        return false;
    FixedBuffer next[MAX_FIXED_BUFFERS]{};
    for (usize i = 0; i < n; i++) {
        if (!v[i].base || !v[i].len)
            return false;
        next[i] = v[i];
    }
    for (usize i = 0; i < MAX_FIXED_BUFFERS; i++)
        r->fixed_bufs[i] = next[i];
    r->num_fixed_bufs = n;
    return true;
}
static void probe() {
    auto *r = uring_setup();
    auto *f = source();
    char a[] = "aaaa", b[] = "bbbb", c[] = "cccc";
    FixedBuffer good[] = {{a, 4}, {b, 4}}, update[] = {{c, 4}, {nullptr, 1}};
    KASSERT(replace_table(r, good, 2) && !replace_table(r, update, 2),
            "staging");
    send(r, f, 1, 0, 2, 0);
    send(r, f, 2, 1, 2, 2);
    bool queued = replace_table(r, update, 1);
    uring_enter(r, 2);
    bool pending = replace_table(r, update, 1);
    KASSERT(take(r, 1) == 2 && take(r, 2) == 2, "read");
    bool final = replace_table(r, update, 1);
    kprintf(
        "[obs] old=%s/%s candidate=%s update=%d/%d/%d count=%lu cleared=%d\n",
        a, b, c, queued, pending, final, r->num_fixed_bufs,
        !r->fixed_bufs[1].base);
    fs::close(f);
    uring_destroy(r);
}
} // namespace io
