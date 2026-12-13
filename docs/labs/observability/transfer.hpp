namespace io {
static constexpr usize bytes = 8195, span = 61;
static char input[bytes], output[bytes];
static void probe() {
    for (usize j = 0; j < bytes; ++j)
        input[j] = static_cast<char>('!' + j % 89);
    auto *in = fs::open("/tmp/from", fs::O_RDWR | fs::O_CREAT | fs::O_TRUNC);
    auto *out = fs::open("/tmp/to", fs::O_RDWR | fs::O_CREAT | fs::O_TRUNC);
    KASSERT(in && out && fs::write(in, input, bytes) == bytes, "source");
    auto *r = uring_setup(IORING_SETUP_SQPOLL);
    char slot[2][span]{};
    FixedBuffer v[] = {{slot[0], span}, {slot[1], span}};
    KASSERT(uring_register_buffers(r, v, 2), "register");
    attach(10);
    u64 done = 0, owner[2]{}, reads = 0, writes = 0;
    bool writing[2]{};
    auto start = [&](u16 i, u64 pos) {
        owner[i] = pos;
        send(r, in, pos * 2, i, span, pos);
    };
    start(0, 0);
    start(1, span);
    while (done < bytes) {
        Cqe c{};
        if (!r->peek_cqe(c)) {
            sched::yield();
            continue;
        }
        auto pos = c.user_data / 2;
        u16 i = (pos / span) % 2;
        KASSERT(owner[i] == pos && writing[i] == bool(c.user_data & 1),
                "slot owner");
        auto n = bytes - pos < span ? bytes - pos : span;
        KASSERT(c.res == static_cast<i64>(n), "transfer length");
        if (!writing[i]) {
            ++reads;
            writing[i] = true;
            send(r, out, pos * 2 + 1, i, n, pos, 0, IORING_OP_WRITE_FIXED);
        } else {
            ++writes;
            writing[i] = false;
            done += n;
            auto following = pos + 2 * span;
            if (following < bytes)
                start(i, following);
        }
    }
    uring_destroy(r);
    bpf::detach_tracepoint(bpf::TracePoint::VfsRead);
    out->offset = 0;
    KASSERT(out->inode->size == bytes && fs::read(out, output, bytes) == bytes,
            "size");
    for (usize j = 0; j < bytes; ++j)
        KASSERT(input[j] == output[j], "byte");
    kprintf("[obs] bytes=%lu reads=%lu writes=%lu last=%lu hits=%lu\n", done,
            reads, writes, bytes % span, hits());
    fs::close(out);
    fs::close(in);
}
} // namespace io
