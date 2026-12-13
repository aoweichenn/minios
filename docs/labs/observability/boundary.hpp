namespace io {
static u64 entry, finish;
static isize delay(fs::File *, void *, usize) {
    entry = arch::read_time();
    do {
        finish = arch::read_time();
    } while (finish - entry < 1000);
    return 0;
}
extern "C" u64 context_value();
static void probe() {
    fs::File f{};
    fs::FileOps ops{};
    ops.read = delay;
    f.fops = &ops;
    attach(10);
    char c;
    auto start = arch::read_time();
    auto n = fs::read(&f, &c, 1);
    auto end = arch::read_time();
    auto observed = context_value();
    KASSERT(n == 0 && finish - entry <= observed && observed <= end - start,
            "nested intervals");
    kprintf("[obs] inner=%lu ctx=%lu outer=%lu hits=%lu\n", finish - entry,
            observed, end - start, hits());
    bpf::detach_tracepoint(bpf::TracePoint::VfsRead);
}
} // namespace io
