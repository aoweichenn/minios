namespace io {
static isize sample_error(fs::File *, void *, usize) { return -7; }
static void probe() {
    auto *f = source();
    char buf[16]{};
    fs::FileOps ops{};
    ops.read = sample_error;
    fs::File sample{};
    sample.fops = &ops;
    attach(10);
    auto a = fs::read(nullptr, buf, 1);
    auto b = fs::read(f, buf, 14);
    auto c = fs::read(f, buf, 1);
    auto d = fs::read(f, buf, 0);
    auto e = fs::read(&sample, buf, 1);
    f->offset = 0;
    auto direct = f->fops->read(f, buf, 1);
    kprintf("[obs] null=%ld ok=%ld eof=%ld empty=%ld error=%ld direct=%ld "
            "hits=%lu map=%lu\n",
            a, b, c, d, e, direct, hits(), bpf::map_get(10));
    bpf::detach_tracepoint(bpf::TracePoint::VfsRead);
    fs::close(f);
}
} // namespace io
