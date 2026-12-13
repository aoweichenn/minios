namespace io {
extern "C" void book_pause() {
    bpf::detach_tracepoint(bpf::TracePoint::VfsRead);
    kprintf("[obs] detached hits=%lu bucket=%lu\n", hits(), bpf::map_get(10));
}
static void probe() {
    auto *f = source();
    char c;
    attach(10);
    KASSERT(fs::read(f, &c, 1) == 1 && fs::read(f, &c, 1) == 1, "two");
    kprintf("[obs] finished hits=%lu bucket=%lu pos=%lu\n", hits(),
            bpf::map_get(10), f->offset);
    fs::close(f);
}
} // namespace io
