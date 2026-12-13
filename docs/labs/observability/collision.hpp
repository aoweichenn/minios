namespace io {
static void probe() {
    using namespace bpf;
    attach(10);
    attach(74, TracePoint::NetRx);
    auto *f = source();
    char x;
    KASSERT(fs::read(f, &x, 1) == 1, "read");
    trace_event(TracePoint::NetRx, 1);
    trace_event(TracePoint::NetRx, 1);
    kprintf("[obs] events=%lu/%lu key10=%lu key74=%lu\n", hits(),
            hits(TracePoint::NetRx), map_get(10), map_get(74));
    detach_tracepoint(TracePoint::VfsRead);
    detach_tracepoint(TracePoint::NetRx);
    fs::close(f);
}
} // namespace io
