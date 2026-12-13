namespace io {
static void probe() {
    using namespace bpf;
    Insn ops[] = {{MOV_IMM, 0, 0, 0, 7}, {JGT_IMM, 1, 0, 1, 100},
                  {EXIT, 0, 0, 0, 0},    {MAP_INC, 0, 0, 0, 0},
                  {MAP_INC, 0, 0, 0, 0}, {EXIT, 0, 0, 0, 0}};
    KASSERT(attach_tracepoint(TracePoint::VfsRead, ops, 6), "filter");
    u64 samples[] = {0, 99, 100, 101, 200, 201, 202};
    for (auto n : samples)
        trace_event(TracePoint::VfsRead, n);
    kprintf("[obs] calls=%lu increments=%lu\n", hits(), map_get(7));
    detach_tracepoint(TracePoint::VfsRead);
}
} // namespace io
