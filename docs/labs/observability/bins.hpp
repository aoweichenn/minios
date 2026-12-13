namespace io {
static void probe() {
    using namespace bpf;
    Insn ops[] = {{MOV_REG, 0, 1, 0, 0}, {RSH_IMM, 0, 0, 0, 4},
                  {JGT_IMM, 0, 0, 1, 3}, {JMP, 0, 0, 1, 0},
                  {MOV_IMM, 0, 0, 0, 3}, {MAP_INC, 0, 0, 0, 0},
                  {EXIT, 0, 0, 0, 0}};
    auto t = TracePoint::VfsRead;
    KASSERT(attach_tracepoint(t, ops, 7), "histogram");
    u64 values[] = {0, 15, 16, 31, 32, 47, 48, 63, 64, 80, 127, 1024};
    for (auto n : values)
        trace_event(t, n);
    kprintf("[obs] n=%lu bins=%lu/%lu/%lu/%lu\n", hits(), map_get(0),
            map_get(1), map_get(2), map_get(3));
    detach_tracepoint(t);
    map_clear();
    auto *f = source();
    KASSERT(attach_tracepoint(t, ops, 7), "live");
    char x;
    for (u64 i = 0; i < 128; i++) {
        f->offset = i % 14;
        KASSERT(fs::read(f, &x, 1) == 1, "timed");
    }
    detach_tracepoint(t);
    auto sum = map_get(0) + map_get(1) + map_get(2) + map_get(3);
    kprintf("[obs] live=%lu total=%lu bins=%lu/%lu/%lu/%lu\n", hits(), sum,
            map_get(0), map_get(1), map_get(2), map_get(3));
    fs::close(f);
}
} // namespace io
