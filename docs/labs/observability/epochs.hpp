namespace io {
static void probe() {
    using namespace bpf;
    auto *f = source();
    char x;
    auto read_one = [&]() { KASSERT(fs::read(f, &x, 1) == 1, "one"); };
    Insn ops[] = {
        {MOV_IMM, 0, 0, 0, 10}, {MAP_INC, 0, 0, 0, 0}, {EXIT, 0, 0, 0, 0}};
    auto tp = TracePoint::VfsRead;
    KASSERT(attach_tracepoint(tp, ops, 3), "attach");
    ops[0].imm = 11;
    read_one();
    read_one();
    detach_tracepoint(tp);
    read_one();
    kprintf("[obs] detached=%lu a=%lu b=%lu\n", hits(), map_get(10),
            map_get(11));
    KASSERT(attach_tracepoint(tp, ops, 3), "new");
    read_one();
    kprintf("[obs] replaced=%lu a=%lu b=%lu\n", hits(), map_get(10),
            map_get(11));
    map_clear();
    read_one();
    kprintf("[obs] cleared=%lu a=%lu b=%lu\n", hits(), map_get(10),
            map_get(11));
    detach_tracepoint(tp);
    fs::close(f);
}
} // namespace io
