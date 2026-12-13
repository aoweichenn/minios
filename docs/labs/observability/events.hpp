namespace io {
static void work(void *) {}
static void probe() {
    using T = bpf::TracePoint;
    attach(10);
    attach(11, T::SchedSwitch);
    attach(12, T::NetRx);
    auto *f = source();
    char tmp;
    auto before = sched::total_switches();
    auto *t = sched::kthread_create("noop", work, nullptr);
    KASSERT(t && sched::wait_pid(t->pid) == 0, "thread");
    KASSERT(fs::read(f, &tmp, 1) == 1, "read");
    kprintf("[obs] switched=%d live=%lu/%lu/%lu\n",
            sched::total_switches() > before, hits(), hits(T::SchedSwitch),
            hits(T::NetRx));
    bpf::trace_event(T::SchedSwitch, 123);
    bpf::trace_event(T::NetRx, 123);
    kprintf("[obs] manual=%lu/%lu/%lu buckets=%lu/%lu/%lu\n", hits(),
            hits(T::SchedSwitch), hits(T::NetRx), bpf::map_get(10),
            bpf::map_get(11), bpf::map_get(12));
    bpf::detach_tracepoint(T::VfsRead);
    bpf::detach_tracepoint(T::SchedSwitch);
    bpf::detach_tracepoint(T::NetRx);
    fs::close(f);
}
} // namespace io
