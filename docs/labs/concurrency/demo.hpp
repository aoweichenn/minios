namespace proc::container {
static char report[1536];
extern "C" void book_probe() {
    bool a = run_container_demo("regular", 16, 20, true);
    bool b = run_container_demo("narrow", 7, 20, true);
    bool c = run_container_demo("equal", 8, 5, true);
    bool d = run_container_demo("free", 0, 0, true);
    kprintf("[con] pass=%d/%d/%d/%d groups=%lu\n", a, b, c, d, g_num_cgroups);
    fs::File *f = fs::open("/proc/cgroups", fs::O_RDONLY);
    KASSERT(f, "book: proc");
    auto n = fs::read(f, report, sizeof(report) - 1);
    fs::close(f);
    KASSERT(n > 0, "book: report");
    kprintf("[con] proc=%s\n", report);
    for (usize i = 1; i < g_num_cgroups; ++i) {
        auto *g = g_cgroups[i];
        kprintf("[con] %s tasks=%u current=%lu rejects=%lu cpu=%lu hit=%lu\n",
                g->name, g->nr_tasks, g->memory_current_pages,
                g->memory_oom_rejects, g->cpu_used_ticks, g->cpu_throttles);
    }
}
} // namespace proc::container
