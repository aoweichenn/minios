namespace proc::container {
static char report[1536];
extern "C" void book_probe() {
    Cgroup *last = nullptr;
    for (usize i = 1; i <= 16; ++i) {
        char name[16];
        ksnprintf(name, sizeof(name), "item%lu", i);
        last = create_cgroup(name, i, 20);
    }
    bool found = false;
    for (usize i = 0; i < g_num_cgroups; ++i)
        found |= g_cgroups[i] == last;
    usize n = format_proc_cgroups(report, sizeof(report));
    kprintf("[con] number=%lu end=%s new=%s found=%d charged=%d bytes=%lu\n",
            g_num_cgroups, g_cgroups[15]->name, last->name, found,
            last->try_charge_memory(1), n);
    if (!found)
        delete last;
}
} // namespace proc::container
