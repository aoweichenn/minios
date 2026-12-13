namespace proc::container {
static char original[1536], later[1536], seen[1536];
extern "C" void book_probe() {
    auto *g = create_cgroup("first", 12000, 250);
    create_cgroup("second", 5, 50);
    usize n = format_proc_cgroups(original, sizeof(original));
    auto *f = fs::open("/proc/cgroups", fs::O_RDONLY);
    KASSERT(f && n > 8, "open");
    usize cut = n - 8;
    KASSERT(fs::read(f, seen, cut) == static_cast<isize>(cut), "first read");
    KASSERT(g->try_charge_memory(10000), "charge");
    usize m = format_proc_cgroups(later, sizeof(later));
    auto tail = fs::read(f, seen + cut, sizeof(seen) - cut);
    fs::close(f);
    bool same_prefix = !strncmp(seen, original, cut);
    bool same_tail = !strcmp(seen + cut, later + cut);
    kprintf("[con] old=%lu new=%lu cut=%lu tail=%ld prefix=%d suffix=%d "
            "is_old=%d is_new=%d\n",
            n, m, cut, tail, same_prefix, same_tail, !strcmp(seen, original),
            !strcmp(seen, later));
}
} // namespace proc::container
