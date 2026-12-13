namespace proc::container {
extern "C" void book_probe() {
    auto *a = create_pid_ns("a"), *b = create_pid_ns("b");
    auto *m = create_mnt_ns("share", "/overlay");
    auto *cg = create_cgroup("share", 16, 20);
    PidNamespace *sequence[] = {a, a, b};
    for (auto *ns : sequence) {
        ContainerArg arg{};
        arg.pid_ns = ns;
        arg.mnt_ns = m;
        arg.cg = cg;
        auto *t = sched::kthread_create("one", container_init_entry, &arg);
        KASSERT(t && sched::wait_pid(t->pid) == 0, "join");
        char path[96], buf[64]{};
        ksnprintf(path, sizeof(path), "/overlay/container_%s.txt", ns->name);
        auto *f = fs::open(path, fs::O_RDONLY);
        KASSERT(f && fs::read(f, buf, sizeof(buf) - 1) > 0, "read");
        fs::close(f);
        fs::unlink(path);
        kprintf("[con] ns=%s local=%u global=%u left=%u lower_absent=%d "
                "parent=%s\n",
                ns->name, arg.observed_ns_pid, arg.observed_global_pid,
                ns->task_count.load(), arg.rootfs_isolated, buf);
    }
    delete a;
    delete b;
    delete m;
}
} // namespace proc::container
