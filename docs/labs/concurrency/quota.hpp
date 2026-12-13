extern "C" void book_probe() {
    proc::Cgroup a{}, b{};
    a.memory_max_pages = 16;
    a.cpu_quota_ticks = 20;
    bool m1 = a.try_charge_memory(8), m2 = a.try_charge_memory(8),
         m3 = a.try_charge_memory(1);
    auto peak = a.memory_current_pages;
    a.uncharge_memory(17);
    kprintf("[con] mem=%d/%d/%d peak=%lu rejects=%lu end=%lu\n", m1, m2, m3,
            peak, a.memory_oom_rejects, a.memory_current_pages);
    bool c1 = a.account_cpu(19), c2 = a.account_cpu(1), c3 = a.account_cpu(81);
    kprintf("[con] cpu=%d/%d/%d used=%lu period=%lu throttles=%lu free=%d/%d\n",
            c1, c2, c3, a.cpu_used_ticks, a.cpu_period_ticks, a.cpu_throttles,
            b.try_charge_memory(17), b.account_cpu(101));
}
