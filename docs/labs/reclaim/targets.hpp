extern "C" void book_probe() {
    const u64 self = arch::current_cpu().cpu_index;
    KASSERT(arch::smp::online_cpus()==4, "four CPUs required");
    for (u32 n=0; n<=3; ++n) {
        u64 mask = 1ULL<<self;
        for (u32 j=1; j<=n; ++j) mask |= 1ULL<<((self+j)%4);
        auto a = arch::smp::tlb_stats();
        arch::smp::tlb_shootdown_mask(mask, B, P);
        auto b = arch::smp::tlb_stats();
        kprintf("[vm] self=%lu mask=%lx calls=%lu targets=%lu skipped=%lu\n",
                self,mask,b.targeted_shootdowns-a.targeted_shootdowns,
                b.remote_ipis_sent-a.remote_ipis_sent,b.remote_ipis_saved-a.remote_ipis_saved);
    }
}
