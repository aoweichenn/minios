namespace arch::smp {
using lib::Atomic;
using O = lib::MemoryOrder;
static u64 leader;
[[maybe_unused]] static u64 role(u64 cpu) { return (cpu + 4 - leader) % 4; }
static void four(CpuTaskFn fn) {
    KASSERT(online_cpus() == 4, "book: four CPUs");
    leader = arch::current_cpu().cpu_index;
    dispatch_to_secondaries(fn);
    fn(leader);
    wait_secondaries_idle();
}
[[maybe_unused]] static void until(Atomic<u64> &stage, u64 n) {
    while (stage.load(O::Acquire) < n)
        arch::cpu_relax();
}
} // namespace arch::smp
