namespace arch::smp {
static sync::TicketSpinLock ticket;
static sync::McsSpinLock mcs;
alignas(64) static volatile u64 counter = 0;
alignas(64) static Atomic<u64> ready{0};
alignas(64) static Atomic<bool> go{false};
struct alignas(64) Sample {
    u64 finish;
    u64 first;
};
static Sample results[4];
static u64 started;
constexpr usize loops = 5000;
template <bool M> static void worker(u64 cpu) {
    ready.fetch_add(1, O::AcqRel);
    if (cpu == leader) {
        until(ready, 4);
        started = arch::read_time();
        go.store(true, O::Release);
    } else
        while (!go.load(O::Acquire))
            arch::cpu_relax();
    u64 seen = 0;
    for (usize i = 0; i < loops; ++i) {
        if constexpr (M) {
            sync::McsLockGuard g(mcs);
            if (!i)
                seen = counter;
            counter = counter + 1;
        } else {
            sync::SpinLockGuard g(ticket);
            if (!i)
                seen = counter;
            counter = counter + 1;
        }
    }
    results[cpu].finish = arch::read_time();
    results[cpu].first = seen;
}
static u64 round_time(bool use, u64 &late) {
    ready.store(0);
    go.store(false);
    counter = 0;
    four(use ? worker<true> : worker<false>);
    u64 end = 0;
    late = 0;
    for (auto &s : results) {
        if (s.finish > end)
            end = s.finish;
        if (s.first > late)
            late = s.first;
    }
    KASSERT(counter == 4 * loops && end > started, "book: lock run");
    return end - started;
}
extern "C" void book_probe() {
    for (usize run = 0; run < 10; ++run) {
        u64 late_a, late_b;
        bool first = (run % 2 == 1);
        auto a = round_time(first, late_a);
        auto b = round_time(!first, late_b);
        kprintf("[con] round=%lu first=%c ticket=%lu mcs=%lu "
                "last_first=%lu/%lu final=%lu\n",
                run, first ? 'M' : 'T', first ? b : a, first ? a : b,
                first ? late_b : late_a, first ? late_a : late_b, counter);
    }
}
} // namespace arch::smp
