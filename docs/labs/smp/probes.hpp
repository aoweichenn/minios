#pragma once
#include "cores.hpp"

namespace probe {
inline sync::PerCpuCounter counter;
inline bool pause_scan;
inline void fold(u64 i) {
    if (i != peer) return;
    for (int n = 0; n < 31; ++n) counter.add(1);
    publish(1);
    wait(2);
    counter.add(1);
    publish(3);
}
inline void count_test() {
    counter.init();
    publish(0);
    dispatch_to_secondaries(fold);
    wait(1);
    const i64 approx = counter.read_approx();
    const i64 start = counter.sum();
    pause_scan = true;
    const i64 mixed = counter.sum();
    pause_scan = false;
    wait_secondaries_idle();
    const i64 end = counter.sum();
    kprintf("[scan] approx=%ld before=%ld mixed=%ld after=%ld\n", approx, start, mixed, end);
    KASSERT(!approx && start == 31 && mixed == 0 && end == 32, "fold trace");
}

inline sync::SeqLock seq;
inline lib::Atomic<u64> number{1}, triple{3};
inline u64 old_a, new_b, final_a, final_b, retries;
inline void read_pair(u64 i) {
    if (i != peer) return;
    u64 s = seq.read_begin();
    old_a = number.load(MO::Relaxed);
    publish(1);
    wait(2);
    new_b = triple.load(MO::Relaxed);
    if (seq.read_retry(s)) ++retries;
    do {
        s = seq.read_begin();
        final_a = number.load(MO::Relaxed);
        final_b = triple.load(MO::Relaxed);
    } while (seq.read_retry(s));
}
inline void sequence_test() {
    publish(0);
    dispatch_to_secondaries(read_pair);
    wait(1);
    {
        sync::SeqWriteGuard guard(seq);
        number.store(2, MO::Relaxed);
        triple.store(6, MO::Relaxed);
    }
    publish(2);
    wait_secondaries_idle();
    KASSERT(old_a == 1 && new_b == 6 && retries == 1 && final_a == 2 && final_b == 6, "sequence retry");
    kprintf("[sequence] mixed=%lu,%lu retry=%lu final=%lu,%lu\n",
            old_a, new_b, retries, final_a, final_b);
}

struct Config { u64 value; };
inline Config previous{7}, next{9};
inline lib::Atomic<Config*> active{nullptr};
inline u64 seen_old, seen_new, observed, target, waited;
inline bool trace_wait;
inline void nested_reader(u64 i) {
    if (i != peer) return;
    using namespace sync::rcu;
    const bool enabled = arch::irq_enabled();
    {
        ReadGuard outer;
        auto* p = dereference(active);
        {
            ReadGuard inner;
            KASSERT(!arch::irq_enabled(), "inner read section");
        }
        KASSERT(!arch::irq_enabled(), "outer guard still owns IRQ state");
        publish(1);
        wait(2);  // writer has observed an old reader
        seen_old = p->value;
    }
    KASSERT(enabled && arch::irq_enabled(), "IRQ restore");
    {
        ReadGuard fresh;
        seen_new = dereference(active)->value;
    }
}
inline void rcu_test() {
    using namespace sync::rcu;
    publish(0);
    assign_pointer(active, &previous);
    dispatch_to_secondaries(nested_reader);
    wait(1);
    assign_pointer(active, &next);
    trace_wait = true;
    synchronize();
    trace_wait = false;
    wait_secondaries_idle();
    KASSERT(seen_old == 7 && seen_new == 9 && observed < target && waited == 1, "RCU trace");
    kprintf("[grace] nesting=%lu observed=%lu target=%lu old=%lu new=%lu\n",
            waited, observed, target, seen_old, seen_new);
}
inline void run(u32 requested) {
    boot = unsigned(arch::current_cpu().cpu_index);
    KASSERT(requested == online_cpus() && requested >= 2 && requested <= MAX_CPUS, "topology");
    peer = (boot + 1) % requested;
    topology();
    ipi();
    shootdown();
    count_test();
    sequence_test();
    rcu_test();
}
}  // namespace probe

void observe_scan() {
    if (probe::pause_scan) {
        probe::publish(2);
        probe::wait(3);
    }
}
void observe_reader(u32 i, u32 nesting, u64 old, u64 goal) {
    using namespace probe;
    if (trace_wait && i == peer && !waited) {
        observed = old;
        target = goal;
        waited = nesting;
        publish(2);
    }
}
