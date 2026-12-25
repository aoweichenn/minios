#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <sync/rcu.hpp>
#include <sync/spinlock.hpp>

namespace sync::rcu {

namespace {

struct alignas(arch::kCacheLineSize) RcuCpuState {
    lib::Atomic<u32> nesting{0};
    lib::Atomic<u64> observed_epoch{0};
    bool saved_irq = false;
};

RcuCpuState g_cpu_states[arch::kMaxCpus];
lib::Atomic<u64> g_global_epoch{1};
IrqSpinLock g_sync_lock;

}  // namespace

void init() {
    g_global_epoch.store(1, lib::MemoryOrder::Relaxed);
    for (usize i = 0; i < arch::kMaxCpus; ++i) {
        g_cpu_states[i].nesting.store(0, lib::MemoryOrder::Relaxed);
        g_cpu_states[i].observed_epoch.store(0, lib::MemoryOrder::Relaxed);
        g_cpu_states[i].saved_irq = false;
    }
}

void read_lock() {
    u64 cpu = arch::current_cpu().cpu_index;
    RcuCpuState& st = g_cpu_states[cpu];
    u32 prev = st.nesting.load(lib::MemoryOrder::Relaxed);
    if (prev == 0) {
        // Prevent preemption/IRQ while inside RCU read-side critical section
        st.saved_irq = arch::irq_enabled();
        arch::disable_irq();
        u64 ep = g_global_epoch.load(lib::MemoryOrder::Acquire);
        st.observed_epoch.store(ep, lib::MemoryOrder::Release);
    }
    st.nesting.store(prev + 1, lib::MemoryOrder::SeqCst);
}

void read_unlock() {
    u64 cpu = arch::current_cpu().cpu_index;
    RcuCpuState& st = g_cpu_states[cpu];
    u32 cur = st.nesting.load(lib::MemoryOrder::Relaxed);
    if (cur > 0) {
        --cur;
        st.nesting.store(cur, lib::MemoryOrder::Release);
        if (cur == 0) {
            u64 ep = g_global_epoch.load(lib::MemoryOrder::Acquire);
            st.observed_epoch.store(ep, lib::MemoryOrder::Release);
            if (st.saved_irq) {
                arch::enable_irq();
            }
        }
    }
}

void note_quiescent_state() {
    u64 cpu = arch::current_cpu().cpu_index;
    RcuCpuState& st = g_cpu_states[cpu];
    if (st.nesting.load(lib::MemoryOrder::Relaxed) == 0) {
        u64 ep = g_global_epoch.load(lib::MemoryOrder::Acquire);
        st.observed_epoch.store(ep, lib::MemoryOrder::Release);
    }
}

void synchronize() {
    // Serialize writers advancing the grace-period epoch
    IrqLockGuard guard(g_sync_lock);

    // Advance global epoch with full memory barrier so all prior pointer
    // publications are visible
    u64 target_epoch = g_global_epoch.fetch_add(1, lib::MemoryOrder::SeqCst) + 1;
    u64 self_cpu = arch::current_cpu().cpu_index;
    u32 num_cpus = arch::smp::online_cpus();

    // Wait until every other online CPU is either NOT in an RCU read section,
    // OR has entered a newer read section with epoch >= target_epoch (thus
    // cannot hold old ptr).
    for (u32 cpu = 0; cpu < num_cpus; ++cpu) {
        if (cpu == self_cpu || !arch::smp::is_online(cpu)) {
            continue;
        }
        RcuCpuState& st = g_cpu_states[cpu];
        while (true) {
            u32 nest = st.nesting.load(lib::MemoryOrder::SeqCst);
            if (nest == 0) {
                break;
            }
            u64 obs = st.observed_epoch.load(lib::MemoryOrder::Acquire);
            if (obs >= target_epoch) {
                break;
            }
            arch::cpu_relax();
        }
    }
}

}  // namespace sync::rcu
