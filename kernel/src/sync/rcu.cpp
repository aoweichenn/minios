#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <sync/rcu.hpp>
#include <sync/spinlock.hpp>

namespace sync::rcu {

namespace {

// 偶数表示空闲，奇数表示有读者。写者加 2 保留奇偶性，同时把发布操作
// 与随后进入的读者排入同一修改顺序。嵌套层数只在关中断的本核访问。
constexpr u64 MINIOS_SYNC_RCU_WRITER_STEP = 2;
struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) RcuCpuState {
    lib::Atomic<u64> sequence{0};
    u32 nesting = 0;
    bool saved_irq = false;
};

RcuCpuState g_cpu_states[arch::MINIOS_ARCH_SMP_CPU_LIMIT];
IrqSpinLock g_sync_lock;
}  // namespace

void init() {
    for (auto& state : g_cpu_states) {
        state.sequence.store(0);
        state.nesting = 0;
        state.saved_irq = false;
    }
}

void read_lock() {
    const auto enabled = arch::irq_enabled();
    arch::disable_irq();
    auto& state = g_cpu_states[arch::current_cpu().cpu_index];
    if (!state.nesting) {
        state.saved_irq = enabled;
        state.sequence.fetch_add(1);
    }
    ++state.nesting;
}

void read_unlock() {
    auto& state = g_cpu_states[arch::current_cpu().cpu_index];
    --state.nesting;
    if (state.nesting) {
        return;
    }
    state.sequence.fetch_add(1);
    if (state.saved_irq) {
        arch::enable_irq();
    }
}

void synchronize() {
    IrqLockGuard guard(g_sync_lock);
    const auto self = arch::current_cpu().cpu_index;
    const auto count = arch::smp::online_cpus();
    for (u32 cpu = 0; cpu < count; ++cpu) {
        if (cpu == self || !arch::smp::is_online(cpu)) {
            continue;
        }
        auto& seq = g_cpu_states[cpu].sequence;
        const auto prior = seq.fetch_add(MINIOS_SYNC_RCU_WRITER_STEP);
        if ((prior & 1) == 0) {
            continue;
        }
        // 其他写者由 g_sync_lock 排除。序号变化必经一次最外层退出，
        // 即使同核已进入下一读区，也无须继续等待新读者。
        while (seq.load() == prior + MINIOS_SYNC_RCU_WRITER_STEP) {
            arch::cpu_relax();
        }
    }
}
}  // namespace sync::rcu
