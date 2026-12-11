#include <arch/timer.hpp>

#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/sbi.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <sched/sched.hpp>

namespace arch::timer {

namespace {

lib::Atomic<u64> g_ticks{0};
lib::Atomic<i64> g_timekeeper_cpu{-1};

} // namespace

u64 ticks() { return g_ticks.load(lib::MemoryOrder::Acquire); }

void init() {
    i64 expected = -1;
    i64 self = static_cast<i64>(arch::current_cpu().cpu_index);
    if (g_timekeeper_cpu.compare_exchange_strong(expected, self,
                                                 lib::MemoryOrder::AcqRel,
                                                 lib::MemoryOrder::Relaxed)) {
        g_ticks.store(0, lib::MemoryOrder::Release);
    }

    // Schedule first timer interrupt TICK_INTERVAL cycles from now on this hart
    sbi::set_timer(arch::read_time() + TICK_INTERVAL);

    // Enable Supervisor Timer Interrupt in `sie`
    arch::write_sie(arch::read_sie() | arch::SIE_STIE);
}

void on_tick() {
    // Only the designated timekeeper CPU advances global jiffies (like Linux
    // tick_do_timer_cpu)
    i64 self = static_cast<i64>(arch::current_cpu().cpu_index);
    if (self == g_timekeeper_cpu.load(lib::MemoryOrder::Relaxed)) {
        u64 now = g_ticks.fetch_add(1, lib::MemoryOrder::AcqRel) + 1;
        if (now <= 5) {
            kprintf("[timer] tick #%lu (time=%lu)\n", now, arch::read_time());
        }
    }

    // Rearm this hart's next timer interrupt (also clears pending STIP)
    sbi::set_timer(arch::read_time() + TICK_INTERVAL);

    // Drive local preemptive scheduler accounting on every CPU
    sched::on_timer_tick();
}

} // namespace arch::timer
