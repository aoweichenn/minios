#include <arch/csr.hpp>
#include <arch/sbi.hpp>
#include <arch/timer.hpp>
#include <lib/kprintf.hpp>

namespace arch::timer {

namespace {

volatile u64 g_ticks = 0;

}  // namespace

u64 ticks() {
    return g_ticks;
}

void init() {
    g_ticks = 0;

    // Schedule first timer interrupt MINIOS_ARCH_TIMER_INTERVAL_CYCLES cycles from now
    sbi::set_timer(arch::read_time() + MINIOS_ARCH_TIMER_INTERVAL_CYCLES);

    // Enable Supervisor Timer Interrupt in `sie` (global enable is controlled by sstatus.SIE)
    arch::write_sie(arch::read_sie() | arch::MINIOS_ARCH_SIE_STIE_MASK);
}

void on_tick() {
    u64 now = g_ticks + 1;
    g_ticks = now;

    // Rearm the next timer interrupt (also clears pending STIP)
    sbi::set_timer(arch::read_time() + MINIOS_ARCH_TIMER_INTERVAL_CYCLES);

    if (now <= 5) {
        lib::kprintf("[timer] tick #%lu (time=%lu)\n", now, arch::read_time());
    }
}

}  // namespace arch::timer
