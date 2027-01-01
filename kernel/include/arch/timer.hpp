#pragma once

#include <lib/types.hpp>

namespace arch::timer {

// QEMU virt timebase frequency is 10 MHz (10,000,000 ticks/sec)
constexpr u64 MINIOS_ARCH_TIMER_TIMEBASE_HZ = 10'000'000ULL;
constexpr u64 MINIOS_ARCH_TIMER_TICK_HZ = 100ULL;  // 10 ms per tick
constexpr u64 MINIOS_ARCH_TIMER_MICROSECONDS_PER_SECOND = 1'000'000ULL;
constexpr u64 MINIOS_ARCH_TIMER_TIMEBASE_PER_MICROSECOND =
    MINIOS_ARCH_TIMER_TIMEBASE_HZ / MINIOS_ARCH_TIMER_MICROSECONDS_PER_SECOND;
constexpr u64 MINIOS_ARCH_TIMER_INTERVAL_CYCLES =
    MINIOS_ARCH_TIMER_TIMEBASE_HZ / MINIOS_ARCH_TIMER_TICK_HZ;  // 100,000 cycles

// Initialize periodic S-Mode timer interrupts on the current hart.
void init();

// Called by trap_dispatch() on every Supervisor Timer Interrupt (MINIOS_ARCH_IRQ_TIMER_CODE).
void on_tick();

// Total timer ticks observed since boot (analogous to Linux `jiffies`).
u64 ticks();

// Monotonic raw timebase converted to microseconds.
u64 microseconds();

}  // namespace arch::timer
