#pragma once

#include "lib/types.hpp"

namespace arch::timer {

// QEMU virt timebase frequency is 10 MHz (10,000,000 ticks/sec)
constexpr u64 TIMEBASE_HZ  = 10'000'000ULL;
constexpr u64 TICK_HZ      = 100ULL;                      // 10 ms per tick
constexpr u64 TICK_INTERVAL = TIMEBASE_HZ / TICK_HZ;      // 100,000 cycles

// Initialize periodic S-Mode timer interrupts on the current hart.
void init();

// Called by trap_dispatch() on every Supervisor Timer Interrupt (IRQ_S_TIMER).
void on_tick();

// Total timer ticks observed since boot (analogous to Linux `jiffies`).
u64 ticks();

}  // namespace arch::timer
