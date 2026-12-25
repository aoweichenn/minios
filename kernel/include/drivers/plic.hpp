#pragma once

#include <lib/types.hpp>

namespace drivers::plic {

// QEMU virt PLIC physical base address and key IRQ lines
constexpr paddr_t MINIOS_DRIVERS_PLIC_MMIO_BASE = 0x0c000000ULL;
constexpr u32 MINIOS_DRIVERS_PLIC_UART0_IRQ = 10;

// Minimal thin PLIC wrapper for QEMU virt S-Mode contexts (context = 2 * hartid
// + 1).
void init_global();
void set_priority(u32 irq, u32 prio);
void init_hart(u64 hartid);
void enable_irq(u64 hartid, u32 irq);
u32 claim(u64 hartid);
void complete(u64 hartid, u32 irq);

}  // namespace drivers::plic
