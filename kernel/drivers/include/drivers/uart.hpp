#pragma once

#include <lib/types.hpp>

namespace drivers::uart {

// QEMU virt NS16550A UART0 MMIO physical base address
constexpr paddr_t BASE_ADDR = 0x10000000ULL;

void init();
void enable_rx_irq(); // Enable NS16550A RX interrupt via PLIC -> 1024 B RX ring
                      // buffer
void on_irq(); // Called by PLIC IRQ_UART0 handler to drain hardware FIFO into
               // ring buffer
void putc(char c);
void puts(const char *s);
int getc(); // Non-blocking: returns -1 if RX buffer & FIFO are both empty

} // namespace drivers::uart
