#pragma once

#include "lib/types.hpp"

namespace drivers::uart {

// QEMU virt NS16550A UART0 MMIO physical base address
constexpr paddr_t BASE_ADDR = 0x10000000ULL;

void init();
void putc(char c);
void puts(const char* s);
int getc();  // Non-blocking: returns -1 if RX FIFO is empty

}  // namespace drivers::uart
