#include "drivers/uart.hpp"

namespace drivers::uart {

namespace {

// NS16550A register byte offsets
constexpr usize REG_RBR = 0x00;  // Receive Buffer Register (read)
constexpr usize REG_THR = 0x00;  // Transmit Holding Register (write)
constexpr usize REG_IER = 0x01;  // Interrupt Enable Register
constexpr usize REG_FCR = 0x02;  // FIFO Control Register (write)
constexpr usize REG_LCR = 0x03;  // Line Control Register
constexpr usize REG_LSR = 0x05;  // Line Status Register

constexpr u8 LCR_EIGHT_BITS = 0x03;
constexpr u8 LCR_BAUD_LATCH = 0x80;
constexpr u8 FCR_FIFO_ENABLE = 0x01;
constexpr u8 FCR_FIFO_CLEAR  = 0x06;
constexpr u8 LSR_RX_READY    = 0x01;
constexpr u8 LSR_TX_IDLE     = 0x20;

inline volatile u8& reg(usize offset) {
    return *reinterpret_cast<volatile u8*>(BASE_ADDR + offset);
}

}  // namespace

void init() {
    // Disable interrupts during early boot
    reg(REG_IER) = 0x00;

    // Enable Divisor Latch Access Bit (DLAB) and set 38.4k baud divisor
    reg(REG_LCR) = LCR_BAUD_LATCH;
    reg(0x00) = 0x03;  // DLL
    reg(0x01) = 0x00;  // DLM

    // Leave DLAB, configure 8-bit word length, no parity, 1 stop bit (8N1)
    reg(REG_LCR) = LCR_EIGHT_BITS;

    // Enable and clear TX/RX FIFOs
    reg(REG_FCR) = FCR_FIFO_ENABLE | FCR_FIFO_CLEAR;
}

void putc(char c) {
    if (c == '\n') {
        while ((reg(REG_LSR) & LSR_TX_IDLE) == 0) {}
        reg(REG_THR) = '\r';
    }
    while ((reg(REG_LSR) & LSR_TX_IDLE) == 0) {}
    reg(REG_THR) = static_cast<u8>(c);
}

void puts(const char* s) {
    while (*s != '\0') {
        putc(*s++);
    }
}

int getc() {
    if ((reg(REG_LSR) & LSR_RX_READY) == 0) {
        return -1;
    }
    return static_cast<int>(reg(REG_RBR));
}

}  // namespace drivers::uart
