#include <arch/address.hpp>
#include <drivers/uart.hpp>

namespace drivers::uart {

namespace {
// QEMU virt NS16550A UART0 MMIO physical base address.
constexpr paddr_t kBaseAddr = 0x10000000ULL;

// NS16550A register byte offsets
constexpr usize kRegRbr = 0x00;  // Receive Buffer Register (read)
constexpr usize kRegThr = 0x00;  // Transmit Holding Register (write)
constexpr usize kRegIer = 0x01;  // Interrupt Enable Register
constexpr usize kRegFcr = 0x02;  // FIFO Control Register (write)
constexpr usize kRegLcr = 0x03;  // Line Control Register
constexpr usize kRegLsr = 0x05;  // Line Status Register

constexpr u8 kLcrEightBits = 0x03;
constexpr u8 kLcrBaudLatch = 0x80;
constexpr u8 kFcrFifoEnable = 0x01;
constexpr u8 kFcrFifoClear = 0x06;
constexpr u8 kLsrRxReady = 0x01;
constexpr u8 kLsrTxIdle = 0x20;

inline volatile u8& reg(usize offset) {
    return *arch::direct_ptr<volatile u8>(kBaseAddr + offset);
}

}  // namespace

void init() {
    // Disable interrupts during early boot
    // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
    reg(kRegIer) = 0x00;

    // Enable Divisor Latch Access Bit (DLAB) and set 38.4k baud divisor
    reg(kRegLcr) = kLcrBaudLatch;
    reg(0x00) = 0x03;  // DLL
    reg(0x01) = 0x00;  // DLM

    // Leave DLAB, configure 8-bit word length, no parity, 1 stop bit (8N1)
    reg(kRegLcr) = kLcrEightBits;

    // Enable and clear TX/RX FIFOs
    reg(kRegFcr) = kFcrFifoEnable | kFcrFifoClear;
}

void putc(char c) {
    if (c == '\n') {
        // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
        while ((reg(kRegLsr) & kLsrTxIdle) == 0) {
        }
        reg(kRegThr) = '\r';
    }
    // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
    while ((reg(kRegLsr) & kLsrTxIdle) == 0) {
    }
    reg(kRegThr) = static_cast<u8>(c);
}

void puts(const char* s) {
    while (*s != '\0') {
        putc(*s++);
    }
}

i32 getc() {
    // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
    if ((reg(kRegLsr) & kLsrRxReady) == 0) {
        return -1;
    }
    return static_cast<i32>(reg(kRegRbr));
}

}  // namespace drivers::uart
