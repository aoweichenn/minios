#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <drivers/plic.hpp>
#include <drivers/uart.hpp>
#include <sync/spinlock.hpp>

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

constexpr u8 kIerRxEnable = 0x01;
constexpr u8 kLcrEightBits = 0x03;
constexpr u8 kLcrBaudLatch = 0x80;
constexpr u8 kFcrFifoEnable = 0x01;
constexpr u8 kFcrFifoClear = 0x06;
constexpr u8 kLsrRxReady = 0x01;
constexpr u8 kLsrTxIdle = 0x20;

// Interrupt-driven 1024-byte RX ring buffer (prevents 16 B NS16550A FIFO drops
// on paste!)
constexpr usize kRxRingCap = 4096;
sync::IrqSpinLock g_rx_lock;
u8 g_rx_ring[kRxRingCap];
usize g_rx_head = 0;
usize g_rx_tail = 0;
usize g_rx_count = 0;

inline volatile u8& reg(usize offset) {
    return *arch::direct_ptr<volatile u8>(kBaseAddr + offset);
}

void drain_hw_fifo_locked() {
    // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
    while ((reg(kRegLsr) & kLsrRxReady) != 0) {
        u8 ch = reg(kRegRbr);
        if (g_rx_count < kRxRingCap) {
            g_rx_ring[g_rx_tail] = ch;
            g_rx_tail = (g_rx_tail + 1) % kRxRingCap;
            ++g_rx_count;
        }
    }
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

void enable_rx_irq() {
    u64 hartid = arch::current_cpu().hartid;
    plic::init_global();
    plic::init_hart(hartid);
    plic::enable_irq(hartid, plic::kIrqUart0);
    arch::write_sie(arch::read_sie() | arch::kSieSeie);

    sync::IrqLockGuard g(g_rx_lock);
    drain_hw_fifo_locked();
    reg(kRegIer) = kIerRxEnable;
}

void on_irq() {
    sync::IrqLockGuard g(g_rx_lock);
    drain_hw_fifo_locked();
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
    sync::IrqLockGuard g(g_rx_lock);
    drain_hw_fifo_locked();
    if (g_rx_count == 0) {
        return -1;
    }
    u8 ch = g_rx_ring[g_rx_head];
    g_rx_head = (g_rx_head + 1) % kRxRingCap;
    --g_rx_count;
    return static_cast<i32>(ch);
}

}  // namespace drivers::uart
