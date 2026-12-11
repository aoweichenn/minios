#include "drivers/uart.hpp"

#include "arch/csr.hpp"
#include "arch/percpu.hpp"
#include "drivers/plic.hpp"
#include "sync/spinlock.hpp"

namespace drivers::uart {

namespace {

// NS16550A register byte offsets
constexpr usize REG_RBR = 0x00;  // Receive Buffer Register (read)
constexpr usize REG_THR = 0x00;  // Transmit Holding Register (write)
constexpr usize REG_IER = 0x01;  // Interrupt Enable Register
constexpr usize REG_FCR = 0x02;  // FIFO Control Register (write)
constexpr usize REG_LCR = 0x03;  // Line Control Register
constexpr usize REG_LSR = 0x05;  // Line Status Register

constexpr u8 IER_RX_ENABLE   = 0x01;
constexpr u8 LCR_EIGHT_BITS  = 0x03;
constexpr u8 LCR_BAUD_LATCH  = 0x80;
constexpr u8 FCR_FIFO_ENABLE = 0x01;
constexpr u8 FCR_FIFO_CLEAR  = 0x06;
constexpr u8 LSR_RX_READY    = 0x01;
constexpr u8 LSR_TX_IDLE     = 0x20;

// Interrupt-driven 1024-byte RX ring buffer (prevents 16 B NS16550A FIFO drops on paste!)
constexpr usize RX_RING_CAP = 1024;
sync::IrqSpinLock g_rx_lock;
u8    g_rx_ring[RX_RING_CAP];
usize g_rx_head = 0;
usize g_rx_tail = 0;
usize g_rx_count = 0;

inline volatile u8& reg(usize offset) {
    return *reinterpret_cast<volatile u8*>(BASE_ADDR + offset);
}

void drain_hw_fifo_locked() {
    while ((reg(REG_LSR) & LSR_RX_READY) != 0) {
        u8 ch = reg(REG_RBR);
        if (g_rx_count < RX_RING_CAP) {
            g_rx_ring[g_rx_tail] = ch;
            g_rx_tail = (g_rx_tail + 1) % RX_RING_CAP;
            ++g_rx_count;
        }
    }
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

void enable_rx_irq() {
    u64 hartid = arch::current_cpu().hartid;
    plic::init_global();
    plic::init_hart(hartid);
    plic::enable_irq(hartid, plic::IRQ_UART0);
    arch::write_sie(arch::read_sie() | arch::SIE_SEIE);

    sync::IrqLockGuard g(g_rx_lock);
    drain_hw_fifo_locked();
    reg(REG_IER) = IER_RX_ENABLE;
}

void on_irq() {
    sync::IrqLockGuard g(g_rx_lock);
    drain_hw_fifo_locked();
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
    sync::IrqLockGuard g(g_rx_lock);
    drain_hw_fifo_locked();
    if (g_rx_count == 0) {
        return -1;
    }
    u8 ch = g_rx_ring[g_rx_head];
    g_rx_head = (g_rx_head + 1) % RX_RING_CAP;
    --g_rx_count;
    return static_cast<int>(ch);
}

}  // namespace drivers::uart
