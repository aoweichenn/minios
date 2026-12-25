#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <drivers/plic.hpp>
#include <drivers/uart.hpp>
#include <sync/spinlock.hpp>

namespace drivers::uart {

namespace {
// QEMU virt NS16550A UART0 MMIO physical base address.
constexpr paddr_t MINIOS_DRIVERS_UART_MMIO_BASE = 0x10000000ULL;

// NS16550A register byte offsets
constexpr usize MINIOS_DRIVERS_UART_RBR_OFFSET = 0x00;  // Receive Buffer Register (read)
constexpr usize MINIOS_DRIVERS_UART_THR_OFFSET = 0x00;  // Transmit Holding Register (write)
constexpr usize MINIOS_DRIVERS_UART_IER_OFFSET = 0x01;  // Interrupt Enable Register
constexpr usize MINIOS_DRIVERS_UART_FCR_OFFSET = 0x02;  // FIFO Control Register (write)
constexpr usize MINIOS_DRIVERS_UART_LCR_OFFSET = 0x03;  // Line Control Register
constexpr usize MINIOS_DRIVERS_UART_LSR_OFFSET = 0x05;  // Line Status Register

constexpr u8 MINIOS_DRIVERS_UART_IER_RX_MASK = 0x01;
constexpr u8 MINIOS_DRIVERS_UART_LCR_8BIT_MASK = 0x03;
constexpr u8 MINIOS_DRIVERS_UART_LCR_LATCH_MASK = 0x80;
constexpr u8 MINIOS_DRIVERS_UART_FCR_ENABLE_MASK = 0x01;
constexpr u8 MINIOS_DRIVERS_UART_FCR_CLEAR_MASK = 0x06;
constexpr u8 MINIOS_DRIVERS_UART_LSR_RX_MASK = 0x01;
constexpr u8 MINIOS_DRIVERS_UART_LSR_TX_MASK = 0x20;

// Interrupt-driven 1024-byte RX ring buffer (prevents 16 B NS16550A FIFO drops
// on paste!)
constexpr usize MINIOS_DRIVERS_UART_RX_CAPACITY = 4096;
sync::IrqSpinLock g_rx_lock;
u8 g_rx_ring[MINIOS_DRIVERS_UART_RX_CAPACITY];
usize g_rx_head = 0;
usize g_rx_tail = 0;
usize g_rx_count = 0;

inline volatile u8& reg(usize offset) {
    return *arch::direct_ptr<volatile u8>(MINIOS_DRIVERS_UART_MMIO_BASE + offset);
}

void drain_hw_fifo_locked() {
    // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
    while ((reg(MINIOS_DRIVERS_UART_LSR_OFFSET) & MINIOS_DRIVERS_UART_LSR_RX_MASK) != 0) {
        u8 ch = reg(MINIOS_DRIVERS_UART_RBR_OFFSET);
        if (g_rx_count < MINIOS_DRIVERS_UART_RX_CAPACITY) {
            g_rx_ring[g_rx_tail] = ch;
            g_rx_tail = (g_rx_tail + 1) % MINIOS_DRIVERS_UART_RX_CAPACITY;
            ++g_rx_count;
        }
    }
}

}  // namespace

void init() {
    // Disable interrupts during early boot
    // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
    reg(MINIOS_DRIVERS_UART_IER_OFFSET) = 0x00;

    // Enable Divisor Latch Access Bit (DLAB) and set 38.4k baud divisor
    reg(MINIOS_DRIVERS_UART_LCR_OFFSET) = MINIOS_DRIVERS_UART_LCR_LATCH_MASK;
    reg(0x00) = 0x03;  // DLL
    reg(0x01) = 0x00;  // DLM

    // Leave DLAB, configure 8-bit word length, no parity, 1 stop bit (8N1)
    reg(MINIOS_DRIVERS_UART_LCR_OFFSET) = MINIOS_DRIVERS_UART_LCR_8BIT_MASK;

    // Enable and clear TX/RX FIFOs
    reg(MINIOS_DRIVERS_UART_FCR_OFFSET) = MINIOS_DRIVERS_UART_FCR_ENABLE_MASK | MINIOS_DRIVERS_UART_FCR_CLEAR_MASK;
}

void enable_rx_irq() {
    u64 hartid = arch::current_cpu().hartid;
    plic::init_global();
    plic::init_hart(hartid);
    plic::enable_irq(hartid, plic::MINIOS_DRIVERS_PLIC_UART0_IRQ);
    arch::write_sie(arch::read_sie() | arch::MINIOS_ARCH_SIE_SEIE_MASK);

    sync::IrqLockGuard g(g_rx_lock);
    drain_hw_fifo_locked();
    reg(MINIOS_DRIVERS_UART_IER_OFFSET) = MINIOS_DRIVERS_UART_IER_RX_MASK;
}

void on_irq() {
    sync::IrqLockGuard g(g_rx_lock);
    drain_hw_fifo_locked();
}

void putc(char c) {
    if (c == '\n') {
        // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
        while ((reg(MINIOS_DRIVERS_UART_LSR_OFFSET) & MINIOS_DRIVERS_UART_LSR_TX_MASK) == 0) {
        }
        reg(MINIOS_DRIVERS_UART_THR_OFFSET) = '\r';
    }
    // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
    while ((reg(MINIOS_DRIVERS_UART_LSR_OFFSET) & MINIOS_DRIVERS_UART_LSR_TX_MASK) == 0) {
    }
    reg(MINIOS_DRIVERS_UART_THR_OFFSET) = static_cast<u8>(c);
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
    g_rx_head = (g_rx_head + 1) % MINIOS_DRIVERS_UART_RX_CAPACITY;
    --g_rx_count;
    return static_cast<i32>(ch);
}

}  // namespace drivers::uart
