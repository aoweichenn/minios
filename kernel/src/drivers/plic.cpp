#include <arch/address.hpp>
#include <drivers/plic.hpp>

namespace drivers::plic {

namespace {

inline volatile u32& reg32(u64 offset) {
    return *arch::direct_ptr<volatile u32>(MINIOS_DRIVERS_PLIC_MMIO_BASE + offset);
}

// On QEMU virt, each hart has 2 PLIC contexts: M-Mode (2*hart) and S-Mode
// (2*hart + 1).
constexpr u64 s_context(u64 hartid) {
    return 2 * hartid + 1;
}

}  // namespace

void set_priority(u32 irq, u32 prio) {
    if (irq > 0 && irq < 128) {
        // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
        reg32(irq * 4ULL) = prio;
    }
}

void init_global() {
    // Give UART0 non-zero priority (1) so it can trigger external interrupts
    // once enabled
    set_priority(MINIOS_DRIVERS_PLIC_UART0_IRQ, 1);
}

void init_hart(u64 hartid) {
    // Set S-Mode priority threshold to 0 (allow all interrupts with priority >
    // 0)
    reg32(0x200000ULL + s_context(hartid) * 0x1000ULL) = 0;
}

void enable_irq(u64 hartid, u32 irq) {
    u64 enable_base = 0x2000ULL + s_context(hartid) * 0x80ULL;
    u64 word_off = (irq / 32) * 4ULL;
    u32 bit = 1U << (irq % 32);
    reg32(enable_base + word_off) |= bit;
}

u32 claim(u64 hartid) {
    return reg32(0x200004ULL + s_context(hartid) * 0x1000ULL);
}

void complete(u64 hartid, u32 irq) {
    reg32(0x200004ULL + s_context(hartid) * 0x1000ULL) = irq;
}

}  // namespace drivers::plic
