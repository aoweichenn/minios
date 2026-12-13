#pragma once
// Only for an isolated, single-hart lesson-01 guest on QEMU virt.
#include "arch/csr.hpp"
#include "arch/timer.hpp"
#include "arch/trap.hpp"
#include "drivers/plic.hpp"
#include "drivers/uart.hpp"
#include "lib/kprintf.hpp"
#include "lib/panic.hpp"

namespace lab {
inline constexpr u64 status_mask = arch::SSTATUS_SIE | arch::SSTATUS_SPIE | arch::SSTATUS_SPP;
inline volatile u64 timer_status, timer_cause, timer_gap;
inline volatile u64 rx_cause, rx_id, rx_byte, rx_count;

inline u64 sip() {
    u64 v;
    asm volatile("csrr %0, sip" : "=r"(v) :: "memory");
    return v;
}

inline void breakpoint(arch::trap::TrapFrame *tf) {
    u64 frame = reinterpret_cast<u64>(tf);
    kprintf("[frame] sp=%lx tf=%lx gap=%lu ra=%lx t0=%lx S=%lx cause=%lx\n",
            tf->regs[2], frame, tf->regs[2] - frame, tf->regs[1],
            tf->regs[5], tf->sstatus & status_mask, tf->scause);
    tf->regs[5] += 1;
}

inline void timer(arch::trap::TrapFrame *tf) {
    if (!arch::timer::ticks()) {
        timer_cause = tf->scause;
        timer_status = tf->sstatus & status_mask;
        timer_gap = tf->regs[2] - reinterpret_cast<u64>(tf);
    }
}

// The UART is in loopback. Printing in this handler would feed RX again.
inline void receive(arch::trap::TrapFrame *tf, u32 irq) {
    if (irq == drivers::plic::IRQ_UART0) {
        rx_cause = tf->scause;
        rx_id = irq;
        rx_byte = drivers::uart::getc();
        rx_count = rx_count + 1;
    }
    arch::fence_iorw_iorw();
}

inline void check_frame() {
    u64 before = arch::read_sstatus() & arch::SSTATUS_SIE;
    u64 after;
    asm volatile("li t0, 41\n ebreak\n mv %0, t0" : "=r"(after) :: "t0", "memory");
    kprintf("[resume] t0=%lu SIE=%lu->%lu\n", after, before, arch::read_sstatus() & 2);
    KASSERT(after == 42, "trap return lost the modified register");
}

inline void hold_timer() {
    using namespace arch::timer;
    u64 start = arch::read_time();
    while (arch::read_time() - start < 7 * TICK_INTERVAL / 2) arch::cpu_relax();
    u64 pending = sip() & arch::SIE_STIE;
    kprintf("[masked] SIE=%lu STIE=%lx STIP=%lx ticks=%lu\n",
            arch::read_sstatus() & 2, arch::read_sie() & arch::SIE_STIE, pending, ticks());
}

inline void loopback(u64 hart) {
    using namespace arch;
    using namespace drivers::plic;
    kprintf("[timer-frame] cause=%lx S=%lx gap=%lu\n", timer_cause, timer_status, timer_gap);
    const u64 saved = read_sie();
    auto uart = reinterpret_cast<volatile u8*>(drivers::uart::BASE_ADDR);
    auto threshold = reinterpret_cast<volatile u32*>(
        BASE_ADDR + 0x200000 + (2 * hart + 1) * 0x1000);
    auto pending = reinterpret_cast<volatile u32*>(BASE_ADDR + 0x1000);
    const u8 old_mcr = uart[4];
    enable_irq(hart, IRQ_UART0);
    write_sie(SIE_SEIE);
    for (u64 round = 1; round <= 2; ++round) {
        *threshold = 1;
        uart[4] = 0x10;    // MCR loopback
        uart[1] = 1;       // IER receive interrupt
        fence_iorw_iorw();
        uart[0] = static_cast<u8>(0x40 + round);
        fence_iorw_iorw();
        u64 start = read_time();
        while (!(*pending & (1U << IRQ_UART0)) &&
               read_time() - start < timer::TIMEBASE_HZ / 5) cpu_relax();
        const u64 ip = (*pending >> IRQ_UART0) & 1;
        const u64 masked = sip() & SIE_SEIE;
        *threshold = 0;
        fence_iorw_iorw();
        start = read_time();
        while (!(sip() & SIE_SEIE) &&
               read_time() - start < timer::TIMEBASE_HZ / 5) cpu_relax();
        const u64 notified = sip() & SIE_SEIE;
        arch::enable_irq();
        start = read_time();
        while (rx_count < round &&
               read_time() - start < timer::TIMEBASE_HZ / 5) cpu_relax();
        disable_irq();
        uart[1] = 0;
        uart[4] = old_mcr;
        fence_iorw_iorw();
        kprintf("[rx] ip=%lu SEIP=%lx->%lx cause=%lx id=%lu byte=%lx count=%lu\n",
                ip, masked, notified, u64(rx_cause), u64(rx_id), u64(rx_byte), u64(rx_count));
        KASSERT(rx_count == round && rx_byte == 0x40 + round, "lost loopback byte");
    }
    write_sie(saved);
}
}  // namespace lab
