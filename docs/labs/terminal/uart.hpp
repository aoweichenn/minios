#include "lib/panic.hpp"
#include "lib/kprintf.hpp"

namespace drivers::uart {
// One hart. Only the interrupt handler drains the second and third batches.
extern "C" void book_probe() {
    arch::disable_irq();
    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);
    kprintf("[term] polled ready\n");
    int c;
    do { c = getc(); } while (c < 0);
    KASSERT(c == '@' && getc() == -1 && book_irqs == 0, "polled");
    enable_rx_irq();
    arch::enable_irq();
    kprintf("[term] irq ready\n");
    while (__atomic_load_n(&book_bytes, __ATOMIC_RELAXED) < 1034) arch::cpu_relax();
    {
        sync::IrqLockGuard guard(g_rx_lock);
        KASSERT(book_irqs && book_bytes == 1034, "irq input");
        kprintf("[term] irq=%lu bytes=%lu head=%lu tail=%lu count=%lu dropped=%lu\n",
                book_irqs, book_bytes, g_rx_head, g_rx_tail, g_rx_count, book_bytes-1-g_rx_count);
    }
    for (int i = 0; i < 1000; ++i)
        KASSERT(getc() == 'A' + i % 26, "prefix");
    kprintf("[term] resume head=%lu tail=%lu count=%lu\n", g_rx_head, g_rx_tail, g_rx_count);
    while (__atomic_load_n(&book_bytes, __ATOMIC_RELAXED) < 1069) arch::cpu_relax();
    arch::disable_irq();
    kprintf("[term] refill head=%lu tail=%lu count=%lu\n", g_rx_head, g_rx_tail, g_rx_count);
    for (int i = 1000; i < 1024; ++i)
        KASSERT(getc() == 'A' + i % 26, "suffix");
    for (int i = 0; i < 35; ++i)
        KASSERT(getc() == (i == 34 ? 255 : i), "binary");
    KASSERT(getc() == -1, "empty");
    kprintf("[term] empty head=%lu tail=%lu count=%lu last=255\n", g_rx_head, g_rx_tail, g_rx_count);
}
}  // namespace drivers::uart
