#include <stdarg.h>

#include <drivers/uart.hpp>
#include <lib/detail/format.hpp>
#include <lib/kprintf.hpp>
#include <sync/spinlock.hpp>

namespace lib {
namespace {
sync::IrqSpinLock g_console_lock;

void uart_emit(void*, char c) {
    drivers::uart::putc(c);
}
}  // namespace

void console_write(const char* data, usize bytes) {
    sync::IrqLockGuard lock(g_console_lock);
    for (usize i = 0; i < bytes; ++i) {
        drivers::uart::putc(data[i]);
    }
}

void kprintf(const char* fmt, ...) {
    sync::IrqLockGuard lock(g_console_lock);
    va_list args;
    va_start(args, fmt);
    detail::vformat({uart_emit, nullptr}, fmt, args);
    va_end(args);
}
}  // namespace lib
