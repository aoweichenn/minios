#include <stdarg.h>

#include <drivers/uart.hpp>
#include <lib/detail/format.hpp>
#include <lib/kprintf.hpp>

namespace lib {
namespace {
void uart_emit(void*, char c) {
    drivers::uart::putc(c);
}
}  // namespace

void kprintf(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    detail::vformat({uart_emit, nullptr}, fmt, args);
    va_end(args);
}
}  // namespace lib
