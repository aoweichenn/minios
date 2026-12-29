#include <stdarg.h>

#include <drivers/uart.hpp>
#include <lib/detail/format.hpp>
#include <lib/kprintf.hpp>

namespace lib {
namespace {
void uart_emit(void* context, char c) {
    static_cast<drivers::uart::Output*>(context)->emit(c);
}
}  // namespace

void console_write(const char* data, usize bytes) {
    drivers::uart::Output output;
    for (usize i = 0; i < bytes; ++i) {
        output.emit(data[i]);
    }
}

void kprintf(const char* fmt, ...) {
    drivers::uart::Output output;
    va_list args;
    va_start(args, fmt);
    detail::vformat({uart_emit, &output}, fmt, args);
    va_end(args);
}
}  // namespace lib
