#include <stdarg.h>

#include <drivers/uart.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <lib/types.hpp>
#include <sync/spinlock.hpp>

namespace lib {

namespace {

sync::IrqSpinLock g_console_lock;

void print_unsigned(u64 value, u32 base, i32 min_width, char pad_char, bool uppercase) {
    const char* digits = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
    char buf[32];
    i32 len = 0;

    if (value == 0) {
        buf[len++] = '0';
    } else {
        while (value > 0) {
            buf[len++] = digits[value % base];
            value /= base;
        }
    }

    for (i32 i = len; i < min_width; ++i) {
        drivers::uart::putc(pad_char);
    }
    while (len > 0) {
        drivers::uart::putc(buf[--len]);
    }
}

void print_signed(i64 value, i32 min_width, char pad_char) {
    if (value < 0) {
        drivers::uart::putc('-');
        // Handle INT64_MIN safely in unsigned arithmetic
        u64 mag = static_cast<u64>(-(value + 1)) + 1ULL;
        print_unsigned(mag, 10, min_width > 0 ? min_width - 1 : 0, pad_char, false);
    } else {
        print_unsigned(static_cast<u64>(value), 10, min_width, pad_char, false);
    }
}

}  // namespace

void kprintf(const char* fmt, ...) {
    sync::IrqLockGuard lock(g_console_lock);
    va_list args;
    va_start(args, fmt);

    for (const char* p = fmt; *p != '\0'; ++p) {
        if (*p != '%') {
            drivers::uart::putc(*p);
            continue;
        }

        ++p;
        if (*p == '\0') {
            break;
        }

        char pad_char = ' ';
        if (*p == '0') {
            pad_char = '0';
            ++p;
        }

        i32 width = 0;
        while (*p >= '0' && *p <= '9') {
            width = width * 10 + (*p - '0');
            ++p;
        }

        bool is_long = false;
        while (*p == 'l') {
            is_long = true;
            ++p;
        }

        switch (*p) {
            case 'c': {
                char c = static_cast<char>(va_arg(args, i32));
                drivers::uart::putc(c);
                break;
            }
            case 's': {
                const char* s = va_arg(args, const char*);
                if (!s) {
                    s = "(null)";
                }
                usize len = strlen(s);
                for (i32 i = static_cast<i32>(len); i < width; ++i) {
                    drivers::uart::putc(' ');
                }
                drivers::uart::puts(s);
                break;
            }
            case 'd': {
                [[fallthrough]];
            }
            case 'i': {
                i64 val = is_long ? va_arg(args, i64) : static_cast<i64>(va_arg(args, i32));
                print_signed(val, width, pad_char);
                break;
            }
            case 'u': {
                u64 val = is_long ? va_arg(args, u64) : static_cast<u64>(va_arg(args, u32));
                print_unsigned(val, 10, width, pad_char, false);
                break;
            }
            case 'x': {
                [[fallthrough]];
            }
            case 'X': {
                u64 val = is_long ? va_arg(args, u64) : static_cast<u64>(va_arg(args, u32));
                print_unsigned(val, 16, width, pad_char, *p == 'X');
                break;
            }
            case 'p': {
                u64 val = reinterpret_cast<u64>(va_arg(args, void*));
                drivers::uart::puts("0x");
                print_unsigned(val, 16, 16, '0', false);
                break;
            }
            case '%': {
                drivers::uart::putc('%');
                break;
            }
            default: {
                drivers::uart::putc('%');
                drivers::uart::putc(*p);
                break;
            }
        }
    }

    va_end(args);
}

}  // namespace lib
