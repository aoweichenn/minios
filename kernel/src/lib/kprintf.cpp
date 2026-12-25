#include <stdarg.h>

#include <drivers/uart.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <lib/types.hpp>
#include <sync/spinlock.hpp>

namespace lib {

namespace {

sync::IrqSpinLock g_console_lock;

struct Sink {
    void (*emit)(void* ctx, char c);
    void* ctx;
};

void uart_emit(void*, char c) {
    drivers::uart::putc(c);
}

struct BufCtx {
    char* buf;
    usize cap;
    usize pos;
};

void buf_emit(void* raw, char c) {
    auto* ctx = static_cast<BufCtx*>(raw);
    if (ctx->pos + 1 < ctx->cap) {
        ctx->buf[ctx->pos] = c;
    }
    ++ctx->pos;
}

void print_unsigned(Sink& sink, u64 value, u32 base, i32 min_width, char pad_char, bool uppercase, bool left_align) {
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

    if (!left_align) {
        for (i32 i = len; i < min_width; ++i) {
            sink.emit(sink.ctx, pad_char);
        }
    }
    i32 orig_len = len;
    while (len > 0) {
        sink.emit(sink.ctx, buf[--len]);
    }
    if (left_align) {
        for (i32 i = orig_len; i < min_width; ++i) {
            sink.emit(sink.ctx, ' ');
        }
    }
}

void print_signed(Sink& sink, i64 value, i32 min_width, char pad_char, bool left_align) {
    if (value < 0) {
        sink.emit(sink.ctx, '-');
        u64 mag = static_cast<u64>(-(value + 1)) + 1ULL;
        print_unsigned(sink, mag, 10, min_width > 0 ? min_width - 1 : 0, pad_char, false, left_align);
    } else {
        print_unsigned(sink, static_cast<u64>(value), 10, min_width, pad_char, false, left_align);
    }
}

void vformat(Sink& sink, const char* fmt, va_list args) {
    for (const char* p = fmt; *p != '\0'; ++p) {
        if (*p != '%') {
            sink.emit(sink.ctx, *p);
            continue;
        }

        ++p;
        if (*p == '\0') {
            break;
        }

        bool left_align = false;
        char pad_char = ' ';
        while (*p == '-' || *p == '0') {
            if (*p == '-') {
                left_align = true;
            } else if (*p == '0') {
                pad_char = '0';
            }
            ++p;
        }
        if (left_align) {
            pad_char = ' ';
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
                sink.emit(sink.ctx, static_cast<char>(va_arg(args, i32)));
                break;
            }
            case 's': {
                const char* s = va_arg(args, const char*);
                if (!s) {
                    s = "(null)";
                }
                i32 len = static_cast<i32>(strlen(s));
                if (!left_align) {
                    for (i32 i = len; i < width; ++i) {
                        sink.emit(sink.ctx, ' ');
                    }
                }
                while (*s) {
                    sink.emit(sink.ctx, *s++);
                }
                if (left_align) {
                    for (i32 i = len; i < width; ++i) {
                        sink.emit(sink.ctx, ' ');
                    }
                }
                break;
            }
            case 'd': {
                [[fallthrough]];
            }
            case 'i': {
                i64 val = is_long ? va_arg(args, i64) : static_cast<i64>(va_arg(args, i32));
                print_signed(sink, val, width, pad_char, left_align);
                break;
            }
            case 'u': {
                u64 val = is_long ? va_arg(args, u64) : static_cast<u64>(va_arg(args, u32));
                print_unsigned(sink, val, 10, width, pad_char, false, left_align);
                break;
            }
            case 'x': {
                [[fallthrough]];
            }
            case 'X': {
                u64 val = is_long ? va_arg(args, u64) : static_cast<u64>(va_arg(args, u32));
                print_unsigned(sink, val, 16, width, pad_char, *p == 'X', left_align);
                break;
            }
            case 'p': {
                u64 val = reinterpret_cast<u64>(va_arg(args, void*));
                sink.emit(sink.ctx, '0');
                sink.emit(sink.ctx, 'x');
                print_unsigned(sink, val, 16, 16, '0', false, false);
                break;
            }
            case '%': {
                sink.emit(sink.ctx, '%');
                break;
            }
            default: {
                sink.emit(sink.ctx, '%');
                sink.emit(sink.ctx, *p);
                break;
            }
        }
    }
}

}  // namespace

void kprintf(const char* fmt, ...) {
    sync::IrqLockGuard lock(g_console_lock);
    Sink sink{uart_emit, nullptr};
    va_list args;
    va_start(args, fmt);
    vformat(sink, fmt, args);
    va_end(args);
}

usize ksnprintf(char* buf, usize cap, const char* fmt, ...) {
    if (!buf || cap == 0) {
        return 0;
    }
    BufCtx ctx{buf, cap, 0};
    Sink sink{buf_emit, &ctx};
    va_list args;
    va_start(args, fmt);
    vformat(sink, fmt, args);
    va_end(args);
    usize written = ctx.pos < cap - 1 ? ctx.pos : cap - 1;
    buf[written] = '\0';
    return written;
}

}  // namespace lib
