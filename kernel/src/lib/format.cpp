#include <lib/detail/format.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <lib/types.hpp>

namespace lib::detail {
namespace {
constexpr usize MINIOS_LIB_FORMAT_MAX_FIELD_WIDTH = 4096;
constexpr u32 MINIOS_LIB_FORMAT_DECIMAL_BASE = 10;
constexpr u32 MINIOS_LIB_FORMAT_OCTAL_BASE = 8;
constexpr u32 MINIOS_LIB_FORMAT_HEX_BASE = 16;
constexpr usize MINIOS_LIB_FORMAT_HEX_DIGITS_PER_BYTE = 2;
constexpr usize MINIOS_LIB_FORMAT_POINTER_DIGITS = sizeof(void*) * MINIOS_LIB_FORMAT_HEX_DIGITS_PER_BYTE;
// u64 最大值有 20 位十进制数字，十六进制最多 16 位。数字缓冲区不存符号和 NUL。
constexpr usize MINIOS_LIB_FORMAT_NUMBER_CAPACITY = 20;
constexpr char MINIOS_LIB_FORMAT_UPPER_DIGITS[] = "0123456789ABCDEF";
constexpr char MINIOS_LIB_FORMAT_LOWER_DIGITS[] = "0123456789abcdef";

enum class Padding : u8 {
    MINIOS_LIB_FORMAT_PADDING_LEADING_SPACES,
    MINIOS_LIB_FORMAT_PADDING_LEADING_ZEROS,
    MINIOS_LIB_FORMAT_PADDING_TRAILING_SPACES
};

struct Field {
    usize width = 0;
    Padding padding = Padding::MINIOS_LIB_FORMAT_PADDING_LEADING_SPACES;
    bool wide = false;
    char conversion = '\0';
};

Field parse_field(const char*& cursor) {
    Field field{};
    while (*cursor == '-' || *cursor == '0') {
        if (*cursor == '-') {
            field.padding = Padding::MINIOS_LIB_FORMAT_PADDING_TRAILING_SPACES;
        } else if (field.padding != Padding::MINIOS_LIB_FORMAT_PADDING_TRAILING_SPACES) {
            field.padding = Padding::MINIOS_LIB_FORMAT_PADDING_LEADING_ZEROS;
        }
        ++cursor;
    }
    while (*cursor >= '0' && *cursor <= '9') {
        // 上一次迭代已限制宽度，乘十不会溢出。仍需消费所有数字。
        const auto next = field.width * MINIOS_LIB_FORMAT_DECIMAL_BASE + static_cast<usize>(*cursor - '0');
        field.width = next < MINIOS_LIB_FORMAT_MAX_FIELD_WIDTH ? next : MINIOS_LIB_FORMAT_MAX_FIELD_WIDTH;
        ++cursor;
    }
    while (*cursor == 'l') {
        field.wide = true;
        ++cursor;
    }
    field.conversion = *cursor;
    const auto text = field.conversion == 'c' || field.conversion == 's';
    if (text && field.padding == Padding::MINIOS_LIB_FORMAT_PADDING_LEADING_ZEROS) {
        field.padding = Padding::MINIOS_LIB_FORMAT_PADDING_LEADING_SPACES;
    }
    if (*cursor) {
        ++cursor;
    }
    return field;
}

void repeat(Sink out, char byte, usize count) {
    for (usize i = 0; i < count; ++i) {
        out.put(byte);
    }
}

void write_field(Sink out, const Field& field, const char* bytes, usize length, bool negative = false) {
    const auto used = length + static_cast<usize>(negative);
    const auto fill = field.width > used ? field.width - used : 0;
    if (field.padding == Padding::MINIOS_LIB_FORMAT_PADDING_LEADING_SPACES) {
        repeat(out, ' ', fill);
    }
    if (negative) {
        out.put('-');
    }
    if (field.padding == Padding::MINIOS_LIB_FORMAT_PADDING_LEADING_ZEROS) {
        repeat(out, '0', fill);
    }
    for (usize i = 0; i < length; ++i) {
        out.put(bytes[i]);
    }
    if (field.padding == Padding::MINIOS_LIB_FORMAT_PADDING_TRAILING_SPACES) {
        repeat(out, ' ', fill);
    }
}

void write_number(Sink out, const Field& field, u64 value, u32 base, bool negative = false) {
    const auto* digits = field.conversion == 'X' ? MINIOS_LIB_FORMAT_UPPER_DIGITS : MINIOS_LIB_FORMAT_LOWER_DIGITS;
    char buffer[MINIOS_LIB_FORMAT_NUMBER_CAPACITY];
    auto pos = sizeof(buffer);
    do {
        --pos;
        buffer[pos] = digits[value % base];
        value /= base;
    } while (value);
    write_field(out, field, buffer + pos, sizeof(buffer) - pos, negative);
}

void write_signed(Sink out, const Field& field, i64 value) {
    // 在无符号域取相反数，避免 -INT64_MIN 的有符号溢出。
    const auto bits = static_cast<u64>(value);
    const auto magnitude = value < 0 ? u64{0} - bits : bits;
    write_number(out, field, magnitude, MINIOS_LIB_FORMAT_DECIMAL_BASE, value < 0);
}

void write_pointer(Sink out, const void* pointer) {
    constexpr Field MINIOS_LIB_FORMAT_POINTER_FIELD{.width = MINIOS_LIB_FORMAT_POINTER_DIGITS,
                                                    .padding = Padding::MINIOS_LIB_FORMAT_PADDING_LEADING_ZEROS};
    out.put('0');
    out.put('x');
    write_number(out, MINIOS_LIB_FORMAT_POINTER_FIELD, reinterpret_cast<u64>(pointer), MINIOS_LIB_FORMAT_HEX_BASE);
}
}  // namespace

void vformat(Sink out, const char* fmt, va_list args) {
    while (*fmt) {
        const auto byte = *fmt++;
        if (byte != '%') {
            out.put(byte);
            continue;
        }
        const auto field = parse_field(fmt);
        switch (field.conversion) {
            case '\0': {
                return;
            }
            case 'c': {
                const auto c = static_cast<char>(va_arg(args, i32));
                write_field(out, field, &c, 1);
                break;
            }
            case 's': {
                const auto* text = va_arg(args, const char*);
                if (!text) {
                    text = "(null)";
                }
                write_field(out, field, text, strlen(text));
                break;
            }
            case 'd': {
                [[fallthrough]];
            }
            case 'i': {
                const auto value = field.wide ? va_arg(args, i64) : static_cast<i64>(va_arg(args, i32));
                write_signed(out, field, value);
                break;
            }
            case 'o': {
                [[fallthrough]];
            }
            case 'x': {
                [[fallthrough]];
            }
            case 'X': {
                [[fallthrough]];
            }
            case 'u': {
                const auto value = field.wide ? va_arg(args, u64) : static_cast<u64>(va_arg(args, u32));
                auto base = MINIOS_LIB_FORMAT_HEX_BASE;
                if (field.conversion == 'u') {
                    base = MINIOS_LIB_FORMAT_DECIMAL_BASE;
                } else if (field.conversion == 'o') {
                    base = MINIOS_LIB_FORMAT_OCTAL_BASE;
                }
                write_number(out, field, value, base);
                break;
            }
            case 'p': {
                write_pointer(out, va_arg(args, void*));
                break;
            }
            case '%': {
                out.put('%');
                break;
            }
            default: {
                out.put('%');
                out.put(field.conversion);
                break;
            }
        }
    }
}
}  // namespace lib::detail

namespace lib {
namespace {
struct Buffer {
    char* data;
    usize capacity;
    usize written = 0;
};

void append(void* raw, char byte) {
    auto* out = static_cast<Buffer*>(raw);
    if (out->written < out->capacity) {
        out->data[out->written++] = byte;
    }
}
}  // namespace

usize ksnprintf(char* buf, usize cap, const char* fmt, ...) {
    if (!buf || cap == 0) {
        return 0;
    }
    Buffer out{buf, cap - 1};  // 末尾保留一个 NUL。
    va_list args;
    va_start(args, fmt);
    detail::vformat({append, &out}, fmt, args);
    va_end(args);
    buf[out.written] = '\0';
    return out.written;
}
}  // namespace lib
