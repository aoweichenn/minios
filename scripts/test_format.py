"""用真实内核格式化器验证符号、长度、截断与不完整占位符。"""
import unittest

from host_cpp import run_cpp


class FormatTest(unittest.TestCase):
    def test_fields(self):
        run_cpp(r"""
#include <assert.h>
#include <lib/kprintf.hpp>
#include <stdarg.h>
#include <lib/string.hpp>
#include <lib/detail/format.hpp>

struct Output {
    char data[4200]{};
    usize used = 0;
};

void receive(void* raw, char byte) {
    auto* out = static_cast<Output*>(raw);
    assert(out->used < sizeof(out->data));
    out->data[out->used++] = byte;
}

void check(const char* expected, const char* fmt, ...) {
    Output out;
    va_list args;
    va_start(args, fmt);
    lib::detail::vformat({receive, &out}, fmt, args);
    va_end(args);
    assert(out.used == strlen(expected));
    assert(memcmp(out.data, expected, out.used) == 0);
}

int main() {
    char text[] = "????";
    assert(lib::ksnprintf(text, 0, "%u", 1234U) == 0);
    assert(text[0] == '?');
    assert(lib::ksnprintf(text, 1, "%u", 1234U) == 0);
    assert(text[0] == '\0');
    assert(lib::ksnprintf(text, 3, "%u", 1234U) == 2);
    assert(memcmp(text, "12\0?", 4) == 0);
    check("  -42|-0042|-42  ", "%5d|%05d|%-5d", -42, -42, -42);
    check("0/ff/AB/%/  @", "%u/%x/%X/%%/%3c", 0U, 255U, 171U, '@');
    check("0/777/0022", "%o/%o/%04o", 0U, 511U, 022U);
    check(" xy|xy |(null)", "%3s|%-3s|%s", "xy", "xy", static_cast<const char*>(nullptr));
    check("-9223372036854775808", "%ld", INT64_MIN);
    check("18446744073709551615", "%lu", UINT64_MAX);
    check("0x0000000000000000", "%p", static_cast<void*>(nullptr));
    const char partial[] = "ok%03l\0oops";
    check("ok", partial);
    check("ok", "ok%");
    check("%Q", "%Q");
    char limit[4097]{};
    memset(limit, ' ', sizeof(limit) - 2);  // 为最后一位数字和 C 字符串终止符各留一字节。
    limit[sizeof(limit) - 2] = '7';
    check(limit, "%9999999999999999999d", 7);
}
""", "kernel/src/lib/format.cpp", "kernel/src/lib/string.cpp")
