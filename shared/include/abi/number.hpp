#pragma once
#include <stdint.h>
namespace numbers {
constexpr uint32_t MINIOS_ABI_DECIMAL_RADIX_VALUE = 10;
constexpr uint32_t MINIOS_ABI_NETWORK_OCTET_LIMIT = 255;
constexpr uint32_t MINIOS_ABI_NETWORK_OCTET_BITS = 8;
constexpr uint32_t MINIOS_ABI_NETWORK_OCTET_COUNT = 4;

// 只推进数字部分。乘法前检查剩余容量，后续分隔符由各协议自行解释。
namespace detail {
constexpr bool read_decimal(const char*& cursor, uint32_t limit, uint32_t& value) {
    const auto* const start = cursor;
    value = 0;
    while (*cursor >= '0' && *cursor <= '9') {
        const auto digit = static_cast<uint32_t>(*cursor - '0');
        if (value > (limit - digit) / MINIOS_ABI_DECIMAL_RADIX_VALUE) {
            return false;
        }
        value = value * MINIOS_ABI_DECIMAL_RADIX_VALUE + digit;
        ++cursor;
    }
    return cursor != start;
}

}  // namespace detail
// 输入为完整 C 字符串。IPv4 失败保持原值，正整数非法或溢出返回 fallback。
[[nodiscard]] constexpr bool parse_ipv4(const char* text, uint32_t& address) {
    if (!text) {
        return false;
    }
    uint32_t value = 0;
    for (uint32_t i = 0; i < MINIOS_ABI_NETWORK_OCTET_COUNT; ++i) {
        if (i != 0) {
            if (*text != '.') {
                return false;
            }
            ++text;
        }
        uint32_t octet = 0;
        const auto parsed = detail::read_decimal(text, MINIOS_ABI_NETWORK_OCTET_LIMIT, octet);
        if (!parsed) {
            return false;
        }
        value = (value << MINIOS_ABI_NETWORK_OCTET_BITS) | octet;
    }
    if (*text != '\0') {
        return false;
    }
    address = value;
    return true;
}

[[nodiscard]] constexpr int32_t parse_uint(const char* text, int32_t fallback) {
    if (!text) {
        return fallback;
    }
    uint32_t value = 0;
    const auto parsed = detail::read_decimal(text, INT32_MAX, value);
    if (!parsed || *text != '\0') {
        return fallback;
    }
    return value > 0 ? static_cast<int32_t>(value) : fallback;
}

}  // namespace numbers
