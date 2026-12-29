#pragma once
#include <abi/command.hpp>
#include <abi/number.hpp>

namespace command {
constexpr int32_t MINIOS_ABI_SHELL_HEAD_LINES = 10;
constexpr int32_t MINIOS_ABI_SHELL_PING_COUNT = 3;
constexpr int32_t MINIOS_ABI_SHELL_PING_LIMIT = 10;
constexpr uint32_t MINIOS_ABI_SHELL_PING_TIMEOUT_TICKS = 100;
constexpr char MINIOS_ABI_SHELL_LOOPBACK_LABEL[] = "127.0.0.1";
constexpr char MINIOS_ABI_SHELL_GATEWAY_LABEL[] = "10.0.2.2";

struct Listing {
    const char* path = nullptr;
    bool long_format = false;
};
struct Head {
    const char* path = nullptr;
    int32_t lines = MINIOS_ABI_SHELL_HEAD_LINES;
};
struct Ping {
    const char* label = MINIOS_ABI_SHELL_GATEWAY_LABEL;
    uint32_t address = 0;
    int32_t count = MINIOS_ABI_SHELL_PING_COUNT;
};

// 输入为分词器保证终止的参数。按完整单词比较，排除 "headx" 和 "-name" 等前缀碰撞。
[[nodiscard]] constexpr bool same_word(const char* left, const char* right) {
    while (*left && *left == *right) {
        ++left;
        ++right;
    }
    return *left == *right;
}

[[nodiscard]] constexpr Listing listing_options(const ParsedCmd& pc) {
    Listing result{};
    for (int32_t i = 1; i < pc.argc; ++i) {
        if (is_long_listing(pc.argv[i])) {
            result.long_format = true;
        } else {
            result.path = pc.argv[i];
        }
    }
    return result;
}

// 路径仍由输入行拥有。缺少路径、缺少数值或不合法的行数均使 path 为空。
[[nodiscard]] constexpr Head head_options(const ParsedCmd& pc) {
    Head result{};
    for (int32_t i = 1; i < pc.argc; ++i) {
        if (!same_word(pc.argv[i], "-n")) {
            result.path = pc.argv[i];
            continue;
        }
        ++i;
        if (i == pc.argc) {
            return {};
        }
        result.lines = numbers::parse_uint(pc.argv[i], 0);
        if (result.lines == 0) {
            return {};
        }
    }
    return result;
}

[[nodiscard]] constexpr bool ping_options(const ParsedCmd& pc, Ping& out) {
    Ping result{};
    if (pc.argc >= 2) {
        const auto* host = pc.argv[1];
        if (same_word(host, "lo")) {
            result.label = MINIOS_ABI_SHELL_LOOPBACK_LABEL;
        } else if (!same_word(host, "gw")) {
            result.label = host;
        }
    }
    if (!numbers::parse_ipv4(result.label, result.address)) {
        return false;
    }
    if (pc.argc >= 3) {
        result.count = numbers::parse_uint(pc.argv[2], MINIOS_ABI_SHELL_PING_COUNT);
        if (result.count > MINIOS_ABI_SHELL_PING_LIMIT) {
            result.count = MINIOS_ABI_SHELL_PING_LIMIT;
        }
    }
    out = result;
    return true;
}
}  // namespace command
