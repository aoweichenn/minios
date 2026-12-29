#pragma once
#include <lib/types.hpp>

namespace arch::trap {
constexpr u16 MINIOS_ARCH_INSTRUCTION_LENGTH_MASK = 0b11;
constexpr u16 MINIOS_ARCH_INSTRUCTION_BASE_PREFIX = 0b11;
constexpr u64 MINIOS_ARCH_INSTRUCTION_COMPRESSED_BYTES = sizeof(u16);
constexpr u64 MINIOS_ARCH_INSTRUCTION_BASE_BYTES = sizeof(u32);
constexpr u64 MINIOS_ARCH_STVEC_MODE_MASK = 0b11;
constexpr u64 MINIOS_ARCH_STVEC_DIRECT_MODE = 0;

// RV64GC 断点只有 c.ebreak 和 ebreak 两种长度。此处不处理更长的自定义指令。
// 只看第一个半字，避免压缩断点紧邻页末时跨页取指。
[[nodiscard]] constexpr u64 breakpoint_bytes(u16 first_half) {
    const auto prefix = first_half & MINIOS_ARCH_INSTRUCTION_LENGTH_MASK;
    if (prefix == MINIOS_ARCH_INSTRUCTION_BASE_PREFIX) {
        return MINIOS_ARCH_INSTRUCTION_BASE_BYTES;
    }
    return MINIOS_ARCH_INSTRUCTION_COMPRESSED_BYTES;
}
static_assert(breakpoint_bytes(0x9002U) == 2);  // c.ebreak
static_assert(breakpoint_bytes(0x0073U) == 4);  // ebreak 的低半字
}  // namespace arch::trap
