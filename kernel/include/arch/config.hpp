#pragma once

// RV64 的默认配置为 64 核。汇编栈和 C++ 每核数组共用这个上限。
#define MINIOS_ARCH_SMP_HART_LIMIT 64

#ifndef __ASSEMBLER__
#include <lib/types.hpp>

namespace arch {
constexpr usize MINIOS_ARCH_SMP_CPU_LIMIT = MINIOS_ARCH_SMP_HART_LIMIT;
static_assert(MINIOS_ARCH_SMP_CPU_LIMIT <= sizeof(u64) * 8, "SBI 和地址空间的 CPU 位图必须覆盖每个 hart");
constexpr usize MINIOS_ARCH_CACHE_LINE_BYTES = 64;
}  // namespace arch
#endif
