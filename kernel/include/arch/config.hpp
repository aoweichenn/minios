#pragma once

// 汇编分配与 C++ 栈回溯共用的每核启动栈容量。
#define MINIOS_ARCH_BOOT_STACK_BYTES 16384

// RV64 的默认配置为 64 核。汇编栈和 C++ 每核数组共用这个上限。
#ifndef MINIOS_ARCH_SMP_HART_LIMIT
#define MINIOS_ARCH_SMP_HART_LIMIT 64
#endif

#ifndef __ASSEMBLER__
#include <lib/types.hpp>

namespace arch {
constexpr usize MINIOS_ARCH_SMP_CPU_LIMIT = MINIOS_ARCH_SMP_HART_LIMIT;
static_assert(MINIOS_ARCH_SMP_CPU_LIMIT > 0);
constexpr usize MINIOS_ARCH_CACHE_LINE_BYTES = 64;
}  // namespace arch
#endif
