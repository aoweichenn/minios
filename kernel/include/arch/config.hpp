#pragma once

// RV64 的默认配置为 64 核。汇编栈和 C++ 每核数组共用这个上限。
#define MNOS_MAX_CPUS 64

#ifndef __ASSEMBLER__
#include <lib/types.hpp>

namespace arch {
constexpr usize kMaxCpus = MNOS_MAX_CPUS;
static_assert(kMaxCpus <= sizeof(u64) * 8, "SBI 和地址空间的 CPU 位图必须覆盖每个 hart");
constexpr usize kCacheLineSize = 64;
}  // namespace arch
#endif
