#pragma once

// Boot assembly and C++ must reserve space for the same number of harts.
#define MNOS_MAX_CPUS 8

#ifndef __ASSEMBLER__
#include <lib/types.hpp>

namespace arch {
constexpr usize kMaxCpus = MNOS_MAX_CPUS;
constexpr usize kCacheLineSize = 64;
}  // namespace arch
#endif
