#pragma once

#include <lib/types.hpp>

namespace mm {
constexpr usize kPageShift = 12;
constexpr usize kPageSize = 1ULL << kPageShift;  // 4 KiB
}  // namespace mm
