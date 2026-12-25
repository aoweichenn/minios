#pragma once

#include <lib/types.hpp>

namespace mm {
constexpr usize MINIOS_MM_PAGE_OFFSET_BITS = 12;
constexpr usize MINIOS_MM_PAGE_SIZE_BYTES = 1ULL << MINIOS_MM_PAGE_OFFSET_BITS;  // 4 KiB
}  // namespace mm
