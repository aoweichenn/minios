#pragma once

#include <lib/types.hpp>

namespace lib {
// Reverse byte order. Applying the operation twice recovers the original value.
constexpr u32 bswap32(u32 v) {
    return ((v & 0x000000FFU) << 24) | ((v & 0x0000FF00U) << 8) | ((v & 0x00FF0000U) >> 8) | ((v & 0xFF000000U) >> 24);
}
}  // namespace lib
