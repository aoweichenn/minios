#pragma once

#include <stddef.h>
#include <stdint.h>

using u8    = uint8_t;
using u16   = uint16_t;
using u32   = uint32_t;
using u64   = uint64_t;
using i8    = int8_t;
using i16   = int16_t;
using i32   = int32_t;
using i64   = int64_t;
using usize = size_t;
using isize = ptrdiff_t;

using paddr_t = u64;
using vaddr_t = u64;

constexpr usize PAGE_SHIFT      = 12;
constexpr usize PAGE_SIZE       = 1ULL << PAGE_SHIFT;  // 4 KiB
constexpr usize CACHE_LINE_SIZE = 64;
constexpr usize MAX_CPUS        = 8;

constexpr u32 bswap32(u32 v) {
    return ((v & 0x000000FFU) << 24) |
           ((v & 0x0000FF00U) << 8)  |
           ((v & 0x00FF0000U) >> 8)  |
           ((v & 0xFF000000U) >> 24);
}
