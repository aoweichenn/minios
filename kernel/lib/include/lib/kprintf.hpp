#pragma once

#include <lib/types.hpp>

namespace lib {

// Zero-allocation kernel formatted console print (analogous to Linux printk).
// Supports: %c, %s, %d, %ld, %u, %lu, %x, %lx, %p, %%, optional width & '0'
// padding.
void kprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

// Format into a bounded kernel buffer (returns bytes written, excluding NUL).
usize ksnprintf(char *buf, usize cap, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

} // namespace lib

using lib::kprintf;
using lib::ksnprintf;
