#pragma once

namespace lib {

// Zero-allocation kernel formatted console print (analogous to Linux printk).
// Supports: %c, %s, %d, %ld, %u, %lu, %x, %lx, %p, %%, optional width & '0' padding.
void kprintf(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

}  // namespace lib

using lib::kprintf;
