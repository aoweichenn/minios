#pragma once

#include <stdint.h>

namespace abi {

// 栈按需映射。这是用户进程可用的虚拟范围，未触及的页不占物理内存。
constexpr uint64_t kUserSpaceEnd = 1ULL << 38;
constexpr uint64_t kUserStackTop = kUserSpaceEnd - 4096;
constexpr uint64_t kUserStackBytes = 8ULL * 1024 * 1024;

}  // namespace abi
