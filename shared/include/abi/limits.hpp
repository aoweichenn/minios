#pragma once

#include <stdint.h>

namespace abi {

// 栈按需映射。这是用户进程可用的虚拟范围，未触及的页不占物理内存。
constexpr uint64_t kUserSpaceEnd = 1ULL << 38;
constexpr uint64_t kUserStackTop = kUserSpaceEnd - 4096;
constexpr uint64_t kUserStackBytes = 8ULL * 1024 * 1024;

// 文件名的长度不含结尾零字节，路径缓冲区的容量包含它。
constexpr uint64_t kNameMax = 255;
constexpr uint64_t kNameBytes = kNameMax + 1;
constexpr uint64_t kPathBytes = 4096;
constexpr uint64_t kOpenFiles = 1024;

// 课程命令行和 execve 共用的参数预算，包括字符串末尾的零字节。
constexpr uint64_t kArgumentBytes = 4096;
constexpr uint64_t kMaxArgs = 128;

}  // namespace abi
