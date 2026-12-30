#pragma once

#include <stdint.h>

namespace abi {

// 栈按需映射。这是用户进程可用的虚拟范围，未触及的页不占物理内存。
constexpr uint64_t MINIOS_ABI_USER_SPACE_END = 1ULL << 38;
constexpr uint64_t MINIOS_ABI_USER_STACK_TOP = MINIOS_ABI_USER_SPACE_END - 4096;
constexpr uint64_t MINIOS_ABI_USER_STACK_BYTES = 8ULL * 1024 * 1024;

// 文件名的长度不含结尾零字节，路径缓冲区的容量包含它。
constexpr uint64_t MINIOS_ABI_FILE_NAME_LIMIT = 255;
constexpr uint64_t MINIOS_ABI_FILE_NAME_BYTES = MINIOS_ABI_FILE_NAME_LIMIT + 1;
constexpr uint64_t MINIOS_ABI_FILE_PATH_BYTES = 4096;
constexpr uint64_t MINIOS_ABI_FILE_OPEN_LIMIT = 1024;

// 课程命令行和 execve 共用的参数预算，包括字符串末尾的零字节。
constexpr uint64_t MINIOS_ABI_EXEC_ARGUMENT_BYTES = 4096;
constexpr uint64_t MINIOS_ABI_EXEC_ARG_LIMIT = 128;
// 与 RV64 Linux AT_VECTOR_SIZE(2*(10+22+1)) 对齐：66 个 u64，共 528 字节。
constexpr uint64_t MINIOS_ABI_EXEC_AUXV_WORDS = 66;

}  // namespace abi
