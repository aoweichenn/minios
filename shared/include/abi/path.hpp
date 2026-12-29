#pragma once
#include <stdint.h>

namespace paths {
// 折叠斜杠、点和父目录，不处理符号链接。cwd 必须是已规范化的绝对路径。
// 输出缓冲区独立且容量至少为
// abi::MINIOS_ABI_FILE_PATH_BYTES。容量为零或空指针直接失败，其他失败将首字节置零，禁止使用截断路径。
// 线性时间，常数辅助空间。不分配，不共享状态。
[[nodiscard]] bool normalize(const char* cwd, const char* input, char* out, uint64_t capacity);
}  // namespace paths
