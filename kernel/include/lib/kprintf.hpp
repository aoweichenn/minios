#pragma once

#include <stdarg.h>

#include <lib/types.hpp>

namespace lib {

// 仅支持 c/s/d/i/u/o/x/X/p/%，整数 l 长度、左对齐和补零。字段宽度上限 4096。
// 只用可信且以 NUL 结尾的格式串。串口同步输出，无分配，耗时与解析和输出字节数成正比。
void vkprintf(const char* fmt, va_list args);
void kprintf(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

// 同步写出确切的字节数，允许嵌入 NUL。与 kprintf 共用串口锁，不分配。
// 调用者提供已验证的内核缓冲区，按块调用以限制关中断时间。
void console_write(const char* data, usize bytes);

// 同一格式子集。非空缓冲区总以 NUL 结尾。返回实际写入长度，不含 NUL。空指针或零容量返回 0。
usize ksnprintf(char* buf, usize cap, const char* fmt, ...) __attribute__((format(printf, 3, 4)));

}  // namespace lib
