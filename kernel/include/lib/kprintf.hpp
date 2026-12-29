#pragma once

namespace lib {

// 仅支持 c/s/d/i/u/x/X/p/%，整数 l 长度、左对齐和补零。字段宽度上限 4096。
// 只用可信且以 NUL 结尾的格式串。串口同步输出，无分配，耗时与解析和输出字节数成正比。
void kprintf(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

}  // namespace lib
