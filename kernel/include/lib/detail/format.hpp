#pragma once

#include <stdarg.h>

namespace lib::detail {

// 两个指针只在 vformat 调用期间借用。接收端自行管理容量与同步。
struct Sink {
    void (*emit)(void*, char);
    void* context;

    void put(char byte) const { this->emit(this->context, byte); }
};

// 消耗 args，调用方负责 va_end。格式串和 %s 参数必须以 NUL 结尾。
// 无分配，耗时与解析和输出的字节数成正比。残缺的末尾占位符不输出。
void vformat(Sink out, const char* fmt, va_list args);

}  // namespace lib::detail
