#pragma once
#include <lib/types.hpp>

namespace fs::output {
// 在当前任务中暂存一条内置命令的标准输出。单任务独占，可分配临时文件和数据页。
// 不嵌套。结束时提交完整内容，传空路径则丢弃。追加采用读改写，调用方排除并发写。
[[nodiscard]] bool begin();
[[nodiscard]] bool finish(const char* path, bool append);
bool active();
void fail();
// 未重定向时发到串口。写失败后保留错误直至 finish。日志仍由 lib::kprintf 独立输出。
[[nodiscard]] bool write(const char* data, usize bytes);
void print(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
}  // namespace fs::output
