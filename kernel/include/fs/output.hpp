#pragma once
#include <abi/file_result.hpp>
#include <lib/types.hpp>

namespace fs::output {
// 为命令暂存标准输出，分配无名文件及数据页。fork 继承，写失败对全部持有者可见。
// 不嵌套。仅发起者可在回收子进程后提交。传空路径、尚有写者或写入失败时丢弃。
[[nodiscard]] bool begin();
[[nodiscard]] abi::PublishResult finish(const char* path, bool append);
bool active();
void fail();
// 未重定向时发到串口。写失败后保留错误直至 finish。日志仍由 lib::kprintf 独立输出。
[[nodiscard]] bool write(const char* data, usize bytes);
void print(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
}  // namespace fs::output
