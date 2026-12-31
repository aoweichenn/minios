#pragma once

#include <lib/types.hpp>

namespace fs {
struct File;
}

namespace proc::pidfd {

// 创建匿名 pidfd 文件对象。成功返回独占文件引用，失败返回空。
[[nodiscard]] fs::File* create(u32 visible_pid, bool thread = false, bool nonblocking = false);
void set_pid(fs::File& file, u32 visible_pid);
[[nodiscard]] bool is_pidfd(const fs::File& file);
// 读取 pidfd 记录的目标 PID 与线程标志；非 pidfd 返回 false。
[[nodiscard]] bool describe(const fs::File& file, u32& visible_pid, bool& thread);
// pid 按当前任务的 PID 命名空间解释。成功返回 fd，失败返回负 errno。
[[nodiscard]] i64 open_call(i32 pid, u64 flags);
[[nodiscard]] i64 send_signal_call(fs::File& file, i32 signal, vaddr_t info, u64 flags);
[[nodiscard]] i64 getfd_call(fs::File& file, i32 target_fd, u64 flags);
[[nodiscard]] i64 ioctl_call(fs::File& file, u64 request, u64 argument);

}  // namespace proc::pidfd
