#pragma once
#include <arch/trap.hpp>
#include <lib/receive_copy.hpp>

namespace fs {
struct File;
}
namespace proc::linux_abi::detail {
constexpr u64 MINIOS_PROC_LINUX_SOCKET_NUMBER = 198;
constexpr u64 MINIOS_PROC_LINUX_SHUTDOWN_NUMBER = 210;
constexpr u64 MINIOS_PROC_LINUX_ACCEPT4_NUMBER = 242;

constexpr bool is_socket_call(u64 nr) {
    if (nr == MINIOS_PROC_LINUX_ACCEPT4_NUMBER) {
        return true;
    }
    return nr >= MINIOS_PROC_LINUX_SOCKET_NUMBER && nr <= MINIOS_PROC_LINUX_SHUTDOWN_NUMBER;
}
// 只允许当前任务调用。负 errno 表示无进度，流允许短传输，数据报保留边界。
// 持有文件引用，可阻塞，不跨等待持有表锁。首次发送和 TCP 重传会分配。复制成本随长度线性增长。
[[nodiscard]] i64 socket_call(const arch::trap::TrapFrame& frame);
[[nodiscard]] i64 socket_write(fs::File& file, const lib::IoBuffers& buffers, bool nowait);
[[nodiscard]] i64 socket_read(fs::File& file, const lib::IoBuffers& buffers, bool nowait);
}  // namespace proc::linux_abi::detail
