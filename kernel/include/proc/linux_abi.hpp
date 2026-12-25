#pragma once
#include <arch/trap.hpp>
namespace proc::linux_abi {
// 只接受已选择 Linux ABI 的当前用户任务。返回值是成功结果或负 errno。
i64 dispatch(const arch::trap::TrapFrame& frame);
// 启动独立地址空间，等待并回收每个测试进程。
void run_selftests();
}  // namespace proc::linux_abi
