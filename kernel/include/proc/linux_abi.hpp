#pragma once
#include <arch/trap.hpp>
namespace proc::linux_abi {
// 只接受已选择 Linux ABI 的当前用户任务。返回值是成功结果或负 errno。
i64 dispatch(const arch::trap::TrapFrame& frame);

// 当前任务退出前调用，不持有任务表锁。清零失败不影响退出，成功时唤醒一个等待者。
void clear_tid(vaddr_t address);
}  // namespace proc::linux_abi
