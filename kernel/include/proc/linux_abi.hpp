#pragma once
#include <arch/trap.hpp>
namespace fs {
class FdTable;
}
namespace proc::linux_abi {
// 新进程发布前安装 0、1、2。固定三项，失败返回空并释放全部引用。调用者独占返回的表。
[[nodiscard]] fs::FdTable* standard_files();
// 只接受已选择 Linux ABI 的当前用户任务。返回值是成功结果或负 errno。
i64 dispatch(arch::trap::TrapFrame& frame);

// 当前任务退出前调用，不持有任务表锁。清零失败不影响退出，成功时唤醒一个等待者。
void clear_tid(vaddr_t address);
}  // namespace proc::linux_abi
