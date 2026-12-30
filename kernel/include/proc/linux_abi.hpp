#pragma once
#include <arch/trap.hpp>
namespace fs {
class FdTable;
}
namespace proc::linux_abi {
// 仅用于内核 syscall 返回链的 ERESTARTNOINTR：用户态永远看不到该值，
// 信号处理器正常返回后无条件重入原 syscall。
constexpr i64 MINIOS_PROC_LINUX_RESTART_NO_INTERRUPT_CODE = -513;
// 新进程发布前安装 0、1、2。固定三项，失败返回空并释放全部引用。调用者独占返回的表。
[[nodiscard]] fs::FdTable* standard_files();
// 只接受已选择 Linux ABI 的当前用户任务。返回值是成功结果或负 errno。
i64 dispatch(arch::trap::TrapFrame& frame);
// 仅在最外层返回用户态时调用。可能因作业停止而睡眠，成功投递会替换返回现场。
bool can_restart(u64 nr);
void deliver(arch::trap::TrapFrame& frame);
void fault(arch::trap::TrapFrame& frame, u32 number);

// 当前任务提交新映像或退出时归还管道写入页。未使用过管道时为空操作。
void release_pipe_page();
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
struct PipePageUsage {
    u64 active = 0;
    u64 peak = 0;
    u64 allocations = 0;
};
// 测试镜像单个用例前后调用，锁内取样，仅在所有页已归还时清空。
[[nodiscard]] PipePageUsage take_pipe_usage();
#endif

// 当前任务退出前调用，不持有任务表锁。清零失败不影响退出，成功时唤醒一个等待者。
void clear_tid(vaddr_t address);
}  // namespace proc::linux_abi
