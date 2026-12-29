#pragma once
#include <arch/trap.hpp>
namespace proc::linux_abi {
// 只接受已选择 Linux ABI 的当前用户任务。返回值是成功结果或负 errno。
i64 dispatch(const arch::trap::TrapFrame& frame);

}  // namespace proc::linux_abi
