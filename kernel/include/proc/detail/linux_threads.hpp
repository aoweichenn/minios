#pragma once
#include <arch/trap.hpp>

namespace proc::linux_abi::detail {
// 仅在当前 Linux 任务上下文使用。用户指针经地址空间校验，错误返回负 errno。
// clone 只支持同组线程，分配内核栈。futex 按地址空间和地址排队，唤醒按等待者数线性扫描。
// signal_mask 只保存当前线程屏蔽字，不负责信号投递。
[[nodiscard]] i64 clone_thread(const arch::trap::TrapFrame& frame);
[[nodiscard]] i64 futex(vaddr_t address, u64 operation, u32 value, vaddr_t timeout);
[[nodiscard]] i64 signal_mask(u64 how, vaddr_t input, vaddr_t output, usize size);
}  // namespace proc::linux_abi::detail
