#pragma once
#include <lib/types.hpp>

namespace tests {
/// 在启动核完成中断向量和定时器初始化后调用。退出时关闭 S 模式全局中断。
void check_interrupts(u64 previous_vector);
}  // namespace tests
