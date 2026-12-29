#pragma once
#include <lib/types.hpp>

namespace init {
/// 仅在启动核建好栈、清空 BSS 后调用一次。建立串口、构造全局对象并绑定当前核。
void start_runtime(u64 hartid, u64 boot_stack_top);
}  // namespace init
