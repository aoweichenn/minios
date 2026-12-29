#pragma once
#include <mm/layout.hpp>

namespace mm {
/// 仅引导核调用一次。布局需包含有效的物理 RAM 和候选页，初始化后不保留引用。
/// 先自举页分配，再换页表，最后启用对象缓存。布局不可用时终止启动。
void init(const MemoryLayout& layout);
}  // namespace mm
