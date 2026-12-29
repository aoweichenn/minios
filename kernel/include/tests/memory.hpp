#pragma once
namespace tests {
/// 在内存初始化之后、多核启动之前运行一次，检查分配与回收、映射及堆。
void check_memory();
}  // namespace tests
