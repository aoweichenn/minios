#pragma once
namespace tests {
/// 在内存初始化之后、多核启动之前运行一次，检查分配与回收、映射及堆。
void check_memory();
/// 依赖调度器、文件系统和交换设备，在首次挂载后运行。
void check_reclaim();
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
// 压力进程退出后检查直接回收，并独占测试磁盘验证后台写回。
void check_pressure();
#endif
}  // namespace tests
