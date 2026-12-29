#pragma once
#include <stdint.h>

namespace pipe_tests {
// 仅在静态对照程序的 main 中运行。子进程、描述符与输入均由本次测试创建，退出码标明失败步骤。
int32_t run(int32_t argc, char** argv);
}  // namespace pipe_tests
