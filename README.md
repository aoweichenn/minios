# minios · 第 05 课

**[第 05 课实验 · 先验证 ELF 加载计划，再向用户地址空间写入](docs/workshop.md)**

文件偏移、用户虚拟地址、物理页框是三种不同的地址。先标单位和可读范围，再看谁负责出错后的回收。

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

用户态 ELF64 进程与现代虚拟内存（U-Mode / Syscall / VMA / Demand Paging / COW / mmap）

`make test` 运行当前阶段的快速检查，`make test-all` 回归本分支全部阶段。独立压力实验等命令见本课讲义。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

下一课用 `git switch course/lesson-06`。用 `git diff course/lesson-04..course/lesson-05 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。
