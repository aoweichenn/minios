# minios · 第 04 课

**[第 04 课实验 · 调度器怎样在符合条件的任务中选出下一个](docs/workshop.md)**

把“谁可以运行”“选谁”和“怎样切换上下文”分开。前两个问题可以用固定输入在主机上验证。

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

多核抢占式调度器（Per-CPU RunQueue / EEVDF-CFS / WaitQueue / Work-Stealing）

`make test` 运行当前阶段的快速检查，`make test-all` 回归本分支全部阶段。独立压力实验等命令见本课讲义。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

下一课用 `git switch course/lesson-05`。用 `git diff course/lesson-03..course/lesson-04 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。
