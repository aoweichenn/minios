# minios · 第 02 课

**[第 02 课实验 · 从 16 个 reg 字节推导可分配页](docs/workshop.md)**

把解析分成三道检查。先证明字节可读，再解释节点含义，最后计算分配器真正能接收的区间。

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

物理与内核内存管理（DTB / Buddy System / Sv39 页表 / Per-CPU SLUB）

`make test` 运行当前阶段的快速检查，`make test-all` 回归本分支全部阶段。独立压力实验等命令见本课讲义。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

下一课用 `git switch course/lesson-03`。用 `git diff course/lesson-01..course/lesson-02 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。
