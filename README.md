# minios · 第 01 课

**[第 01 课实验 · 沿一次断点陷入找回下一条指令](docs/workshop.md)**

用同一个 `sp` 追踪两类信息。陷入帧保存某一瞬间的寄存器，函数帧记录一次普通调用。

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

陷入、异常、外部中断与高精度时钟（TrapFrame / PLIC / Timer / Backtrace）

`make test` 运行当前阶段的快速检查，`make test-all` 回归本分支全部阶段。独立压力实验等命令见本课讲义。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

下一课用 `git switch course/lesson-02`。用 `git diff course/lesson-00..course/lesson-01 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。
