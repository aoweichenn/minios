# minios · 第 03 课

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

4 核 SMP 启动与现代无锁同步原语（HSM / TicketLock / SeqLock / RCU / IPI）

运行 `make test` 验收本课，`make test-all` 回归当前版本的全部阶段。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

下一课用 `git switch course/lesson-04`。 用 `git diff course/lesson-02..course/lesson-03 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。
