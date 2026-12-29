# minios · 第 03 课

**[第 03 课实验 · 把稀疏 CPU 集合拆成可发送的 IPI](docs/workshop.md)**

第 02 课得到 CPU 信息，本课把编号转换成固件能识别的目标。重点是区分编号上界、在线数量、选中数量和已响应数量。

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

4 核 SMP 启动与现代无锁同步原语（HSM / TicketLock / SeqLock / RCU / IPI）

`make test` 运行当前阶段的快速检查，`make test-all` 回归本分支全部阶段。独立压力实验等命令见本课讲义。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

下一课用 `git switch course/lesson-04`。用 `git diff course/lesson-02..course/lesson-03 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。
