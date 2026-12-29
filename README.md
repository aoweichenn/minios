# minios · 第 08 课

**[第 08 课实验 · 用同一根管道区分电平触发和边沿触发](docs/workshop.md)**

把“管道里有数据”和“本次等待返回一个事件”画成两列。事件队列保存的是订阅的就绪通知，字节仍在管道中。

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

事件驱动 I/O（pipe / 回调式 epoll LT & ET / 绕过用户缓冲区的 sendfile）

`make test` 运行当前阶段的快速检查，`make test-all` 回归本分支全部阶段。独立压力实验等命令见本课讲义。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

下一课用 `git switch course/lesson-09`。用 `git diff course/lesson-07..course/lesson-08 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。
