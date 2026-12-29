# minios · 第 07 课

**[第 07 课实验 · TCP 收到的字节应该交给谁](docs/workshop.md)**

网络报文可能一次只交付应用数据的一部分。先弄清队列接受了几个字节，再检查处理过程中谁还持有 socket 引用。

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

网络协议栈与 BSD Socket（VirtIO-Net / SkBuff / ARP / IPv4 / ICMP / UDP / TCP）

`make test` 运行当前阶段的快速检查，`make test-all` 回归本分支全部阶段。独立压力实验等命令见本课讲义。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

下一课用 `git switch course/lesson-08`。用 `git diff course/lesson-06..course/lesson-07 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。
