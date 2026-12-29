# minios · 第 06 课

**[第 06 课实验 · 一次创建文件必须怎样结束事务](docs/workshop.md)**

把目录项、inode 和预写日志放在同一条时间线上。成功路径要可重放，失败路径要能让下一笔事务继续。

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

四层 VFS、RCU-walk、Page Cache、持久化 minifs+WAL 与 OverlayFS

`make test` 运行当前阶段的快速检查，`make test-all` 回归本分支全部阶段。独立压力实验等命令见本课讲义。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

下一课用 `git switch course/lesson-07`。用 `git diff course/lesson-05..course/lesson-06 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。
