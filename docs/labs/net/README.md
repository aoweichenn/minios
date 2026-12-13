# 第 9 章网络实验

从本版仓库根目录执行。配套[实验讲义](../../lessons/lesson-07.md)给出输入、输出和分组说明。[实验脚本](../../../scripts/book_net.py)负责逐项核对，当前目录的头文件是嵌入临时源文件的代码片段。请勿直接把它们加入工作区的内核构建。

```sh
python3 scripts/book_net.py single
python3 scripts/book_net.py baseline
python3 scripts/book_net_snapshot.py --boots 12 --seconds 20
```

## 怎样选一条路径

| 目标 | 运行参数 | 先看什么 |
| --- | --- | --- |
| 从抓包文件反推设备长度 | `wire` | 脚本内的 `packets`、`checksum`、`wire` |
| 看预留区与校验和 | `buffers` | [指针和边界](buffers.hpp) |
| 对比短读 | `datagram`、`stream` | [消息](datagram.hpp)、[字节流](stream.hpp) |
| 比较两次关闭 | `trace`、`linger` | [记录每个段](trace.hpp)、[补上状态转换](fin.hpp)、脚本内的 `retain` |
| 让子连接停在 SynRcvd | `pending` | [暂存与释放](hold.hpp)、[监听队列](pending.hpp) |
| 让最后一个字节留在写方 | `window`、`credit` | [原版](window.hpp)、[确认号](advance.hpp)、[发送额度](guard.hpp)、[检查内容](credit.hpp) |
| 延迟交付纯 ACK | `flight` | [在途量](flight.hpp)、脚本内的 `delayed` |
| 移动两个读者的切换位置 | `readers` | [同时等待](readers.hpp)、[两次加锁之间](contest.hpp) |
| 让唤醒发生在切栈之前 | `handoff` | [四次采样](handoff.hpp)、脚本内的 `transplant` |

单核的 `wire` 与四核原版需要 QEMU 的用户态网络。其余单核实验关闭网卡、屏蔽本核定时器中断，靠显式调度安排顺序。`baseline` 运行标签原测试，超时会报告失败。采样程序独立启动另一批虚拟机，捕获的是新一轮运行的状态。

## 没有复现时怎么做现场题

[两次四核暂停摘录](samples.txt)来自教材第 9.14、9.16 节。只保留串口末行、寄存器、活动栈上的源码位置和任务、套接字字段。两批启动相互独立，地址只在各自样本中使用。没有保存客户机内存镜像。

1. 先只看 `socket` 行，找出客户端最后可能完成的操作。
2. 用 `current` 找到当前任务，用 `s1` 找出候选任务，画两条有向边。用本次构建的反汇编核实基址寄存器和读取的偏移。
3. 对照 `on_cpu`、任务状态与活动栈，说明为什么两份记录最后一条串口输出相同，而客户端进度不同。
4. 看完书中分析后，再执行 `python3 scripts/book_net.py handoff`。它能重现提前挂入运行队列的条件，不声称重演了其中任意一份现场的完整历史。

采样环境为 QEMU 11.1.4、Homebrew Clang 23.1.7，`lesson-07` 对应 `a30d96717c25`。交接对照使用 `lesson-13` 的 `457e0ed5cbb9`。新的工具链可能改变绝对地址和寄存器分配。需要 `llvm-nm`、`llvm-objdump`、`llvm-dwarfdump` 和 `llvm-addr2line`。[采样脚本](../../../scripts/book_net_snapshot.py)按本课 RV64、128 MiB RAM、四核和内核地址映射读取，不能拿它直接解码另一种内存布局。
