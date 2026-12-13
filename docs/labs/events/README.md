# 第 10 章实验索引

在本版仓库根目录执行 `python3 scripts/book_events.py single`。每一行也可单独运行，例如 `python3 scripts/book_events.py resume`。单独的 `baseline` 运行原版四核 `make test-p8`。省略参数先跑全部单核组，再验收四核原版。

需要本地标签 `lesson-08`、Git、Python 3.9+、本项目的 LLVM 和 QEMU 工具链。复核环境为 `019f7c7fcb1c`、Homebrew Clang 23.1.7、QEMU 11.1.4。该工具链编译标签原版时，`virtio_blk.cpp` 有一处格式告警，`mm::run_selftests` 的栈帧为 2,224 字节，高于 2,048 字节告警线。脚本对相同告警只输出一次。

[驱动脚本](../../../scripts/book_events.py)为每一版实验单独解出标签。在临时副本中，它保留开机与调度器初始化，替换后续自测入口，初始化文件系统并调用 [book_events](common.hpp)。所有单核实验都不接网卡，先关闭时钟抢占。`blocking` 在最后一个采样点之后再启用时钟。输出中的 `[book]` 前缀由脚本去掉，再按行与预期比较。这里的头文件作为实验片段添加到临时 `epoll.cpp`，便于在同一翻译单元内检查内部对象。

| 参数及源码 | 观测重点 | 哪些行为作了改动 |
| --- | --- | --- |
| [ring](ring.hpp) | 跨页尾的下标和端点引用 | 读写完成时额外记录下标 |
| [pressure](pressure.hpp) | 只剩一字节时两位写者的次序 | 对照版等待整段小写入所需的空间 |
| [modes](modes.hpp) | 十次 LT、ET 查询 | 显式加一次无关通知和一次无类型通知 |
| [identity](identity.hpp) | 重复登记、控制操作与引用计数 | 同一读端用不同标签登记两次 |
| [gap](gap.hpp) | 查询与挂接的间隔 | 在两步之间写 A，对照版挂接后复查 |
| [blocking](blocking.hpp) | 四种入队与等待的交叉组合 | 对照版给 ADD、MOD 增加锁外通知 |
| [batch](batch.hpp) | 65 个候选和三项轮转 | 只改目标数和输出数组上限 |
| [stale](stale.hpp) | 过期候选在队头 | 对照版在静止集合中继续查下一批 |
| [fanout](fanout.hpp) | 33 个实例订阅一个读端 | 对照版只把回调数组加长一个槽 |
| [cost](cost.hpp) | 四次写和一次有效交付 | 对循环体、回调、挂入、重查分别计数 |
| [reactor](reactor.hpp) | 六对回环连接，十二条长度前缀消息 | 用一个执行流安排握手、分批发送和应用轮转 |
| [offsets](offsets.hpp) | 文件位置与输出返回量 | 用模拟文件和可控写函数区分短写、失败与 EOF |
| [pin](pin.hpp) | 写回调期间的页引用 | 在回调中要求 LRU 尽量收缩到零 |
| [copies](copies.hpp) | 两种发送方式的拷贝清单 | 只在指定正文搬运位置计数 |
| [resume](resume.hpp) | 超过接收环容量的发送 | 复用[第 9 章窗口实验](../../../scripts/book_net.py)，分三版加入额度限制、可写条件、窗口重开通知 |

[配套讲义](../../lessons/lesson-08.md)列出预期值、观察点与适用条件。实验不会切换当前分支，也不把对照版的改动写入内核工作区。
