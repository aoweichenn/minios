# 第 11 章实验索引

在本版仓库根目录运行 `python3 scripts/book_async.py`。先运行全部十八组单核实验，再启动四核串口会话，最后运行四核原版 `make test-p9`。参数 `single`、`serial`、`baseline` 可以分别执行上述三步。`asm` 单独输出原版 Map 符号和四个函数的反汇编。表中每个实验也可独立执行，例如 `python3 scripts/book_async.py blocked`。

需要 Git 及本地 `lesson-09` 标签、Python 3.9+、项目的 LLVM 和 QEMU 工具链。复核版本为 `05ab5a2f9bf9`、Homebrew Clang 23.1.7、QEMU 11.1.4。原版 `virtio_blk.cpp` 有一处格式告警，`mm::run_selftests` 的 2,224 字节栈帧超过 2,048 字节告警线。指令地址和寄存器分配可能因工具链不同而变化。

[脚本](../../../scripts/book_async.py)用 `git archive` 生成临时快照。单核实验保留启动、调度器初始化和 `fs::init`，屏蔽本核监督态定时器中断，在临时 `io_uring.cpp` 末尾追加[公共函数](support.hpp)和实验片段。整组共用一次启动，各实验分别创建所需对象。独立运行则只调用指定用例。内核断言检查中间状态，脚本剥掉 `[book]` 前缀逐行比对，还会核对 Shell 输出和结束标志。屏蔽时钟是为了在指定的调度点观察状态，不能据此推算多核并发概率或设备性能。

| 实验与源码 | 观察点 | 实验做了什么 |
| --- | --- | --- |
| [layout](ring.hpp) | SQE、CQE、四个游标、数组布局 | 用成员地址减对象首地址 |
| [wrap](ring.hpp) | 满和空的低五位相同 | 将空环游标置于 32 位回绕前两步 |
| [borrow](ring.hpp) | 编号、长度、正文和引用计数 | 普通模式，进入处理前改原描述符和字符 |
| [cursor](ring.hpp) | 显式位置与当前位置 | 同一 inode 独立打开两次 |
| [ready](ring.hpp) | 旧结果满足新等待 | 两次进入之间不领取结果 |
| [chain](ring.hpp) | 八条记录、取消传播和短读 | 第二条传空文件，观察后续操作 |
| [split](ring.hpp) | 同一对请求出现两种结果 | 只改变进入处理的时刻 |
| [batch](transfer.hpp) | 一次发布两条、跨槽 31 和 0 | 额外实现单生产者发布助手，半途检查可见性 |
| [blocked](worker.hpp) | 已取走的读挡住后面的 NOP | 由环外线程向管道写入 Q |
| [pressure](worker.hpp) | 65 条已接收请求的去向 | 填满 CQ 后再让工作线程写文件 |
| [credit](worker.hpp) | 257 条请求与峰值 24 | 每轮最多消费 7 个结果 |
| [stop](worker.hpp) | 三种关闭顺序 | 关闭后在文件引用有效时检查长度 |
| [pump](transfer.hpp) | 短写、尾块、零进展 | 用临时 FileOps 限制单次写至 13 字节，核对目标全部字节 |
| [hist](observe.hpp) | 两种直方图规则 | 比较低位掩码与长尾合并 |
| [verify_only](observe.hpp) | 检查顺序、跳转目标 | 只调用验证器，拒绝的样本不执行 |
| [meet](observe.hpp) | 八个位置的寄存器输入与输出集合 | 为示例使用的指令子集补充路径交集计算，穷举单字节输入 |
| [stream](observe.hpp) | 七条真实文件读结果 | 消费者显式调用解释器，再用原有 Shell 命令核对 |
| [dispatch](observe.hpp) | 分词、文件内容和命令返回值 | 分别检查文字、诊断和是否继续交互 |

`serial` 保留全部原版自测与时钟。临时构建 `INTERACTIVE=1` 后才创建 4 MiB 磁盘，主机等待 `minios>` 再发输入，检查四桶、退格序列、文件读回、缺参数提示和正常关机。旧标签的 `make shell` 在创建盘后执行 `make clean`，会删除盘所在目录。这里每次使用独立的新盘，不能跨运行验证持久化。

详见[第 09 课](../../lessons/lesson-09.md)。所有实验均不切换当前分支，不覆盖工作区内核或磁盘。
