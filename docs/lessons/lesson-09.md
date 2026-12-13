# 第 09 课　异步 I/O、Mini-eBPF 与串口 Shell

> 配套教材第 11 章，实验基线为 `lesson-09`。这一课从一份三字节的缓冲区开始。沿途要分清描述符被取走、文件被改动和完成记录被领取三个时刻。最后给读结果分桶，在串口上核对数字。

## 1. 先跑通一条请求

在本版仓库根目录执行。需要本地 Git 课程标签、Python 3.9+、项目 LLVM 工具链和 QEMU。脚本自动解出临时副本，实验无需切换分支。

```bash
git diff --stat lesson-08 lesson-09
python3 scripts/book_async.py borrow
python3 scripts/book_async.py single
python3 scripts/book_async.py baseline
```

`single` 跑十八组单核实验。完成调度器和文件系统初始化后，实验屏蔽监督态定时器中断，利用阻塞和主动让出取得可重复的观察点。`baseline` 在独立副本中运行原版四核 `make test-p9`。省略参数还会在两者之间启动四核交互内核，驱动真实串口。原版完整回归目标是 `make test-all`。实验索引、工具版本与原有两处编译告警见 [docs/labs/async](../labs/async/README.md)。

先看 `kernel/io/io_uring.cpp`。普通模式由调用者在 `uring_enter` 内亲自执行请求。轮询模式由 `iou-sqpoll` 线程处理，提交者可以直接消费完成队列。两种用例都从内核直接调用 C++ 方法，发送的是 `File*`。原版轮询测试省去了 `uring_enter`，没有测量用户态陷入成本。

```text
borrow refs=1/1 size=0 id=70 len=3
borrow enter=2 write=3 read=3 text=bat
```

提交时缓冲区是 `cat`，描述符中编号 70、长度 3。进入普通处理循环之前，把原描述符改成编号 71、长度 1，再改第一个字符。环里保留的是原编号和长度，但经指针取得的字节变成了 `bat`。文件引用计数也没增加。必须让文件和数据都活到请求不再使用它们。换成轮询模式后，不能无同步地改动工作线程正在读取的内容。

再运行 `cursor`。文件原有 `abcdef`，写完后位置为 6。显式指定位置 2，读出 `cde`，共享位置变为 5。下一次用全一的 64 位偏移，只得到字符 `f`。另开同一文件从头读，得到 `abc`。检查 `execute_sqe` 对位置的赋值和 `kernel/fs/vfs.cpp` 对位置的推进。默认偏移零也会重设位置。

## 2. 还原一次发布的字节和指令

```bash
python3 scripts/book_async.py layout
python3 scripts/book_async.py wrap
python3 scripts/book_async.py asm
```

| RV64 对象 | 实测值 | 在反汇编里找什么 |
| --- | --- | --- |
| SQ 头与尾 | 0、64 | 提交时加载对方的头，最后更新尾 |
| CQ 头与尾 | 128、192 | 领取结果时读取尾，复制后更新头 |
| SQE | 起点 200，步长 48 | 下标乘 16 加下标乘 32 |
| CQE | 起点 1,736，步长 24 | 下标乘 8 加下标乘 16 |
| 整个环 | 2,560 字节，64 字节对齐 | 超过 2,048 字节大小类，由 Buddy 分配一页 |

四个游标互相错开，但在 64 字节粒度下，CQ 尾和第一个 SQE 共享 192 至 255 这一行。布局只能揭示可能的竞争，要量化成本还需要真实硬件上的写入负载。

把四个游标都放在 `0xfffffffe`，提交 32 条后 SQ 头是 4,294,967,294，尾是 30。低五位都是 30。以 `u32` 相减得到 32，下一条被拒绝。先对游标各自取掩码再判空，或先扩大成 64 位再相减，都会丢掉这里依赖的算术性质。

读 `submit_sqe` 和 `peek_cqe`。本次编译的 `fence r, rw` 出现在读对方游标后，`fence rw, w` 出现在发布本方游标前。发布尾让对方可读，发布头让对方可以复用槽位。取出结果的 `peek_cqe` 会消耗它。SQ 头推进只代表描述符已复制，执行者还要使用原数据地址。

## 3. 把完成和取消分开

| 实验 | 预测后再核对 |
| --- | --- |
| `ready` | 提交一次，连续两次要求至少一条结果，返回值是 1、0。上一条结果仍留在队列 |
| `chain` | 八条结果依次为 2、−1、−125、−125、0、2、0、0，文件长度 2 |
| `split` | 同一对请求，一次处理得到 −1、−125，中间插入一次处理得到 −1、0 |
| `batch` | 先填完整组再发布一次尾。跨 31 号和 0 号槽，两条请求一起可见 |

`uring_enter` 返回本次调用亲自处理的数量。`min_complete` 检查当前可领取记录数。具体操作是否成功要查 CQE 中的 `res`。原版只以负结果触发链式取消，短读和文件尾都不会让下一项自动取消。当前操作是否取消由上一轮决定，本项链接位决定状态是否继续传递。

`cancel_chain` 是 `process_sq` 的局部变量，看到空环返回时就消失。`batch` 另写了一个单生产者发布助手，填完第一项就让普通执行者试取，此时取得 0 条。填完两项再公布尾，结果为 −1 和 −125。另用轮询线程核对 64 对。这个改造没有给已完成的文件写入增加回滚能力。

## 4. 查明工作线程在哪里停住

```bash
python3 scripts/book_async.py blocked
python3 scripts/book_async.py pressure
python3 scripts/book_async.py credit
python3 scripts/book_async.py stop
```

`blocked` 让轮询线程读空管道，后面是一条没有链接的 NOP。观察到 `sq=1/2 cq=0/0`，工作线程在管道等待队列上睡眠。由调用线程直接向写端送入 Q 才能继续。等两条记录时 `uring_enter` 返回 0，因为工作由另一个线程完成。

`pressure` 则出现 `sq=33/65 cq=0/32`。32 条在提交队列，32 条在完成队列，剩下一条已经把文件增长到 2 字节，卡在 `push_cqe` 等待位置。取走编号 0 后，完成尾前进，下一条又占用执行线程。只凭“未见完成记录”就重新写入，可能重复产生副作用。

普通模式若同一个调用者还负责领取结果，进入处理前就要保证剩余完成空间足够。`credit` 让成功提交数减去已领结果数不超过 24，每轮最多取走 7 条。257 条记录经过 37 轮全部回收，峰值 24。最后两轮没有新提交，仍然要继续消费结果。

`stop` 的普通环直接销毁、轮询环直接销毁、轮询环先确认再销毁，文件长度依次为 0、0、2。第二个零依赖本实验的单核时序。多核上线程可能已经开始执行。停止位不会给空管道补数据，也不会腾出 CQ 空间。停止新提交后仍要维护必要的对端和结果消费者。

## 5. 用短写逼出复制器的状态

```text
python3 scripts/book_async.py pump
pump stall=0 bytes=4179 reads=18 writes=327 total=345
pump stall=1 bytes=26 reads=1 writes=3 total=4
```

`transfer.hpp` 用一个临时文件操作表，把单次写限制在 13 字节以内。每次先读 256 字节，等结果，再连续写出本次真正读到的部分。每次只推进实际写出的长度。目标文件要同时核对长度和全部字节。

源文件等于 16 个满块加最后 83 字节。每个满块要写 20 次，尾块 7 次，合计 327。最后还要一次空读确认 EOF，所以读操作共 18 次。第二轮第三次写返回零，已有 26 字节得到确认。输入位置已到 256，若从这里直接继续读，会跳过尚未送达的 230 字节。

## 6. 验证器能证明哪些事情

```bash
python3 scripts/book_async.py hist
python3 scripts/book_async.py verify_only
python3 scripts/book_async.py meet
python3 scripts/book_async.py stream
```

`kernel/bpf/minibpf.cpp` 中，R1 是输入，R0 是返回值。原版公式 `(x >> 4) & 3` 每隔 64 重复。`hist` 的十二个边界值在原规则下分布为 4、3、2、3。把所有大于 47 的输入送到最后一桶，结果变为 2、2、2、6。

跳转目标等于当前编号加位移再加一。原版要求位移严格为正，目标在表内，末条为退出，表长最多 64。每次不退出都严格前进。`verify_only` 只检查诊断。原版按指令次序维护一份已赋值集合，无法单靠这一份集合证明所有分支上的定义情况。

`meet` 额外实现示例指令子集的控制流分析。两条路径交回掩码 7 和 3。交集为 3，所以 R0 和 R1 确定有值，R2 只在其中一条路径上定义。用全部 256 个单字节输入检查结果，得到 16、16、16、208。若大值路径把 R0 写成 47 再右移四位，会错误地进入桶 2，赋值检查仍然能通过。

`stream` 的七个读取结果为 64、64、33、16、1、0、−1。先按有符号值分流，五个正数交给解释器，错误和 EOF 各计一次。确认四桶为 1、1、1、2。再通过原有 `bpf` 命令核对。这里是实验消费者显式调用解释器。原版只用固定样本，并未在全部读操作上安装观测点。

## 7. 通过串口检查命令与文件

```bash
python3 scripts/book_async.py dispatch
python3 scripts/book_async.py serial
```

`dispatch` 直接调用 `exec_line`。写入 `red blue` 后，读回只有 `red`。缺参数和未知命令都会继续循环，`poweroff` 返回假，关机动作由外层执行。因此要验证文件和诊断输出，不能只检查命令返回值。

`serial` 等待原版四核提示符，检查自测留下的 4、3、5、0。发送 `write /tmp/cli abx`、删除字节 `0x7f`、`c def` 和回车。主机核对退格回显，再执行 `cat /tmp/cli` 读出 `abc`。最后检查缺参数提示和 `exit` 关机。该标签的 `make shell` 会在创建镜像后清理构建目录，实验改为在临时副本构建完毕后创建新盘。该流程不保留跨启动数据。

## 8. 沿同一问题读 Linux v6.6

- 在 [共享环的次序说明](https://github.com/torvalds/linux/blob/v6.6/io_uring/io_uring.c#L5)中找出发布内容和归还槽位的两个方向，再看发布尾之后检查轮询线程唤醒标志所需的额外次序。
- 对照 [io_kiocb_update_pos](https://github.com/torvalds/linux/blob/v6.6/io_uring/rw.c#L144) 与 [kiocb_done](https://github.com/torvalds/linux/blob/v6.6/io_uring/rw.c#L316)，区分请求位置和文件当前位置。用第 1 节的六字节文件重新预测下一次顺序读。
- 在 [验证器的 Map 查询示例](https://github.com/torvalds/linux/blob/v6.6/kernel/bpf/verifier.c#L126)中比较判断指针是否为空之后两条路径分别保留什么信息。仅凭已赋值位无法描述指针的类型和来源。
