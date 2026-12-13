# 第 19 课　读五个字节，追踪一次异步请求

对应教材第 18 章前半部分，内核标签 `lesson-19`。建议读过第 09 课的提交队列、完成队列和解释器，再做本课。用 [27 组实验](../labs/observability/README.md)区分几件容易混淆的事。请求何时取走，文件何时读完，何时可以复用缓冲区，跟踪程序看见了哪一个时刻。

## 1. 从可以手算的文件开始

从本版仓库根目录运行。脚本导出临时副本。第一条在第 19、20 课各跑一次原版回归，第二条在第 19 课插入受控读请求。

```sh
python3 scripts/book_observe.py baseline
python3 scripts/book_observe.py subrange
```

文件是 `ABCDEFGHIJKLMN`。编号 701 的请求从偏移 2 开始读 5 字节，写到数组下标 3。先在纸上写出预期结果，包括区间左右的加号。

```text
processed=1 result=5 text=..+CDEFG+.. pos=7
```

| 数字 | 从哪里取 | 表达什么 |
| --- | --- | --- |
| 701 | `user_data` | 调用者给请求的标识，会回到 CQE |
| 2 | 文件偏移 | 从字母 C 开始，成功读后本版文件位置为 7 |
| 3 | 登记基址 `area+3` | 目标数组中的起点 |
| 0 | 固定表索引 | 选择第零项，和文件偏移无关 |
| 1 | 判断本次处理数 | 普通模式下处理了一份描述符 |
| 5 | `CQE.res` | 成功读到的字节数 |

打开 `kernel/io/io_uring.cpp`。沿 `uring_register_buffers` 找到数组地址与长度的复制，再沿固定读分支查实际使用的基址。第 19 课的调用者是内核代码。登记保存一份描述，调用者仍须让底层内存持续有效。`borrow` 在登记后改变原内容，观察传输和页引用。`spanning` 用两页之间的边界检验写入和哨兵。

## 2. 更新失败以后，还有哪些旧条目可用

```sh
python3 scripts/book_observe.py partial
python3 scripts/book_observe.py staged
```

旧表的两个目标起初是 `aaaa` 和 `bbbb`，新表第一项指向 `cccc`，第二项非法。更新返回失败。接着按索引 0 和 1 各读两个字节，先取 AB，再取 CD。

| 版本 | 旧目标一 | 旧目标二 | 候选目标 | 解释 |
| --- | --- | --- | --- | --- |
| 原版 `partial` | aaaa | CDbb | ABcc | 前一项已被覆盖，表长仍是 2 |
| 实验 `staged` | ABaa | CDbb | cccc | 验证所有项后再整体写回 |

`staged.hpp` 只在调用者独占普通环并确认静止时替换表。它拒绝轮询模式、有提交未处理或有结果未领取的状态。后台处理者可能已经把请求存在局部变量中，所以只判断头尾是否相等不足以证明静止。

`swap` 给出另一组对照。提交后、执行前替换第零项，写入会落在新目标。若已经完成处理，替换表项不会搬走旧目标里的数据。`alias` 和 `overwrite` 则说明两个槽可以部分重叠，旧 CQE 只保留请求结果，无法替调用者冻结字节。

## 3. 用 1360 次读取找边界

```sh
python3 scripts/book_observe.py matrix
python3 scripts/book_observe.py cancel
python3 scripts/book_observe.py transfer
```

固定表容量 C 从 1 到 8，请求长度 L 从 0 到 9，文件位置 p 从 0 到 16。总数为 8 × 10 × 17。当前普通文件长度 14。先按表容量裁剪，再按剩余文件长度限制。

```text
n = min(C, L)
r = min(n, max(14 - p, 0))
new_pos = p + r
```

实现时先判断 p 是否超过文件长度，避免无符号减法回绕。长度为零时每种容量有 17 个起点返回零。正长度在 14、15、16 三个起点都读不到内容。合起来是 8 × (17 + 9 × 3) = 352 个零返回。完整结果还有全长 420、只因登记长度裁短 420、文件剩余字节不足 168。

链接取消取决于处理时看到的结果和边界。`cancel` 同批处理的四项得到 `-1/-125/-125/1`，拆开处理变成 `-1/4/1/1`。不要在这个版本里依赖跨批次保留的取消状态。正的短读还可能继续推进后续操作。

`transfer` 用两个 61 字节的缓冲区拷贝 8195 字节。先等读完成，才能知道后续写应提交多少字节。134 个整块加 21 字节，合计 135 读、135 写。用编号和读写阶段确认归属，写完成以后才复用槽。验收时先卸下读事件，再读取目标文件逐字节比较，否则验证读本身还会增加一次事件。

## 4. 同样没有新结果，等待的对象不同

```sh
python3 scripts/book_observe.py polling
python3 scripts/book_observe.py backlog
```

`polling` 让第一张请求阻塞在空管道。提交头已前移，完成记录和事件计数仍为零。处理线程已经取得旧地址。控制线程在单核停顿处换表，然后写入 ABCD。第一张使用旧数组取得 AB，第二张取新表得到 CD。两块数组始终存活。这是受控顺序，不能作为多核并发换表的安全证明。

`backlog` 把方向反过来。先让 32 项填满 CQ，再做一次真实文件读。工作线程已经读到五字节，VFS 事件出现一次，第 33 条完成却放不下。

```text
head=33 cq_tail=32 cq_ready=32 hits=1 bytes=CDEFG
resumed tail=33 result=5
```

先领取一条旧结果，给处理者一个槽。若应用只等待第 33 条通知才开始消费，就可能一直等下去。提交头、文件读事件、完成尾三者有各自的含义。

## 5. 让跟踪点告诉你它究竟观察到什么

```sh
git grep -n 'trace_event(' lesson-19 -- kernel
python3 scripts/book_observe.py coverage
python3 scripts/book_observe.py events
python3 scripts/book_observe.py boundary
```

`fs::read` 通过参数检查后计时，调用文件回调，采集差值，再触发 `VfsRead`。实验逐项核对六种输入。

| 输入 | 返回 | 到达跟踪点 |
| --- | --- | --- |
| 空对象被提前拒绝 | -1 | 否 |
| 正常读 | 14 | 是 |
| 文件末尾 | 0 | 是 |
| 长度为零 | 0 | 是 |
| 测试回调返回错误 | -7 | 是 |
| 绕过包装直接调用回调 | 1 | 否 |

返回正数两次，回调执行五次，到达跟踪点四次。`events` 在真实切换和读后看到 `1/0/0`，再人工补发调度与网络事件得到 `1/1/1`。请把人工调用和真实触发分别记账。事件枚举值存在并不保证业务路径会发出它。

`boundary` 在回调内等待至少 1000 个时间计数，检查 `1000 <= inner <= ctx <= outer`。外层还包含事件解释等工作。报告微秒数以前，先核对设备树的 timebase。`bins` 对固定输入检查精确分桶，对实际运行只要求桶总数与 128 个事件相符。

## 6. 卸下以后还能不能多出一次命中

```sh
python3 scripts/book_observe.py epochs
python3 scripts/book_observe.py admitted
python3 scripts/book_observe.py serial
```

`kernel/bpf/minibpf.cpp` 在安装程序前调用 `verify`。沿用第 09 课的方法，画出每个跳转目标和路径上确实已初始化的寄存器。加载后操作的是指令副本。槽命中数、桶和程序代次要分开读。

```text
detached=2 a=2 b=0
replaced=1 a=2 b=1
cleared=2 a=0 b=1
```

卸下没有清空旧桶，重新安装会重新计算槽命中数，单独清空 Map 又不重置命中数。`filter` 给七个测试值，四个严格大于 100，每个执行两次增加，总增量八。`collision` 使两个写入索引折到同一桶。计数器相等要有额外前提。

`admitted` 在一条已通过活动检查的路径上先执行卸下，再继续执行原事件。卸下返回时为零，最后命中一次。后续新的读不再命中。若要回收旧程序，必须另外处理已经进入的执行者。这个实验通过回调安排先后关系，没有同时改写运行中的指令数组。

原版串口的两次 `bpf` 之间执行 `cat /proc/meminfo`，仍显示 `4/3/5/0`。检查原版自测何时卸下程序、Shell 显示的是哪些键，再解释为什么这个输出不能代表实时的全系统读取分布。

## 7. 用真正的 Linux 接手 701

按[镜像说明](../labs/observability/README.md)设置 `IMAGE` 后运行。

```sh
python3 scripts/book_linux_fixed.py --linux "$IMAGE" --walk
```

Linux 客体使用实际系统调用，登记整页，在固定请求中指定页内地址加 3。SQ 数组第零项指向第 2 份 SQE。核对 `tag=701 res=5`、`CDEFG` 和两侧零哨兵。对照[四个停点](../labs/observability/samples/fixedlog.txt)，登记之前缺项，登记后映射可写，注销后仍能访问。单凭 PTE 无法读出固定引用的数量。

**作业**　在一张时间线上标出取走请求、取表项、回调返回、事件增加、发布 CQE 和调用者复用六个位置。再给出两条会让复用过早的执行顺序。下一课把这张时间线延伸到创建子进程时的两张页表。
