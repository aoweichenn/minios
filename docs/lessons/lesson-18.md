# 第 18 课　谁能继续运行

> 配套教材第 17 章。用 `lesson-18` 检验四件事。调度器在谁之间做选择，互斥锁把权重传给谁，环形队列何时交付数据，容器对象在哪一步真正改变程序的行为。完整的 30 组命令见[实验索引](../labs/concurrency/README.md)。

## 1. 先跑未插桩的回归

在本版教材仓库根目录执行。需要 Git 标签、Python 3、项目工具链、QEMU RV64 和 LLVM。脚本在临时目录展开各版本，完成后删除临时内核和镜像。

```bash
python3 scripts/book_concurrency.py baseline
python3 scripts/book_concurrency.py selection
python3 scripts/book_concurrency.py pair
```

原版 C1 检验一把锁上的提权与恢复，C2 验证计数、数量和总和，C3 检验固定参数下的演示。记录三个 PASS 后，分别改变输入。只复现同一条成功路径，回答不了边界问题。

## 2. 一次选对与长期份额

读 `kernel/sched/sched.cpp` 的 `calc_vdelta`、`enqueue_locked` 和 `pick_next_eevdf_locked`。单拍的虚拟增量是 1048576 除以权重后向下取整。入队先把虚拟时间补到队列下界，再加上整片虚拟增量生成截止值。

| 任务 | 虚拟时间 | 权重 | 片长 | 截止值 |
| --- | --- | --- | --- | --- |
| A | 1000 | 2048 | 4 | 3048 |
| B | 2200 | 2048 | 1 | 2712 |
| C | 2200 | 512 | 2 | 6296 |

早期 `lesson-04` 的资格线为 3048，三人合格，B 胜。新版先算虚拟时间的加权平均，向下取整为 1666，只有 A 合格。两次都先判断虚拟时间，再在合格者中选截止值最早的人。

`selection` 另测 1728 组三任务输入。两版有 186 组选人不同。客体给出每个胜者，主机用任意精度整数和直接加权表达式核对。`wrap` 把跨度拉到 2 的 52 次方，64 位乘积回绕使本应获胜的 B 落选。这个输入用于算术边界审查。

```bash
python3 scripts/book_concurrency.py floor
python3 scripts/book_concurrency.py wrap
python3 scripts/book_concurrency.py long
python3 scripts/book_concurrency.py trio
```

| 一核工作线程 | 一次 200 拍结果 | 阅读重点 |
| --- | --- | --- |
| 两人权重 2048、512，各两拍 | 100、100 | 当前任务暂不在候选链表上，另一人每次都能赢 |
| A 改八拍，B 仍两拍 | 160、40 | 仍然交替执行，每次占用时间改变 |
| 加 C，权重 1024，全部两拍 | 100、34、66 | 每轮总有别人等待，单人不能连续占有完整两片 |

看 `pair` 的第三条记录。A 实际跑四拍，本应累计 2048，此时 B 已把下界推进至 4096，A 被补了 2048。之后多轮补 3072。实际运行时间和虚拟时间要分列。去读 `schedule_irqoff` 和 `finish_task_switch`，画出旧栈何时才能重新挂回队列。最后查 Linux v6.6 `fair.c` 中的 `curr` 如何参与比较。

## 3. 等待登记、提权和重新竞争

```bash
python3 scripts/book_concurrency.py donate
python3 scripts/book_concurrency.py before
python3 scripts/book_concurrency.py early
python3 scripts/book_concurrency.py broadcast
python3 scripts/book_concurrency.py nested
python3 scripts/book_concurrency.py chain
```

`kernel/sync/pi_mutex.cpp` 对空锁直接设所有者。竞争者先提高持有者的有效权重，登记等待节点，再检查条件。若释放发生在登记前，复查可以直接拿锁。若登记后尚在核上就收到唤醒，`schedule_sleep` 可以取消睡眠，`early` 的切换数为零。若换栈已经开始，唤醒和换栈收尾要在任务状态锁下决定谁负责重新入队。

`donate` 让基础权重为 256 的 L 得到 4096 的权重，手动调用一次时钟处理后虚拟时间增加 256，释放后再调用增加 4096。之前按旧权重入队的截止增量仍是 8192。`broadcast` 则让三个真实等待者全部进入运行队列。此时完成数仍为零，L 可以先一步重新拿到锁。

把下列两种排列分别画成等待关系图。

- L 同持 X、Y，H 等 X。释放 Y 后，L 仍持 X，但权重已经从 4096 回到 256。要正确撤销，需要汇总仍持有的各把锁的等待者。
- L 持 X，M 持 Y 并先等 X，随后 H 等 Y。L、M、H 分别为 1024、4096、4096。M 已睡着，不会因为权重变化自动重跑 X 上的比较。

另跑 `batch`。33 个合成普通节点在第一次广播后全部摘链，只有 32 个被纳入唤醒数组，第二次广播无法找回末项。这项只测队列原语，不需要真的在单核上同时运行 33 个线程。

## 4. 三个核走过一次 MCS 解锁

```bash
python3 scripts/book_concurrency.py link
python3 scripts/book_concurrency.py relay
python3 scripts/book_concurrency.py fold
python3 scripts/book_concurrency.py matched
```

在 `mcs_lock.hpp` 把尾交换与写入前驱的 `next` 分成两步。A 持锁，B 换尾之后暂停，C 先连到 B。A 此时看见自己的后继为空，尝试清尾却发现尾已经是 C。它仍须等 B 写完链接，才知道应清除谁的等待标志。

```text
a_next_empty=1 b_next_c=1 cas_saw_c=1 order=123 flags=1/0
```

`relay` 让四核共执行 16384 次操作，每次取得锁时核对两项普通数据，镜像终值为 606208。`link` 有额外阶段信号，`relay` 用于观察不安排每次顺序的交接。

原版 Ticket 计时区间还包含每核 5000 次每核计数器加法。`fold` 在第 32 次合并时暂停写者，观察全量求和依次为 31、0、32。对照教材第 5 章暂停读者的实验，解释两个零分别来自哪里。

`matched` 把两侧统一为每核 5000 次同样的临界区。十对交替顺序，去掉前两对预热。一轮测得 Ticket 中位数 18895，MCS 为 15560，MCS 八对赢六对。另一轮八对全赢。时钟读数来自 `arch::read_time`，不能作为调度拍数，也没有测量真实硬件的缓存一致性事件。

## 5. 生产者已经返回，为何队首仍不能读

```bash
python3 scripts/book_concurrency.py slots
python3 scripts/book_concurrency.py publish
python3 scripts/book_concurrency.py retire
python3 scripts/book_concurrency.py model
python3 scripts/book_concurrency.py assembly
python3 scripts/book_concurrency.py identity
```

`mpmc_ring.hpp` 的同一个物理槽轮流服务 p、p+N、p+2N。游标上的比较交换分配位置。槽序号 p 允许竞争写入，p+1 表示数据已发布，p+N 表示空间已归还。两条跨核交接都通过同一槽上的 Release 和 Acquire 完成。

| 强制暂停位置 | 另一核已完成 | 接下来仍做不到的事 |
| --- | --- | --- |
| 写者已取得位置零，尚未发布 10 | 放入 20 并返回 | 弹出队首，或用位置 2 覆盖槽 0 |
| 读者已取得位置零，尚未取走 10 | 取走 20 并归还槽 1 | 用位置 2 覆盖槽 0 |

先抓住两个互不重叠的操作。乙成功放入 20 后才尝试弹出，期间没有其他消费者。如果失败只能代表全局空，就无法把这段历史排成合法的顺序队列操作。调用者要能处理暂时无法取得下一个位置的情况。

`model` 对容量 2、4、8 各展开三圈，访问 65、549、6873 个状态。容量二的最短读缺口为 W0、W1、P1，表示连续两次认领，第二位先发布。模型不覆盖指令重排。接下来读真实的 `book_push` 与 `book_pop` 反汇编。四槽版本中序号偏移 128，载荷偏移 136，槽距 64。把两道栅栏与普通数据读写一一对应。

`identity` 给每个核独立的消费直方图。结束后逐项检查 16384 个编号出现一次。数量与总和可能同时漏掉重复和丢失，逐项检查仍然无法证明返回次序。

## 6. 局部编号、覆盖挂载和组账本

```bash
python3 scripts/book_concurrency.py observe
python3 scripts/book_concurrency.py demo
python3 scripts/book_concurrency.py quota
python3 scripts/book_concurrency.py charged
python3 scripts/book_concurrency.py registry
python3 scripts/book_concurrency.py split
```

原版用户 shell 的 `run_container alpha 16` 调用 `SYSINFO_CONTAINER`，由内核创建演示线程并等待退出。CPU 参数固定为 20。系统调用把零参数替换为默认值，直接调用底层函数时零代表不限量。

`observe` 依次复用编号对象 a、a、b，局部号为 1、2、1，全局号各不相同。`SYS_GETPID` 仍返回全局号。线程自己拼接 `/overlay` 路径。临时保留写入文件后，父线程可以从覆盖路径读到原文，下层仍没有同名文件。要查挂载视图，需追到通用路径解析选择哪个根。

| 页限与拍限 | 内存拒绝数 | CPU 触线数 | 综合演示 |
| --- | --- | --- | --- |
| 16、20 | 1 | 1 | 通过 |
| 7、20 | 2 | 1 | 第一次请求八页即失败 |
| 8、5 | 1 | 2 | 第一次五拍已经触线 |
| 0、0 | 0 | 0 | 无上限，固定的超额拒绝预期不成立 |

`charged` 的线程挂上限额一页、两拍的组，在新地址空间上直接调用两次写缺页处理，再运行约七拍。实际缺页与运行计数增长，组账本仍是 0 和 0。显式调用记账 API 后才出现拒绝与触线。要证明限额真正生效，还需找到失败回滚、任务暂停与预算恢复的执行路径。

`registry` 验证根组占一个注册槽。`split` 在同一文件两次读取之间改变一列宽度，旧表长度 295，新表 296。前 287 字节来自旧表，后九字节来自新表，拼接后两份都不匹配。

## 7. 交一份能由同伴复核的报告

挑一个能稳定构造的窗口，保留版本、命令、核数与关键输出。写出原始源码中停点前后的两次操作，说明插桩增加了哪些顺序。最后给出一个仅凭本次输出不能成立的结论，并说明还要补哪一个观测。对照[Linux v6.6 阅读表](../linux_compare/03_sched_sync_and_container.md)核对不同实现的假设。
