# 03　把第 17 章的观察带到 Linux v6.6

从[第 18 课](../lessons/lesson-18.md)和[实验索引](../labs/concurrency/README.md)出发。Linux 链接固定在 v6.6，目的是核对函数控制流。实验输出来自 miniOS，不能当成 Linux 的运行数据。

| 先观察 miniOS | 再读 Linux v6.6 | 对照问题 |
| --- | --- | --- |
| `selection`、`pair`，`kernel/sched/sched.cpp` | [fair.c](https://github.com/torvalds/linux/blob/v6.6/kernel/sched/fair.c#L825) | 分别在加权平均和候选选择中找 `curr`。当前实体不挂在等待树上时，如何继续竞争？ |
| `nested`、`chain`，`kernel/sync/pi_mutex.cpp` | [实时互斥锁](https://github.com/torvalds/linux/blob/v6.6/kernel/locking/rtmutex.c) | 沿 `rt_mutex_adjust_prio_chain` 检查传播、撤销和重验。miniOS 只有直接提权，释放任意锁会恢复基础权重。 |
| `link`、`matched`，`mcs_lock.hpp` | [MCS](https://github.com/torvalds/linux/blob/v6.6/kernel/locking/mcs_spinlock.h#L94) 与 [qspinlock](https://github.com/torvalds/linux/blob/v6.6/kernel/locking/qspinlock.c#L293) | 清尾失败时为什么还要等直接后继？本地轮询仍有入队和交接通信。 |
| `fold`，`percpu_counter.hpp` | [每核计数器](https://github.com/torvalds/linux/blob/v6.6/lib/percpu_counter.c) | 画出本地差额移向全局的临界区，标出全量读取和合并是否用同一把锁。 |
| `publish`、`retire`，`mpmc_ring.hpp` | [内核环形缓冲区说明](https://github.com/torvalds/linux/blob/v6.6/Documentation/core-api/circular-buffers.rst) | 先查生产者与消费者数量假设，再比较发布和归还的内存序。不同队列的失败语义不能互换。 |
| 第 5 章的 RCU 与序列锁 | [RCU](https://github.com/torvalds/linux/blob/v6.6/kernel/rcu/tree.c) 与 [序列锁](https://github.com/torvalds/linux/blob/v6.6/include/linux/seqlock.h) | 分开追踪对象寿命和读者重试。序列变化后重读数据，需要对象仍然存活。 |
| `observe`，`kernel/proc/container.cpp` | [编号翻译](https://github.com/torvalds/linux/blob/v6.6/kernel/pid.c#L440) 与 [挂载树](https://github.com/torvalds/linux/blob/v6.6/fs/namespace.c#L3544) | 分配局部编号后谁翻译查询？选择路径前缀与持有独立挂载视图分别改变什么？ |
| `charged`、`quota`、`split` | [CPU 带宽](https://github.com/torvalds/linux/blob/v6.6/Documentation/admin-guide/cgroup-v2.rst#L977) 与 [内存上限](https://github.com/torvalds/linux/blob/v6.6/Documentation/admin-guide/cgroup-v2.rst#L1116) | 沿耗尽、移出、补充、重新入队查调用者。miniOS 的手工记账没有接到真实调度和缺页路径。 |
