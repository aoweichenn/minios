# 03. 多核高并发、EEVDF 调度与容器隔离对照：`minios` vs Linux 6.x

## 核心机制一对一映射

| 机制 | `minios` 实现位置 | Linux 6.x 对应源码 | 关键原理与差异 |
| :--- | :--- | :--- | :--- |
| **EEVDF 调度器 (Linux 6.6+)** | `kernel/src/sched/sched.cpp` (`pick_next_eevdf_locked`) | `kernel/sched/fair.c` (`avg_vruntime`, `entity_eligible`, `pick_eevdf`) | 每核独立 `RunQueue` + 工作窃取；计算加权平均 `avg_vruntime`，仅从满足公平资格 (`lag = avg_vruntime - vruntime >= 0`) 的就绪任务中挑选 `vdeadline` 最早者，同时保证低延迟与权重公平。 |
| **优先级继承互斥锁 (PI Mutex)** | `kernel/src/sync/pi_mutex.cpp` | `kernel/locking/rtmutex.c` (`rt_mutex_adjust_prio`) | 高权重任务阻塞在低权重持锁者上时，动态将持锁者 `weight` 提升至等待者权重，防止中优先级任务饿死持锁者，解锁时恢复 `base_weight`。 |
| **MCS 队列自旋锁** | `kernel/include/sync/mcs_lock.hpp` | `kernel/locking/qspinlock.c`、`mcs_spinlock.h` | 等待核只在自己栈上 64B 对齐的 `McsNode::locked` 上自旋，彻底消除 TicketLock 高争用下的跨核缓存行乒乓。 |
| **Per-CPU 计数器 & 无锁 MPMC Ring** | `kernel/include/sync/percpu_counter.hpp`、`mpmc_ring.hpp` | `lib/percpu_counter.c`、`include/linux/kfifo.h` | 本地无锁计数 + batch 聚合；Vyukov 有界无锁 MPMC 环使用显式 C++20 `Acquire`/`Release` 内存序确保 RISC-V RVWMO 弱内存模型正确性。 |
| **RCU & SeqLock** | `kernel/src/sync/rcu.cpp`、`seqlock.hpp` | `kernel/rcu/tree.c`、`include/linux/seqlock.h` | 基于静默状态 (QS) 推进宽限期 (`synchronize_rcu`)；读侧零写共享内存。 |
| **Namespace + Cgroup v2 迷你容器** | `kernel/src/proc/container.cpp` (`PidNamespace`, `MountNamespace`, `Cgroup`) | `kernel/pid_namespace.c`、`fs/namespace.c`、`kernel/cgroup/cgroup.c` | 容器内首个任务获得独立 `ns_pid = 1`（宿主机仍见全局 PID）、挂载命名空间结合 OverlayFS 隔离根文件系统写入、Cgroup v2 强制拦截超额内存 (`memory.max`) 与 CPU 带宽配额 (`cpu.max`)，可在 `/proc/cgroups` 与 `run_container` 中实时验证。 |

## 教材实验 · 把第 17 章的观察带到 Linux v6.6

下文的课程源码路径对应教材使用的原版标签。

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
