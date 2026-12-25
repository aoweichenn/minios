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
