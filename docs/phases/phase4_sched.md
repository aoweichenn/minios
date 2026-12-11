# Phase 4 深度解析：多核抢占式调度器（Per-CPU RunQueue + EEVDF/CFS + WaitQueue）

> **Git 标签**：`phase-4` | **验收命令**：`make test-p4`（QEMU `-smp 4` 实测 4 核抢占式并发调度）

---

## 一、SMP 上下文切换最关键的不变式（防双核踩同一内核栈）

多核调度器最隐蔽的 Bug 是：**核 A 把正在切换出去的任务 `prev` 提前放回就绪队列 → 核 B 立刻抢走 `prev` 并在 `prev` 的栈上执行 → 核 A 此时还没完成 `context_switch` 还在用 `prev` 的栈 → 内核栈瞬间踩爆！**

我们的解法完全对标 Linux `finish_task_switch()`：
1. 切走前不把 `prev` 放回就绪队列，而是暂存到 `rq.prev_to_finish = prev`；
2. 执行汇编 [switch.S](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/sched/switch.S) 的 `context_switch(&prev->ctx, &next->ctx)`，把 `sp` 彻底切到 `next` 的内核栈；
3. 切到 `next` 之后（以及新线程入口 `kthread_start_wrapper` 第一行），立即调用 `finish_task_switch()`：此时核 A 已经彻底离开 `prev` 的栈，才安全地把 `prev` 重新入队并清零 `prev->on_cpu`！

---

## 二、核心设计要点与 Linux 对照

1. **Per-CPU 独立就绪队列 + 跨核工作窃取 (`try_steal_task`)**：
   - 每个 CPU 拥有 64 字节缓存行对齐的 `RunQueue` 与独立 `TicketSpinLock`，彻底消除“全局调度大锁”；
   - 空闲核本地队列为空时，自动向最忙核队尾窃取任务，实现自动负载均衡；唤醒其他核上的休眠任务时发 `sbi::send_ipi` 立刻打破 `wfi`。
   - **Linux 对照**：`kernel/sched/core.c` (`struct rq`)、`kernel/sched/fair.c` (`load_balance`)。
2. **EEVDF / CFS 虚拟运行时间与虚拟截止时间**：
   - `vruntime += (real_ticks * 1024 * NICE_0_WEIGHT) / weight`，高权重任务 `vruntime` 增长慢、获得更多 CPU 时间；
   - `vdeadline = vruntime + slice_vdelta`，挑选符合公平资格（`vruntime <= min_vruntime + horizon`）且 `vdeadline` 最早的任务。
   - **Linux 对照**：`kernel/sched/fair.c` (`pick_eevdf`, `update_curr`)。
3. **无丢唤醒 `WaitQueueHead` + `sleep_until`**：
   - 遵循 Linux `prepare_to_wait` → 重检条件 → `schedule_sleep` → `finish_wait` 范式，彻底杜绝条件检查与入睡之间的 Lost Wakeup 竞态；
   - `WaitEntry` 预留了 `callback(entry, events)` 钩子，供 Phase 8 的 `epoll` 直接注册回调！
   - **Linux 对照**：`kernel/sched/wait.c` (`wait_event`, `__wake_up`)。
