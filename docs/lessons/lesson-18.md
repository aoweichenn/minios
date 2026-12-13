# Lesson 18 · 专题 C：多核高并发与容器内核原理（EEVDF + PI 锁 / MCS / MPMC / 容器隔离）

> - **Git 标签**：`lesson-18`
> - **核心文件**：`kernel/sched/sched.cpp`、`kernel/sched/include/sched/task.hpp`、`kernel/sync/pi_mutex.cpp`、`kernel/sync/include/sync/mcs_lock.hpp`、`kernel/sync/include/sync/mpmc_ring.hpp`、`kernel/arch/riscv64/smp.cpp`、`kernel/proc/container.cpp`、`kernel/fs/procfs.cpp`
> - **对标 Linux 6.x 源码**：`kernel/sched/fair.c` (`pick_eevdf`)、`kernel/locking/rtmutex.c`、`kernel/locking/qspinlock.c`、`kernel/locking/mcs_spinlock.h`、`kernel/pid_namespace.c`、`fs/namespace.c`、`kernel/cgroup/cgroup.c`
> - **本课验收命令**：`make test-p3` / `make test-p4` / `make test-p9`（对比 1 核 vs 4 核 MCS 吞吐）；`make shell` 后执行 `run_container` 与 `cat /proc/cgroups`

---

## 1. 为什么需要这一层？（从零看懂 CPU 缓存行、乱序内存序与容器本质）

没有硬件背景也没关系，先用三个生活类比把多核 CPU 底层最核心的物理现象彻底讲透：

1. **L1 缓存、64 字节缓存行（Cache Line）与“缓存行乒乓”**：CPU 算一次加法只需不到 1 纳秒，去内存条拿一次数据却要近 100 纳秒。为了不让 CPU 干等，每个核心内部都配了一块极小的超高速 **L1 缓存**。而且硬件从不按 1 字节同步内存，而是按一块 **64 字节的“缓存行（Cache Line）”** 整块搬运。多核之间靠 **MESI 缓存一致性协议**保证数据不打架：只要**核心 0 改写了某块 64 字节内存，硬件就会立刻向总线上所有其他核心广播“你们手里的那份缓存作废了（Invalid）”**！
   - 于是老式的 **TicketLock** 在 4 核抢锁时就酿成灾难：4 个核全都盯着**同一块 64 字节里的 `serving` 计数器**死命轮询，持锁核一解锁修改 `serving`，另外 3 个核的缓存瞬间集体作废，大家同时跨总线重新抢着拉取这块内存——就像 4 个人围着同一张便签纸互相抢着看，总线彻底堵死（**缓存行乒乓，Cache-Line Bouncing**）。
   - **MCS 队列锁**的天才之处在于：每个排队等锁的核心在**自己栈上单独划出一张 64 字节对齐的私家便签纸（`McsNode`）**，大家排成一条链表，**每个核只盯着自己的 L1 缓存安静自旋**；持锁核解锁时，只精准修改排在自己后面那一个人的便签纸——总线风暴瞬间消失！
2. **弱内存模型（RISC-V RVWMO）与 `Acquire / Release`**：为了跑得快，现代 CPU 像聪明的厨师一样会自动**重排互不依赖的读写顺序**（比如先把“做好了”的旗子立起来，再把菜端上桌）。单核看不出问题，但在多核下，核心 1 看到旗子立起来就去端菜，可能端到一只空盘子！在无锁队列中，我们必须用 C++20 内存序约束硬件：**`Release` 写**保证“在此之前的菜一定先摆好，再立旗子”，**`Acquire` 读**保证“确认看到旗子之后，再去读盘子里的菜”。同时把不相关的热点计数器用 `alignas(64)` 分开放进不同的 64 字节缓存行，避免两个核明明各改各的变量却互相拖累（**伪共享 False Sharing**）。
3. **容器不是虚拟机！** 虚拟机是在软件里模拟一整套硬件跑第二个操作系统；而 Docker 容器里所有进程**共享同一个宿主机内核**，只是内核给它戴上了三件装备：**PID Namespace**（眼罩：让容器内第一个进程以为自己是 PID 1）、**Mount Namespace + OverlayFS**（独立根目录：改文件只落在写层，不污染底层镜像）和 **Cgroup v2**（紧箍咒：强行卡死内存上限与 CPU 配额）。

```mermaid
flowchart LR
    subgraph Sched["C1: EEVDF 调度与防优先级反转"]
        EEVDF["EEVDF: 加权 avg_vruntime -> 筛 lag>=0 -> 挑最早 vdeadline"]
        PI["PiMutex: 高权重等待 -> 临时提权持锁者 -> 解锁恢复 base_weight"]
    end
    subgraph LockFree["C2: 缓存友好多核原语"]
        MCS["McsSpinLock (每核自旋私有64B L1缓存行, 4核快2.18x)"]
        MPMC["MpmcRing<T,64> (Vyukov 序列号 + RVWMO Acq/Rel)"]
    end
    subgraph Container["C3: 迷你容器引擎"]
        PIDNS["PidNamespace (容器内 ns_pid=1)"]
        MNTNS["MountNamespace (/overlay 隔离写)"]
        CG["Cgroup v2 (memory.max + cpu.max 强拦截)"]
    end
    PI --- EEVDF
    EEVDF --- Container
```

---

## 2. 核心数据结构与算法设计

### 2.1 Linux 6.6+ 完整 EEVDF 调度公式（`kernel/sched/sched.cpp`）

传统 CFS 只选已用虚拟时间 `vruntime` 最小的任务，交互型短任务容易被长任务拖慢；Linux 6.6 引入的 **EEVDF（Earliest Eligible Virtual Deadline First）** 同时兼顾吞吐公平与低延迟。每个 `Task` 维护 `base_weight`、`weight`（默认 `NICE_0_WEIGHT = 1024`）、`vruntime`、`slice_ticks = 2`（20 ms）和 `vdeadline`：

1. **权重折算的虚拟时间与虚拟截止期**（权重越高，虚拟时间走得越慢，分到的真实 CPU 时间越多）：
   $$\Delta v = \frac{\Delta t \times 1024 \times 1024}{\text{weight}}, \qquad v_{\text{deadline}} = v_{\text{runtime}} + \Delta v(\text{slice\_ticks}, \text{weight})$$
2. **就绪队列加权平均虚拟时间**（先减去 `min_vr` 防止 64 位整数乘法溢出）：
   $$\bar{v} = v_{\min} + \frac{\sum_{i} (v_i - v_{\min}) \cdot w_i}{\sum_{i} w_i}$$
3. **资格判定（Lag 约束）**：滞后量 $\text{lag}_i = \bar{v} - v_i$。只有 $\text{lag}_i \ge 0$（即 $v_i \le \bar{v}$，没透支份额）的任务才有资格被选中，然后在合格任务里挑 **`vdeadline` 最早者**立刻运行。

### 2.2 MCS 队列锁与 Vyukov 无锁 MPMC 环

- **`McsNode`（`kernel/sync/include/sync/mcs_lock.hpp`）**：`alignas(64)` 独占一整条缓存行，含 `Atomic<McsNode*> next` 与 `Atomic<bool> locked`，直接放进 RAII 类 `McsLockGuard` 的栈变量（零堆分配）。
- **`MpmcRing<T, 64>`（`kernel/sync/include/sync/mpmc_ring.hpp`）**：`enqueue_pos_`、`dequeue_pos_` 及每个 `Cell{ Atomic<u64> seq; T data; }` 全部 64B 对齐防伪共享。初始 `cells_[i].seq = i`：
  - 入队：检查 `seq == pos`（`diff == 0`）后用 CAS 抢占 `enqueue_pos_`，写完 `data` 后用 `Release` 写 `seq = pos + 1`；若 `diff < 0` 则环满。
  - 出队：检查 `seq == pos + 1`（`diff == 0`）后用 CAS 抢占 `dequeue_pos_`，读完 `data` 后用 `Release` 写 `seq = pos + Capacity` 交还下一圈复用；若 `diff < 0` 则环空。

### 2.3 容器内核三原语（`kernel/proc/include/proc/container.hpp`）

- **`PidNamespace`**：维护 `Atomic<u32> next_pid{1}`，首个进入容器的任务原子取号即得 `ns_pid = 1`，宿主机全局 `task->pid` 保持不变。
- **`MountNamespace`**：指向隔离根目录 `root_path = "/overlay"`，所有写文件均落入 OverlayFS `upperdir`。
- **`Cgroup`**：维护 `memory_max_pages` / `memory_current_pages` / `memory_oom_rejects` 与 `cpu_quota_ticks` / `cpu_used_ticks` / `cpu_throttles`，实时汇总到 `/proc/cgroups`。

---

## 3. 关键代码逐段精读

### 3.1 `PiMutex` 破解优先级反转（`kernel/sync/pi_mutex.cpp`）

什么是**优先级反转**？（1997 年火星探路者号曾因此反复重启！）低优先级任务 L 拿着锁，高优先级任务 H 等这把锁进入睡眠；这时一个中等优先级任务 M 抢占了 L 的 CPU，结果高优先级的 H 反而被中优先级的 M 无限期拖死！`PiMutex` 的解法直截了当：**当高权重等待者阻塞时，临时把持锁者的调度权重提升到和自己一样高，帮它赶紧干完活放锁**：

```cpp
void PiMutex::lock() {
    sched::Task *self = sched::current();
    for (;;) {
        {
            IrqLockGuard g(lock_);
            if (owner_ == nullptr) { owner_ = self; return; }
            if (self->weight > owner_->weight) {
                owner_->weight = self->weight; // 临时优先级继承！
                ++pi_boosts_;
            }
        }
        sched::WaitEntry entry{};
        sched::prepare_to_wait(waiters_, &entry);
        // 双重检查：避免 prepare_to_wait 前恰好解锁导致永久睡死
        ...
        sched::schedule_sleep();
        sched::finish_wait(waiters_, &entry);
    }
}
void PiMutex::unlock() {
    sched::Task *self = sched::current();
    {
        IrqLockGuard g(lock_);
        self->weight = self->base_weight; // 解锁瞬间恢复原始 base_weight
        owner_ = nullptr;
    }
    waiters_.wake_all();
}
```

### 3.2 `McsSpinLock` 的排队与精准交棒（`mcs_lock.hpp`）

```cpp
void lock(McsNode &node) {
    node.next.store(nullptr, Relaxed);
    node.locked.store(true, Relaxed);
    McsNode *prev = tail_.exchange(&node, AcqRel); // 原子把队尾指针换成自己，拿到前驱
    if (prev != nullptr) {
        prev->next.store(&node, Release);          // 通知前驱：“我排在你后面”
        while (node.locked.load(Acquire))          // 只读自己私有的 L1 缓存行，零总线风暴！
            arch::cpu_relax();
    }
}
void unlock(McsNode &node) {
    McsNode *succ = node.next.load(Acquire);
    if (succ == nullptr) {
        McsNode *expected = &node;
        if (tail_.compare_exchange_strong(expected, nullptr, Release, Relaxed))
            return; // 确认确实没人排队
        while ((succ = node.next.load(Acquire)) == nullptr) // 后继刚换走 tail_ 还没填 next
            arch::cpu_relax();
    }
    succ->locked.store(false, Release); // 点对点改写下一跳的缓存行，精准交棒！
}
```

### 3.3 `container_init_entry()` 完整容器隔离流（`kernel/proc/container.cpp`）

容器初始进程启动后依次完成三项硬核验证：① 绑定 `PidNamespace`，断言容器视角 `ns_pid == 1` 而宿主机视角 `pid > 1`；② 绑定 `Cgroup`，验证正常申请 8 页内存成功、超额申请 `memory_max_pages + 4` 被拒并计入 `memory_oom_rejects`，超额 CPU 记账触发 `cpu_throttles`；③ 向 `/overlay` 写入容器专属文件，验证宿主机只读 `/lower` 完全看不到该文件。

---

## 4. 工程踩坑与设计权衡

1. **为什么 MCS 锁在 1 核反而略慢，在 4 核却暴涨 2.18 倍？** `smp.cpp` 基准测试给出了教科书级实测数据：
   - **单核 (`SMP=1`)**：MCS `5,260 ticks` vs Ticket `4,370 ticks`——无争用时 MCS 解锁多一次 `compare_exchange_strong`，比 Ticket 简单原子加 1 略重。
   - **4 核高争用 (`SMP=4`, 4 核 × 10,000 次临界区)**：MCS **`28,850 ticks`** vs Ticket **`63,090 ticks`**（**快 2.18 倍**）！原因就是前文讲的 64B 缓存行乒乓：Ticket 每次解锁让其他 3 核的 `serving` 缓存全部作废，而 MCS 把通信从广播降为点对点单播。
2. **PI 锁的 `base_weight` 与运行态 `weight` 分离**：`sched.cpp` 自检构造 `pi-low`（`weight=256`）先持锁、再由 `pi-high`（`weight=4096`）阻塞等待，实测验证持锁者在临界区内权重准确跃升 **`256 → 4096`**，释放锁后立刻归位 **`256`**。若不单独保存 `base_weight`，提权就会永久泄露成特权任务。
3. **容器 `ns_pid=1` 与宿主机 `global_pid` 双视图解耦**：内核调度器与 `wait_pid()` 全程认全局唯一 `task->pid`，避免多个容器同时拥有 `ns_pid=1` 引起混淆；容器内部只读 `ns_pid` 与隔离 `/overlay` 根路径，实现低开销隔离。
4. **RVWMO 精准内存序**：`MpmcRing` 中 CAS 抢占索引本身只需 `Relaxed`，真正保证数据可见性的是 `cell->seq.store(..., Release)` 与对端 `cell->seq.load(Acquire)`，在 RISC-V 上生成最小化内存屏障，绝不滥用最重的 `SeqCst`。

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 符号 / 文件 | Linux 6.x 对应文件与符号 | 设计共性与教学简化 |
| :--- | :--- | :--- |
| `pick_next_eevdf_locked` (`sched.cpp`) | `kernel/sched/fair.c` (`avg_vruntime`, `entity_eligible`, `pick_eevdf`) | 同为加权平均 `avg_vruntime` + `lag >= 0` + 最小 `vdeadline`；Linux 用增强红黑树做 $O(\log N)$ 查找 |
| `sync::PiMutex` (`pi_mutex.cpp`) | `kernel/locking/rtmutex.c` (`rt_mutex_adjust_prio`) | 同为高优等待者提权持锁者；Linux 还支持多层锁链（PI Chain）传递与死锁检测 |
| `sync::McsSpinLock` (`mcs_lock.hpp`) | `kernel/locking/qspinlock.c`, `mcs_spinlock.h` | 相同的本地 `McsNode` 队列自旋；Linux `qspinlock` 将无争用态压缩为 4B 整数，争用时才借用每核静态 MCS 节点 |
| `sync::MpmcRing` (`mpmc_ring.hpp`) | `include/linux/kfifo.h` / DPDK `rte_ring` | 相同的 2 次幂位掩码 + 64B 对齐 + 序列号无锁设计 |
| `PidNamespace` / `MountNamespace` (`container.cpp`) | `kernel/pid_namespace.c`, `fs/namespace.c` | 同为进程级指针挂接命名空间；Linux 支持多层嵌套 PID 空间与 `pivot_root` |
| `proc::Cgroup` + `/proc/cgroups` | `kernel/cgroup/cgroup.c`, `mm/memcontrol.c`, CFS bandwidth | 同为 Cgroup v2 统一控制 `memory.max` 与 `cpu.max` |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验与实时容器体验
1. 对比 1 核 vs 4 核下 MCS 锁与 Ticket 锁的实测耗时：
   ```bash
   make run SMP=1   # 单核无争用：Ticket 略快于 MCS
   make test-p3     # 4 核高争用：观察 [topic-c] C2 MCS 耗时大幅领先 Ticket (~2x+)
   ```
2. 进入交互式 Shell 实时拉起迷你容器并查看 Cgroup v2 账本：
   ```bash
   make shell
   minios> run_container mybox
   # 输出：[container:mybox] ns_pid=1 (host_pid=...), rootfs=/overlay (isolated=yes), cgroup(mem_max=16 pg, rejects=1, cpu_quota=20, throttles=1)
   minios> cat /proc/cgroups
   ```

### GDB 单步观察点
```gdb
b sched::pick_next_eevdf_locked
b sync::PiMutex::lock
b proc::container::run_container_demo
# 在 PiMutex::lock 命中时打印 self->weight 与 owner_->weight，亲眼见证 256 -> 4096 提权过程
```

### 思考题
1. 为什么在 `MpmcRing` 里把 `enqueue_pos_`、`dequeue_pos_` 和每个 `Cell` 都加上 `alignas(CACHE_LINE_SIZE)`（64 字节对齐）？如果删掉这些对齐，4 核并发 `try_push` / `try_pop` 会发生什么硬件现象？
2. 如果任务 A（低优）持锁 $M_1$、任务 B（中优）持锁 $M_2$ 且在等 $M_1$、任务 C（高优）阻塞在 $M_2$ 上，当前单层继承的 `PiMutex` 为什么还不够？需要如何顺着 `owner` 指针传递继承？
3. 在 `McsSpinLock::unlock()` 中，如果把 `while ((succ = node.next.load(Acquire)) == nullptr)` 这一小段等待删掉，在 4 核并发下会出现什么严重后果？
