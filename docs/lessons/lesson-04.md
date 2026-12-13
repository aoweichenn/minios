# Lesson 04：多核抢占式调度器（switch.S / Per-CPU RunQueue / EEVDF-CFS / WaitQueue / Work-Stealing）

> - **Git 标签**：`lesson-04`
> - **核心文件**：`kernel/sched/switch.S`、`kernel/sched/include/sched/task.hpp`、`kernel/sched/include/sched/sched.hpp`、`kernel/sched/sched.cpp`
> - **对标 Linux 6.x 源码**：`arch/riscv/kernel/entry.S`（`__switch_to`）、`kernel/sched/core.c`、`kernel/sched/fair.c`（EEVDF）、`kernel/sched/wait.c`
> - **本课验收命令**：`make clean && make build && make test-p4`

---

## 1. 为什么需要这一层？（问题与架构）

如果你写过后端或多线程程序，一定习以为常地调用过 `std::thread`、`sleep()`、`pthread_cond_wait()`。但在第 3 课结束时，我们的 4 颗 CPU 核心（在 RISC-V 中一颗逻辑核叫一个 **Hart**）只能各自死循环跑一个函数——**还没有"线程"的概念**，如果一个函数写了个 `while(1)`，这颗核就彻底卡死了。

**调度器（Scheduler）到底在变什么魔术？**
打个生活中的比方：一台 CPU 核心就像**厨房里只有 1 位主厨**，而系统里同时有 20 道菜（线程/任务）要做。主厨怎么做到"看起来同时炒 20 道菜"？
1. **每道菜配一张独立备菜台（内核栈 `kstack`）和一张便签纸（`CalleeContext`）**：主厨切菜到一半，把"切到第几刀、调料放哪了"记在便签上，转身去炒另一道菜；回来时照着便签恢复现场，丝毫不乱。
2. **厨房挂一个每 10 毫秒响一次的闹钟（100 Hz 时钟中断）**：哪怕某道菜一直在死循环翻炒不肯主动让位，闹钟一响（**抢占 Preemption**），主厨也会强制暂停它，把灶台交给排在最前面、最该得到服务的菜。
3. **4 位主厨各管一张待炒清单（Per-CPU `RunQueue`）+ 闲着的主厨去帮最忙的端盘子（Work-Stealing 工作窃取）**：既避免了 4 位主厨挤在一张总单前抢锁，又防止出现"1 号核累死、2 号核发呆"。
4. **等水烧开时别干站着（`WaitQueue` 阻塞与唤醒）**：如果某道菜在等数据到达，直接把任务挪到"等待区"睡大觉（`Sleeping`），把 CPU 让给别人，等数据来了再精准叫醒。

```mermaid
flowchart LR
    T["100 Hz 时钟中断 (on_timer_tick)"] -->|"扣除时间片 / 累加 vruntime"| F["标记 need_resched=true"]
    F -->|"中断安全退出点"| P["preempt_schedule() -> schedule_irqoff()"]
    P --> R["本地 RunQueue (EEVDF 挑最优 next)"]
    R -->|"本地队列为空"| W["try_steal_task() 向最忙核心窃取任务"]
    W -->|"全核均空"| I["切至本核 idle_task (wfi 省电休眠)"]
    R -->|"选中 next"| S["context_switch (switch.S 换栈换寄存器)"]
    S --> FIN["finish_task_switch() 在新栈上安全回队列旧任务"]
```

---

## 2. 核心数据结构与硬件协议

### 2.1 线程控制块 `struct Task` 与四态状态机（`kernel/sched/include/sched/task.hpp`）

在软件世界里，一个"线程"并不是什么神秘硬件，本质上就是堆上的一个 `Task` 结构体 + 一块 **16 KiB 独立内核栈**（`KSTACK_ORDER = 2`，即 $2^2 \times 4\text{ KiB}$）：

```cpp
enum class TaskState : u8 { Runnable = 0, Running = 1, Sleeping = 2, Zombie = 3 };

struct Task {
    u32 pid, ppid;
    char name[32];
    TaskState state;          // 当前生命周期状态
    bool is_idle, is_user;
    u32 last_cpu;             // 上次运行的核心号（唤醒时优先回原核，保留缓存热度）
    i32 exit_code;

    // EEVDF / CFS 公平调度记账字段
    u64 base_weight = 1024;   // 基准权重（NICE_0_WEIGHT = 1024）
    u64 weight = 1024;        // 当前有效权重（权重越高，虚拟时间流逝越慢，分到 CPU 越多）
    u64 vruntime = 0;         // 虚拟运行时间（衡量“已经享受了多少 CPU 份额”）
    u64 vdeadline = 0;        // 虚拟截止时间 = vruntime + calc_vdelta(slice, weight)
    u64 slice_ticks = 2;      // 单次时间片（2 ticks = 20 ms）
    u64 slice_remaining = 2;  // 剩余时间片

    CalleeContext ctx{};      // 切换时保存的 14 个关键 CPU 寄存器（112 字节）
    paddr_t kstack_base;      // 16 KiB 独立内核栈底
    u64 kstack_top;           // 16 KiB 独立内核栈顶（栈从高地址向低地址生长）

    sync::IrqSpinLock state_lock{}; // 保护 state / on_cpu / on_rq 的细粒度锁（对标 Linux pi_lock）
    bool on_rq = false;
    lib::Atomic<bool> on_cpu{false}; // 该任务是否正在某颗 CPU 上使用它的栈
};
```

### 2.2 为什么 `CalleeContext` 只需要保存 14 个寄存器而不是全部 32 个？

对于不熟悉汇编的软件工程师，先理解一个关键概念：**函数调用约定（ABI）**。
RISC-V CPU 有 32 个通用整数寄存器（就像 32 个超高速的 CPU 内部变量），编译器把它们分成两派：
- **调用者保存寄存器（Caller-saved，`t0-t6`, `a0-a7`）**：编译器默认"只要调用一个函数，这些寄存器里的值就可能被改掉"，所以如果调用方以后还要用，编译器早就自动生成代码把它们存到栈上了。
- **被调用者保存寄存器（Callee-saved，`s0-s11`）+ 返回地址 `ra` + 栈指针 `sp`**：共 **14 个寄存器（`14 × 8 = 112` 字节）**。编译器指望被调用的函数返回时它们原封不动。

因为 `context_switch(prev, next)` 本身就是一次普通的 C 函数调用！调用方（`schedule_irqoff()`）已经由编译器自动处理好了 Caller-saved 寄存器，所以我们只需要手动保存/恢复这 **14 个寄存器**，就能完成一次完整的"时空穿越"！

### 2.3 每核就绪队列 `RunQueue` 与等待队列 `WaitQueueHead`

- **`RunQueue`**（按 64 字节缓存行 `CACHE_LINE_SIZE` 对齐，防止多核互相踩脏缓存）：包含 `TicketSpinLock lock`、侵入式双向链表 `runnable`、`idle_task`、`prev_to_finish`、`nr_running` 与单调递增水位线 `min_vruntime`。
- **`WaitQueueHead` / `WaitEntry`**：内置 `IrqSpinLock lock` 与等待者链表 `waiters`，既支持普通线程休眠唤醒，也预留了 `callback(entry, events)` 钩子（为第 8 课 `epoll` 复用）。

---

## 3. 关键代码逐段精读

### 3.1 `switch.S`：18 行汇编如何实现"换头术"（逐行白话注解）

RISC-V 汇编里只需要认识 4 条指令：`sd reg, offset(base)` 把寄存器存进内存（Store Doubleword，8 字节）；`ld reg, offset(base)` 从内存加载回寄存器（Load Doubleword）；`mv dst, src` 复制寄存器；`ret` 跳转到 `ra` 寄存器记录的返回地址。

```asm
# C++ 声明：void context_switch(CalleeContext* prev [参数在 a0], CalleeContext* next [参数在 a1]);
.global context_switch
context_switch:
    # --- 第一步：把“旧线程 prev”的 14 个现场寄存器存进 prev->ctx 结构体 ---
    sd ra,   0*8(a0)   # 保存返回地址 ra（下次切回 prev 时，就从这里继续往下执行！）
    sd sp,   1*8(a0)   # 保存旧线程的内核栈顶指针 sp（切栈的核心！）
    sd s0,   2*8(a0)   # 保存 s0 (也是帧指针 fp)
    sd s1,   3*8(a0)   # 保存 s1 .. s11 这 11 个被调用者保存寄存器
    sd s2,   4*8(a0)   #   (偏移量每次加 8 字节，与 C++ struct CalleeContext 一一对应)
    sd s3,   5*8(a0)
    sd s4,   6*8(a0)
    sd s5,   7*8(a0)
    sd s6,   8*8(a0)
    sd s7,   9*8(a0)
    sd s8,  10*8(a0)
    sd s9,  11*8(a0)
    sd s10, 12*8(a0)
    sd s11, 13*8(a0)

    # --- 第二步：从“新线程 next”的 next->ctx 结构体恢复 14 个现场寄存器 ---
    ld ra,   0*8(a1)   # 恢复新线程的返回地址 ra（若是首次运行的新线程，这里指向 kthread_trampoline）
    ld sp,   1*8(a1)   # 恢复新线程的栈指针 sp —— 从这一刻起，CPU 已经切换到了新线程的 16 KiB 栈上！
    ld s0,   2*8(a1)   # 恢复 s0（对新线程来说，kthread_create 提前把 Task* 藏在了 s0 里）
    ld s1,   3*8(a1)   # 恢复 s1 .. s11
    ld s2,   4*8(a1)
    ld s3,   5*8(a1)
    ld s4,   6*8(a1)
    ld s5,   7*8(a1)
    ld s6,   8*8(a1)
    ld s7,   9*8(a1)
    ld s8,  10*8(a1)
    ld s9,  11*8(a1)
    ld s10, 12*8(a1)
    ld s11, 13*8(a1)

    ret                # 跳转到刚恢复的 ra！CPU 毫无察觉地开始执行新线程的代码！

# --- 新创建的内核线程第一次被调度时，ra 指向这块“跳板” ---
.global kthread_trampoline
kthread_trampoline:
    mv   a0, s0                 # 把藏在 s0 里的 Task* 放进第 1 个函数参数寄存器 a0
    call kthread_start_wrapper  # 跳入 C++ 包装器：先收尾 prev，再开中断，最后执行 entry_fn(arg)
1:
    wfi                         # 正常不会返回；兜底休眠指令（Wait For Interrupt）
    j    1b                     # 死循环跳回标签 1
```

> **读懂它的顿悟瞬间**：如果 `next` 之前也是在 `schedule_irqoff()` 里调用 `context_switch()` 被切走的，那么它保存的 `ra` 正是 `context_switch()` 的下一行（即 `finish_task_switch()`）。所以执行 `ret` 后，CPU 就神奇地"从旧线程的调用点进去，从新线程当年的暂停点出来"！

### 3.2 EEVDF（Linux 6.6+ 默认调度算法）：兼顾公平与低延迟

老一代 CFS 只挑 `vruntime`（虚拟运行时间）最小的任务，但可能让短交互任务排在长计算任务后面。Linux 6.6 引入的 **EEVDF（Earliest Eligible Virtual Deadline First）**在 `pick_next_eevdf_locked()` 中用两步解决：
1. **虚拟时间缩放**：`calc_vdelta(real_ticks, weight) = (real_ticks * 1024 * 1024) / weight`。权重翻倍（`weight = 2048`）的任务，每跑 1 tick 虚拟时间只涨一半，相当于自动获得 2 倍 CPU 份额。
2. **资格判定（Lag）+ 最早虚拟截止时间（`vdeadline`）**：
   - 先算队列中所有就绪任务的加权平均虚拟时间 `avg_vruntime`；
   - 凡是 `t->vruntime <= avg_vruntime` 的任务（意味着它目前"吃亏了"，`lag >= 0`），就具备**调度资格（Eligible）**；
   - 在所有有资格的任务里，选出 `vdeadline` 最早的那个立刻执行！

### 3.3 时钟抢占与安全切换点

为什么不能直接在时钟中断 `on_timer_tick()` 里面切线程？因为中断可能打断正在持有锁的临界区。`minios` 遵循 Linux 的两阶段抢占设计：
1. `on_timer_tick()` 只做轻量记账：唤醒 `g_sleep_list` 中到期的休眠任务，累加 `cur->vruntime`，扣减 `cur->slice_remaining`；若归零则仅置标志位 `pcpu.need_resched = true`；
2. 等到 `trap_dispatch()` 退出最外层中断（`is_irq && cpu.irq_depth == 0 && cpu.need_resched`）时，再调用 `sched::preempt_schedule()` → `schedule_irqoff(true)` 完成真正切换。

### 3.4 工作窃取（`try_steal_task()`）与无丢唤醒（`sleep_until()`）

- **Work-Stealing**：当本地 `RunQueue` 为空时，扫描其他在线核找到 `nr_running` 最大的 `busiest`，用**非阻塞 `peer.lock.try_lock()`**（防止多核互相拿对方队列锁导致 AB-BA 死锁！）从队列**尾部**窃取 1 个任务（尾部任务往往缓存最冷，留热任务给原核）。
- **无丢唤醒模式（`sleep_until(wq, pred)`）**：
  ```cpp
  while (!pred()) {
      WaitEntry entry{};
      prepare_to_wait(wq, &entry); // ① 先在持锁下把自己设为 Sleeping 并挂入等待队列
      if (pred()) {                // ② 再次检查条件！防止唤醒恰好发生在 ① 之前
          finish_wait(wq, &entry);
          break;
      }
      schedule_sleep();            // ③ 只有状态仍为 Sleeping 时才真正切走
      finish_wait(wq, &entry);
  }
  ```

---

## 4. 工程踩坑与设计权衡

1. **多核最致命竞态：为什么绝不能在 `context_switch()` 之前把 `prev` 放回就绪队列？**
   试想如果 CPU 0 在调用 `context_switch(&prev->ctx, &next->ctx)` **之前**就把 `prev` 放进了 `RunQueue`：此时 CPU 0 还踩在 `prev` 的内核栈上执行最后几条指令！就在这几纳秒内，CPU 1 可能通过 Work-Stealing 把 `prev` 偷走并加载运行——**两颗 CPU 同时在同一个 `prev` 栈上读写函数变量，瞬间把栈帧踩烂、随机崩溃！**
   **正解**：引入 `rq.prev_to_finish` 与 `Task::on_cpu` 原子标志，直到 `context_switch()` 完毕、CPU 0 已经稳稳踩在 `next` 的栈上后，才在 `finish_task_switch()`（新线程则在 `kthread_start_wrapper()` 第一行）里把 `prev->on_cpu = false` 并重新入队！另一核心若偷到了还没来得及收尾的任务，也会先 `while (next->on_cpu.load(Acquire))` 礼貌等那几纳秒。
2. **`state_lock` 彻底消灭"丢唤醒（Lost Wakeup）"与"重复入队（Double Enqueue）"**：
   当任务 A 在 CPU 0 上准备休眠（`state = Sleeping`，尚未切走，`on_cpu == true`），同时 CPU 1 调用 `wake_up_task(A)`：在 `A->state_lock` 保护下，CPU 1 把 `A->state` 改回 `Runnable`，但看到 `A->on_cpu == true` 就**不立即入队**；随后 CPU 0 无论是走到 `schedule_sleep()` 还是 `finish_task_switch()`，都会在同一个 `state_lock` 下看到 `state == Runnable` 并把它精确入队一次——既不丢唤醒，也不可能入队两次把链表搞成环！
3. **跨核入队为何要发一次 `sbi::send_ipi(target)`？**
   空闲的从核在 `secondary_sched_loop()` 中执行 `arch::wfi()`（Wait For Interrupt，低功耗停机等待中断）。如果不发 IPI，空闲从核就要傻等到下一个 10 ms 时钟滴答才醒来干活；发一发 IPI 能在微秒级瞬间叫醒目标核领任务。
4. **为什么 `wait_pid()` 回收僵尸进程前必须等 `!target->on_cpu.load(Acquire)`？**
   僵尸任务在 `exit_current()` 中将 `state = Zombie` 后还要再执行几条指令才能通过 `context_switch()` 彻底离开自己的内核栈。父进程若只看 `state == Zombie` 就立刻 `buddy::free_pages(target->kstack_base)`，就会把子进程脚下正在用的栈给抽掉！

---

## 5. 与真实 Linux 6.x 内核源码对照

| 机制 | `minios` 实现 | Linux 6.x 对应源码 | 忠实度与教学简化 |
| :--- | :--- | :--- | :--- |
| **任务描述符** | `struct Task` (`sched/task.hpp`) | `struct task_struct` (`include/linux/sched.h`) | 核心字段（状态、权重、`vruntime`/`vdeadline`、内核栈、`state_lock`、`on_cpu`）与 Linux 一一对应。 |
| **底层汇编切换** | `context_switch()` (`sched/switch.S`) | `__switch_to()` (`arch/riscv/kernel/entry.S`) | 同为保存/恢复 14 个 Callee-saved 寄存器 + `ra`/`sp`；Linux 额外处理浮点寄存器（FPU/Vector 懒保存）与 `tp` 切换。 |
| **切后收尾协议** | `finish_task_switch()` (`sched/sched.cpp`) | `finish_task_switch()` (`kernel/sched/core.c`) | 防跨核共栈竞态的 `on_cpu` + `prev_to_finish` 机制完全忠实于 Linux SMP 调度器核心设计。 |
| **公平调度算法** | `pick_next_eevdf_locked()` | `pick_eevdf()` (`kernel/sched/fair.c`) | 忠实实现加权 `avg_vruntime`、`lag >= 0` 资格判定与最早 `vdeadline` 选择；Linux 用增强红黑树（Augmented RB-Tree）将选人复杂度做到 $O(\log N)$，`minios` 用双向链表以保持代码极简直观。 |
| **条件等待队列** | `WaitQueueHead` + `sleep_until()` | `wait_queue_head_t` + `wait_event()` (`kernel/sched/wait.c`) | "先改状态入队 → 二次验条件 → 休眠"三步曲及持锁回调机制（`__wake_up_common`）与 Linux 同构。 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验

```bash
# 1. 切换到第 4 课并查看相对第 3 课的增量代码
git checkout lesson-04
git diff --stat lesson-03..lesson-04

# 2. 在 4 核 QEMU 上运行调度器、抢占、WaitQueue 与定时休眠验收测试
make clean && make build && make test-p4
```

### GDB 观察点

启动 4 核调试 `make debug SMP=4`，连接 GDB：

```gdb
target remote :1234
b context_switch
c
# 1) 在第一次上下文切换处停下，对比 prev(a0) 与 next(a1) 两个现场
p *(sched::CalleeContext*)$a0
p *(sched::CalleeContext*)$a1
# 若 next 是新创建的内核线程，next->ra 应指向 kthread_trampoline，next->s0 是 Task*
x/i ((sched::CalleeContext*)$a1)->ra
p ((sched::Task*)(((sched::CalleeContext*)$a1)->s0))->name

# 2) 单步执行完 ld sp, 1*8(a1) 和 ret，观察 sp 瞬间切到新内核栈并落入跳板函数
si 30
info registers pc sp ra
```

### 思考题

1. 假如 `sched::kthread_create()` 创建新线程后，`kthread_start_wrapper()` 里面**忘记调用 `arch::enable_irq()`**，系统会出现什么怪现象？提示：回想 `schedule_irqoff()` 是在关中断状态下进入 `context_switch()` 的。
2. 在 `try_steal_task()` 中，为什么必须调用非阻塞的 `peer.lock.try_lock()` 而不是阻塞的 `peer.lock.lock()`？如果 CPU 0 拿着 `rq[0].lock` 想去偷 `rq[1]`，同时 CPU 1 拿着 `rq[1].lock` 想去偷 `rq[0]`，会发生什么？
3. 在 `sched::run_selftests()` 中，6 个 `cpu_worker` 的权重分别设为 `2048`（偶数号）和 `512`（奇数号），相差 4 倍。请结合 `calc_vdelta()` 公式推算：当两个任务都运行了相同的 10 个真实时钟滴答后，它们的 `vruntime` 各增加了多少？在持续 CPU 密集竞争下，权重 2048 的任务获得的 CPU 时间片大约是权重 512 任务的多少倍？
