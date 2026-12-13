# Lesson 04：多核抢占式调度器（switch.S / Per-CPU RunQueue / EEVDF-CFS / WaitQueue / Work-Stealing）

> - **Git 标签**：`lesson-04`
> - **核心文件**：`kernel/sched/switch.S`、`kernel/sched/include/sched/task.hpp`、`kernel/sched/include/sched/sched.hpp`、`kernel/sched/sched.cpp`
> - **对标 Linux 6.x 源码**：`arch/riscv/kernel/entry.S`（`__switch_to`）、`kernel/sched/core.c`、`kernel/sched/fair.c`（EEVDF）、`kernel/sched/wait.c`
> - **本课验收命令**：`make clean && make build && make test-p4`

---

## 1. 为什么需要这一层？（问题与架构）

线程在函数内部暂停，需要保留调用链、局部变量和继续执行的指令位置。第 3 课让各个 hart 执行派发的工作，本课让同一个 hart 在多条调用链之间切换。

先区分三个动作。时钟给当前任务记账，片耗尽时提出重调度请求。调度器选择下一位，可能仍是当前任务。只有换人时，汇编才切换内核栈。

```mermaid
flowchart LR
    T["时钟记账"] -->|"片用尽"| P["退出时调度"]
    P --> R["本地选择"]
    R -->|"无候选"| W["尝试窃取"]
    R -->|"选中"| S["换栈并收尾"]
    W -->|"成功"| S
    W -->|"失败"| I["留任或空闲"]
```

---

## 2. 核心数据结构与硬件协议

### 2.1 线程控制块 `struct Task` 与四态状态机（`kernel/sched/include/sched/task.hpp`）

在软件世界里，一个"线程"并不是什么神秘硬件，本质上就是堆上的一个 `Task` 结构体 + 一块 **16 KiB 独立内核栈**（`KSTACK_ORDER = 2`，即 2² × 4 KiB）：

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
    u64 weight = 1024;        // 权重决定虚拟时间的增速
    u64 vruntime = 0;         // 虚拟运行时间（衡量“已经享受了多少 CPU 份额”）
    u64 vdeadline = 0;        // 虚拟截止时间 = vruntime + calc_vdelta(slice, weight)
    u64 slice_ticks = 2;      // 单次时间片（2 ticks = 20 ms）
    u64 slice_remaining = 2;  // 剩余时间片

    CalleeContext ctx{};      // 切换时保存的 14 个关键 CPU 寄存器（112 字节）
    paddr_t kstack_base;      // 16 KiB 独立内核栈底
    u64 kstack_top;           // 16 KiB 独立内核栈顶（栈从高地址向低地址生长）

    lib::Atomic<bool> on_cpu{false}; // 该任务是否正在某颗 CPU 上使用它的栈
};
```

### 2.2 为什么 `CalleeContext` 只需要保存 14 个寄存器而不是全部 32 个？

调用者不能依赖 `t0..t6` 和 `a0..a7` 跨函数调用保持。编译器可以把仍需使用的值留在栈中、移入其他寄存器或重新计算。普通调用返回时需要恢复 `s0..s11` 和 `sp`。切换还要记住继续执行的位置，因此另外保存 `ra`。这 14 个整数槽位共 112 字节。

新线程第一次用 `ret` 进入跳板。老线程恢复到原先调用点的下一条机器指令，可能先执行函数尾声，之后才到 `finish_task_switch`。若从时钟中断返回，还有外层 288 字节陷入帧保护被打断的现场。

### 2.3 每核就绪队列 `RunQueue` 与等待队列 `WaitQueueHead`

- **`RunQueue`**（按 64 字节缓存行 `CACHE_LINE_SIZE` 对齐，防止多核互相踩脏缓存）：包含 `TicketSpinLock lock`、侵入式双向链表 `runnable`、`idle_task`、`prev_to_finish`、`nr_running` 与单调递增水位线 `min_vruntime`。
- **`WaitQueueHead` / `WaitEntry`**：内置 `IrqSpinLock lock` 与等待者链表 `waiters`，既支持普通线程休眠唤醒，也预留了 `callback(entry, events)` 钩子（为第 8 课 `epoll` 复用）。

---

## 3. 关键代码逐段精读

### 3.1 `switch.S`：14 次存储、14 次加载与一次返回

RISC-V 汇编里只需要认识 4 条指令：`sd reg, offset(base)` 把寄存器存进内存（Store Doubleword，8 字节）；`ld reg, offset(base)` 从内存加载回寄存器（Load Doubleword）；`mv dst, src` 复制寄存器；`ret` 跳转到 `ra` 寄存器记录的返回地址。

```asm
# C++ 声明：void context_switch(CalleeContext* prev [参数在 a0], CalleeContext* next [参数在 a1]);
.global context_switch
context_switch:
    # --- 第一步：把“旧线程 prev”的 14 个现场寄存器存进 prev->ctx 结构体 ---
    sd ra,   0*8(a0)   # 保存返回地址 ra（下次恢复到调用点之后）
    sd sp,   1*8(a0)   # 保存旧线程暂停时的栈指针 sp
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
fallback:
    wfi                         # 正常不会返回；兜底休眠指令（Wait For Interrupt）
    j    fallback               # 回到等待指令
```

> **在调试器中验证**　先检查返回地址处的指令。配套实验中老线程先从栈上加载外层返回地址，撤销当前栈帧，再用尾跳转进入切换收尾函数。

### 3.2 本课的 EEVDF 资格窗口

对照 Linux v6.6 的 `pick_eevdf`，先把本课的简化规则算清楚。
1. 每拍增加 `1024 * 1024 / weight`。每拍取整后再相加，与整片只取整一次可能有差异。
2. **窗口资格与最早截止期**
   - 计算等待链表的最小虚拟时间 `min_vr`，当前任务尚未回队。
   - 候选须满足 `t->vruntime <= min_vr + 2048`。加权平均判定见第 18 课。
   - 在所有有资格的任务里，选出 `vdeadline` 最早的那个立刻执行！

### 3.3 时钟抢占与安全切换点

退出最外层中断时才检查调度请求。此时仍要确认被打断的代码允许抢占。中断深度无法单独回答线程是否持锁。
1. `on_timer_tick()` 负责扫描与记账：唤醒 `g_sleep_list` 中到期的休眠任务，累加 `cur->vruntime`，扣减 `cur->slice_remaining`；若归零则仅置标志位 `pcpu.need_resched = true`；
2. 等到 `trap_dispatch()` 退出最外层中断（`is_irq && cpu.irq_depth == 0 && cpu.need_resched`）时，再调用 `sched::preempt_schedule()` → `schedule_irqoff(true)` 完成真正切换。

### 3.4 工作窃取（`try_steal_task()`）与条件复查（`sleep_until()`）

- **Work-Stealing**。本核已释放本地队列锁，才尝试获取其他核的锁。若 `peer.lock.try_lock()` 失败就放弃这次窃取。拿到锁后必须再检查队列是否为空，因为选目标时的负载可能已过时。
- **等待条件复查（`sleep_until(wq, pred)`）**：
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

1. **在哪个时刻可以重新使用旧栈？**
   首先由新栈上的收尾代码把仍可运行的普通任务放回队列，然后清除旧任务的 `on_cpu` 标志。其他核摘走任务后仍要等这次发布。检查 `try_lock` 时，还要确认获取操作读取了上一位持锁者发布的同一个原子对象。
2. **谁能把任务从 Sleeping 送回队列？**
   本课的 `wake_up_task` 检查状态后调用 `enqueue_task`。若两个核同时观察到 Sleeping，如何避免重复入队？请对照第 10 课引入的 `state_lock`。条件检查和等待者登记之间漏掉唤醒，是需要另行解决的问题。
3. **跨核入队为何要发一次 `sbi::send_ipi(target)`？**
   IPI 能让空闲核有机会返回循环检查队列。第 04 课的软件中断处理器本身没有设置重调度标志，普通计算线程不保证立刻被抢占。
4. **为什么 `wait_pid()` 回收僵尸进程前必须等 `!target->on_cpu.load(Acquire)`？**
   僵尸任务在 `exit_current()` 中将 `state = Zombie` 后还要再执行几条指令才能通过 `context_switch()` 彻底离开自己的内核栈。父进程若只看 `state == Zombie` 就立刻 `buddy::free_pages(target->kstack_base)`，就会把子进程脚下正在用的栈给抽掉！

---

## 5. 与真实 Linux 6.x 内核源码对照

| 机制 | `minios` 实现 | Linux 6.x 对应源码 | 忠实度与教学简化 |
| :--- | :--- | :--- | :--- |
| **任务描述符** | `struct Task` | `struct task_struct` | 对照运行状态、权重、内核栈与上下文。 |
| **底层汇编切换** | `context_switch()` (`sched/switch.S`) | `__switch_to()` (`arch/riscv/kernel/entry.S`) | 整数上下文共 14 个槽位，已含返回地址和栈指针。对比两者如何使用 `tp` 切换。 |
| **切后收尾协议** | `finish_task_switch()` (`sched/sched.cpp`) | `finish_task_switch()` (`kernel/sched/core.c`) | 防跨核共栈竞态的 `on_cpu` + `prev_to_finish` 机制可与 Linux 的切后交接比较。 |
| **调度算法** | `pick_next_eevdf_locked()` | `kernel/sched/fair.c` | 本课在最小值窗口内选最早截止期，比较之前要先核对候选集合。 |
| **条件等待队列** | `WaitQueueHead` + `sleep_until()` | `wait_queue_head_t` + `wait_event()` (`kernel/sched/wait.c`) | 比较条件复查与等待节点的生命期。本课先释放等待队列锁，再调用回调。 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验

```bash
# 1. 在干净副本中切换到第 4 课，查看增量代码
git checkout lesson-04
git diff --stat lesson-03..lesson-04

# 2. 在 4 核 QEMU 上运行调度器、抢占、WaitQueue 与定时休眠验收测试
make clean && make build && make test-p4
```

### GDB 观察点

单核调试使用 `make debug SMP=1`，连接 GDB：

```gdb
target remote :1234
b *context_switch
c
# 1) 在第一次上下文切换处停下，对比 prev(a0) 与 next(a1) 两个现场
p *(sched::CalleeContext*)$a0
p *(sched::CalleeContext*)$a1
# 若 next 是新创建的内核线程，next->ra 应指向 kthread_trampoline，next->s0 是 Task*
x/i ((sched::CalleeContext*)$a1)->ra
p ((sched::Task*)(((sched::CalleeContext*)$a1)->s0))->name

# 2) 从第一条 sd 开始，前 16 条包含全部保存和 ld ra、ld sp
si 16
info registers sp ra
# 再执行 12 条加载和 ret。新线程到跳板，老线程回到调用点之后。
si 13
info registers pc sp ra
```

### 思考题

1. 假如 `sched::kthread_create()` 创建新线程后，`kthread_start_wrapper()` 里面**忘记调用 `arch::enable_irq()`**，系统会出现什么怪现象？提示：回想 `schedule_irqoff()` 是在关中断状态下进入 `context_switch()` 的。
2. 在 `schedule_irqoff` 中找出释放本核队列锁的语句。如果把它移到窃取之后，并把对端的尝试加锁改成阻塞加锁，两个核能否互相等待？画出每个核已持有和等待的锁。
3. 单核上只保留两个持续计算且不主动让出的线程，权重为 2048 和 512。每片两拍，刚运行的任务要到换栈后才能回队。能否连选两片？从教材仓库根目录运行 `python3 scripts/book_labs.py 04`。两线程得到 100、100 拍，加一个权重 512 的线程后得到 100、50、50 拍。请用候选集合解释上限。

### 在临时内核中核对现场

在本版仓库根目录运行 `python3 scripts/book_sched.py`。两组实验都使用单核。只有抢占实验打开定时器，定时批次实验直接调用记账函数。

| 记录 | 应当核对的关系 |
| --- | --- |
| fresh、land、join | 四次换栈，保存的返回点相同。首次进入新线程使用预置跳板。退出码 73，再次查询得到 −1。 |
| freeze、back | 原栈指针减陷入帧地址等于 288。两拍后原循环仍能读到 a3 和 t2 的记号。 |
| early | 等待者登记后提前收到通知。当前任务仍在执行，却已经进入就绪链。 |
| all、due | 33 个普通等待者中，广播遗漏 1 个。定时路径按 16、16、1 完成扫描。 |
| group、hooks | 65 个普通任务分三轮就绪。持久回调要另测，原版连续通知两次仍未访问第 33 个回调。 |

脚本会单独报告补唤醒数。分批对照限于没有新加入和并发撤销的普通等待者，不能直接套用到持久订阅。
