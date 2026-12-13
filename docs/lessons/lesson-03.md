# Lesson 03：4 核 SMP 启动与并发同步（OpenSBI HSM / TicketLock / SeqLock / RCU / PerCpuCounter / SBI IPI）

> - **Git 标签**：`lesson-03`
> - **核心文件**：`kernel/arch/riscv64/boot/entry.S`、`kernel/arch/riscv64/smp.cpp`、`kernel/arch/riscv64/include/arch/smp.hpp`、`kernel/lib/include/lib/atomic.hpp`、`kernel/sync/include/sync/spinlock.hpp`、`kernel/sync/include/sync/seqlock.hpp`、`kernel/sync/include/sync/percpu_counter.hpp`、`kernel/sync/rcu.cpp`、`kernel/sync/include/sync/rcu.hpp`
> - **对标 Linux 6.x 源码**：`arch/riscv/kernel/smpboot.c`、`include/asm-generic/qspinlock.h`、`lib/percpu_counter.c`、`include/linux/seqlock.h`、`kernel/rcu/tree.c`
> - **本课验收命令**：`make clean && make build && make test-p3`

---

## 1. 为什么需要这一层？（问题与架构）

单核时关掉本核中断可以阻止本级中断重入。四核系统中，其他核仍可继续读写同一内存。本课分别验证任务发布、共享页表同步、计数与指针回收。

对于没有接触过底层硬件的软件开发者，进入多核内核前必须先理解三个颠覆直觉的硬件真相：
- **从核开机时都在"睡觉"**：QEMU 即使给了 `-smp 4`，通电后 OpenSBI 也只放行 **1 颗主核（Boot Hart，通常是 CPU 0）**进入 `_start`，其余 3 颗从核（Secondary Harts）都停在固件里休眠。主核必须通过 OpenSBI 的 **HSM（Hart State Management，核心状态管理）** 扩展发"起床号"，把它们一一叫醒并引到 `secondary_entry`。
- **缓存行与伪共享**。按 64 字节一致性粒度建模，若两个核反复写同一行的不同字段，也可能争用该行的写权限。本课按 64 字节对齐每核记录。真实行长、协议与性能要在目标机器上确认。
- **内存顺序**。发布者先准备数据，再用 Release 发布标记。读者用 Acquire 读到这次发布，才能沿同步关系使用先前的数据。普通 volatile 不能替代原子操作和跨核同步。

```mermaid
sequenceDiagram
    participant BSP as "本例主核 CPU 0"
    participant SBI as "OpenSBI 固件 (HSM / sPI)"
    participant AP as "从核 CPU 1..3 (Secondary Harts)"

    BSP->>SBI: "逐一调用 sbi::hart_start(hart, &secondary_entry, hart)"
    SBI-->>AP: "在 S-Mode 唤醒从核 (MMU=关闭, a0=hartid, a1=cpu_index)"
    AP->>AP: "secondary_entry: 领本核 16KiB 栈, fp=0 -> secondary_main()"
    AP->>AP: "绑定 PerCpu(tp) -> 开启共享 Sv39 页表 -> 装 stvec & 开 IPI"
    AP-->>BSP: "发布 g_cpu_online[i]=true (Release), g_online_count++"
    BSP->>SBI: "核间打招呼: broadcast_ipi() -> sbi::send_ipi(mask)"
    SBI-->>AP: "触发软件中断 IRQ_S_SOFT -> trap_dispatch -> smp::on_ipi()"
```

---

## 2. 核心数据结构与硬件协议

### 2.1 `lib::Atomic<T>`（`kernel/lib/include/lib/atomic.hpp`）

封装 LLVM/GCC 内建原子原语（`__atomic_load_n` / `__atomic_store_n` / `__atomic_fetch_add` / `__atomic_compare_exchange_n`），直接编译为 RISC-V 原子内存指令（`amoadd`/`lr.d`/`sc.d`）与硬件屏障 `fence`，提供 5 种 `MemoryOrder`：`Relaxed`、`Acquire`、`Release`、`AcqRel`、`SeqCst`。

### 2.2 四大同步原语的生活类比与底层结构

选择原语之前，先明确需要保护的是修改过程、统计误差、多个字段的一致性，还是对象生命周期。

| 同步原语 | 生活类比 | 核心字段 | 读侧开销 | 典型用途 |
| :--- | :--- | :--- | :--- | :--- |
| **`TicketSpinLock`** (`spinlock.hpp`) | **银行取号机**：进门抽号，屏幕叫到谁谁办事，先来先得绝不插队 | `Atomic<u32> next_ticket_`, `serving_ticket_` | 需取号自旋 | 短临界区互斥，FIFO 公平防饿死（`IrqSpinLock` 先关中断防中断重入死锁） |
| **`PerCpuCounter`** (`percpu_counter.hpp`) | **各窗口各记小本子**：局部变化的绝对值达到 32 时合并 | `Atomic<i64> global_` + `alignas(64) LocalSlot locals_[8]` | 近似读 $O(1)$；写者停下后 `sum()` 扫 8 个槽 | 高频统计（页数、发包数），减少共享计数更新 |
| **`SeqLock`** (`seqlock.hpp`) | **带奇偶版本号的公告栏**：改公告前把版本号 +1 变奇数，改完再 +1 变偶数；路人抄完对比版本号没变就放心走人 | `IrqSpinLock lock_` + `Atomic<u64> seq_` | **零锁零写**（偶遇写冲突就重抄） | 多字段小结构读多写少（如系统时钟、目录项校验） |
| **`RCU`** (`rcu.cpp`) | **餐厅换新菜单**：厨师印好新菜单挂上墙，绝不立刻撕旧菜单，而是等正在看旧菜单的客人都吃完离席（**宽限期 Grace Period**）再销毁旧菜单 | `Atomic<u64> g_global_epoch{1}` + 每核 `alignas(64) RcuCpuState { nesting, observed_epoch }` | 写本核槽，读全局纪元与共享指针 | 动态指针热替换（路由表、配置、VFS 路径查找） |

### 2.3 OpenSBI 核间通信协议（`kernel/arch/riscv64/sbi.cpp`）

- **HSM 拉起从核**：`sbi::hart_start(hartid, start_addr, opaque)`（`EID_HSM = 0x0048534D`）；
- **IPI 核间中断（拍另一颗核的肩膀）**：`sbi::send_ipi(hart_mask, hart_mask_base)`（`EID_IPI = 0x00735049`），使目标核触发 `IRQ_S_SOFT`；目标核在 `on_ipi()` 中执行 `csrc sip, SIE_SSIE` 熄灭挂起灯；
- **远程 TLB 冲刷**：`sbi::remote_sfence_vma(hart_mask, base, start_va, size)`（`EID_RFNC = 0x52464E43`），当主核修改了共享页表时通知其他核一起清掉旧 TLB 缓存。

---

## 3. 关键代码逐段精读

### 3.1 `entry.S` 的 `secondary_entry`（逐行白话注解）与 `secondary_main()`

为什么从核不能直接跳主核的 `_start`？因为 `_start` 会把 `.bss` 全部清零，那样会把主核刚建好的 Buddy 页表和全局变量全毁掉！所以从核走独立入口：

```asm
.global secondary_entry
secondary_entry:
    # 1. 关闭 S 态分项中断，清除软件可写的挂起位
    csrw sie, zero
    csrw sip, zero

    # 2. 保存 OpenSBI HSM 传来的参数：a0 = hartid，a1 = opaque（主核传入的 cpu_index）
    mv   s1, a0
    mv   s2, a1
    li   t0, MAX_CPUS
    bgeu s1, t0, .Lpark        # 越界核号直接去休眠

    # 3. 领取自己专属的 16 KiB 启动栈（与主核完全互不重叠！）
    la   t0, __boot_stack_bottom
    addi t1, s1, 1             # t1 = hartid + 1
    li   t2, BOOT_STACK_SIZE   # t2 = 16384
    mul  t1, t1, t2
    add  sp, t0, t1            # sp = __boot_stack_bottom + (hartid + 1) * 16384

    mv   fp, zero              # 帧指针链封底
    mv   a0, s1                # 参数 1: hartid
    mv   a1, s2                # 参数 2: cpu_index
    mv   a2, sp                # 参数 3: boot_stack_top
    call secondary_main        # 跳入 C++ 从核初始化函数
    j    .Lpark
```

进入 `secondary_main()` 后，从核依次完成 4 步热身：① `init_percpu()` 绑定自己的 `tp`；② `mm::sv39::enable_kernel_paging()` 接入主核建好的同一张 Sv39 页表；③ `trap::init()` + `plic::init_hart()` + 开 `SIE_SSIE` + 开中断；④ 用 `Release` 宣布上线，进入任务派发循环（同时定期上报 `rcu::note_quiescent_state()`）。

### 3.2 `TicketSpinLock`：教科书级的 Release–Acquire 配对

```cpp
void lock() {
    u32 my_ticket = next_ticket_.fetch_add(1, lib::MemoryOrder::Relaxed); // 抽一张唯一号码牌
    while (serving_ticket_.load(lib::MemoryOrder::Acquire) != my_ticket) { // Acquire：叫到我之后，与释放该票号的操作建立同步
        arch::cpu_relax();
    }
}
void unlock() {
    u32 next = serving_ticket_.load(lib::MemoryOrder::Relaxed) + 1;
    serving_ticket_.store(next, lib::MemoryOrder::Release); // Release：向下一位获取者发布临界区的修改
}
```

### 3.3 `SeqLock`：零锁读与防"撕裂读（Torn Read）"

下方是原标签的读取流程。写者串行化并更新版本，读者复制候选值后复查。原课的普通载荷字段在并发读写时还存在 C++ 数据竞争问题，事后重试无法消除。配套探针对载荷使用原子字段。
```cpp
do {
    s = g_seqlock.read_begin(); // 若正在写(奇数)就原地小等，直到拿到一个偶数快照号
    snap.a = g_seq_data.a; snap.b = g_seq_data.b; snap.c = g_seq_data.c;
} while (g_seqlock.read_retry(s)); // 抄完回头核对版本号：若被改过，说明刚才可能抄花了，重来！
```

### 3.4 Epoch/静默态 RCU（`kernel/sync/rcu.cpp`）

- **读者**。最外层保存并关闭本核中断，记录观察到的纪元并发布嵌套深度。内层退出只减少深度。最外层退出才按原状态恢复中断。
- **写者**。发布新指针并推进纪元。逐核检查活动深度和观察纪元。只有在读者遵守借用期限、跨核顺序和在线集合等前提下，宽限期才提供回收依据。

---

## 4. 工程踩坑与设计权衡

1. **为什么 RVWMO 下 `volatile` 绝对不能当并发同步工具？**
   普通 volatile 不建立线程间先行关系。需要给共享状态设计同步协议，例如由读者获取写者发布的指针。
2. **RCU 登记与指针加载之间需要哪一种顺序？**
   分别检查读者发布活动标记后再取指针、写者发布指针并推进纪元后再扫描读者的顺序。用 `python3 scripts/book_labs.py 03` 查看当前构建对读侧操作的指令选择。混合内存序需要逐条证明，单次测试不能排除所有交错。
3. **为什么 `SeqLock` 读者临界区内严禁解引用指针？**
   即使指针原子读取，写者仍可能在读者解引用前释放对象。版本复查不能撤回已经发生的访问，必须另行保护目标生命周期。
4. **`IrqSpinLock` 为什么必须"先关中断再拿锁，先放锁再开中断"？**
   如果先拿到了自旋锁、还没来得及关中断，此时本核恰好来了一个时钟中断，中断处理程序又去抢同一把锁——由于本核卡在中断里永远退不回原来的解锁代码，就会形成**自己死等自己的单核自锁**！
5. **SLUB 毒化能证明宽限期正确吗？**
   旧对象释放后若被覆写，越过借用期限的读者有机会读到错误的校验和。一次通过也可能只是没有遇到那种时序。还要检查最后一次读取与回收之间的先后关系。

---

## 5. 与真实 Linux 6.x 内核源码对照

| 机制 | `minios` 实现 | Linux 6.x 对应源码 | 忠实度与教学简化 |
| :--- | :--- | :--- | :--- |
| **SMP 从核引导** | `arch::smp::init()` / `secondary_main()` (`smp.cpp`) | `arch/riscv/kernel/smpboot.c` (`cpu_ops_sbi.c`) | 同样调用 OpenSBI HSM `hart_start` 拉起从核；Linux 额外维护通用 `smp_call_function` 跨核 RPC 框架。 |
| **自旋锁** | `TicketSpinLock` | `ticket_spinlock` 与 `qspinlock` | 本课按票号交接，队首暂停会阻塞后继。对比排队锁的等待位置。 |
| **每核计数器** | `sync::PerCpuCounter` (`percpu_counter.hpp`) | `lib/percpu_counter.c` (`percpu_counter_add_batch`) | 对照局部更新、批量合并与汇总时的互斥范围。 |
| **顺序锁** | `sync::SeqLock` (`seqlock.hpp`) | `include/linux/seqlock.h` | 比较奇偶版本号、写侧串行化与读侧重试条件。 |
| **RCU** | `sync::rcu` (`sync/rcu.cpp`) | `kernel/rcu/tree.c` (`rcu_read_lock`, `synchronize_rcu`) | 本课演示读侧登记、指针发布与宽限期等待；Linux Tree RCU 额外用树状分组扩展到数千核心并支持异步 `call_rcu()`。 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验

```bash
# 1. 切换到第 3 课并查看相对第 2 课的增量代码
git checkout lesson-03
git diff --stat lesson-02..lesson-03

# 2. 在 4 核 QEMU (-smp 4) 上跑满全部并发压测（TicketLock / PerCpuCounter / SeqLock / RCU / SBI IPI）
make clean && make build && make test-p3
```

### GDB 观察点

使用 4 核模式启动调试：`make debug SMP=4`，连接 GDB：

```gdb
target remote :1234
b secondary_main
b arch::smp::on_ipi
c
# 1) 在 GDB 里查看 4 颗虚拟 CPU（每颗核表现为一个 GDB thread）
info threads
thread apply all info registers tp sp satp
# 在从核完成初始化后对照 tp 和栈区间，不用 GDB 线程号推断 hart 编号

# 2) 继续运行到主核广播 IPI，观察从核收到核间软件中断
c
p/x arch::smp::g_ipi_counts
```

### 思考题

1. 在 `TicketSpinLock::lock()` 中，如果把 `serving_ticket_.load(MemoryOrder::Acquire)` 错写成 `Relaxed`，在 4 核 RISC-V 真机上可能会发生什么隐蔽错误？提示：思考临界区里读共享变量 `g_locked_counter` 是否可能被乱序提前到获锁之前。
2. 写者发布新指针时，读者可能已经取得旧指针。画出读者最后一次使用旧对象和写者回收对象之间必须满足的顺序。
3. 四核暂停更新且折叠全部完成时，若每个本地槽都在 −31 到 31 之间，近似值最多差多少？折叠途中还能用这个界吗？

### 受控交错实验

运行 \`python3 scripts/book_smp.py\` 测试双核和四核。握手只固定一种次序，无法穷举弱内存序执行。

| 记录 | 核对的方法 |
| --- | --- |
| cpu | 比较各核 tp、sp、栈顶和 satp。每个核采样三轮，启动核可能不是 0。 |
| ipi | 两次请求期间暂时关闭目标核中断。pending=2 表示 bit 1 置位，不能解释成排队了两个事件。 |
| remote | 将同一个 4 KiB 叶子从一张物理页切换到另一张。检查固件返回和每颗核的 41、99 两轮读数。 |
| scan | 主核取完全局量就停，另一核完成第 32 次加一，再继续读本地槽。汇总读出 0，此前和此后的稳定值分别为 31、32。 |
| sequence | 用原子字段固定读取次序，先得到 1、6，再通过版本复查丢弃，重读得到 2、6。 |
| grace | 写者看见仍有旧读者才放行对方。先持有的对象值为 7，新读段取到 9。 |
