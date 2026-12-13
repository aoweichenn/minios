# Lesson 03：4 核 SMP 启动与现代无锁同步原语（OpenSBI HSM / TicketLock / SeqLock / RCU / PerCpuCounter / SBI IPI）

> - **Git 标签**：`lesson-03`
> - **核心文件**：`kernel/arch/riscv64/boot/entry.S`、`kernel/arch/riscv64/smp.cpp`、`kernel/arch/riscv64/include/arch/smp.hpp`、`kernel/lib/include/lib/atomic.hpp`、`kernel/sync/include/sync/spinlock.hpp`、`kernel/sync/include/sync/seqlock.hpp`、`kernel/sync/include/sync/percpu_counter.hpp`、`kernel/sync/rcu.cpp`、`kernel/sync/include/sync/rcu.hpp`
> - **对标 Linux 6.x 源码**：`arch/riscv/kernel/smpboot.c`、`include/asm-generic/qspinlock.h`、`lib/percpu_counter.c`、`include/linux/seqlock.h`、`kernel/rcu/tree.c`
> - **本课验收命令**：`make clean && make build && make test-p3`

---

## 1. 为什么需要这一层？（问题与架构）

在前面的单核（`-smp 1`）世界里，只要关掉中断，同一时刻整个系统就只有一行代码在跑，几乎不会有数据竞争。但现代服务器和手机动辄 4 核、16 核甚至 128 核（**SMP, Symmetric Multi-Processing 对称多处理**）：一旦启动 4 颗核（`-smp 4`），4 颗 CPU 会在同一纳秒同时修改同一个计数器、同一张页表或同一个对象指针！

对于没有接触过底层硬件的软件开发者，进入多核内核前必须先理解三个颠覆直觉的硬件真相：
- **从核开机时都在"睡觉"**：QEMU 即使给了 `-smp 4`，通电后 OpenSBI 也只放行 **1 颗主核（Boot Hart，通常是 CPU 0）**进入 `_start`，其余 3 颗从核（Secondary Harts）都停在固件里休眠。主核必须通过 OpenSBI 的 **HSM（Hart State Management，核心状态管理）** 扩展发"起床号"，把它们一一叫醒并引到 `secondary_entry`。
- **缓存行（Cache Line = 64 字节）与伪共享（False Sharing）**：CPU 嫌内存条太慢，每颗核都自带高速缓存，且**每次按 64 字节一整块同步**。如果把 CPU 0 的计数器和 CPU 1 的计数器紧紧挨着放进同一块 64 字节里，就像**两位编辑合用同一页纸记账**：哪怕各自只改自己的那一行，每次一写字都要逼对方重印整页纸——多核并发性能会暴跌几十倍！解决办法是强制按 `alignas(64)` 分纸隔开。
- **RISC-V 弱内存模型（RVWMO）**：很多人以为代码按第 1 行、第 2 行写，别的 CPU 看到的就一定先 1 后 2。错了！为了压榨性能，现代 RISC-V CPU 内部有乱序执行和**写缓冲（Store Buffer，相当于寄信前的草稿箱）**，没有关联的读写可能乱序送达主内存！C/C++ 的 `volatile` 只管编译器、**管不住 CPU 硬件乱序**；必须用 `lib::Atomic<T>` 配合 **`Release`（发布屏障：把草稿箱全寄出去再发信号）** 和 **`Acquire`（获取屏障：收到信号后再拆后续包裹）** 才能建立严格的跨核可见顺序！

```mermaid
sequenceDiagram
    participant BSP as "主核 CPU 0 (Boot Hart)"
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

不同读写比例的场景如果全用一把粗暴自旋锁，多核扩展性会瞬间崩盘。Linux 内核（以及 `minios`）按场景分层设计了 4 种武器：

| 同步原语 | 生活类比 | 核心字段 | 读侧开销 | 典型用途 |
| :--- | :--- | :--- | :--- | :--- |
| **`TicketSpinLock`** (`spinlock.hpp`) | **银行取号机**：进门抽号，屏幕叫到谁谁办事，先来先得绝不插队 | `Atomic<u32> next_ticket_`, `serving_ticket_` | 需取号自旋 | 短临界区互斥，FIFO 公平防饿死（`IrqSpinLock` 先关中断防中断重入死锁） |
| **`PerCpuCounter`** (`percpu_counter.hpp`) | **各窗口各记小本子**：每满 32 笔才往总账汇总一次 | `Atomic<i64> global_` + `alignas(64) LocalSlot locals_[8]` | 近似读 $O(1)$；精确 `sum()` 扫 8 核 | 高频统计（页数、发包数），消除跨核争抢 |
| **`SeqLock`** (`seqlock.hpp`) | **带奇偶版本号的公告栏**：改公告前把版本号 +1 变奇数，改完再 +1 变偶数；路人抄完对比版本号没变就放心走人 | `IrqSpinLock lock_` + `Atomic<u64> seq_` | **零锁零写**（偶遇写冲突就重抄） | 多字段小结构读多写少（如系统时钟、目录项校验） |
| **`RCU`** (`rcu.cpp`) | **餐厅换新菜单**：厨师印好新菜单挂上墙，绝不立刻撕旧菜单，而是等正在看旧菜单的客人都吃完离席（**宽限期 Grace Period**）再销毁旧菜单 | `Atomic<u64> g_global_epoch{1}` + 每核 `alignas(64) RcuCpuState { nesting, observed_epoch }` | **零锁、不碰共享缓存行** | 动态指针热替换（路由表、配置、VFS 路径查找） |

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
    # 1. 同样先关闭所有中断，清零 sscratch（标记正在 S-Mode）
    csrw sie, zero
    csrw sip, zero
    csrw sscratch, zero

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
    while (serving_ticket_.load(lib::MemoryOrder::Acquire) != my_ticket) { // Acquire：叫到我之后，保证看见前任的所有写入！
        arch::cpu_relax();
    }
}
void unlock() {
    u32 next = serving_ticket_.load(lib::MemoryOrder::Relaxed) + 1;
    serving_ticket_.store(next, lib::MemoryOrder::Release); // Release：保证临界区修改全部落盘后，再把叫号屏 +1！
}
```

### 3.3 `SeqLock`：零锁读与防"撕裂读（Torn Read）"

如果一个结构体有 `(a, b, c)` 三个字段，写者改到一半时读者冲进来，就会读到"新的 `a` + 旧的 `b`"（即撕裂读）。`SeqLock` 让写者进入时把偶数 `seq_` 变奇数、退出时再变偶数；读者完全不加锁，只需：
```cpp
do {
    s = g_seqlock.read_begin(); // 若正在写(奇数)就原地小等，直到拿到一个偶数快照号
    snap.a = g_seq_data.a; snap.b = g_seq_data.b; snap.c = g_seq_data.c;
} while (g_seqlock.read_retry(s)); // 抄完回头核对版本号：若被改过，说明刚才可能抄花了，重来！
```

### 3.4 Epoch/静默态 RCU（`kernel/sync/rcu.cpp`）

- **读者**：`read_lock()` 在最外层关中断（防被抢占卡住宽限期），`Acquire` 记下当前全局纪元 `observed_epoch = g_global_epoch`，再以 `SeqCst` 将本核 `nesting` 置 1；用 `rcu::dereference()` 读指针，退出时清零 `nesting` 并恢复中断。**全程不碰全局锁，不写共享变量！**
- **写者**：先构造全新对象 `next_cfg` → `assign_pointer(g_rcu_cfg, next_cfg)`（`Release` 发布）→ 调用 `sync::rcu::synchronize()`：将 `g_global_epoch` 原子加 1 得到 `target_epoch`，然后挨个检查其他在线核——只要某核 `nesting == 0`（没在读旧菜单）**或** `observed_epoch >= target_epoch`（已经开始看新菜单了），它就绝不可能再持有 `old_cfg`。等全部核通过后，`delete old_cfg` 安全释放！

---

## 4. 工程踩坑与设计权衡

1. **为什么 RVWMO 下 `volatile` 绝对不能当并发同步工具？**
   `volatile` 只告诉编译器"别优化掉这条读写"，在 RISC-V 弱内存模型硬件上**不发射任何 `fence` 屏障指令**。写者写完 `next_cfg->checksum` 再写 `g_rcu_cfg = next_cfg`，硬件完全可能让指针先对 CPU 1 可见、字段后可见，导致 CPU 1 读出垃圾校验和！必须靠 `Release` + `Acquire` 硬件语义兜底。
2. **为什么 RCU 的 `nesting` 读写必须升级到 `SeqCst`（全内存屏障）？**
   这是著名的 **Dekker Store-Load 重排坑**：读者先写 `st.nesting = 1` 再读全局指针；写者先改全局指针和 `g_global_epoch` 再读 `st.nesting`。如果两侧只用 `Release`/`Acquire`，CPU 写缓冲允许把 Store 延迟到 Load 后面——写者可能误判 `nesting == 0` 提前 `delete old_cfg`，而读者同一时刻正拿着 `old_cfg`！双侧 `SeqCst` 发射完整 `fence rw, rw`，彻底堵死该窗口。
3. **为什么 `SeqLock` 读者临界区内严禁解引用指针？**
   因为读到一半遇到并发写时，你拿到的指针可能是高 32 位新、低 32 位旧的畸形野地址；一旦在 `read_retry()` 之前解引用它，CPU 立刻触发 Page Fault 宕机！`SeqLock` 只适合纯数值结构体，动态指针热更新必须用 RCU。
4. **`IrqSpinLock` 为什么必须"先关中断再拿锁，先放锁再开中断"？**
   如果先拿到了自旋锁、还没来得及关中断，此时本核恰好来了一个时钟中断，中断处理程序又去抢同一把锁——由于本核卡在中断里永远退不回原来的解锁代码，就会形成**自己死等自己的单核自锁**！
5. **SLUB `0x6B` 毒化是验证 RCU 的最佳照妖镜**：
   在 `smp.cpp` 的 4 核 RCU 压测中，主核调用 `synchronize()` 后立刻 `delete old_cfg`，SLUB 会瞬间把释放内存刷满 `0x6B`。只要宽限期逻辑有半点竞态漏网，其他 3 颗核上的并发读者立刻就会算错 `checksum` 触发断言失败！

---

## 5. 与真实 Linux 6.x 内核源码对照

| 机制 | `minios` 实现 | Linux 6.x 对应源码 | 忠实度与教学简化 |
| :--- | :--- | :--- | :--- |
| **SMP 从核引导** | `arch::smp::init()` / `secondary_main()` (`smp.cpp`) | `arch/riscv/kernel/smpboot.c` (`cpu_ops_sbi.c`) | 同样调用 OpenSBI HSM `hart_start` 拉起从核；Linux 额外维护通用 `smp_call_function` 跨核 RPC 框架。 |
| **公平自旋锁** | `sync::TicketSpinLock` (`spinlock.hpp`) | 经典 `ticket_spinlock`（Linux 4.x+ 升级为 `qspinlock`/MCS） | 均保障 FIFO 公平；后续 Lesson 18 已进一步实现 64B 对齐 `McsSpinLock` 对标 `qspinlock` 消除争用乒乓。 |
| **每核计数器** | `sync::PerCpuCounter` (`percpu_counter.hpp`) | `lib/percpu_counter.c` (`percpu_counter_add_batch`) | 批量折叠阈值（`BATCH = 32`）与近似/精确双读设计完全同构。 |
| **顺序锁** | `sync::SeqLock` (`seqlock.hpp`) | `include/linux/seqlock.h` | 奇偶版本号 + 写锁互斥 + 读侧无锁重试语义 100% 一致。 |
| **RCU** | `sync::rcu` (`sync/rcu.cpp`) | `kernel/rcu/tree.c` (`rcu_read_lock`, `synchronize_rcu`) | 完整还原零锁读、Release 指针发布与宽限期安全回收；Linux Tree RCU 额外用树状分组扩展到数千核心并支持异步 `call_rcu()`。 |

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
thread 2
info registers tp sp satp     # 验证从核拥有独立栈与 PerCpu(tp)，却与主核共享同一份 satp 页表

# 2) 继续运行到主核广播 IPI，观察从核收到核间软件中断
c
p/x arch::smp::g_ipi_counts
```

### 思考题

1. 在 `TicketSpinLock::lock()` 中，如果把 `serving_ticket_.load(MemoryOrder::Acquire)` 错写成 `Relaxed`，在 4 核 RISC-V 真机上可能会发生什么隐蔽错误？提示：思考临界区里读共享变量 `g_locked_counter` 是否可能被乱序提前到获锁之前。
2. 假如你注释掉 `smp.cpp` 第 439 行的 `sync::rcu::synchronize();`，保留 `delete old_cfg;`，在 4 核压测下会发生什么现象？为什么说"延迟释放"是所有无锁数据结构解决内存回收（Safe Memory Reclamation）的核心思路？
3. 观察 `PerCpuCounter::add()`：每核只有累加到 `±32` 才往 `global_` 折叠一次。如果 4 颗核同时并发更新，调用 `read_approx()` 读到的值和真实精确值之间最大可能相差多少？为什么在网络包计数、内存水位监控等场景下大家更喜欢用 `read_approx()` 而不是每次精确加锁？
