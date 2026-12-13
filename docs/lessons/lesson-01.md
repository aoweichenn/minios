# Lesson 01：陷入、异常、外部中断与高精度时钟（TrapFrame / PLIC / Timer / Backtrace）

> - **Git 标签**：`lesson-01`
> - **核心文件**：`kernel/arch/riscv64/trap/trap_entry.S`、`kernel/arch/riscv64/trap/trap.cpp`、`kernel/arch/riscv64/include/arch/trap.hpp`、`kernel/arch/riscv64/trap/timer.cpp`、`kernel/arch/riscv64/include/arch/timer.hpp`、`kernel/drivers/plic.cpp`、`kernel/lib/panic.cpp`
> - **对标 Linux 6.x 源码**：`arch/riscv/kernel/entry.S`、`arch/riscv/kernel/traps.c`、`drivers/clocksource/timer-riscv.c`、`drivers/irqchip/irq-sifive-plic.c`、`arch/riscv/kernel/stacktrace.c`
> - **本课验收命令**：`make clean && make build && make test-p1`

---

## 1. 为什么需要这一层？（问题与架构）

完成第 0 课后，我们的内核还是一个"聋子兼瞎子"：它只能一条直线跑到底，既听不到键盘/网卡发来的信号，也没有周期性的时钟滴答来驱动未来的多任务切换，更不知道代码执行出错时该怎么抓现场。

**什么是 Trap（陷入）、Interrupt（中断）和 Exception（异常）？**
用你在办公室写代码的日常来类比：
- **中断（Interrupt，异步）**：你正专心写代码，突然**手机响了（时钟闹钟）**或**快递员按门铃（串口/网卡外部硬件事件）**。这件事与你当前写的那行代码无关，随时可能发生。
- **异常（Exception，同步）**：你正写到第 50 行代码，突然发现**除以 0、空指针解引用、或者刻意埋下断点指令 `ebreak`**。这是当前指令自己撞墙引发的。
- **陷入（Trap）**：在 RISC-V 架构里，无论中断还是异常，硬件都用同一套机制接管——**立刻暂停手头工作、往几个硬件便利贴（CSR）上草草记下"我刚才停在哪行、出了什么事"，然后瞬间跳去内核提前登记好的"前台接待处"（`stvec`）**。

棘手之处在于：**硬件只帮你记了 4 张便利贴，你桌上摆着的 32 个通用寄存器（临时变量、函数参数、返回地址）硬件一概不管！** 如果内核的处理函数直接开跑，就会把刚才被打断的代码的寄存器全部覆盖踩烂。因此本课必须手写一段汇编门卫 `trap_entry.S`：第一时间把全部 32 个寄存器 + 4 个 CSR 打包成 **288 字节的 `TrapFrame`（现场快照）** 压入栈中，再放心地交给 C++ 函数 `trap_dispatch()` 处理，处理完后原样恢复全部寄存器，用 **`sret`（陷入返回指令）** 无缝回到刚才被打断的那一行继续执行！

```mermaid
sequenceDiagram
    participant CPU as "正常运行的内核代码"
    participant HW as "RISC-V 硬件陷入电路"
    participant ASM as "汇编门卫 kernel_trap_entry (trap_entry.S)"
    participant CPP as "C++ 总控分发器 trap_dispatch (trap.cpp)"
    participant DEV as "Timer 时钟 / PLIC 外部中断 / ebreak"

    CPU->>HW: 突然触发时钟中断 / 外部中断 / 同步异常(ebreak)
    HW->>HW: "自动记下 sepc=原位置, scause=原因, 关中断(SIE=0)"
    HW->>ASM: "硬件强制跳转至 stvec 登记的入口地址"
    ASM->>ASM: "在栈上腾出 288 字节 TrapFrame, 保存全部 32 寄存器 + 4 CSR"
    ASM->>CPP: "call trap_dispatch(TrapFrame *tf)"
    CPP->>DEV: "看 scause 最高位区分中断/异常, 路由给对应处理函数"
    DEV-->>CPP: "重装下一次 Timer / 通知 PLIC 完成 / ebreak 跳过指令"
    CPP-->>ASM: "返回到 ret_from_trap"
    ASM->>ASM: "关中断, 逐一恢复 sstatus/sepc 与 32 个通用寄存器"
    ASM->>CPU: "执行 sret (硬件恢复 PC 与中断开关, 现场毫发无损!)"
```

---

## 2. 核心数据结构与硬件协议

### 2.1 五个必须认识的 S-Mode 硬件"便利贴"（CSR，`kernel/arch/riscv64/include/arch/csr.hpp`）

| 硬件 CSR | 白话作用 | 关键位与常量 |
| :--- | :--- | :--- |
| **`stvec`** | **前台接待处地址**（Trap Vector） | 低 2 位为 `00`（Direct 模式），其余 62 位存 `&kernel_trap_entry`（必须 4 字节对齐） |
| **`sstatus`** | **状态总开关与存档格** | `SIE (bit 1)` 当前全局中断开关；`SPIE (bit 5)` 陷入前的中断开关备份；`SPP (bit 8)` 陷入前的特权级（`1=S内核, 0=U用户`） |
| **`sie` / `sip`** | **分项中断开关 / 挂起灯** | `SIE_SSIE (bit 1)` 核间软件中断；`SIE_STIE (bit 5)` 时钟中断；`SIE_SEIE (bit 9)` 外部设备中断 |
| **`scause`** | **事发原因代码** | **最高位 bit 63 = 1 代表异步中断**（`IRQ_S_SOFT=1`, `IRQ_S_TIMER=5`, `IRQ_S_EXT=9`）；**bit 63 = 0 代表同步异常**（`EXC_BREAKPOINT=3` 等） |
| **`sepc` / `stval`** | **案发坐标与涉案地址** | `sepc` 存被打断指令的地址（`sret` 就跳回这里）；`stval` 存出错内存地址或非法指令字 |

### 2.2 288 字节现场快照 `TrapFrame`（`kernel/arch/riscv64/include/arch/trap.hpp`）

为了满足 RISC-V 栈指针必须 **16 字节对齐**的硬件约定，快照大小刚好是 `36 × 8 = 288` 字节（`18 × 16`），并用 `static_assert` 锁死与汇编偏移完全一致：

```text
低地址 (sp)  +--------------------------------------------------+
  offset   0 | regs[0..31] : x0 .. x31 (32 个通用寄存器 = 256B)  |  regs[2]=原sp, regs[4]=原tp
  offset 256 | sstatus     (TF_SSTATUS = 32 * 8)                |
  offset 264 | sepc        (TF_SEPC    = 33 * 8)                |  C++ 可直接改它来改变返回地址!
  offset 272 | stval       (TF_STVAL   = 34 * 8)                |
  offset 280 | scause      (TF_SCAUSE  = 35 * 8)                |
高地址 (+288)+--------------------------------------------------+
```

### 2.3 PLIC 外部中断总机（`kernel/drivers/plic.cpp`）

外设有很多（键盘串口 UART0=10 号、网卡、磁盘），但 CPU 只有一根"外部中断线"（`IRQ_S_EXT`）。**PLIC（Platform-Level Interrupt Controller，位于 MMIO `0x0c000000`）** 就像公司的**电话总机**：汇总所有外设的来电，按优先级（`set_priority`）和各核的接听阈值（`init_hart` 设为 0）转发给 S-Mode 上下文（QEMU `virt` 中编号为 `2 * hartid + 1`）。内核收到来电后按固定礼仪走两步：
1. **接听（`claim(hartid)`）**：读寄存器 `0x200004 + ctx * 0x1000`，总机告诉你"是 10 号线 UART0 找你"；
2. **挂机（`complete(hartid, irq)`）**：处理完毕后把 `10` 写回同一个寄存器，总机才会放行下一次中断。

### 2.4 无调试信息的调用栈回溯原理（Frame Pointer 链）

因为我们开启了 `-fno-omit-frame-pointer`，每个函数开头都会把调用者的返回地址 `ra` 和上一帧指针 `prev_fp` 固定存在当前帧指针 `fp` 的下方：
- `*(fp - 8)` = 本函数返回地址 `ra`
- `*(fp - 16)` = 上一层函数的 `prev_fp`
顺着 `fp -> prev_fp -> ... -> 0`（第 0 课 `entry.S` 埋下的 `mv fp, zero` 哨兵）一路爬上去，就能像 Java/Go 打印 StackTrace 一样还原出完整调用链！

---

## 3. 关键代码逐段精读

### 3.1 `trap_entry.S`：全现场保存与 `sret` 恢复（S-Mode 路径逐行白话注解）

```asm
.align 2                        # 2^2 = 4 字节对齐（RISC-V 硬件对 stvec 的强制要求）
.global kernel_trap_entry
kernel_trap_entry:
    # 1. 先检查是从内核态还是用户态陷入（第 5 课详解；在内核态时 sscratch 恒为 0）
    csrrw tp, sscratch, tp      # 原子交换 tp 和 sscratch
    bnez  tp, .Lfrom_user       # 如果换出来非 0，说明来自用户态（本课停留在内核态，不跳转）
    csrrw tp, sscratch, tp      # 再换回来：恢复 tp = PerCpu*，sscratch = 0

    # 2. 在当前内核栈上向下开辟 288 字节 (TF_SIZE) 空间存放 TrapFrame
    addi  sp, sp, -TF_SIZE      # sp = sp - 288
    sd    x5, 5*8(sp)           # 先把 t0 (x5) 存进快照，这样 x5 就空出来当临时搬运工了
    addi  x5, sp, TF_SIZE       # 算出陷入发生前的原始栈指针 sp
    sd    x5, 2*8(sp)           # 存进 TrapFrame->regs[2] (x2 就是 sp)
    sd    tp, 4*8(sp)           # 存进 TrapFrame->regs[4] (x4 就是 tp)
    j     .Lsave_rest           # 跳去保存剩下的 29 个通用寄存器与 4 个 CSR

.Lsave_rest:
    sd    x0, 0*8(sp)           # 保存 x0, x1(ra), x3(gp), x6..x31 到对应槽位
    ...
    csrr  t0, sstatus           # 读取硬件便利贴 sstatus 并存入偏移 256
    sd    t0, TF_SSTATUS(sp)
    csrr  t0, sepc              # 读取被打断的指令地址 sepc 并存入偏移 264
    sd    t0, TF_SEPC(sp)
    csrr  t0, stval             # 读取出错地址/值 stval 并存入偏移 272
    sd    t0, TF_STVAL(sp)
    csrr  t0, scause            # 读取原因码 scause 并存入偏移 280
    sd    t0, TF_SCAUSE(sp)

    mv    a0, sp                # 把栈顶指针（即 TrapFrame*）放进第 1 参数寄存器 a0
    call  trap_dispatch         # 交给 C++ 分发函数处理！

.global ret_from_trap
ret_from_trap:
    csrci sstatus, 2            # 立刻关中断（清除 bit 1 SIE），防止恢复一半被二次打断
    ld    t0, TF_SSTATUS(sp)    # 从快照读回 sstatus
    csrw  sstatus, t0           # 写回硬件 sstatus
    ld    t1, TF_SEPC(sp)       # 从快照读回 sepc（可能已被 C++ 代码修改推进！）
    csrw  sepc, t1              # 写回硬件 sepc
    andi  t0, t0, SSTATUS_SPP_BIT  # 检查 SPP 位 (bit 8)：1=回内核态，0=回用户态
    bnez  t0, .Lret_to_kernel

.Lret_to_kernel:
    csrw  sscratch, zero        # 保持 S-Mode 不变量 sscratch == 0
    ld    x1, 1*8(sp)           # 逐一恢复 x1, x3, x5..x31（保留内核 tp 不动）
    ...
    addi  sp, sp, TF_SIZE       # 回收 288 字节栈帧，恢复原始内核栈顶
    sret                        # 硬件原子返回：PC = sepc，SIE = SPIE，继续执行！
```

### 3.2 `trap.cpp`：分发路由与 `ebreak` 断点指令自测

`arch::trap::init()` 把 `&kernel_trap_entry` 写入 `stvec`。进入 `trap_dispatch(TrapFrame *tf)` 后先递增 `cpu.irq_depth`：
- **异步中断**：`IRQ_S_SOFT` → `smp::on_ipi()`，`IRQ_S_TIMER` → `timer::on_tick()`，`IRQ_S_EXT` → PLIC `claim()` → 按号派发（如 `IRQ_UART0`）→ `complete()`；
- **同步异常 `EXC_BREAKPOINT (3)`**：用 `riscv_insn_len(tf->sepc)` 动态检测当前指令是 2 字节还是 4 字节，执行 `tf->sepc += insn_len` 跳过断点指令并递增 `g_breakpoint_count`。

### 3.3 `timer.cpp`：100 Hz 高精度节拍器

QEMU `virt` 硬件时钟频率为 `TIMEBASE_HZ = 10'000'000ULL`（10 MHz，每微秒 10 拍）。要实现 `TICK_HZ = 100ULL`（每 10 毫秒响一次），间隔就是 `TICK_INTERVAL = 100,000`：
- `arch::timer::init()` 通过原子 CAS 选出唯一负责推进全局 `g_ticks`（类似 Linux `jiffies`）的 `g_timekeeper_cpu`，随后调用 `sbi::set_timer(arch::read_time() + TICK_INTERVAL)` 预约第一次闹钟，并置位 `sie.STIE`；
- 每次响铃 `on_tick()` 中，先更新 `g_ticks`，再立刻预约下一个 10 ms 闹钟（**同时自动熄灭本次挂起灯 `STIP`**），并驱动未来的调度器记账 `sched::on_timer_tick()`。

### 3.4 `panic.cpp`：防崩溃的 `dump_stack()`

`lib::dump_stack()` 在遍历 `fp` 链表时加了三道保险丝：8 字节对齐检查 `(fp & 7) == 0`、必须在当前 16 KiB 栈合法区间内 `[stack_low + 16, stack_high]`、以及严格单调递增 `prev_fp > fp`（因为栈向下生长，调用者一定在更高地址），避免损坏的栈帧导致回溯时再次崩盘或死循环。

---

## 4. 工程踩坑与设计权衡

1. **大坑：为什么处理 `ebreak` 不能直接 `tf->sepc += 4`？**
   虽然标准 RISC-V 指令是 4 字节，但本内核编译选项 `-march=rv64gc` 中的 `c` 代表 **Compressed（压缩指令集）**，汇编器会把 `asm volatile("ebreak")` 压缩成 **2 字节的 `c.ebreak` (`0x9002`)**！如果硬编码 `+4`，`sret` 就会跳进下一条指令的半截字节里，直接触发非法指令异常宕机。按 RISC-V 编码规则判断低 2 位 `(half & 0x3) == 0x3 ? 4 : 2` 才是铁律。
2. **忘记重设闹钟引发"中断风暴"**：
   RISC-V 硬件不允许 S-Mode 代码直接清零 `sip.STIP`（时钟挂起灯）。在 `on_tick()` 里如果漏掉 `sbi::set_timer(now + TICK_INTERVAL)`，挂起灯就会一直亮着——`sret` 刚打开中断，下一纳秒 CPU 就又被拖回时钟中断，系统彻底假死。
3. **PLIC 忘记 `complete()` 与伪中断（Spurious IRQ = 0）**：
   PLIC 遵循状态机：一旦 `claim()` 拿走 10 号中断，在软件写回 `complete(hartid, 10)` 前，硬件会永远屏蔽 10 号中断，键盘就会从此失灵；而多核竞抢同一中断时，晚一步的核 `claim()` 会合法返回 `0`，必须加 `if (irq != 0)` 过滤。
4. **嵌套临界区为什么要用 RAII `arch::IrqGuard` 而不是裸调 `disable_irq()`/`enable_irq()`？**
   假设函数 A 关了中断，内部调用了函数 B；如果函数 B 结尾无脑 `enable_irq()`，就会把 A 原本精心保护的关中断状态意外破坏！`IrqGuard` 构造时记住之前是不是开着的（`was_enabled_`），析构时按原样还原，与 C++ `std::lock_guard` 一样优雅防漏。
5. **为什么 `kmain.cpp` 里 `backtrace_probe_mid()` 末尾加了一行看似无用的 `asm volatile("" ::: "memory")`？**
   在 `-O2` 优化下，编译器发现 `mid()` 结尾直接调用 `leaf()`，会做**尾调用优化（Tail-Call Optimization）**，复用同一个栈帧而不压栈，导致回溯测试里少了一层调用帧。加一条空屏障即可礼貌劝阻编译器保留完整栈帧。

---

## 5. 与真实 Linux 6.x 内核源码对照

| 机制 | `minios` 实现 | Linux 6.x (RISC-V) 对应源码 | 忠实度与教学简化 |
| :--- | :--- | :--- | :--- |
| **陷入汇编入口** | `kernel_trap_entry` (`trap_entry.S`) | `handle_exception` (`arch/riscv/kernel/entry.S`) | 现场快照 `TrapFrame` 对应 `struct pt_regs`，双路径返回机制完全同构。 |
| **中断/异常分发** | `trap_dispatch()` (`trap.cpp`) | `traps.c` / `handle_arch_irq()` | Linux 使用 `excp_vect_table` 和通用 `irq_domain` 抽象多平台，`minios` 用清晰 `switch` 直达核心。 |
| **时钟驱动** | `arch::timer` (`timer.cpp`) | `drivers/clocksource/timer-riscv.c` | 同为 `rdtime` + SBI `set_timer` + 单核 `tick_do_timer_cpu` 记账；Linux 6.x 支持硬件 `Sstc` 扩展直接写 `stimecmp` 省去 M-Mode 切换。 |
| **PLIC 驱动** | `drivers::plic` (`plic.cpp`) | `drivers/irqchip/irq-sifive-plic.c` | 偏移地址公式与 `claim`/`complete` 握手协议 100% 一致。 |
| **栈回溯** | `lib::dump_stack()` (`panic.cpp`) | `arch/riscv/kernel/stacktrace.c` (`walk_stackframe`) | 同为 `fp (s0)` 链回溯 + 边界检查；Linux 还能用 `kallsyms` 把地址翻译为函数名。 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验

```bash
# 1. 切换到第 1 课并查看相对第 0 课的增量改动
git checkout lesson-01
git diff --stat lesson-00..lesson-01

# 2. 编译并运行 Phase 1 验收（检验 stvec、ebreak 断点、5 次 100Hz 时钟滴答、3 层栈回溯）
make clean && make build && make test-p1
```

### GDB 观察点

```gdb
target remote :1234
b trap_dispatch
c
# 1) 第一次停下是 run_phase1_selftest() 主动触发的 `ebreak`
p/x *tf
p/x *(unsigned short*)(tf->sepc)   # 亲眼确认机器码 0x9002（2 字节压缩指令 c.ebreak！）
x/2i tf->sepc                      # 看看下一条指令确实紧挨在 +2 字节处

# 2) 继续运行将命中的是 100 Hz 时钟中断 (scause = 0x8000000000000005)
c
p/x tf->scause                     # 最高位 8 表示中断，低位 5 表示 Timer
p/x tf->sstatus                    # 观察 SPIE=1(原来开着中断), SIE=0(陷入后硬件自动关了), SPP=1
```

### 思考题

1. 在 `trap_entry.S` 的 `ret_from_trap` 中，为什么要先执行 `csrci sstatus, 2`（关中断）再去加载寄存器？如果恢复到一半突然又来了一个外部中断，为什么会导致灾难性现场错乱？
2. 观察 `timer.cpp` 中的 `g_timekeeper_cpu`：当未来开启 4 颗 CPU 核心（`-smp 4`）并且每颗核都有自己的 100 Hz 闹钟时，为什么只让 1 颗核去递增全局 `g_ticks`，而所有 4 颗核却都要各自调用 `sbi::set_timer()`？
3. 在 `lib::dump_stack()` 中，为什么仅凭"栈向低地址生长"这一条特性，就能用 `if (prev_fp <= fp) break;` 防止损坏的栈指针造成无限循环打印？
