# Phase 1 Lab：陷入 (Trap)、时钟中断与调用栈回溯

> **学习目标**：亲手打通操作系统最核心的“被动控制权转移”机制——当硬件中断或同步异常发生时，CPU 如何原子保存现场、跳入内核汇编入口、分发给 C++ 处理函数、再毫发无损地 `sret` 返回原指令继续执行。<br>
> **验收命令**：`make test-p1`（全部 `[PASS]` 即通关！）

---

## 一、核心硬件原理：RISC-V S-Mode Trap 生命周期

当 S-Mode 下发生同步异常（如 `ebreak`、缺页）或已使能的异步中断（如时钟中断）时：

### 1. 硬件自动完成的 5 件事（单周期原子生效）
1. `sepc` ← 触发异常的指令地址（或被中断打断的下一条待执行指令地址）；
2. `scause` ← 最高位 `bit 63 = 1` 表示异步中断，`0` 表示同步异常；低 63 位记录具体编号；
3. `stval` ← 附加故障信息（如缺页地址、非法指令编码）；
4. `sstatus.SPIE` ← `sstatus.SIE`，然后 `sstatus.SIE` ← `0`（**硬件自动关中断**，防止刚进入口就被重入打断！），`sstatus.SPP` ← 进入前的特权级（`1`=S-Mode，`0`=U-Mode）；
5. `pc` ← `stvec`（Direct 模式下直接跳到 `stvec` 指向的 `kernel_trap_entry`）。

### 2. 软件（你）需要完成的 5 件事
1. 在当前内核栈上开辟 `TrapFrame`（560 字节，第 01 到 19 课为 288 字节），完整保存 32 个通用寄存器和 `sstatus/sepc/stval/scause`；
2. 将 `sp`（即 `TrapFrame*`）放进 `a0`，调用 C++ 的 `trap_dispatch(TrapFrame* tf)`；
3. 在 `trap_dispatch` 中根据 `scause` 区分同步异常和异步中断分别处理；
4. 返回汇编后，将可能被修改过的 `sstatus` 与 `sepc` 写回 CSR，并恢复所有通用寄存器和栈指针；
5. 执行 `sret`（硬件自动将 `pc ← sepc`、`sstatus.SIE ← sstatus.SPIE`、`sstatus.SPIE ← 1`、特权级 ← `SPP`）。

---

## 二、4 个动手任务清单

### Task 1：编写汇编陷入入口与出口 (`kernel/src/arch/riscv64/trap/trap_entry.S`)

对照 `TrapFrame` 结构定义（见 [trap.hpp](../../kernel/include/arch/trap.hpp)）：

```text
sp +   0 : regs[0]  (x0 / zero)
sp +   8 : regs[1]  (x1 / ra)
sp +  16 : regs[2]  (x2 / pre-trap sp = current sp + 560)
sp +  24 : regs[3]  (x3 / gp)
...
sp + 248 : regs[31] (x31 / t6)
sp + 256 : sstatus
sp + 264 : sepc
sp + 272 : stval
sp + 280 : scause
sp + 288 : fp[0..31]
sp + 544 : fcsr
sp + 552 : padding
```

**注意事项（新手最易踩的 3 个坑）**：
1. **先 `addi sp, sp, -560` 再保存寄存器**，且在保存 `t0` **之后**再用 `t0` 计算 `addi t0, sp, 560` 存到 `16(sp)`（`regs[2]`），千万不要在保存 `t0` 前污染 `t0`！
2. **恢复阶段顺序不能反**：必须先用临时寄存器（如 `t0`）从 `256(sp)` / `264(sp)` 恢复 `sstatus` 和 `sepc`（`csrw sstatus, t0`、`csrw sepc, t0`），**最后**再恢复 `t0` 和其余通用寄存器；否则恢复 CSR 时会把已经还原的 `t0` 破坏掉！
3. **`tp` (`x4`) 与 `gp` (`x3`)**：内核态里 `tp` 指向 `PerCpu`，正常保存恢复不会破坏它；但写全 `x1..x31` 可以保证后续扩展到 U-Mode（Phase 5）时无需重写框架。

---

### Task 2：安装 `stvec` 与处理 `ebreak` 同步异常 (`kernel/src/arch/riscv64/trap/trap.cpp`)

1. 在 `arch::trap::init()` 中：
   - 取 `kernel_trap_entry` 地址并写入 `stvec`（`arch::write_stvec(...)`），确保低 2 位为 `00`（Direct 模式）。
2. 在 `trap_dispatch(TrapFrame* tf)` 的同步异常分支（`!is_irq`）中：
   - 当 `code == EXC_BREAKPOINT` 时：
     - `++arch::trap::g_breakpoint_count;`
     - 用已提供的 `riscv_insn_len(tf->sepc)` 算出当前 `ebreak` 指令长度（**为什么不能写死 `+ 4`？** 因为我们开启了 `rv64gc` 压缩指令集，Clang 会把 `ebreak` 编成 2 字节的 `c.ebreak`！你可以用 `make dump` 亲自确认！）；
     - 执行 `tf->sepc += len;` 跳过断点指令，否则 `sret` 回去还会再次执行 `ebreak` 造成死循环！
     - 打印一行日志方便调试。
   - 其它未处理异常：调用 `KPANIC(...)` 打印 `cause_name`、`scause`、`sepc`、`stval`。

---

### Task 3：实现周期性高精度时钟中断 (`kernel/src/arch/riscv64/trap/timer.cpp` + `trap.cpp`)

QEMU `virt` 的硬件时钟频率为 **10 MHz**（`MINIOS_ARCH_TIMER_TIMEBASE_HZ = 10'000'000`），我们设 `MINIOS_ARCH_TIMER_TICK_HZ = 100`（每 `10 ms` 触发一次，`MINIOS_ARCH_TIMER_INTERVAL_CYCLES = 100'000` cycles）。

1. 在 `arch::timer::init()` 中：
   - 清零 `g_ticks`；
   - 调用 `sbi::set_timer(arch::read_time() + MINIOS_ARCH_TIMER_INTERVAL_CYCLES)` 预约第一次时钟中断；
   - 开启 `sie` 寄存器中的时钟中断使能位：`arch::write_sie(arch::read_sie() | arch::MINIOS_ARCH_SIE_STIE_MASK)`。
2. 在 `arch::timer::on_tick()` 中：
   - `g_ticks` 自增 1；
   - 重新调用 `sbi::set_timer(arch::read_time() + MINIOS_ARCH_TIMER_INTERVAL_CYCLES)` 预约下一次中断（这一步同时会清除硬件挂起位 `STIP`！）。
3. 在 `trap.cpp` 的 `trap_dispatch()` 异步中断分支（`is_irq`）中：
   - 当 `code == MINIOS_ARCH_IRQ_TIMER_CODE` 时，调用 `arch::timer::on_tick()`。

---

### Task 4：实现 RISC-V 调用栈回溯 (`kernel/src/lib/panic.cpp`)

我们在 `Makefile` 里已开启 `-fno-omit-frame-pointer`，并已在 `build/kernel.asm` 实测确认 Clang 23 的栈帧布局：

```text
高地址
  ┌─────────────────────┐
  │  caller's frame     │
  ├─────────────────────┤ ◀── fp (当前函数的帧指针 s0)
  │  saved ra           │ ◀── fp - 8
  │  saved prev_fp (s0) │ ◀── fp - 16
  │  local vars ...     │
  └─────────────────────┘ ◀── sp
低地址
```

在 `lib::dump_stack(usize max_frames)` 中：
1. 从 `u64 fp = arch::read_fp();` 开始循环（最多 `max_frames` 层）；
2. 边界检查防止访问非法地址或陷入环路：
   - `stack_high = arch::current_cpu().boot_stack_top`
   - `stack_low  = stack_high - 16384`
   - 若 `fp == 0`、`fp & 0x7 != 0`、`fp - 16 < stack_low` 或 `fp > stack_high`，立刻停止；
3. 读取：
   - `u64 ra = *reinterpret_cast<const u64*>(fp - 8);`
   - `u64 prev_fp = *reinterpret_cast<const u64*>(fp - 16);`
4. 按测试要求的格式打印：
   ```cpp
   kprintf("  #%lu: ra=0x%016lx fp=0x%016lx\n", static_cast<u64>(depth), ra, fp);
   ```
5. 若 `prev_fp <= fp`（栈底或异常破坏），停止；否则 `fp = prev_fp;` 继续向上回溯！

> **验证小技巧**：跑通后把打印出的几个 `ra=0x...` 去 `build/kernel.asm` 里搜一下，你会亲眼看到完整的 `backtrace_probe_leaf -> backtrace_probe_mid -> tests::check_interrupts -> kmain -> _start` 调用链！

---

## 三、如何测试与调试

```bash
make build      # 随时检查编译是否有语法/警告问题
make test-p1    # 运行 Phase 1 自动化评分测试
make test-p0    # 回归确认 Phase 0 依然通过
make dump       # 生成 build/kernel.asm 查看指令编码和函数地址
```

---

## 四、真实 Linux 内核源码对照（做完后强烈建议翻阅）

| 你写的代码 | 对应真实 Linux 内核文件 | 重点观察什么 |
| :--- | :--- | :--- |
| `trap_entry.S` | `arch/riscv/kernel/entry.S` (`handle_exception`) | Linux 如何用 `sscratch` 区分来自用户态还是内核态的 Trap 并切内核栈（我们 Phase 5 也会这么做！） |
| `trap.cpp` | `arch/riscv/kernel/traps.c` (`do_trap_break`) | Linux 如何处理断点异常与未处理异常的 `die()` 流程 |
| `timer.cpp` | `drivers/clocksource/timer-riscv.c` (`riscv_clock_next_event`) | Linux 如何在支持 `sstc` 扩展时直接写 `stimecmp` 跳过 OpenSBI `ecall` 开销 |
| `panic.cpp` (`dump_stack`) | `arch/riscv/kernel/stacktrace.c` (`walk_stackframe`) | Linux 如何在不同栈（内核栈/IRQ栈）上安全地沿 `fp` 回溯并做符号解析 (`kallsyms`) |

---

## 五、思考题（写完后我们可以一起讨论）

1. 为什么我们在 `csr.hpp` 里写的 `IrqGuard` 要保存 `was_enabled_` 并在析构时按原状态恢复，而不是析构时直接 `enable_irq()`？
2. 当时钟中断发生时，硬件已经自动把 `sstatus.SIE` 清零了；那么 `sret` 返回之后，中断为什么又自动恢复开启了？如果 `trap_dispatch` 忘记保存/恢复 `sstatus`，会发生什么？
3. 在 `kernel/src/tests/interrupts.cpp` 中，为什么 `tests::check_interrupts` 等待 5 次 tick 时，`g_ticks` 在 `timer.cpp` 里需要声明为 `volatile`（或者后续改用 `std::atomic`）？如果没有 `volatile`，在 `-O2` 优化下 `while (arch::timer::ticks() < 5)` 会发生什么？
