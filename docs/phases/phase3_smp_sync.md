# Phase 3 深度解析：4 核 SMP 启动与现代同步原语

> **Git 标签**：`phase-3` | **验收命令**：`make test-p3`（在 QEMU `-smp 4` 下实测 4 核并发压测）

---

## 一、多核启动流程（OpenSBI HSM）

在现代 RISC-V 系统上，OpenSBI 仅让 1 个主核（Boot Hart）进入 `_start`，其余从核处于 `STOPPED` 状态：
1. 主核解析 DTB 发现 `cpu_count = 4`，完成内存子系统（Buddy + Sv39 + SLUB）初始化；
2. 主核调用 `sbi::hart_start(hart, secondary_entry, hart)`（SBI HSM 扩展 `EID=0x48534D`）依次拉起从核；
3. 从核进入 [entry.S](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/arch/riscv64/boot/entry.S) 的 `secondary_entry`，按 `hartid` 拿到自己的 16 KiB 引导栈，进入 `secondary_main`：绑定 `PerCpu` (`tp`) → 开启共享 Sv39 `satp` → 安装 `stvec` 与开启 `SIE_SSIE`（软件中断/IPI）→ 宣告在线。

- **Linux 对照**：`arch/riscv/kernel/smpboot.c`、`arch/riscv/kernel/cpu_ops_sbi.c`。

---

## 二、四大现代同步原语与弱内存模型 (RVWMO)

RISC-V 采用弱内存模型（**RVWMO**）：CPU 和编译器都可能重排无关读写，因此绝不能用 `volatile` 做多核同步，必须使用显式 `Acquire` / `Release` / `SeqCst` 内存序（编译为 `amo*` + `fence`）。

| 原语 | 文件 | 解决什么痛点 | Linux 源码对照 |
| :--- | :--- | :--- | :--- |
| **TicketSpinLock / IrqSpinLock** | [spinlock.hpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/sync/include/sync/spinlock.hpp) | FIFO 排队防多核饥饿；`IrqSpinLock` 同时关中断防“持锁中被同核中断重入死锁” | `include/linux/spinlock.h` |
| **PerCpuCounter** | [percpu_counter.hpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/sync/include/sync/percpu_counter.hpp) | 64 字节对齐每核本地计数，超过 `BATCH=32` 才合并到全局，消除总线缓存行乒乓 | `lib/percpu_counter.c` |
| **SeqLock** | [seqlock.hpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/sync/include/sync/seqlock.hpp) | 读端完全无锁且零共享写，靠偶/奇版本号检测并发写并重试（后续 VFS Dcache `RCU-walk` 核心基石！） | `include/linux/seqlock.h` |
| **Epoch/QS RCU** | [rcu.hpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/sync/include/sync/rcu.hpp) & [rcu.cpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/sync/rcu.cpp) | 读端零锁极速访问指针；写端 `assign_pointer(Release)` 发布新副本后调用 `synchronize()` 等待全核度过宽限期再安全释放旧对象 | `kernel/rcu/` |

---

## 三、如何验证没有并发漏洞？

我们在 `make test-p3` 中实跑 4 核真并行压测：
- **SLUB 毒化联动验证 RCU**：释放旧 `RcuConfig` 时 SLUB 会用 `0x6B` 覆盖内存——如果 `synchronize_rcu()` 有任何一丁点竞态提前释放，其他 3 个核的并发读校验立刻炸出 `checksum mismatch`！
- **SeqLock 撕裂读验证**：写核连续修改 3 个关联字段 2000 次，其余 3 核并发狂读，断言 `torn == 0`。
- **SBI IPI 广播验证**：主核通过 `sbi::send_ipi` 向 3 个从核发核间中断，验证全部从核触发 `IRQ_S_SOFT` 并清 `sip.SSIP`。
