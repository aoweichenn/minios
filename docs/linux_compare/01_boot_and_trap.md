# 01. 启动、陷入与中断对照：`minios` vs Linux 6.x (RISC-V 64)

## 核心路径一对一映射

| 阶段 | `minios` 实现位置 | Linux 6.x (RISC-V) 对应源码 | 关键异同点 |
| :--- | :--- | :--- | :--- |
| **裸机入口** | `kernel/src/arch/riscv64/boot/entry.S` (`_start`) | `arch/riscv/kernel/head.S` (`_start_kernel`) | 均由 OpenSBI 以 `a0=hartid, a1=dtb_pa` 跳入 S-Mode `0x80200000`；Linux 在 `head.S` 即建立早期映射并开启 MMU 跳高半核，`minios` 先在物理直映下解析 DTB 再于 `mm::sv39::init_kernel_mapping()` 启用 Sv39。 |
| **主初始化入口** | `kernel/src/init/kmain.cpp` (`kmain`) | `init/main.c` (`start_kernel`) | 顺序完全同构：串口/控制台 → Per-CPU (`tp`) → 中断与时钟 → Buddy/SLUB → SMP 拉起从核 → 调度器 → VFS/网络 → 拉起 PID 1 / 用户态 Shell。 |
| **陷入汇编入口** | `kernel/src/arch/riscv64/trap/trap_entry.S` | `arch/riscv/kernel/entry.S` (`handle_exception`) | 均利用 `sscratch` 区分 U-Mode 与 S-Mode 陷入：`csrrw sp, sscratch, sp` 零延迟切换内核栈，保存完整 `TrapFrame`/`pt_regs` 后调用 C/C++ 分发函数。 |
| **外部中断 & 时钟** | `kernel/src/drivers/plic.cpp`、`kernel/src/arch/riscv64/trap/timer.cpp` | `drivers/irqchip/irq-sifive-plic.c`、`drivers/clocksource/timer-riscv.c` | 均使用 OpenSBI `TIME` 扩展（或 `stimecmp`）驱动 100 Hz 抢占时钟，PLIC `claim`/`complete` 协议分发 UART0 与 VirtIO-Net IRQ。 |

## GDB 单步观察要点
1. 在 `kmain` / `start_kernel` 处检查寄存器 `a0` (`hartid`)、`a1` (`dtb_pa`) 与 `tp` (`PerCpu` 基址)。
2. 触发 U-Mode 系统调用 (`ecall`)，在 `trap_entry.S` / `entry.S` 观察 `sstatus.SPP=0` 与 `sscratch` 交换栈指针的全过程。
