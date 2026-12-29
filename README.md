# minios · 第 20 课

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

专题 E — 真 Linux 6.x 双轨调试实验室（linux-lab）、五大子系统源码对照与 21 课渐进课程导览

运行 `make test` 验收本课，`make test-all` 回归当前版本的全部阶段。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

 用 `git diff course/lesson-19..course/lesson-20 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。

`minios` 是一个面向 **深入理解现代 Linux 内核与高并发/存储/网络核心机制** 的教学与实战操作系统内核，基于 **RISC-V 64 (`rv64gc` + `Sv39` + QEMU `virt`)** 与 **Freestanding C++20 + 少量汇编** 从零构建。

设计哲学：**驱动保持极简薄封装，把核心篇幅均衡投入现代 Linux 四大支柱——内存管理、多核并发与调度、VFS 与持久化文件系统、网络协议栈与现代高性能 I/O (`epoll` / `sendfile` / `io_uring` / `eBPF`)**，每一课都有对应的本地分支与中文深度文档，方便逐阶段 `git switch` / `git diff` 慢慢精读。

---

## 一、核心特性总览（全量实测运行于 QEMU 4 核）

- **启动与硬件层 (`phase-0`, `phase-1`)**：OpenSBI v3.0 引导进入 S-Mode (`0x80200000`)、4 KiB 页对齐链接脚本、C++20 `.init_array`、每核引导栈、`TrapFrame` 完整现场保存恢复、`ebreak` 动态 2/4 字节指令长度处理、100 Hz 时钟中断、帧指针调用栈回溯 (`dump_stack`)。
- **现代内存管理 (`phase-2`, `phase-5`)**：DTB 二进制解析探测 RAM/CPU、**Buddy System** (Order 0..10) 物理页帧分配与 XOR 合并、**Sv39 三级页表 + 2 MiB Megapage 大页 + W^X 权限隔离**、**Per-CPU 无锁快路径 SLUB**（含 `0x6B` 释放毒化）、`MmStruct` + `VmArea`、**懒分配 Demand Paging**、**写时复制 (COW) `fork`**、`mmap`/`munmap`、跨核 TLB Shootdown (`sbi::remote_sfence_vma`)。
- **多核并发与抢占式调度 (`phase-3`, `phase-4`)**：OpenSBI HSM 拉起 **4 核 SMP**、64 字节对齐 `PerCpu` (`tp` 寄存器)、**TicketSpinLock / IrqSpinLock**、**PerCpuCounter**、**SeqLock**、**Epoch/QS RCU**、跨核 SBI IPI、**Per-CPU RunQueue + 简化 EEVDF/CFS 调度器**、跨核工作窃取、无丢唤醒 `WaitQueueHead`。
- **用户态与系统调用 (`phase-5`)**：Linux 风格 `sscratch` U-Mode ↔ S-Mode 陷入切换、真实独立编译的 **RISC-V ELF64 加载器**、基于 `sstatus.SUM` 的 `copy_from_user`/`copy_to_user`。
- **VFS 与文件系统深水区 (`phase-6`)**：4 层 VFS（`Superblock`/`Inode`/`Dentry`/`File`）+ 挂载树、**Dcache RCU-walk 无锁路径查找** (`SeqLock + RCU`) 与 Negative Dentry、**统一 Page Cache + LRU 淘汰与脏页回写**、`tmpfs`、动态 `/proc` (`meminfo`/`stat`/`mounts`)、极简 VirtIO-Blk MMIO 驱动、**类 ext2 持久化 `minifs`**（跨重启持久化）、**WAL 预写日志 + CRC32 掉电故障注入恢复**、**迷你 OverlayFS**（Copy-Up + Whiteout）。
- **网络协议栈与高性能 I/O (`phase-7`, `phase-8`, `phase-9`)**：极简 VirtIO-Net MMIO 驱动、零拷贝 **`SkBuff`**、Ethernet/ARP/IPv4/ICMP（实测 Ping 通 QEMU SLIRP 网关 `10.0.2.2`）/UDP/**核心 TCP 状态机（三次握手、滑动窗口、Reno 拥塞窗口、四次挥手）**、VFS BSD Socket、匿名 `pipe`、回调驱动 **`epoll`（LT & ET 模式）**、Page Cache → Socket **零拷贝 `sendfile()`**、无锁双环 **`io_uring`（批处理 + `IOSQE_IO_LINK` + `SQPOLL` 零系统调用）**、**迷你 eBPF 静态安全验证器与字节码虚拟机**、交互式串口 Shell。

---

## 二、快速上手（macOS Apple Silicon + Homebrew LLVM + QEMU）

```bash
# 1. 编译内核与用户态 ELF64 测试程序（0 警告，强制 -Wframe-larger-than=2048）
make build

# 2. 一键运行 Phase 0 ~ Phase 9 全套自动化 QEMU 回归测试
make test-all

# 3. 单独运行某个阶段的测试（例如 Phase 6 文件系统或 Phase 8 epoll）
make test-p6
make test-p8

# 4. 启动完整的 4 核 + 磁盘 + 网络 + 交互式 Shell！
make shell
# 在 minios> 提示符下可尝试: help / mounts / free / ps / ls /proc / cat /proc/meminfo / ping gw / bpf / poweroff
```

> **UTM 加载说明**：在 UTM 中新建 **Emulate → RISC-V 64-bit (`virt`)** 虚拟机，关闭 UEFI Boot，添加 QEMU 参数 `-bios default -kernel <路径>/build/interactive/kernel.elf`，删除 Display 并添加 **Serial (Built-in Terminal)**，即可直接在 UTM 里运行并交互（先执行 `make build INTERACTIVE=1` 即可常驻进入 Shell）。

---

## 三、21 课渐进式学习指南（`course/lesson-00` ~ `course/lesson-20`）

完整 Git 提交历史已整理为 **21 节从 0 到 1、逐课可独立编译验收的渐进式课程**，推荐按顺序执行 `git switch course/lesson-01` 或 `git diff course/lesson-01..course/lesson-02` 精读（完整课程大纲见 **[docs/CURRICULUM.md](docs/CURRICULUM.md)**，总路线图见 **[docs/roadmap.md](docs/roadmap.md)**）：

| Git 分支 | 课程阶段 | 核心主题 | 配套文档 |
| :--- | :--- | :--- | :--- |
| `course/lesson-00` | 主线 | 裸机启动底座（OpenSBI / `entry.S` / UART / `kprintf` / DTB） | [docs/roadmap.md](docs/roadmap.md) |
| `course/lesson-01` | 主线 | 陷入汇编 `TrapFrame`、`ebreak`、100 Hz 时钟、PLIC 与栈回溯 | [docs/labs/phase1_trap_timer.md](docs/labs/phase1_trap_timer.md) |
| `course/lesson-02` | 主线 | DTB 解析 + Buddy System + Sv39 页表 + Per-CPU SLUB | [docs/phases/phase2_mm.md](docs/phases/phase2_mm.md) |
| `course/lesson-03` | 主线 | 4 核 OpenSBI HSM SMP + TicketLock / SeqLock / RCU / IPI | [docs/phases/phase3_smp_sync.md](docs/phases/phase3_smp_sync.md) |
| `course/lesson-04` | 主线 | Per-CPU RunQueue + EEVDF/CFS 抢占调度 + WaitQueue | [docs/phases/phase4_sched.md](docs/phases/phase4_sched.md) |
| `course/lesson-05` | 主线 | U-Mode ELF64 + Syscall + VMA + Demand Paging + COW `fork` + `mmap` | [docs/phases/phase5_user_vm.md](docs/phases/phase5_user_vm.md) |
| `course/lesson-06` | 主线 | 4 层 VFS + RCU-walk + Page Cache + `minifs` + WAL + OverlayFS | [docs/phases/phase6_vfs_fs.md](docs/phases/phase6_vfs_fs.md) |
| `course/lesson-07` | 主线 | VirtIO-Net + `SkBuff` + ARP/IPv4/ICMP/UDP/TCP + VFS Socket | [docs/phases/phase7_net.md](docs/phases/phase7_net.md) |
| `course/lesson-08` | 主线 | `pipe` + `epoll` (LT & ET) 并发 TCP + 零拷贝 `sendfile()` | [docs/phases/phase8_epoll.md](docs/phases/phase8_epoll.md) |
| `course/lesson-09` | 主线 | `io_uring` (SQ/CQ + IO_LINK + SQPOLL) + Mini-eBPF Verifier + Shell | [docs/phases/phase9_iouring_shell.md](docs/phases/phase9_iouring_shell.md) |
| `course/lesson-10` ~ `course/lesson-15` | 工程进阶 | 8 GiB RAM / 64 GiB VirtIO-PCI / ext4 `minifs-v3` / 中断 UART & 现代终端 / 互联网可靠 TCP+DNS+HTTP / `clangd` 规范 / 独立 U-Mode ELF64 Shell (`/bin/ush`) | [docs/CURRICULUM.md](docs/CURRICULUM.md) |
| `course/lesson-16` | **专题 B** | 现代内存管理深水区（`rmap` / 双链表 LRU / `zswap` / OOM / 2 MiB 大页拆分 / `mprotect`+`brk` / `mm_cpumask` / Mini-KASAN / `/proc/vmstat`） | [docs/linux_compare/02_mm_vmscan_and_fault.md](docs/linux_compare/02_mm_vmscan_and_fault.md) |
| `course/lesson-17` | **专题 A** | CoW 写时复制文件系统（`/cow` 瞬时快照 / `reflink` / 回滚）+ `O_DIRECT` 与顺序预读 | [docs/linux_compare/04_vfs_fs_and_cow.md](docs/linux_compare/04_vfs_fs_and_cow.md) |
| `course/lesson-18` | **专题 C** | 完整 EEVDF + PI 锁、MCS 队列锁（4 核 2x+ 加速）、无锁 MPMC Ring、PID/Mount Namespace + Cgroup v2 (`run_container`) | [docs/linux_compare/03_sched_sync_and_container.md](docs/linux_compare/03_sched_sync_and_container.md) |
| `course/lesson-19` | **专题 D** | `io_uring` Fixed Buffers (`IORING_REGISTER_BUFFERS`) + Mini-eBPF 动态内核 Tracepoint | [docs/linux_compare/05_net_epoll_iouring_ebpf.md](docs/linux_compare/05_net_epoll_iouring_ebpf.md) |
| `course/lesson-20` | **专题 E** | 真 Linux 6.x 双轨调试实验室 (`linux-lab/`) + 五大子系统逐行源码对照笔记 + 完整课程导览 | [docs/CURRICULUM.md](docs/CURRICULUM.md) |
