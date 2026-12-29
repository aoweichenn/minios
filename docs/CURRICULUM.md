# minios 21 课渐进式现代操作系统内核课程导览

[教材](minios-book.pdf)共 19 章，[配套讲义](minios-curriculum.pdf)含硬件先修和 21 课。课号与章号不同，教材前言列出每章的标签与入口。原版内核按标签阅读，教材脚本从本版仓库运行。

## 零基础必读先修课（无硬件 / 汇编 / RISC-V 背景请先看这篇！）

- **[00-prereq-hardware-riscv-asm.md](lessons/00-prereq-hardware-riscv-asm.md)** — 《零基础先修手册：计算机硬件、开机启动、RISC-V 架构与汇编完全入门》
  - 彻底讲透：CPU/RAM/MMIO/PLIC 四大件、上电到 `kmain()` 的 5 步启动流、`M/S/U` 三大特权级、32 个通用寄存器与 8 个核心 CSR、看懂全仓库全部汇编只需记住的 **15 条指令速查表**（附 `entry.S`/`switch.S` 逐行中文翻译）、5 分钟看懂 Sv39 页表与 TLB Shootdown。

## 运行当前课程代码

从[课程分支索引](lessons.md)选择对应的 `course/lesson-NN` 分支。`main` 的内核与 `course/lesson-20` 一致，可在仓库根目录运行 `make test-all`。要比较前后两课，以内存管理为例，执行 `git diff --stat course/lesson-01..course/lesson-02`。新版目录和验收命令见[工程指南](engineering.md)。

## 复现教材中的原版实验

先在本版仓库查看差异，运行教材提供的实验脚本。脚本会自行导出课程标签。若要手动修改某个标签的内核，用独立工作树，避免切换正在阅读和运行脚本的目录。

```sh
git diff --stat lesson-01..lesson-02
python3 scripts/book_memory.py fault
git worktree add --detach ../minios-02 lesson-02
cd ../minios-02
make build && make test-p2
```

以下 `make` 命令在对应标签的副本中执行，`python3 scripts/...` 命令在含本版教材的仓库根目录执行。

## 第一部分：核心内核主线（Lessons 00 – 09，从零构建完整类 Linux 内核）

| 课程标签 | 深度教学讲义 | 核心知识点 | 验收命令 |
| :--- | :--- | :--- | :--- |
| `lesson-00` | [第 00 课：裸机启动底座](lessons/lesson-00.md) | OpenSBI v3.0 进 S-Mode、`entry.S` 逐行精读、`kernel.ld`、每核栈、`.init_array`、UART、`kprintf`、DTB | `make test`（后续标签为 `make test-p0`） |
| `lesson-01` | [第 01 课：陷入、中断与高精度时钟](lessons/lesson-01.md) | `stvec`、`TrapFrame` 全现场保存、`trap_entry.S`、`ebreak` 动态指令长、100 Hz Timer、PLIC、帧指针栈回溯 | `make test-p1` |
| `lesson-02` | [第 02 课：物理与内核内存管理](lessons/lesson-02.md) | DTB 解析、Buddy System (Order 0..10)、Sv39 三级页表 (`W^X` + 2 MiB 大页)、Per-CPU SLUB | `make test-p2` |
| `lesson-03` | [第 03 课：4 核 SMP 与无锁同步原语](lessons/lesson-03.md) | OpenSBI HSM 拉起 4 核、RISC-V RVWMO、TicketLock、`PerCpuCounter`、SeqLock、RCU、SBI IPI | `make test-p3` |
| `lesson-04` | [第 04 课：多核抢占式调度器](lessons/lesson-04.md) | `switch.S` 逐行精读、Per-CPU RunQueue、简化 EEVDF/CFS、跨核工作窃取、无丢唤醒 `WaitQueue` | `make test-p4` |
| `lesson-05` | [第 05 课：用户态 ELF64 与现代虚拟内存](lessons/lesson-05.md) | 独立 ELF64 加载、`sret` 进 U-Mode、`sscratch` 切栈、Syscall、VMA、Demand Paging、COW `fork`、`mmap` | `make test-p5` |
| `lesson-06` | [第 06 课：四层 VFS 与持久化文件系统](lessons/lesson-06.md) | `Superblock`/`Inode`/`Dentry`/`File`、RCU-walk、Page Cache LRU、VirtIO-Blk、`minifs`+WAL、OverlayFS | `make test-p6` |
| `lesson-07` | [第 07 课：网络协议栈与 BSD Socket](lessons/lesson-07.md) | VirtIO-Net、零拷贝 `SkBuff`、Ethernet/ARP/IPv4/ICMP/UDP/TCP、VFS Socket、`-Wframe-larger-than=2048` | `make test-p7` |
| `lesson-08` | [第 08 课：高并发事件驱动 I/O](lessons/lesson-08.md) | 匿名 `pipe`、回调驱动 `epoll` (LT & ET) 多连接 TCP 压测、Page Cache → TCP 零拷贝 `sendfile()` | `make test-p8` |
| `lesson-09` | [第 09 课：异步 I/O (`io_uring`)、Mini-eBPF 与 Shell](lessons/lesson-09.md) | 内核内的 SQ/CQ 环、请求链接、轮询线程、Mini-eBPF Verifier + VM、交互式 Shell | `make test-all` |

---

## 第二部分：现代生产级工程演进（Lessons 10 – 15，贴近真实 Linux 生产内核）

| 课程标签 | 深度教学讲义 | 核心知识点 | 验收命令 |
| :--- | :--- | :--- | :--- |
| `lesson-10` | [第 10 课：突破容量上限与 UTM 实机部署](lessons/lesson-10.md) | Sv39 1 GiB Gigapage + Buddy 批量初始化支持 **8 GiB+ RAM**、Modern VirtIO-PCI 1.0 支持 **64 GiB+ 磁盘**、Per-Task `state_lock` SMP 防竞态、`make utm` | `make utm && make test-all` |
| `lesson-11` | [第 11 课：现代 ext4 存储引擎 (`minifs-v3`)](lessons/lesson-11.md) | 128 MiB Block Groups、`BG_*_UNINIT` 懒初始化（64 GiB 盘 419 万 Inode 秒级格式化）、Extent Tree (`0xF30A`) 合并与分裂、`inode_hashtable`、`df` | `make test-p6` |
| `lesson-12` | [第 12 课：中断驱动 UART 与现代终端体验](lessons/lesson-12.md) | PLIC `IRQ_UART0` 1024 B 环形缓冲零丢字粘贴、ANSI/VT100 行编辑、命令与 VFS 路径 Tab 补全、历史与重定向 | `make shell` |
| `lesson-13` | [第 13 课：互联网级可靠网络栈](lessons/lesson-13.md) | 64 描述符 PLIC NAPI 收包、TCP RTO 指数退避 / 乱序重组 / 快速重传 / Reno 拥塞控制、UDP DNS、HTTP/1.1 `curl`/`httpd`、`__wake_up_common` 防 `epoll` UAF | `make test-p7 && make test-p8` |
| `lesson-14` | [第 14 课：内核工程规范与现代 IDE 支持](lessons/lesson-14.md) | 全项目统一 `#include <...>` 尖括号风格、LLVM 4 空格 `.clang-format`、`make compdb` + `.clangd` 实现 VSCode 零报错开发 | `make format && make compdb && make build` |
| `lesson-15` | [第 15 课：硬件隔离的用户态 Shell (`/bin/ush`)](lessons/lesson-15.md) | 独立 U-Mode ELF64 `/bin/ush` / `/bin/hello` / `/bin/crash`、完整 POSIX 系统调用 ABI、`fork`+`execve`、每进程 `FdTable`、`SIGSEGV (-11)` 硬件隔离 | `make test-p9` |

---

## 第三部分：五大领域深水区专题（Lessons 16 – 20，直击现代 Linux 内核深水区）

| 课程标签 | 对应专题 | 深度教学讲义 | Linux 源码对照 | 验收命令 |
| :--- | :--- | :--- | :--- | :--- |
| `lesson-16` | **专题 B** | [第 16 课：现代内存管理深水区](lessons/lesson-16.md)（`rmap`/双链表 LRU/RLE `zswap`/OOM/文件 `mmap`/2 MiB 大页拆分/`mprotect`+`brk`/`mm_cpumask`/Mini-KASAN） | [02_mm_vmscan_and_fault.md](linux_compare/02_mm_vmscan_and_fault.md) | `make test-all` |
| `lesson-17` | **专题 A 深化** | [第 17 课：CoW 文件系统与 I/O 精细控制](lessons/lesson-17.md)（双槽恢复、快照引用、范围克隆、直接读取与顺序预读） | [04_vfs_fs_and_cow.md](linux_compare/04_vfs_fs_and_cow.md) | `make test-p6` |
| `lesson-18` | **专题 C** | [第 18 课：高并发调度与迷你容器内核](lessons/lesson-18.md)（两版调度器差分、PI 等待链、MCS 交接与配对计时、MPMC 发布、局部编号与手动记账） | [03_sched_sync_and_container.md](linux_compare/03_sched_sync_and_container.md) | `python3 scripts/book_concurrency.py` |
| `lesson-19` | **专题 D** | [第 19 课](lessons/lesson-19.md)　固定缓冲区、读事件和在途回调 | [I/O 对照](linux_compare/05_net_epoll_iouring_ebpf.md) | `python3 scripts/book_observe.py` |
| `lesson-20` | **专题 E** | [第 20 课](lessons/lesson-20.md)　匿名缺页、双内核调试和创建子进程 | [手动调试](../linux-lab/README.md) | `python3 scripts/book_touch.py --walk` |

最后两章提供[固定读与双内核页表](labs/observability/)和[写时复制与页固定](labs/fork/)两份实验说明。只有 Python 时先运行 `python3 scripts/book_fork_audit.py`。
