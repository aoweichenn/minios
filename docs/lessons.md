# 课程索引

在 `minios` 根目录执行下列命令。每个分支都有自己的源文件、Makefile 和 Python 测试。

| 分支切换命令 | 本课内容 |
| --- | --- |
| `git switch course/lesson-00` | 裸机启动底座（OpenSBI / entry.S / UART / kprintf / DTB） |
| `git switch course/lesson-01` | 陷入、异常、外部中断与高精度时钟（TrapFrame / PLIC / Timer / Backtrace） |
| `git switch course/lesson-02` | 物理与内核内存管理（DTB / Buddy System / Sv39 页表 / Per-CPU SLUB） |
| `git switch course/lesson-03` | 4 核 SMP 启动与现代无锁同步原语（HSM / TicketLock / SeqLock / RCU / IPI） |
| `git switch course/lesson-04` | 多核抢占式调度器（Per-CPU RunQueue / EEVDF-CFS / WaitQueue / Work-Stealing） |
| `git switch course/lesson-05` | 用户态 ELF64 进程与现代虚拟内存（U-Mode / Syscall / VMA / Demand Paging / COW / mmap） |
| `git switch course/lesson-06` | 四层 VFS、RCU-walk、Page Cache、持久化 minifs+WAL 与 OverlayFS |
| `git switch course/lesson-07` | 网络协议栈与 BSD Socket（VirtIO-Net / SkBuff / ARP / IPv4 / ICMP / UDP / TCP） |
| `git switch course/lesson-08` | 事件驱动 I/O（pipe / 回调式 epoll LT & ET / 绕过用户缓冲区的 sendfile） |
| `git switch course/lesson-09` | 现代异步 I/O（io_uring）、Mini-eBPF 安全虚拟机与交互式 Shell |
| `git switch course/lesson-10` | 突破容量上限与UTM 打包（8 GiB+ RAM / 64 GiB+ VirtIO-PCI 1.0 / UTM 打包） |
| `git switch course/lesson-11` | MiniFS v3 存储引擎（minifs-v3 块组、懒初始化、Extent Tree 与 Inode 哈希表） |
| `git switch course/lesson-12` | 中断驱动串口与现代 Linux 终端交互体验（PLIC UART0 RX 环 + ANSI 行编辑） |
| `git switch course/lesson-13` | 网络协议与可靠传输实验（NAPI、TCP Reno/RTO/OOO、DNS、HTTP/1.1 curl 与并发 UAF 防护） |
| `git switch course/lesson-14` | 内核工程化规范与现代 IDE 支持（全量尖括号包含、LLVM 4 空格格式化、VSCode clangd） |
| `git switch course/lesson-15` | 用户态 Shell 与异常隔离（独立 U-Mode ELF64 /bin/ush、fork+execve 与 SIGSEGV 隔离） |
| `git switch course/lesson-16` | 专题 B — 内存回收与缺页实验（rmap / 双链表 LRU / zswap / OOM / 2MiB 大页拆分 / KASAN） |
| `git switch course/lesson-17` | 专题 A 深化 — CoW 写时复制文件系统（/cow 瞬时快照 / reflink / 回滚）与 O_DIRECT / 顺序预读 |
| `git switch course/lesson-18` | 专题 C — 教学版 EEVDF+PI 锁、MCS/MPMC 高并发原语与容器机制演示（Namespace + Cgroup v2） |
| `git switch course/lesson-19` | 专题 D 深化 — io_uring 固定缓冲区（IORING_REGISTER_BUFFERS）与 Mini-eBPF 动态内核 Tracepoint |
| `git switch course/lesson-20` | 专题 E — Linux 6.x 对照实验室（linux-lab）、五大子系统源码对照与 21 课渐进课程导览 |
