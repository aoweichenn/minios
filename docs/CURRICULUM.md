# minios 21 课渐进式现代操作系统内核课程导览

> 本仓库的 Git 提交历史已按 **从 0 到 1、由浅入深、每一课都可独立编译运行与自动化验收** 的教学节奏完整整理为 **`course/lesson-00` ~ `course/lesson-20`** 共 **21 节渐进式课程**。

## 推荐学习方式

```bash
# 1. 切换到任意一课（例如第 2 课：物理与内核内存管理）
git switch course/lesson-02

# 2. 查看本课相对上一课的纯净增量代码（无无关噪音）
git diff --stat course/lesson-01..course/lesson-02
git diff course/lesson-01..course/lesson-02

# 3. 编译并运行本课的自动化 QEMU 验收测试
make clean && make build && make test-p2

# 4. 学完后切换到第 20 课
git switch course/lesson-20
```

---

## 第一部分：核心内核主线（Lessons 00 – 09，从零构建完整类 Linux 内核）

| 课程分支 | 主题 | 核心知识点 | 配套文档 | 验收命令 |
| :--- | :--- | :--- | :--- | :--- |
| `course/lesson-00` | **裸机启动底座** | OpenSBI v3.0 进 S-Mode、`entry.S`、`kernel.ld`、每核栈、`.init_array`、UART、`kprintf`、DTB | [roadmap.md](roadmap.md) | `make test-p0` |
| `course/lesson-01` | **陷入、中断与高精度时钟** | `stvec`、`TrapFrame` 全现场保存、`ebreak` 动态指令长、100 Hz Timer、PLIC、帧指针栈回溯 | [phase1_trap_timer.md](labs/phase1_trap_timer.md) | `make test-p1` |
| `course/lesson-02` | **物理与内核内存管理** | DTB 解析、Buddy System (Order 0..10)、Sv39 三级页表 (`W^X` + 2 MiB 大页)、Per-CPU SLUB | [phase2_mm.md](phases/phase2_mm.md) | `make test-p2` |
| `course/lesson-03` | **4 核 SMP 与无锁同步原语** | OpenSBI HSM 拉起 4 核、RISC-V RVWMO、TicketLock、`PerCpuCounter`、SeqLock、RCU、SBI IPI | [phase3_smp_sync.md](phases/phase3_smp_sync.md) | `make test-p3` |
| `course/lesson-04` | **多核抢占式调度器** | `switch.S`、Per-CPU RunQueue、简化 EEVDF/CFS、跨核工作窃取、无丢唤醒 `WaitQueue` | [phase4_sched.md](phases/phase4_sched.md) | `make test-p4` |
| `course/lesson-05` | **用户态 ELF64 与现代虚拟内存** | 独立 ELF64 加载、`sret` 进 U-Mode、`sscratch` 切栈、Syscall、VMA、Demand Paging、COW `fork`、`mmap` | [phase5_user_vm.md](phases/phase5_user_vm.md) | `make test-p5` |
| `course/lesson-06` | **四层 VFS 与持久化文件系统** | `Superblock`/`Inode`/`Dentry`/`File`、RCU-walk、Page Cache LRU、VirtIO-Blk、`minifs`+WAL、OverlayFS | [phase6_vfs_fs.md](phases/phase6_vfs_fs.md) | `make test-p6` |
| `course/lesson-07` | **网络协议栈与 BSD Socket** | VirtIO-Net、零拷贝 `SkBuff`、Ethernet/ARP/IPv4/ICMP/UDP/TCP、VFS Socket、`-Wframe-larger-than=2048` | [phase7_net.md](phases/phase7_net.md) | `make test-p7` |
| `course/lesson-08` | **事件驱动 I/O** | 匿名 `pipe`、回调驱动 `epoll` (LT & ET) 多连接 TCP 压测、Page Cache → TCP 绕过用户缓冲区的 `sendfile()` | [phase8_epoll.md](phases/phase8_epoll.md) | `make test-p8` |
| `course/lesson-09` | **异步 I/O (`io_uring`)、Mini-eBPF 与 Shell** | 无锁 SQ/CQ 环、`IOSQE_IO_LINK`、SQPOLL 减少提交系统调用、Mini-eBPF Verifier + VM、交互式 Shell | [phase9_iouring_shell.md](phases/phase9_iouring_shell.md) | `make test-all` |

---

## 第二部分：现代生产级工程演进（Lessons 10 – 15，贴近真实 Linux 生产内核）

| 课程分支 | 主题 | 核心知识点 | 验收命令 |
| :--- | :--- | :--- | :--- |
| `course/lesson-10` | **突破容量上限与 UTM 实机部署** | Sv39 1 GiB Gigapage + Buddy 批量初始化支持 **8 GiB+ RAM**、Modern VirtIO-PCI 1.0 支持 **64 GiB+ 磁盘**、Per-Task `state_lock` SMP 防竞态、`make utm` | `make utm && make test-all` |
| `course/lesson-11` | **MiniFS v3 存储引擎 (`minifs-v3`)** | 128 MiB Block Groups、`BG_*_UNINIT` 懒初始化（64 GiB 盘 419 万 Inode 秒级格式化）、Extent Tree (`0xF30A`) 合并与分裂、`inode_hashtable`、`df` | `make test-p6` |
| `course/lesson-12` | **中断驱动 UART 与现代终端体验** | PLIC `IRQ_UART0` 1024 B 环形缓冲零丢字粘贴、ANSI/VT100 行编辑、命令与 VFS 路径 Tab 补全、历史与重定向 | `make shell` |
| `course/lesson-13` | **网络协议与可靠传输实验** | 64 描述符 PLIC NAPI 收包、TCP RTO 指数退避 / 乱序重组 / 快速重传 / Reno 拥塞控制、UDP DNS、HTTP/1.1 `curl`/`httpd`、`__wake_up_common` 防 `epoll` UAF | `make test-p7 && make test-p8` |
| `course/lesson-14` | **内核工程规范与现代 IDE 支持** | 全项目统一 `#include <...>` 尖括号风格、LLVM 4 空格 `.clang-format`、`make compdb` + `.clangd` 实现 VSCode 零报错开发 | `make format && make compdb && make build` |
| `course/lesson-15` | **硬件隔离的用户态 Shell (`/bin/ush`)** | 独立 U-Mode ELF64 `/bin/ush` / `/bin/hello` / `/bin/crash`、完整 POSIX 系统调用 ABI、`fork`+`execve`、每进程 `FdTable`、`SIGSEGV (-11)` 硬件隔离 | `make test-p9` |

---

## 第三部分：五大领域深水区专题（Lessons 16 – 20，直击现代 Linux 内核深水区）

| 课程分支 | 对应专题 | 主题与核心机制 | Linux 源码对照笔记 | 验收命令 |
| :--- | :--- | :--- | :--- | :--- |
| `course/lesson-16` | **专题 B** | **内存回收与缺页实验**：`rmap` + Active/Inactive 双链表 LRU + RLE `zswap`/Swap + OOM Killer + 文件 `mmap` + 2 MiB 大页拆分 + `mprotect(W^X)`/`brk` + `mm_cpumask` 定向 TLB Shootdown + Mini-KASAN + `/proc/vmstat` | [02_mm_vmscan_and_fault.md](linux_compare/02_mm_vmscan_and_fault.md) | `make test-all` |
| `course/lesson-17` | **专题 A 深化** | **CoW 文件系统与 I/O 精细控制**：`/cow` B-Tree 双槽原子根切换 + `O(1)` 瞬时快照 + `reflink` 零拷贝克隆 + 一键回滚；`O_DIRECT` 零缓存污染 + `1->2->4` 页顺序预读 | [04_vfs_fs_and_cow.md](linux_compare/04_vfs_fs_and_cow.md) | `make test-p6` |
| `course/lesson-18` | **专题 C** | **高并发调度与迷你容器内核**：教学版 EEVDF（加权 `avg_vruntime` 资格判定）+ `PiMutex` 优先级继承、64B 对齐 MCS 队列锁（与 Ticket 锁比较相同工作负载下的计时）、无锁 MPMC Ring、PID/Mount Namespace + Cgroup v2 + `run_container` | [03_sched_sync_and_container.md](linux_compare/03_sched_sync_and_container.md) | `make test-p3 && make test-p4` |
| `course/lesson-19` | **专题 D 深化** | **异步 I/O 与动态可观测性**：`io_uring` 预注册固定缓冲区 (`IORING_REGISTER_BUFFERS` + `READ_FIXED`/`WRITE_FIXED`)、Mini-eBPF 动态挂载内核 `VfsRead` Tracepoint 实时采集 | [05_net_epoll_iouring_ebpf.md](linux_compare/05_net_epoll_iouring_ebpf.md) | `make test-p9` |
| `course/lesson-20` | **专题 E** | **真 Linux 6.x 双轨源码对照实验室**：`linux-lab/` QEMU + GDB/LLDB 双轨断点脚手架、五大子系统逐行 Linux 6.x 源码对照笔记与本课程导览 | [01_boot_and_trap.md](linux_compare/01_boot_and_trap.md) / [linux-lab](../linux-lab/README.md) | `make test-all` |
