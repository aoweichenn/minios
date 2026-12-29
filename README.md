# minios · 第 20 课

**[第 20 课实验 · 用同一份 RV64 程序验证 Linux 接口约定](docs/workshop.md)**

源码长得相似不能证明接口兼容。把输入程序固定下来，比较两端的标准输出、退出状态以及程序主动检查的系统调用结果。

[工程导读](docs/design.md)从启动入口讲解模块边界、C++20 约束和验证方法。

[按调用链读源码和复现实验](docs/subsystems.md)涵盖本课已有的模块，列出了 `make check-flow` 和各项验收命令。

专题 E — Linux 6.x 对照实验室（linux-lab）、五大子系统源码对照与 21 课渐进课程导览

`make test` 运行当前阶段的快速检查，`make test-all` 回归本分支全部阶段。独立压力实验等命令见本课讲义。构建参数、目录和测试方法见[工程指南](docs/engineering.md)。

查看[容量规格、Linux 对照和边界测试](docs/limits.md)。

 用 `git diff course/lesson-19..course/lesson-20 -- kernel` 看本课内核变化。

查看[课程索引](docs/lessons.md)或[原始学习路线](docs/roadmap.md)。

## 在 QEMU 中验证

目标为 RISC-V 64、QEMU `virt` 和 OpenSBI。内核使用 freestanding C++20 与少量汇编。每个阶段按本分支的实现范围验证，后续课程会继续调整容量、协议与调度策略。

```sh
make -j4 build
make test-all
make test-shell
make shell
```

`-j4` 限制并行构建任务数。`test-shell` 使用独立临时磁盘做自动验收，`shell` 启动交互环境。可输入 `help` 查看本课实际命令，用 `poweroff` 退出。`make test-p6` 和 `make test-p8` 可分别检查文件系统与事件驱动 I/O。

`make utm` 可以生成含交互内核与稀疏磁盘的 UTM 包。已有的同名目录会受到保护。

`make test-http` 在本机测试响应分片、正文和回环服务。课程客户端只支持明文 HTTP，下载中途失败可能留下部分文件。

[Linux 对照实验](docs/linux-abi.md)说明了 `make test-linux` 的独立依赖与兼容范围。

## 各阶段补充材料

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
| `course/lesson-08` | 主线 | `pipe` + `epoll` (LT & ET) 并发 TCP + 绕过用户缓冲区的 `sendfile()` | [docs/phases/phase8_epoll.md](docs/phases/phase8_epoll.md) |
| `course/lesson-09` | 主线 | `io_uring` (SQ/CQ + IO_LINK + SQPOLL) + Mini-eBPF Verifier + Shell | [docs/phases/phase9_iouring_shell.md](docs/phases/phase9_iouring_shell.md) |
| `course/lesson-10` ~ `course/lesson-15` | 工程进阶 | 8 GiB RAM / 64 GiB VirtIO-PCI / `minifs-v3` 块组与 extent / 中断 UART & 现代终端 / TCP 可靠传输实验+DNS+HTTP / `clangd` 规范 / 独立 U-Mode ELF64 Shell (`/bin/ush`) | [docs/CURRICULUM.md](docs/CURRICULUM.md) |
| `course/lesson-16` | **专题 B** | 内存回收与缺页实验（`rmap` / 双链表 LRU / `zswap` / OOM / 2 MiB 大页拆分 / `mprotect`+`brk` / `mm_cpumask` / Mini-KASAN / `/proc/vmstat`） | [docs/linux_compare/02_mm_vmscan_and_fault.md](docs/linux_compare/02_mm_vmscan_and_fault.md) |
| `course/lesson-17` | **专题 A** | CoW 写时复制文件系统（`/cow` 瞬时快照 / `reflink` / 回滚）+ `O_DIRECT` 与顺序预读 | [docs/linux_compare/04_vfs_fs_and_cow.md](docs/linux_compare/04_vfs_fs_and_cow.md) |
| `course/lesson-18` | **专题 C** | 教学版 EEVDF + PI 锁、MCS 队列锁（比较不同锁的计时）、无锁 MPMC Ring、PID/Mount Namespace + Cgroup v2 (`run_container`) | [docs/linux_compare/03_sched_sync_and_container.md](docs/linux_compare/03_sched_sync_and_container.md) |
| `course/lesson-19` | **专题 D** | `io_uring` Fixed Buffers (`IORING_REGISTER_BUFFERS`) + Mini-eBPF 动态内核 Tracepoint | [docs/linux_compare/05_net_epoll_iouring_ebpf.md](docs/linux_compare/05_net_epoll_iouring_ebpf.md) |
| `course/lesson-20` | **专题 E** | Linux 6.x 对照实验室 (`linux-lab/`) + 五大子系统逐行源码对照笔记 + 完整课程导览 | [docs/CURRICULUM.md](docs/CURRICULUM.md) |
