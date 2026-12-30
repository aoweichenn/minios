# MiniOS · RISC-V 64 教学内核（第 20 课完整版）

MiniOS 用 freestanding C++20 和少量 RISC-V 汇编实现一个可在 QEMU 上运行的教学内核。`main` 包含第 20 课的完整实现、教材和配套实验。

| 学习目标 | 入口 |
| --- | --- |
| 从硬件、汇编和启动开始 | [先修手册](docs/lessons/00-prereq-hardware-riscv-asm.md) · [21 课讲义](docs/CURRICULUM.md) |
| 逐课手写和调试 | [课程分支索引](docs/lessons.md) · [工程指南](docs/engineering.md) · [学习路线](docs/roadmap.md) |
| 阅读完整内核 | [工程导读](docs/design.md) · [按调用链读源码](docs/subsystems.md) · [容量和边界测试](docs/limits.md) · [数据结构插件](docs/tree-plugins.md) |
| 第 20 课后的实验 | [功能与性能规划](docs/roadmap-next.md) · [BusyBox 管道与 VMA 验收](docs/pipeline-results.md) · [HTTP、改名、信号与多核验收](docs/services-storage-process.md) |
| 对照 Linux | [第 20 课实验](docs/workshop.md) · [Linux 接口实验](docs/linux-abi.md) · [双内核调试](linux-lab/README.md) |
| 阅读教材或离线学习 | [19 章教材 PDF](docs/minios-book.pdf) · [配套讲义 PDF](docs/minios-curriculum.pdf) |

**如何选择版本**　逐课编译用 `course/lesson-00` 到 `course/lesson-20` 分支。教材中的 `lesson-00` 到 `lesson-20` 是原版标签，部分源码路径和实验输出与当前分支不同。`scripts/book_*.py` 从包含教材的 `main` 根目录运行，使用标签的实验会自行导出对应版本。

## 在 QEMU 中验证

准备 GNU Make、Clang/LLD、LLVM 工具、Python 3 和带 OpenSBI 的 QEMU。具体配置见[工程指南](docs/engineering.md)。

```sh
make -j4 build
make test-all
make test-shell
make shell
```

`-j4` 限制并行构建任务数。`test-shell` 使用独立临时磁盘做自动验收，`shell` 启动交互环境。可输入 `help` 查看本课实际命令，用 `poweroff` 退出。`make test-p6` 和 `make test-p8` 可分别检查文件系统与事件驱动 I/O。

`make utm` 可以生成含交互内核与稀疏磁盘的 UTM 包。已有的同名目录会受到保护。

`make test-http` 在本机测试响应分片、正文和回环服务。课程客户端只支持明文 HTTP，下载中途失败可能留下部分文件。

`make test-stress STRESS_ROUNDS=5 MEM=128M` 用新磁盘分别在 1、4、8 核运行五轮自检。每次的串口日志放在 `build/stress/`。详见[审查修复和复测记录](docs/review-c191b2c-fixes.md)。

[Linux 对照实验](docs/linux-abi.md)说明了 `make test-linux` 的独立依赖与兼容范围。

## 各阶段补充材料

| Git 分支 | 课程阶段 | 核心主题 | 配套文档 | 原版讲义 |
| :--- | :--- | :--- | :--- | :--- |
| `course/lesson-00` | 主线 | 裸机启动底座（OpenSBI / `entry.S` / UART / `kprintf` / DTB） | [docs/roadmap.md](docs/roadmap.md) | [第 00 课：裸机启动底座（OpenSBI / `entry.S` / UART / `kprintf` / DTB）](docs/lessons/lesson-00.md) |
| `course/lesson-01` | 主线 | 陷入汇编 `TrapFrame`、`ebreak`、100 Hz 时钟、PLIC 与栈回溯 | [docs/labs/phase1_trap_timer.md](docs/labs/phase1_trap_timer.md) | [第 01 课：陷入汇编 `TrapFrame`、`ebreak`、100 Hz 时钟、PLIC 与栈回溯](docs/lessons/lesson-01.md) |
| `course/lesson-02` | 主线 | DTB 解析 + Buddy System + Sv39 页表 + Per-CPU SLUB | [docs/phases/phase2_mm.md](docs/phases/phase2_mm.md) | [第 02 课：DTB 解析 + Buddy System + Sv39 页表 + Per-CPU SLUB](docs/lessons/lesson-02.md) |
| `course/lesson-03` | 主线 | 4 核 OpenSBI HSM SMP + TicketLock / SeqLock / RCU / IPI | [docs/phases/phase3_smp_sync.md](docs/phases/phase3_smp_sync.md) | [第 03 课：4 核 OpenSBI HSM SMP + TicketLock / SeqLock / RCU / IPI](docs/lessons/lesson-03.md) |
| `course/lesson-04` | 主线 | Per-CPU RunQueue + EEVDF/CFS 抢占调度 + WaitQueue | [docs/phases/phase4_sched.md](docs/phases/phase4_sched.md) | [第 04 课：Per-CPU RunQueue + EEVDF/CFS 抢占调度 + WaitQueue](docs/lessons/lesson-04.md) |
| `course/lesson-05` | 主线 | U-Mode ELF64 + Syscall + VMA + Demand Paging + COW `fork` + `mmap` | [docs/phases/phase5_user_vm.md](docs/phases/phase5_user_vm.md) | [第 05 课：U-Mode ELF64 + Syscall + VMA + Demand Paging + COW `fork` + `mmap`](docs/lessons/lesson-05.md) |
| `course/lesson-06` | 主线 | 4 层 VFS + RCU-walk + Page Cache + `minifs` + WAL + OverlayFS | [docs/phases/phase6_vfs_fs.md](docs/phases/phase6_vfs_fs.md) | [第 06 课：4 层 VFS + RCU-walk + Page Cache + `minifs` + WAL + OverlayFS](docs/lessons/lesson-06.md) |
| `course/lesson-07` | 主线 | VirtIO-Net + `SkBuff` + ARP/IPv4/ICMP/UDP/TCP + VFS Socket | [docs/phases/phase7_net.md](docs/phases/phase7_net.md) | [第 07 课：VirtIO-Net + `SkBuff` + ARP/IPv4/ICMP/UDP/TCP + VFS Socket](docs/lessons/lesson-07.md) |
| `course/lesson-08` | 主线 | `pipe` + `epoll` (LT & ET) 并发 TCP + 绕过用户缓冲区的 `sendfile()` | [docs/phases/phase8_epoll.md](docs/phases/phase8_epoll.md) | [第 08 课：`pipe` + `epoll` (LT & ET) 并发 TCP + 跨页 `sendfile()`](docs/lessons/lesson-08.md) |
| `course/lesson-09` | 主线 | `io_uring` (SQ/CQ + IO_LINK + SQPOLL) + Mini-eBPF Verifier + Shell | [docs/phases/phase9_iouring_shell.md](docs/phases/phase9_iouring_shell.md) | [第 09 课：`io_uring` (SQ/CQ + IO_LINK + SQPOLL) + Mini-eBPF Verifier + Shell](docs/lessons/lesson-09.md) |
| `course/lesson-10` ~ `course/lesson-15` | 工程进阶 | 8 GiB RAM / 64 GiB VirtIO-PCI / `minifs-v3` 块组与 extent / 中断 UART & 现代终端 / TCP 可靠传输实验+DNS+HTTP / `clangd` 规范 / 独立 U-Mode ELF64 Shell (`/bin/ush`) | [docs/CURRICULUM.md](docs/CURRICULUM.md) | [第 10 课](docs/lessons/lesson-10.md) · [第 11 课](docs/lessons/lesson-11.md) · [第 12 课](docs/lessons/lesson-12.md) · [第 13 课](docs/lessons/lesson-13.md) · [第 14 课](docs/lessons/lesson-14.md) · [第 15 课（独立 U-Mode Shell `/bin/ush`）](docs/lessons/lesson-15.md) |
| `course/lesson-16` | **专题 B** | 内存回收与缺页实验（`rmap` / 双链表 LRU / `zswap` / OOM / 2 MiB 大页拆分 / `mprotect`+`brk` / `mm_cpumask` / Mini-KASAN / `/proc/vmstat`） | [docs/linux_compare/02_mm_vmscan_and_fault.md](docs/linux_compare/02_mm_vmscan_and_fault.md) | [第 16 课：现代内存管理深水区（`rmap` / 双链表 LRU / `zswap` / OOM / 大页拆分 / KASAN）](docs/lessons/lesson-16.md) |
| `course/lesson-17` | **专题 A** | CoW 写时复制文件系统（`/cow` 瞬时快照 / `reflink` / 回滚）+ `O_DIRECT` 与顺序预读 | [docs/linux_compare/04_vfs_fs_and_cow.md](docs/linux_compare/04_vfs_fs_and_cow.md) | [第 17 课：CoW 写时复制文件系统（`/cow` 瞬时快照 / `reflink` / 回滚）+ `O_DIRECT` 与顺序预读](docs/lessons/lesson-17.md) |
| `course/lesson-18` | **专题 C** | 教学版 EEVDF + PI 锁、MCS 队列锁（比较不同锁的计时）、无锁 MPMC Ring、PID/Mount Namespace + Cgroup v2 (`run_container`) | [docs/linux_compare/03_sched_sync_and_container.md](docs/linux_compare/03_sched_sync_and_container.md) | [第 18 课：调度份额、优先级继承、MCS 交接、MPMC 发布与容器记账](docs/lessons/lesson-18.md) |
| `course/lesson-19` | **专题 D** | `io_uring` Fixed Buffers (`IORING_REGISTER_BUFFERS`) + Mini-eBPF 动态内核 Tracepoint | [docs/linux_compare/05_net_epoll_iouring_ebpf.md](docs/linux_compare/05_net_epoll_iouring_ebpf.md) | [第 19 课：固定读、完成队列与动态跟踪](docs/lessons/lesson-19.md) |
| `course/lesson-20` | **专题 E** | Linux 6.x 对照实验室 (`linux-lab/`) + 五大子系统逐行源码对照笔记 + 完整课程导览 | [docs/CURRICULUM.md](docs/CURRICULUM.md) | [第 20 课：匿名缺页、双内核调试、页固定与写时复制](docs/lessons/lesson-20.md) |

## 教材与可复现实验

[实验补丁](docs/labs/probes/)和[讲义目录](docs/CURRICULUM.md)按原版标签组织。要复现第 15 课的交互环境，可以运行 `python3 scripts/book_exec.py live`。它在临时副本中启动，退出后丢弃实验盘。

`make book` 使用 XeLaTeX 和 Maple Mono NF CN 字体生成教材。`make pdf` 使用 Python 和 macOS 上的 Google Chrome 导出配套讲义。两条命令都会更新对应的 PDF，阅读已有文件无需重新生成。

前三章另有[硬件、启动与中断实验](docs/labs/machine/)。在本版仓库根目录运行 `python3 scripts/book_machine.py`，也可以在末尾指定一组。需要上面的构建工具、Python 3.9+、Git 和本地标签 `lesson-00`、`lesson-01`。脚本在临时目录操作。

| 参数 | 实验 |
| --- | --- |
| `records` | 跟踪计数器、栈上传参和故意漏清一个字的启动对照 |
| `cache` | 用组相联缓存模型比较矩阵行距和访问顺序，仅需 Python |
| `image` | 解析 ELF 程序头，对比开启和关闭链接松弛的内核 |
| `tree` | 导出 QEMU 设备树并核对两组核数、内存布局 |
| `events` | 改写陷入帧，推迟时钟响应和串口中断完成，比较尾调用前后的栈链，复现断点计数正常却漏记 24 字节的过程 |

第 4 章的[内存实验](docs/labs/memory/)使用 `lesson-02` 临时副本。运行 `python3 scripts/book_memory.py` 可执行全部七组，也可指定 `layout`、`blocks`、`objects`、`tables`、`access`、`fault` 或 `rollback`。例如 `python3 scripts/book_memory.py fault` 比较相同两次写缺页分别复制两页和零页的情况。实验范围与预期结果见[第 02 课讲义](docs/lessons/lesson-02.md)。

第 5 章的[多核实验](docs/labs/smp/)在 `lesson-03` 临时副本中控制读写顺序。运行 `python3 scripts/book_smp.py` 对照双核和四核，或用 `python3 scripts/book_smp.py --harts 4 --repeat 4` 重复启动。实验包括每核现场、IPI 合并、远程翻译同步、计数折叠、顺序锁重试与 RCU 等待，详见[第 03 课](docs/lessons/lesson-03.md)。

第 6 章的[调度实验](docs/labs/sched/)使用两份独立的 `lesson-04` 临时副本。执行 `python3 scripts/book_sched.py` 可核对切栈、抢占和唤醒，比较 1、31、32、33、65 个等待者的分批处理结果。加 `--repeat 8` 重复第一组现场采样。

第 7 章的[用户态与虚拟内存实验](docs/labs/user/)运行 `python3 scripts/book_user.py`。可单独指定 `entry`、`boundary`、`family`、`balanced` 或 `regions`，分别观察 ELF 装载与跨页写入、栈边界、连续两次 fork、陷入计数对照和映射区间。各组均在 `lesson-05` 单核临时副本上运行，实验边界见[第 05 课](docs/lessons/lesson-05.md)。

第 8 章的[存储实验](docs/labs/storage/)运行 `python3 scripts/book_storage.py`。可选 `frames`、`names`、`cache`、`layout`、`dma`、`wal`、`retry`。脚本在临时副本中量栈、复现双启动、解析原始镜像，并对比持续与单次写失败。注入器的适用范围见[第 06 课](docs/lessons/lesson-06.md)。

第 9 章的[网络实验](docs/labs/net/)使用 `lesson-07` 临时副本。运行 `python3 scripts/book_net.py single` 核对十二组单核实验，或分别指定 `window`、`credit`、`flight` 对比接收环溢出、窗口重开与延迟确认。省略参数会在最后运行四核原版，偶尔在 UDP 通过后超时。使用 `python3 scripts/book_net_snapshot.py --boots 12 --seconds 20` 独立采样。两份现场的解读与工具依赖见[第 07 课](docs/lessons/lesson-07.md)。

第 10 章的[事件与文件发送实验](docs/labs/events/)运行 `python3 scripts/book_events.py single`。可先用 `modes` 对照 LT 与 ET，再用 `gap`、`blocking` 区分漏登记和漏唤醒。`reactor` 跟踪六条连接上的十二条请求，`copies` 逐层数正文拷贝，`resume` 将第 9 章的窗口控制接入 20,003 字节的文件续传。省略参数会在十五组单核实验后运行四核 `make test-p8`。参见[第 08 课](docs/lessons/lesson-08.md)。

第 11 章的[双环与 Mini-eBPF 实验](docs/labs/async/)运行 `python3 scripts/book_async.py single`。`borrow` 观察缓冲区借用，`pressure` 定格已经执行但尚未发布的请求，`pump` 逐字节校验短写续传，`meet` 计算分支合流处的寄存器集合，`stream` 把读结果送到 Shell。省略参数会在十八组单核实验后驱动四核交互串口，并运行原版 `make test-p9`。参见[第 09 课](docs/lessons/lesson-09.md)。

第 12 章的[内存、PCI 与磁盘实验](docs/labs/scale/)从 `python3 scripts/book_scale.py baseline` 开始。`extent` 在 4 MiB 新盘上追到第 637 个映射，`checkpoint` 和 `ordered` 对照 24 个同步中断现场。`large` 用 8 核、8 GiB 内存和 64 GiB 稀疏盘连续启动两次。省略参数会跑全部十二组，macOS 的 `bundle` 需单独运行。请勿给不同标签共用个人磁盘，v3 的默认挂载路径会重新格式化 v2 盘。参见[第 10 课](docs/lessons/lesson-10.md)与[第 11 课](docs/lessons/lesson-11.md)。

第 13 章的[串口与网络实验](docs/labs/terminal/)从 `python3 scripts/book_terminal.py editor` 开始。`uart` 检查环满与回绕，`watch` 比较 33 个 epoll 观察者，`napi` 用主机抓包核对 69 个应答，`worker` 固定中断和睡眠顺序。`tcp` 与 `reserve` 比较九条连接同时到期，`application` 与 `complete` 检查 HTTP 提前关闭。默认运行十组，`assembly` 另取未插桩的工作线程反汇编。参见[第 12 课](docs/lessons/lesson-12.md)与[第 13 课](docs/lessons/lesson-13.md)。

第 14 章的[独立用户程序实验](docs/labs/exec/)先运行 `python3 scripts/book_exec.py shell`。`database` 和 `rebuild` 检查构建，`segments`、`abi` 和 `pages` 检查映像与布局，`stack`、`lifetime`、`shortread`、`offset` 跟踪参数、映像切换、提前结束与文件引用。默认运行十一组，`live` 另开临时交互机。参见[第 14 课](docs/lessons/lesson-14.md)与[第 15 课](docs/lessons/lesson-15.md)。

第 15 章的[内存回收实验](docs/labs/reclaim/)从 `python3 scripts/book_reclaim.py access` 开始。`share` 追踪共享槽，`capacity` 和 `rotate` 对比压缩失败后的队列选择，`huge` 和 `blocks` 核对拆分与合并，`history` 对账跨核刷新。默认运行 23 组，含原版全阶段测试。参见[第 16 课](docs/lessons/lesson-16.md)。

第 16 章的[文件版本与读取实验](docs/labs/versions/)从 `python3 scripts/book_versions.py graph` 开始。`pool` 验证空间不足时的短写，`restart` 用同一临时盘启动两次，`model` 枚举恢复状态。`direct` 追到驱动复制，`stream`、`small`、`cap` 对照预读与淘汰。默认运行 29 组，另有 `python3 scripts/book_version_debug.py` 在原版内核读取 LLDB 断点参数。参见[第 17 课](docs/lessons/lesson-17.md)。

第 17 章的[调度与并发实验](docs/labs/concurrency/)共 30 组。先跑 `python3 scripts/book_concurrency.py pair` 看两线程回队，再用 `nested` 和 `chain` 检验优先级继承。`link` 强制安排三核交接，`model` 搜索队列缺口，`assembly` 对照 RV64 发布指令，`charged` 核对资源账本。参见[第 18 课](docs/lessons/lesson-18.md)。

第 18 章的[固定缓冲区与动态跟踪](docs/labs/observability/)有 27 组课程实验。先运行 `python3 scripts/book_observe.py subrange`，再用 `backlog` 和 `admitted` 看文件回调、CQ 发布与卸载。运行 `python3 scripts/book_touch.py --walk` 手算匿名映射。提供本地 RV64 Linux Image 后还可实际比较固定读、共享零页与写保护。参见[第 19 课](docs/lessons/lesson-19.md)。

第 19 章的[综合实验](docs/labs/fork/)从两张页表追到创建子进程时的额外内存。仅需 Python 即可运行 `python3 scripts/book_fork_audit.py`，从实测物理页号重新计算十组对照。用 `python3 scripts/book_fork.py` 复现课程内核的复制与复用，Linux 运行步骤见[第 20 课](docs/lessons/lesson-20.md)与[调试指南](linux-lab/README.md)。

第 1 至 7 章从字节和栈帧追到 COW 与跨核 TLB 刷新。准备好上面的构建工具、Python 3 和 Git 标签后，在本版仓库根目录运行 `python3 scripts/book_labs.py`。脚本分别提取各课临时副本，先验收原版，再应用观测补丁，不修改工作区。可在命令后加两位课号单独运行。

| 课号 | 观测内容 |
| --- | --- |
| 00、01 | ELF 段、启动栈、两种断点编码的返回地址 |
| 02、03 | 三级页表槽和空闲页差值、RCU 读侧的反汇编 |
| 04、05 | 单核两线程和三线程的 CPU 份额、数组跨页与 COW 页的引用变化 |
| 18 | 调度器改用加权平均后，复测第 04 课的双线程反例 |
