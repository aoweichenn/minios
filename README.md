# minios — 从零手写的 RISC-V 64 (C++20) 现代类 Linux 教学内核

`minios` 是一个面向 **深入理解现代 Linux 内核与高并发/存储/网络核心机制** 的教学与实战操作系统内核，基于 **RISC-V 64 (`rv64gc` + `Sv39` + QEMU `virt`)** 与 **Freestanding C++20 + 少量汇编** 从零构建。

设计哲学：**驱动保持极简薄封装，把核心篇幅均衡投入现代 Linux 四大支柱——内存管理、多核并发与调度、VFS 与持久化文件系统、网络协议栈与现代高性能 I/O (`epoll` / `sendfile` / `io_uring` / `eBPF`)**，每个阶段均在 Git 上保留独立标签与中文深度文档，方便逐阶段 `git checkout` / `git diff` 慢慢精读。

---

### 教材与可复现实验

[阅读教材](docs/minios-book.pdf) · [配套讲义](docs/minios-curriculum.pdf) · [查看实验补丁](docs/labs/probes/)

前三章另有[硬件、启动与中断实验](docs/labs/machine/)。在本版仓库根目录运行 `python3 scripts/book_machine.py`，也可以在末尾指定一组。需要下文的构建工具、Python 3.9+、Git 和本地标签 `lesson-00`、`lesson-01`。脚本在临时目录操作。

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

第 1 至 7 章从字节和栈帧追到 COW 与跨核 TLB 刷新。准备好下文的构建工具、Python 3 和 Git 标签后，在本版仓库根目录运行 `python3 scripts/book_labs.py`。脚本分别提取各课临时副本，先验收原版，再应用观测补丁，不修改工作区。可在命令后加两位课号单独运行。

| 课号 | 观测内容 |
| --- | --- |
| 00、01 | ELF 段、启动栈、两种断点编码的返回地址 |
| 02、03 | 三级页表槽和空闲页差值、RCU 读侧的反汇编 |
| 04、05 | 单核两线程和三线程的 CPU 份额、数组跨页与 COW 页的引用变化 |
| 18 | 调度器改用加权平均后，复测第 04 课的双线程反例 |

## 一、核心特性总览（全量实测运行于 QEMU 4 核）

- **启动与硬件层 (`phase-0`, `phase-1`)**：OpenSBI v3.0 引导进入 S-Mode (`0x80200000`)、4 KiB 页对齐链接脚本、C++20 `.init_array`、每核引导栈、`TrapFrame` 完整现场保存恢复、`ebreak` 动态 2/4 字节指令长度处理、100 Hz 时钟中断、帧指针调用栈回溯 (`dump_stack`)。
- **现代内存管理 (`phase-2`, `phase-5`)**：DTB 二进制解析探测 RAM/CPU、**Buddy System** (Order 0..10) 物理页帧分配与 XOR 合并、**Sv39 三级页表 + 2 MiB Megapage 大页 + W^X 权限隔离**、**Per-CPU 无锁快路径 SLUB**（含 `0x6B` 释放毒化）、`MmStruct` + `VmArea`、**懒分配 Demand Paging**、**写时复制 (COW) `fork`**、`mmap`/`munmap`、跨核 TLB Shootdown (`sbi::remote_sfence_vma`)。
- **多核并发与抢占式调度 (`phase-3`, `phase-4`)**：OpenSBI HSM 拉起 **4 核 SMP**、64 字节对齐 `PerCpu` (`tp` 寄存器)、**TicketSpinLock / IrqSpinLock**、**PerCpuCounter**、**SeqLock**、**Epoch/QS RCU**、跨核 SBI IPI、**Per-CPU RunQueue + 简化 EEVDF/CFS 调度器**、跨核工作窃取、`WaitQueueHead`（早期版本的唤醒边界见第 6、9 章）。
- **用户态与系统调用 (`phase-5`)**：Linux 风格 `sscratch` U-Mode ↔ S-Mode 陷入切换、真实独立编译的 **RISC-V ELF64 加载器**、基于 `sstatus.SUM` 的 `copy_from_user`/`copy_to_user`。
- **VFS 与文件系统深水区 (`phase-6`)**：4 层 VFS（`Superblock`/`Inode`/`Dentry`/`File`）+ 挂载树、**Dcache RCU-walk 无锁路径查找** (`SeqLock + RCU`) 与 Negative Dentry、**统一 Page Cache + LRU 淘汰与脏页回写**、`tmpfs`、动态 `/proc` (`meminfo`/`stat`/`mounts`)、极简 VirtIO-Blk MMIO 驱动、**类 ext2 持久化 `minifs`**（跨重启持久化）、**WAL 预写日志 + CRC32 写失败注入与重放**、**迷你 OverlayFS**（Copy-Up + Whiteout）。
- **网络协议栈与高性能 I/O（第 07 至 09 课）** 覆盖 VirtIO-Net、`SkBuff` 的头尾指针、ARP、IPv4、ICMP、UDP、TCP 回显与 VFS Socket，以及 `pipe`、`epoll`、`sendfile`、`io_uring`、迷你 eBPF 和串口 Shell。第 07 课原版的 `cwnd` 会增长，发送循环尚未据此限流。最后一段 FIN 也可能找不到已注销的主动端。第 9 章逐段验证原版与实验改造版的差异。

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

# 4. 启动第 15 课的四核交互机，使用新建的临时磁盘
python3 scripts/book_exec.py live
# 在来宾中输入 hello "red blue" 42，输入 exit 可关机。
```

**磁盘提醒**　第 15 课和当前 Makefile 的 `shell` 目标会清理整个 `build` 目录，包括其中的磁盘镜像。请将需要保留的数据放在构建目录之外。`live` 只使用从课程标签导出的副本，退出后丢弃来宾磁盘。

> **UTM 加载说明**：在 UTM 中新建 **Emulate → RISC-V 64-bit (`virt`)** 虚拟机，关闭 UEFI Boot，添加 QEMU 参数 `-bios default -kernel <路径>/build/kernel.elf`，删除 Display 并添加 **Serial (Built-in Terminal)**，即可直接在 UTM 里运行并交互（切换配置后用 `make -B build INTERACTIVE=1` 强制重建，另配适合当前版本的磁盘和网络设备）。

---

## 三、21 课渐进式学习指南（`lesson-00` ~ `lesson-20` + 零基础先修手册）

完整 Git 提交历史已整理为 **21 节从 0 到 1、逐课可独立编译验收的渐进式课程**，并在 `main` 分支的 **`docs/lessons/`** 目录下配齐了 **22 篇零硬件基础也能读懂的完整中文讲义（4,180+ 行）**：

- **零基础必读先修**：[docs/lessons/00-prereq-hardware-riscv-asm.md](docs/lessons/00-prereq-hardware-riscv-asm.md)（硬件四大件、开机启动全流程、RISC-V 3 张核心表、15 条汇编指令速查 + 逐行翻译、5 分钟懂 Sv39 页表）
- **完整 21 课目录与讲义直达**：[docs/CURRICULUM.md](docs/CURRICULUM.md) | **总路线图**：[docs/roadmap.md](docs/roadmap.md)

| Git 标签 | 课程阶段 | 深度教学讲义（直达阅读） |
| :--- | :--- | :--- |
| `lesson-00` | 主线 | [第 00 课：裸机启动底座（OpenSBI / `entry.S` / UART / `kprintf` / DTB）](docs/lessons/lesson-00.md) |
| `lesson-01` | 主线 | [第 01 课：陷入汇编 `TrapFrame`、`ebreak`、100 Hz 时钟、PLIC 与栈回溯](docs/lessons/lesson-01.md) |
| `lesson-02` | 主线 | [第 02 课：DTB 解析 + Buddy System + Sv39 页表 + Per-CPU SLUB](docs/lessons/lesson-02.md) |
| `lesson-03` | 主线 | [第 03 课：4 核 OpenSBI HSM SMP + TicketLock / SeqLock / RCU / IPI](docs/lessons/lesson-03.md) |
| `lesson-04` | 主线 | [第 04 课：Per-CPU RunQueue + EEVDF/CFS 抢占调度 + WaitQueue](docs/lessons/lesson-04.md) |
| `lesson-05` | 主线 | [第 05 课：U-Mode ELF64 + Syscall + VMA + Demand Paging + COW `fork` + `mmap`](docs/lessons/lesson-05.md) |
| `lesson-06` | 主线 | [第 06 课：4 层 VFS + RCU-walk + Page Cache + `minifs` + WAL + OverlayFS](docs/lessons/lesson-06.md) |
| `lesson-07` | 主线 | [第 07 课：VirtIO-Net + `SkBuff` + ARP/IPv4/ICMP/UDP/TCP + VFS Socket](docs/lessons/lesson-07.md) |
| `lesson-08` | 主线 | [第 08 课：`pipe` + `epoll` (LT & ET) 并发 TCP + 跨页 `sendfile()`](docs/lessons/lesson-08.md) |
| `lesson-09` | 主线 | [第 09 课：`io_uring` (SQ/CQ + IO_LINK + SQPOLL) + Mini-eBPF Verifier + Shell](docs/lessons/lesson-09.md) |
| `lesson-10` ~ `lesson-15` | 工程进阶 | [第 10 课](docs/lessons/lesson-10.md) · [第 11 课](docs/lessons/lesson-11.md) · [第 12 课](docs/lessons/lesson-12.md) · [第 13 课](docs/lessons/lesson-13.md) · [第 14 课](docs/lessons/lesson-14.md) · [第 15 课（独立 U-Mode Shell `/bin/ush`）](docs/lessons/lesson-15.md) |
| `lesson-16` | **专题 B** | [第 16 课：现代内存管理深水区（`rmap` / 双链表 LRU / `zswap` / OOM / 大页拆分 / KASAN）](docs/lessons/lesson-16.md) |
| `lesson-17` | **专题 A** | [第 17 课：CoW 写时复制文件系统（`/cow` 瞬时快照 / `reflink` / 回滚）+ `O_DIRECT` 与顺序预读](docs/lessons/lesson-17.md) |
| `lesson-18` | **专题 C** | [第 18 课：调度份额、优先级继承、MCS 交接、MPMC 发布与容器记账](docs/lessons/lesson-18.md) |
| `lesson-19` | **专题 D** | [第 19 课：固定读、完成队列与动态跟踪](docs/lessons/lesson-19.md) |
| `lesson-20` | **专题 E** | [第 20 课：匿名缺页、双内核调试、页固定与写时复制](docs/lessons/lesson-20.md) |
