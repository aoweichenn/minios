# minios 学习路线图与 Linux 内核源码对照索引

> 架构：**RISC-V 64 (`rv64gc` + `Sv39` + QEMU `virt`)**  
> 语言：**Freestanding C++20 + 少量汇编**  
> 定位：**驱动保持极简，均衡深挖现代 Linux 四大核心支柱（内存管理、多核并发与调度、VFS/存储、网络协议栈与高性能 I/O）**

---

## 一、主线 10 阶段进度追踪

### Stage I：启动、中断与核心内存管理

- [x] **Phase 0：SMP-Ready 裸机启动底座**
  - **实现内容**：OpenSBI 引导进入 S-Mode (`0x80200000`)、多核启动栈布局、清 `.bss`、执行 `.init_array`、极简 NS16550A UART、`kprintf`、`PerCpu` (`tp`)、DTB 校验、OpenSBI SRST 关机、QEMU 自动化测试。
  - **对应 Linux 源码**：`arch/riscv/kernel/head.S`、`init/main.c`、`drivers/tty/serial/8250/`、`arch/riscv/kernel/sbi.c`。
- [x] **Phase 1：陷入、中断与高精度时钟**
  - **实现内容**：`stvec` 汇编入口、`TrapFrame` 保存恢复、同步异常/时钟中断/外部中断分发、SBI Timer & 极简 PLIC 封装、`panic` 与调用栈回溯。
  - **对应 Linux 源码**：`arch/riscv/kernel/entry.S`、`kernel/irq/`、`drivers/clocksource/timer-riscv.c`。
- [x] **Phase 2：现代内存管理（上）— Buddy + Sv39 高半核 + Per-CPU SLUB**
  - **实现内容**：解析 DTB 发现物理 RAM、Buddy System 物理页帧分配器、Sv39 三级页表与高半核映射、SLUB 风格 Per-CPU 对象缓存分配器 (`kmem_cache`)、`operator new/delete`。
  - **对应 Linux 源码**：`mm/memblock.c`、`mm/page_alloc.c`、`mm/slub.c`、`arch/riscv/mm/init.c`。

### Stage II：多核并发、调度与虚拟内存进阶

- [x] **Phase 3：SMP 多核与现代同步原语**
  - **实现内容**：OpenSBI HSM 启动 4 核 (`-smp 4`)、`PerCpu` (`tp`)、Ticket SpinLock、SeqLock、简化版 RCU、RISC-V 弱内存模型 (`RVWMO` / `acquire`-`release`) 多核并发压测。
  - **对应 Linux 源码**：`arch/riscv/kernel/smpboot.c`、`include/linux/percpu.h`、`kernel/locking/`、`kernel/rcu/`。
- [x] **Phase 4：多核抢占式调度器（Per-CPU RQ + 简化 CFS / EEVDF）**
  - **实现内容**：`task_struct`、`switch_to` 汇编、每核独立就绪队列（消除全局大锁）、红黑树 + `vruntime`、IPI 跨核唤醒与工作窃取负载均衡。
  - **对应 Linux 源码**：`include/linux/sched.h`、`kernel/sched/core.c`、`kernel/sched/fair.c`。
- [x] **Phase 5：现代内存管理（下）+ 用户态（ELF / VMA / COW / `mmap`）**
  - **实现内容**：ELF64 加载、`sret` 降权进入 U-Mode、系统调用表、`mm_struct` + `vm_area_struct` (VMA)、缺页异常按需分配 (Demand Paging)、写时复制 (COW) `fork`、匿名与文件 `mmap`、跨核 TLB Shootdown、`copy_from_user`。
  - **对应 Linux 源码**：`fs/binfmt_elf.c`、`mm/memory.c` (`do_wp_page`)、`mm/mmap.c`、`kernel/fork.c`。

### Stage III：文件系统、网络协议栈与高性能 I/O

- [x] **Phase 6A：VFS 核心骨架 + Dcache + 挂载树 + `tmpfs` / `/proc`**
  - **实现内容**：`Superblock` / `Inode` / `Dentry` / `File` / `Mount` 四层抽象与跨文件系统挂载树、路径解析 (`path_lookup`)、Dcache 哈希表与 Negative Dentry、硬链接/符号链接、进程 FD 表、`tmpfs`、动态 `/proc/meminfo` 与 `/proc/stat`。
  - **对应 Linux 源码**：`fs/super.c`、`fs/inode.c`、`fs/dcache.c`、`fs/namei.c`、`fs/namespace.c`。
- [x] **Phase 6B：Page Cache + 持久化文件系统 (`minifs`)**
  - **实现内容**：极简 VirtIO-Blk 薄壳驱动、Page Cache (`AddressSpace`) 统一 `read`/`write` 与 `mmap` 缓存一致性、脏页标记与 `fsync` 刷盘、类 ext2 磁盘布局（Superblock + Inode/Block Bitmap + Direct/Indirect 块）、挂载 `disk.img` 持久化。
  - **对应 Linux 源码**：`mm/filemap.c`、`fs/ext2/`、`fs/buffer.c`、`drivers/block/virtio_blk.c`。
- [x] **Phase 7：网络协议栈与 BSD Socket**
  - **实现内容**：极简 VirtIO-Net 薄壳驱动、类 Linux `sk_buff` 零拷贝缓冲区、Ethernet / ARP / IPv4 / ICMP (`ping` 通宿主机)、UDP、核心 TCP 状态机（三次握手/滑动窗口/超时重传/四次挥手）、BSD Socket 接入 VFS `FileOps`。
  - **对应 Linux 源码**：`include/linux/skbuff.h`、`net/ipv4/ip_input.c`、`net/ipv4/tcp_input.c`、`net/socket.c`。
- [x] **Phase 8：高并发事件驱动 I/O — `pipe` + `epoll` (LT & ET)**
  - **实现内容**：等待队列 (`wait_queue_head`)、匿名 `pipe`、`poll_table` 回调机制、红黑树 + 就绪双链表实现 `epoll_create` / `epoll_ctl` / `epoll_wait`（同时支持水平触发 LT 与边缘触发 ET），在真实 TCP Socket 上跑多连接高并发压测。
  - **对应 Linux 源码**：`fs/eventpoll.c`、`fs/pipe.c`、`kernel/sched/wait.c`。
- [x] **Phase 9　异步 I/O 与交互式 Shell**
  - `kernel/io/io_uring.cpp` 在内核中演示提交、消费和完成协议。第 11 章检查环容量、链接和取消。第 18 章另用真正的 Linux 用户程序验证映射环与系统调用。

---

## 二、五大领域高阶选修加餐模块库（全部 5 大专题已完结）

> 全部 5 大领域专题均已落地实现并集成开机自动化校验 / 故障注入测试 / Benchmark 与真实 Linux 6.x 源码对照笔记。

### 专题 A：文件系统与存储深水区
- [x] **A1. WAL 预写日志与崩溃一致性**（前置：Phase 6B | 对标 `fs/jbd2/`）
  - 环形 Journal、事务合并、两阶段刷盘屏障 + CRC32 `TxCommit`、Checkpoint 与开机 Replay、断电故障注入器校验（`kernel/fs/journal.cpp` + `kernel/fs/minifs.cpp` v3-ext4 块组/Extent Tree）。
- [x] **A2. Dcache RCU-walk 无锁路径查找**（前置：Phase 3 + 6A | 对标 `fs/namei.c`）
  - `Dentry` `SeqLock` + RCU 哈希桶、无锁快速路径 `lookup_child` (`RCU-walk`) + Negative Dentry + 退化慢路径（`kernel/fs/vfs.cpp`）。
- [x] **A3. Copy-on-Write 文件系统与瞬时快照**（前置：Phase 6B | 对标 `fs/btrfs/`）
  - 挂载于 `/cow` 的 CoW 树（`kernel/fs/cowfs.cpp`）：永不原地覆写已提交块、双槽交替 Superblock 根指针原子提交 (`generation` 递增)、$O(1)$ 零拷贝瞬时快照 (`create_snapshot`)、零拷贝文件克隆 (`reflink`) 与一键原子回滚 (`rollback_snapshot`)。
- [x] **A4. OverlayFS 联合挂载 + `O_DIRECT` / 顺序预读 (`readahead`)**（前置：Phase 6A + 6B | 对标 `fs/overlayfs/`, `mm/readahead.c`）
  - `lowerdir` + `upperdir` + Copy-Up + Whiteout（`kernel/fs/overlayfs.cpp`）；`O_DIRECT` 零缓存污染直通读写 + Page Cache `1 -> 2 -> 4` 页自适应顺序预读窗口（`kernel/fs/page_cache.cpp`, `kernel/fs/vfs.cpp`）。

### 专题 B：现代内存管理深水区
- [x] **B1. 反向映射 (`rmap`) + 双链表 LRU 页面回收 + zswap/Swap & OOM Killer**（前置：Phase 5 + 6B | 对标 `mm/vmscan.c`, `mm/rmap.c`, `mm/oom_kill.c`）
  - 物理页反向映射 `rmap`、Active/Inactive 双链表硬件 `PTE_A` 老化、Sv39 `PTE_SWAP` + RLE `zswap` 压缩换出/无损换入、水位线 (`min/low/high`) 与 `oom_badness` 评分 + `SIGKILL (-9)`（`kernel/mm/vmscan.cpp`, `kernel/mm/vma.cpp`）。
- [x] **B2. Sv39 2MiB 大页 (HugePage) + 拆分 + `mprotect`/`brk` + `mm_cpumask` 定向 TLB Shootdown**（前置：Phase 2 + 5 | 对标 `mm/huge_memory.c`, `arch/riscv/mm/tlbflush.c`）
  - 用户态 2 MiB `VM_HUGEPAGE` 按需缺页、`split_huge_page()` 原子拆分 512 个 4 KiB PTE、`mprotect` (强制 `W^X`) + `brk()`、`mm_mmap_file`（`MAP_SHARED` 零拷贝共享 Page Cache / `MAP_PRIVATE` COW）、`mm_cpumask` 定向跨核 TLB Shootdown（`kernel/mm/sv39.cpp`, `kernel/mm/vma.cpp`, `kernel/arch/riscv64/smp.cpp`）。
- [x] **B3. 内核级内存安全检测器（Mini-KASAN Redzone + Quarantine + Double-Free）+ `/proc/vmstat`**（前置：Phase 2 | 对标 `mm/slub.c`, `mm/kasan/`）
  - 前后 16B Redzone (`0xCC`/`0xBB`) 拦截堆越界、64 槽 FIFO 隔离区 (`0x6B` 毒化) 拦截 UAF、Header Magic 拦截 Double-Free，及 `/proc/vmstat` 与 U-Mode `vmstat` 命令（`kernel/mm/kasan.cpp`, `kernel/fs/procfs.cpp`, `user/ush.cpp`）。

### 专题 C　调度、同步与容器原理

- [x] **C1. 加权资格筛选与直接优先级继承**。`kernel/sched/sched.cpp` 在等待链表上按加权平均筛选，再比较截止值。`kernel/sync/pi_mutex.cpp` 演示单锁提权与恢复。多锁撤销和依赖链传播见 `nested`、`chain`。
- [x] **C2. MCS 队列自旋锁、每核计数器与有界 MPMC 环**。`kernel/sync/include/sync/` 下的实现配有三核连边、合并窗口、按槽发布、成对基准和 RV64 指令对照。
- [x] **C3. 局部编号、覆盖挂载与资源记账**。`kernel/proc/container.cpp` 由内核线程演示。`run_container` 和 `/proc/cgroups` 可观察样本，真实缺页与时钟尚未接入限额执行。参见[第 18 课](lessons/lesson-18.md)及[30 组实验](labs/concurrency/)。

### 专题 D　网络、异步读写和动态跟踪

- [x] **D1. TCP 与传输路径**。从 `kernel/net/tcp_socket.cpp` 和 `kernel/fs/epoll.cpp` 跟踪收发、重传、唤醒与文件发送。第 9 至 11 章区分原版能力、受控改造和真实传输中的复制。
- [x] **D2. 固定缓冲区与两条队列**。第 19 课演示登记内核地址、处理时查表、链接取消和完成背压。第 18 章在独立 Linux 客体中使用真实固定读，比较登记、传输与注销。
- [x] **D3. 迷你 eBPF 与跟踪点**。挂接 `VfsRead`、核对长度与时间分桶、验证卸下后已进入的回调。[27 组实验](labs/observability/)分别检查真实生产路径与人工事件。

### 专题 E　两颗内核上的同一段访存

- [x] **E1. 匿名页与页表**。在用户指令处暂停，按客体物理地址重走 Sv39 或 Sv57 页表，比较先写、先读后写。实测镜像和自编 v6.6 调试步骤分列在[第 20 课](lessons/lesson-20.md)与[调试说明](../linux-lab/README.md)。
- [x] **E2. 写时复制和固定页**。[第 19 章综合实验](labs/fork/)保留父、子两张页表的同步观察，比较十次双页实验和十对跨页登记实验，另附离线复核脚本。
