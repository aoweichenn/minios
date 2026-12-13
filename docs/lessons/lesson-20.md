# Lesson 20 · 专题 E：真 Linux 6.x 双轨源码对照实验室（零基础 QEMU + GDB/LLDB 实战指南）

> - **Git 标签**：`lesson-20`
> - **核心文件**：`linux-lab/Makefile`、`linux-lab/README.md`、`linux-lab/gdb_compare.gdb`、`linux-lab/gdb_linux.gdb`、`docs/linux_compare/01_boot_and_trap.md` .. `05_net_epoll_iouring_ebpf.md`、`kernel/init/kmain.cpp`
> - **对标 Linux 6.x 源码**：`arch/riscv/kernel/head.S`、`init/main.c`、`mm/memory.c`、`mm/vmscan.c`、`kernel/sched/fair.c`、`fs/namei.c`、`io_uring/io_uring.c`、`kernel/bpf/verifier.c`
> - **本课验收命令**：`cd linux-lab && make help`；双终端运行 `make debug-minios` + `make gdb-minios`（准备好 Linux `artifacts/` 后运行 `make debug-linux` + `make gdb-linux`）

---

## 1. 为什么需要这一层？（零基础看懂 QEMU、OpenSBI 与内核远程调试）

很多学习者写完一个教学操作系统后，一打开真实的 **Linux 6.x 源码**（超过 3,000 万行代码）还是会瞬间发懵。最直接的破冰方法不是硬背书，而是**把你亲手掌控的 `minios` 和真实的 Linux 6.x 并排跑在同一台虚拟电脑里，一边一个调试器窗口，同时单步对照执行**！

如果你以前**从未调试过操作系统内核**，也不懂 QEMU、固件或寄存器，先花 2 分钟看懂这套实验室的 4 个核心角色：

1. **QEMU（软件模拟的完整电脑）**：`qemu-system-riscv64 -machine virt` 能在你的 Mac/Linux 笔记本上凭空模拟出一台带 4 核 RISC-V 64 CPU、内存、串口、硬盘和网卡的真实机器，完全不需要买开发板。
2. **OpenSBI（开机保姆固件）**：真电脑按下电源后，CPU 先跑主板固件（类似 PC 的 BIOS/UEFI），再由固件把控制权交给操作系统。在 RISC-V 上这个保姆叫 **OpenSBI**：它初始化完硬件后，把内核加载到物理地址 `0x80200000`，并在两个 CPU 寄存器里递给内核两张纸条——`a0` 写着“我是几号 CPU 核心（`hartid`）”，`a1` 写着“整台机器的硬件配置清单（设备树 **DTB**）放在内存哪儿”。无论 `minios` 还是真 Linux 6.x，都是以**一模一样的方式**接棒启动的！
3. **为什么内核调试要用两个终端（Remote GDB）？** 平时写 C++/Python 程序可以在本机直接点“Debug”，但操作系统本身就是掌管机器的主人，没法在自己里面调试自己。所以我们让 **终端 1 的 QEMU** 加上 `-gdb tcp::1234 -S`：`-S` 表示“开机后**冻结 CPU 在第 0 条指令别动**”，`-gdb tcp::1234` 表示“打开本机 1234 端口当作硬件遥控器接口”；再在 **终端 2 打开 GDB/LLDB**，拿着带源码行号地图的 ELF 文件连上 1234 端口，就能像按电视遥控器一样随时暂停、单步、查看任意内存和寄存器！
4. **真 Linux 三个产物文件是什么？**
   - **`Image`**：真正喂给 QEMU 开机运行的二进制内核镜像（为了省空间不含源码信息）；
   - **`vmlinux`**：编译时开了 `CONFIG_DEBUG_INFO=y` 生成的完整“源码地图（DWARF 符号表）”，喂给 GDB 才能把机器地址还原成 C 函数名和结构体字段；
   - **`initramfs.cpio.gz`**：开机后塞进内存的微型根文件系统（内含 BusyBox 命令行），让真 Linux 启动后能进入 Shell 敲命令。

```mermaid
flowchart LR
    subgraph Track1["轨道 1: minios (tcp::1234)"]
        Q1["终端1: QEMU virt + OpenSBI (-smp 4, -S 冻结)"] --> ELF1["源码地图: build/kernel.elf"]
        GDB1["终端2: GDB/LLDB + gdb_compare.gdb"] -.->|"遥控连接 :1234"| Q1
    end
    subgraph Track2["轨道 2: 真 Linux 6.x (tcp::1235)"]
        Q2["终端3: QEMU virt + OpenSBI (nokaslr, -S 冻结)"] --> ELF2["源码地图: artifacts/vmlinux"]
        GDB2["终端4: GDB/LLDB + gdb_linux.gdb"] -.->|"遥控连接 :1235"| Q2
    end
    GDB1 <==>|"并排单步对照五大核心子系统"| GDB2
```

---

## 2. 双轨实验室架构与零基础 GDB 速查（`linux-lab/`）

### 2.1 一键启动命令总览（`linux-lab/Makefile`）

| 命令 | 监听端口 / 使用文件 | 作用 |
| :--- | :--- | :--- |
| `make debug-minios` | `tcp::1234` / `../build/kernel.elf` | 启动 4 核 `minios` 并冻结等待调试器连接 |
| `make gdb-minios` | 连接 `:1234` + `gdb_compare.gdb` | 自动选用 `riscv64-unknown-elf-gdb` / `gdb-multiarch` / `lldb`，预装 12 个对照断点 |
| `make debug-linux` | `tcp::1235` / `artifacts/Image` | 传入 `-append "console=ttyS0 earlycon=sbi nokaslr"` 启动真 Linux 6.x 并冻结 |
| `make gdb-linux` | 连接 `:1235` + `gdb_linux.gdb` | 加载 `artifacts/vmlinux` 符号与 12 个真 Linux 对称断点 |

> **为什么要传 `nokaslr`？** 真实 Linux 为了安全默认开启 KASLR（每次开机随机挪动内核在内存里的加载位置），这会导致 `vmlinux` 里的静态函数地址和实际运行地址对不上，GDB 断点永远打不中。加上 `nokaslr` 关闭随机偏移，断点就能百发百中；`earlycon=sbi` 则让串口驱动加载前就能借 OpenSBI 提前打印早期启动日志。

### 2.2 给零基础读者的 GDB / LLDB 对照速查与 RISC-V 寄存器解读

连上调试器后，只需记住这 7 条核心命令就能游刃有余地单步解剖任何操作系统（macOS 用户如果自动落到 LLDB，右侧对照表直接可用）：

| 调试动作 | GDB 命令 | LLDB 对应命令 | 零基础大白话解释 |
| :--- | :--- | :--- | :--- |
| **插断点** | `b kmain` / `b mm::do_page_fault` | `b kmain` / `b mm::do_page_fault` | 在函数入口插一面小红旗，CPU 跑到这儿就自动停下 |
| **继续运行** | `c` | `c` | 松开暂停键，让虚拟电脑全速跑到下一面小红旗 |
| **步过当前行** | `n` | `n` | 执行完当前这行 C++ 代码停在下一行（不钻进子函数） |
| **步入子函数** | `s` | `s` | 钻进当前行正在调用的子函数内部逐行观察 |
| **查看调用栈** | `bt` | `bt` | 打印“谁调用了谁”的完整函数调用链 |
| **打印变量** | `p *vma` / `p/x *pte` | `p *vma` / `p/x *pte` | 查看内存里任意结构体字段或十六进制数值 |
| **查看寄存器** | `info reg a0 a1 sp tp satp` | `register read a0 a1 sp tp` | 直接窥视 CPU 芯片内部正在保存的硬件状态 |

遇到断点后，最值得立刻观察的是以下 8 个 RISC-V 硬件寄存器：

| 寄存器名 | 零基础大白话含义 |
| :--- | :--- |
| `a0` / `a1` | 第 1、第 2 个函数参数（开机进 `kmain`/`start_kernel` 时分别是 `hartid` 核心编号和 `dtb_pa` 硬件清单地址） |
| `sp` | **栈指针**：指向当前正在使用的函数调用栈顶（每个内核线程都有自己独立的 16 KiB 栈） |
| `tp` | **每核/当前线程指针**：`minios` 存本核 `PerCpu` 地址，真 Linux 存当前运行进程的 `task_struct*` |
| `satp` | **页表总开关寄存器**：最高 4 位为 `8` 表示已开启 Sv39 虚拟内存，低 44 位存放当前顶级页表的物理页号 |
| `sstatus` | **CPU 状态寄存器**：`SPP` 位记录刚才陷入内核前是在用户态(0)还是内核态(1)，`SIE` 控制中断总开关 |
| `scause` / `sepc` | **案发现场记录仪**：发生缺页或系统调用时，`scause` 记下原因编号，`sepc` 记下出事那条指令的地址 |

### 2.3 实战预演：第一次命中 `mm::do_page_fault` 你会看到什么？

当你按第 6 节启动双终端并在 `(gdb)` 输入两次 `c` 停在 `mm::do_page_fault` 时，可以照着敲下面四行命令，亲眼把书本概念和真实内存对上号：

```gdb
(gdb) bt                                   # 看到 trap_entry.S -> trap_dispatch -> mm::do_page_fault 完整陷入链路
(gdb) info reg scause stval sepc           # scause=15 (Store Page Fault 写缺页), stval=触发缺页的虚拟地址
(gdb) p/x fault_va                         # 确认与硬件寄存器 stval 完全一致
(gdb) p *mm                                # 直观查看当前进程的 rss_pages / demand_faults / cow_faults / cpu_mask
```

然后在另一个终端的真 Linux 6.x 窗口里，当 `do_page_fault` 同样命中时执行完全相同的 `bt` 和 `info reg scause stval`，你会发现两者的硬件现场一模一样——只是真 Linux 把后续工作拆进了更细的 `handle_mm_fault()` 层级！

---

## 3. 五大核心子系统对称断点逐段实战

`linux-lab/gdb_compare.gdb` 与 `linux-lab/gdb_linux.gdb` 已经为你预先配好了 5 大板块共 12 组对称断点，按如下顺序敲 `c` 即可一路对照到底：

1. **启动与陷入（`docs/linux_compare/01_boot_and_trap.md`）**
   - 断点对：`kmain` ↔ `start_kernel`；`trap_dispatch` ↔ `do_trap_load_fault`
   - 对照观察：输入 `info reg a0 a1 tp` 验证两者的初始化顺序完全同构（串口 → 每核变量 → 中断时钟 → Buddy/SLUB → 拉起多核 → 调度器 → VFS/网络 → PID 1）。差异在于 Linux 在汇编 `head.S` 就提前开了虚拟内存跳高半核，而 `minios` 先直映解析 DTB 再于 `sv39::init_kernel_mapping()` 开分页。
2. **现代内存管理深水区（`docs/linux_compare/02_mm_vmscan_and_fault.md`）**
   - 断点对：`mm::do_page_fault` ↔ `do_page_fault`；`shrink_active_list` ↔ `shrink_active_list`；`shrink_inactive_list` ↔ `shrink_inactive_list`；`mm::sv39::split_huge_page` ↔ `split_huge_page_to_list_to_order`
   - 对照观察：缺页命中时打 `bt` 和 `info reg scause stval`，对比 `minios` 五路径分发与 Linux `handle_mm_fault()` 如何一层层走到 Swap-In / COW / 文件映射 / 大页拆分。
3. **EEVDF 调度与容器（`docs/linux_compare/03_sched_sync_and_container.md`）**
   - 断点对：`sched::run_selftests`（可加 `b sched::pick_next_eevdf_locked`）↔ `pick_eevdf`；`proc::container::run_container_demo` ↔ `copy_namespaces`
   - 对照观察：在 Linux `pick_eevdf` 里执行 `p cfs_rq->avg_vruntime` 与 `p se->deadline`，亲眼看到你在 Lesson 18 学过的公式正一字不差地跑在真 Linux 6.x 里！
4. **VFS 无锁路径查找与存储（`docs/linux_compare/04_vfs_fs_and_cow.md`）**
   - 断点对：`fs::path_lookup` ↔ `path_lookupat`；`fs::cowfs::create_snapshot` ↔ `jbd2_journal_commit_transaction`
   - 对照观察：在 `path_lookupat` 跟踪 `LOOKUP_RCU` 与 `dentry->d_seq`，印证 `minios` 的 RCU + SeqLock 无锁快路径查找。
5. **高并发 I/O 与 eBPF（`docs/linux_compare/05_net_epoll_iouring_ebpf.md`）**
   - 断点对：`io::uring_enter` ↔ `__riscv_sys_io_uring_enter`；`bpf::verify` ↔ `bpf_check`；`fs::epoll_wait` ↔ `ep_poll`
   - 对照观察：在 `bpf_check` 与 `ep_poll` 停住后敲 `bt`，体会生产内核怎样把你在 Lesson 19 掌握的骨架扩展成完整子系统。

---

## 4. 工程踩坑与阅读真 Linux 源码的“三步剥洋葱法”

1. **macOS 上 GDB 与 LLDB 的脚本差异**：macOS 自带的 `lldb` 与 GNU `gdb` 命令行语法不同。`linux-lab/Makefile` 会自动检测 `riscv64-unknown-elf-gdb || gdb-multiarch || lldb`：命中 GDB 时自动加载 `-x gdb_compare.gdb` 预设全部断点；命中 LLDB 时自动使用 `-o "gdb-remote localhost:1234"`（在 LLDB 里打断点用 `b kmain`、继续用 `c`）。若希望一键跑完 `.gdb` 脚本，可在 macOS 安装 `brew install riscv64-elf-gdb` 或在 UTM Linux 虚拟机中使用 `gdb-multiarch`。
2. **双端口与双内存隔离**：`minios` 固定用 `tcp::1234`（128 MiB RAM），真 Linux 固定用 `tcp::1235`（512 MiB RAM），两个实验环境互不冲突，可同时开 4 个终端并排比对。
3. **学完 `minios` 后读真 Linux 6.x 源码的“三步剥洋葱法”**：
   - **第一层（先抓骨架）**：先在 `minios` 确认核心不变量（比如 `vmscan` 为什么用 `trylock`、`epoll` 为什么在锁内调回调、`path_lookup` 为什么校验 `d_seq`）。
   - **第二层（屏蔽噪音）**：打开真 Linux 对应 `.c` 文件时，第一遍**刻意跳过** `trace_*`、`lockdep_*`、`CONFIG_NUMA`、`might_sleep()`、`kasan_*` 等外围护栏宏，你会惊讶地发现核心算法其实就那几十行！
   - **第三层（理解生产复杂度）**：再把跳过的代码放回来，追问“为什么真 Linux 需要 NUMA 节点隔离、红黑树替代链表、静态热补丁 `static_key`？”，每一行原本晦涩的代码都会变成豁然开朗的工程答案。

---

## 5. 五大核心子系统对照总表

| 领域 | `minios` 教学实现 | Linux 6.x (RISC-V 64) 真实源码 | 专题对照文档 |
| :--- | :--- | :--- | :--- |
| **启动与陷入** | `entry.S` / `kmain.cpp` / `trap_entry.S` / `plic.cpp` | `arch/riscv/kernel/head.S` / `init/main.c` / `entry.S` / `irq-sifive-plic.c` | `01_boot_and_trap.md` |
| **深水区内存** | `buddy.cpp` / `slub.cpp` / `vma.cpp` / `vmscan.cpp` / `kasan.cpp` | `mm/page_alloc.c` / `slub.c` / `memory.c` / `vmscan.c` / `rmap.c` / `zswap.c` / `kasan/` | `02_mm_vmscan_and_fault.md` |
| **调度与容器** | `sched.cpp` / `pi_mutex.cpp` / `mcs_lock.hpp` / `container.cpp` | `kernel/sched/fair.c` / `locking/rtmutex.c` / `qspinlock.c` / `pid_namespace.c` / `cgroup/` | `03_sched_sync_and_container.md` |
| **VFS 与存储** | `vfs.cpp` / `page_cache.cpp` / `minifs.cpp` / `journal.cpp` / `cowfs.cpp` / `overlayfs.cpp` | `fs/namei.c` / `mm/readahead.c` / `fs/ext4/` / `fs/jbd2/` / `fs/btrfs/` / `fs/overlayfs/` | `04_vfs_fs_and_cow.md` |
| **网络与异步 I/O** | `tcp_socket.cpp` / `epoll.cpp` / `io_uring.cpp` / `minibpf.cpp` | `net/ipv4/tcp_*.c` / `fs/eventpoll.c` / `io_uring/*.c` / `kernel/bpf/verifier.c` | `05_net_epoll_iouring_ebpf.md` |

---

## 6. 动手实验：你的第一次双轨内核单步调试与终极思考题

### 动手实验（零基础保姆级步骤）
1. **先练轨道 1（单步调试 `minios`，无需准备 Linux 镜像，立刻可跑！）**：
   ```bash
   # 终端 1：启动 minios 并冻结在开机第一条指令
   cd linux-lab && make debug-minios

   # 终端 2：连接调试器并自动打上 12 个预设断点
   cd linux-lab && make gdb-minios
   # 在 (gdb) 或 (lldb) 提示符下输入：
   c                             # 运行并命中 kmain
   info reg a0 a1 sp tp          # 观察 OpenSBI 传来的 hartid 与 DTB 地址
   c                             # 继续运行，依次命中 mm::do_page_fault / shrink_inactive_list / bpf::verify
   bt                            # 每次命中时查看完整调用栈
   ```
2. **再启轨道 2（并排调试真 Linux 6.x）**：
   如果你尚未准备真 Linux 6.x 的 RISC-V 产物，可在 Docker 或 UTM Linux 虚拟机（如 `fedora-kernel-lab`）中用以下 4 条命令交叉编译出带完整调试符号的 `Image` 与 `vmlinux`：
   ```bash
   make ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu- defconfig
   scripts/config --enable CONFIG_DEBUG_INFO --enable CONFIG_DEBUG_INFO_DWARF5 --disable CONFIG_RANDOMIZE_BASE
   make ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu- -j$(nproc) Image vmlinux
   # 将 arch/riscv/boot/Image、vmlinux 以及最小 BusyBox initramfs.cpio.gz 拷入 linux-lab/artifacts/
   ```
   放好产物后，另开两个终端并排运行：
   ```bash
   # 终端 3：在 tcp::1235 启动真 Linux 6.x 并冻结
   cd linux-lab && make debug-linux

   # 终端 4：加载 vmlinux 源码符号并自动打上 12 个对称断点
   cd linux-lab && make gdb-linux
   ```
   将终端 2（`minios`）和终端 4（真 Linux 6.x）左右并排，按第 3 节的五大子系统顺序逐一对照！
3. **全仓结课总验收**：回到仓库根目录运行 `make test-all`，见证从 Phase 0 裸机启动到 Phase 9 + 五大专题全绿通过。

### 思考题
1. 如果调试真 Linux 6.x 时忘了在 QEMU `-append` 里写 `nokaslr`，你在 GDB 里执行 `b start_kernel` 后敲 `c` 会发生什么现象？为什么同样的问题不会发生在 `minios` 上？
2. 挑一个你在 Lesson 16–19 最感兴趣的子系统（如 `vmscan`、`EEVDF`、`io_uring` 或 `eBPF verifier`），用“三步剥洋葱法”打开真 Linux 6.x 对应源码文件，找出 **3 处真实内核比 `minios` 多出来的工程机制**，并解释它们各自解决了什么大规模生产场景下的痛点。
3. 回顾从裸机启动到现代内存、多核并发、容器、存储、网络与 eBPF 的全栈旅程：如果让你为 `minios` 开启下一个里程碑（例如给 `cowfs` 加上 VirtIO-Blk 落盘与双槽超级块持久化，或给 `minibpf` 写一个把字节码翻译成 RISC-V 机器指令的 JIT 编译器），你会如何设计数据结构与自动化自检？
