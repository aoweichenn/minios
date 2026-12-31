# minios 的容量、单位与验证方法

课程以 Linux v6.12 的 RV64、4 KiB 基础页为参照。看表时先确认起始课号。早期分支只包含已经讲到的功能。可以先用 `git show course/lesson-09:kernel/include/io/io_uring.hpp` 查看后续接口，不必切课。

## 哪些数字来自 Linux

| 起始课 | 资源 | minios 采用的值 | 对照和边界 |
| --- | --- | --- | --- |
| 00 | CPU 槽位 | 默认 64，宽位图实验 128 | [RISC-V Kconfig 的 NR_CPUS](https://github.com/torvalds/linux/blob/v6.12/arch/riscv/Kconfig#L435-L442) 给出 RV64 默认配置。汇编和 C++ 共用 `MINIOS_ARCH_SMP_HART_LIMIT`，64 个 16 KiB 启动栈共占 1 MiB。第 03 课开始多核上线，仍要求连续的 hart ID。CPU 集合用多个原子字，向 SBI 分组发送中断 |
| 05 | 用户栈 | 64 或 128 KiB → 8 MiB | 取 [`_STK_LIM`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/resource.h#L59) 的值。每进程预留虚拟范围，只预映射顶部两页，其余按需建立。内核任务栈仍为 16 KiB |
| 06 | 文件描述符 | 初始软限制 1,024，硬限制 65,536 | 取 Linux [`INR_OPEN_CUR`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/fs.h#L33-L34) 的初始软限制。首次分配 32 个槽，之后按需翻倍。硬限制是课程预算。第 20 课的 Linux 程序可用 `prlimit64` 调整当前进程的软限制 |
| 06 | 路径和名称 | 路径 4,096 字节，单个分量 255 字节 | 对照 [`PATH_MAX` 和 `NAME_MAX`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/limits.h)。路径容量包含结尾零字节，名称长度不含它。按字节计数。VFS、tmpfs、CoW 和用户目录项采用相同名称容量，磁盘格式的例外见下文 |
| 07 | TCP 监听队列 | 16 → 4,096 | 取 [`somaxconn` 默认值](https://docs.kernel.org/networking/ip-sysctl.html#tcp-variables)。调用者可指定较小的 backlog，课程将请求限制在 1 到 4,096。待接收连接按需挂链，去掉了全局 64 个套接字的静态表。半连接与待 accept 连接仍共用队列，查找为线性扫描 |
| 08 | 管道 | 1 页 → 16 页，合计 64 KiB | 参照 [`PIPE_DEF_BUFFERS`](https://github.com/torvalds/linux/blob/v6.12/include/linux/pipe_fs_i.h#L5) 和 [`PIPE_BUF`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/limits.h#L14)。管道使用一块连续的 16 页缓冲区，单次至多 4,096 字节的写入等待足够空间后一次提交。没有动态调整管道页数的系统调用 |
| 09 | io_uring | SQ 从固定 32 项改为 1 到 32,768 项，CQ 容量为 SQ 的两倍 | 参照 Linux [队列容量](https://github.com/torvalds/linux/blob/v6.12/io_uring/io_uring.c#L103-L104)。课程默认申请 256 项，`uring_setup(flags, entries)` 向上取整到二次幂。允许多个内核任务提交和收割。环锁保护槽位和计数，同一时刻只有一个执行者。满 CQ 暂停执行，收割后可继续 |
| 09 | Mini-BPF | 64 → 4,096 条指令 | 使用 [`BPF_MAXINSNS`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/bpf_common.h#L49-L51)。指令集和验证器是课程子集，不能据此推断 Linux 所有 eBPF 程序都有这个限制 |
| 19 | 注册缓冲区 | 8 → 16,384 项 | 取 [`IORING_MAX_REG_BUFFERS`](https://github.com/torvalds/linux/blob/v6.12/io_uring/rsrc.c#L32-L33)。按实际注册数量分配描述符，失败保留旧表。同步模式可借用到执行完毕。后台轮询要求提供覆盖请求范围的所有者。未实现用户页锁定 |

从第 05 课起，内核与用户程序通过 `shared/include/abi/limits.hpp` 共享接口常量。第 15 课起 `shared/include/abi/dirent.hpp` 定义同一份目录项结构。修改 ABI 后应同时重建内核和用户程序，旧的 ELF 不能混用。

## 物理内存与进程地址空间

`MEM` 控制 QEMU 提供的物理内存。第 00、01 课只检查设备树头，串口上的 DTB 地址表示那份数据存放的位置。第 02 课开始解析设备树里的 RAM，打印实际总页数、保留页数、Buddy 受管页数和页描述符开销。一页是 4 KiB，4 GiB 连续 RAM 对应 1,048,576 页。

| 起始课 | 改动 | 在调试器中观察 |
| --- | --- | --- |
| 02 | 内核物理入口仍为 `0x80200000`。临时页表让 CPU 跳到 `0xffffffc080200000` 所在的高半区，随后建立按段授权的最终页表 | 在 `kmain` 断下时 `pc`、`sp` 已是高地址，`satp` 指向启动页表。进入 `tests::check_memory` 后检查最终的 `satp`，根页表低 256 项均为空 |
| 03 | 次核从物理入口启动，再加入内核共享的高地址映射 | 检查传给 `hart_start` 的入口和进入 `secondary_main` 时的 `pc` |
| 05 | 每个进程拥有 Sv39 低半区的 256 个根页表项，每项覆盖 1 GiB。内核映射不授予用户访问权限 | 观察 `0x100000000` 起始的 4 GiB 匿名映射，中间被解除的一页位于 `0x180000000` |
| 06 | VirtIO 描述符里放设备使用的物理地址，内核通过高地址指针访问同一缓冲区 | 对比驱动里的 `q_pa` 和描述符指针 |
| 16 | 文件映射分割保留页偏移，跨空洞的权限修改失败，部分操作可把 2 MiB 映射拆成 4 KiB 页 | 在 `mm::mm_mprotect` 和 `mm::sv39::split_huge_page` 断下 |

地址空间按 [Linux RV64 Sv39 的用户和内核分区](https://docs.kernel.org/6.12/arch/riscv/vm-layout.html)划分。课程采用自己的内核内部布局。物理地址加 `0xffffffc000000000` 得到直接映射地址。启动阶段临时使用 1 GiB 大页，包含内核的高地址大页可读写执行。正式页表切换后，代码只读可执行，数据可读写且不可执行，低地址启动别名消失。固件、DTB 和物理空洞不会作为普通空闲页交给 Buddy。

目前直接映射窗口覆盖物理地址 `[0, 128 GiB)`。QEMU virt 的 RAM 从 2 GiB 开始。早期设备树解析最多保存 32 个合并后的区间，每段 RAM 的页描述符需要一块连续空间并分别按页取整。物理空洞不占描述符，段内保留页仍有描述符。缺少元数据空间或超出支持范围会中止初始化。这里没有承诺 128 GiB RAM 可用。

每个进程的地址跨度为 256 GiB。底部 64 KiB、栈保护页、程序和既有映射等会占用或保留其中一部分。匿名映射不指定地址时从 4 GiB 处寻找第一个够大的空隙。指定非零地址时，冲突会失败。VMA 按地址挂链。默认启用编译期红黑树插件（`VMA_RB_TREE=1`）：首次查询或向中间插入时以 O(n log n) 建立侵入式红黑索引，之后查找为 O(log n)，新区域和同目录项合并时增量维护。拆分、删除后清空索引，下一次需要时重建。设置 `VMA_RB_TREE=0` 可切换回 AVL 索引实现。寻找空隙和整段释放仍可能扫描链表。Linux 线程可以共享地址空间，复制用户数据前会在同一把地址空间锁下复查映射。详见[数据结构插件](tree-plugins.md)。

### 复现实验

在对应课程分支根目录运行。自动化验收由 Python 负责，QEMU 里的内核和用户程序提供观察值。

```bash
make -s -j6 test-all MEM=128M
make -s -j6 test-dtb
make -s -j6 test-all MEM=64G SPARSE_RAM=1 TIMEOUT_SEC=60
make -s -j6 test-pressure
```

- `-s` 关闭 Make 的命令回显，`-j6` 最多并行运行 6 个构建任务。第 05 课起第一条命令在 128 MiB 物理内存下申请 4 GiB 虚拟空间，只写首、中、尾三页。串口出现两条预期的子进程访问异常，分别对应空洞和内核代码。父进程检查退出状态、空隙复用、内容清零和写时复制。
- 第 02 课起，`test-dtb` 在 128 MiB 机器上先启动原版设备树，再用 Python 制造 8 MiB 空洞和额外的 4 MiB 保留区。物理总页数应减少 2,048，页描述符节省 24 页，受管页数减少 3,048。第 02 课起，`test-all` 包含此项并验证损坏的 `reg` 会被拒绝。
- `SPARSE_RAM=1` 使用 QEMU 的 `memory-backend-ram,reserve=off`。适合检查超出宿主机物理内存的地址范围，要求宿主机支持按需分配。`TIMEOUT_SEC` 是每次启动的超时秒数。64 GiB 连续内存的页描述符会使用约 768 MiB。不要尝试写满超出宿主机承载能力的来宾内存。
- 第 05 课起，`test-pressure` 在单独的构建目录中启动 128 MiB 虚拟机。每轮申请 80 MiB，逐页检查初值、写入首尾两个字、读回并释放，共三轮。串口应报告 61,447 次按需缺页，其中 61,440 次来自压力实验。此项验证实际页面分配与复用。第 16 课起，另用 `test-reclaim` 验证自动回收与内存耗尽时的行为。

## 哪些是课程自己的预算

- **虚拟机**默认 4 GiB 内存。第 00 到 02 课启动 1 个核，第 03 课起常规验收使用 4 个核。改 `MEM` 会改变实际模拟内存。`SMP` 控制手动启动和单独的上线检查，完整回归仍按各课固定核数核对预期值。
- **磁盘**第 06 到 09 课默认 128 MiB，一页位图有 32,768 位，每位对应 4 KiB，刚好覆盖 128 MiB。第 10 课起默认 1 GiB。第 11 课的 v3 格式在此容量下有 8 个块组、65,536 个 inode。稀疏文件按写入分配宿主机空间。
- **持久化格式**保留 minifs 的 64 字节磁盘目录项。v1 和 v2 的文件名最多 57 字节，v3 最多 58 字节，超长创建会失败。不要直接给名字数组扩容，否则同一块中的记录布局会改变。OverlayFS 的根路径仍限 63 字节，白化文件名还要容纳 `.wh.` 前缀。
- **内存文件**第 06 课起 tmpfs 用两级索引，每级 512 项，单文件逻辑长度可达 1 GiB。页缓存目标从 64 页调至 4,096 页，即 16 MiB，`fsync` 覆盖该文件的全部待写回页。页缓存页号查找默认使用自适应 radix tree 插件（`PAGE_CACHE_RADIX_TREE=1`）；关闭时退回 inode 页链表的线性扫描。遍历、写回和失效仍由页链表承担，详见[数据结构插件](tree-plugins.md)。第 17 课的 CoW 文件同样支持 1 GiB 逻辑长度，数据池最多 32,768 块即 128 MiB，每个根最多 1,024 个文件，最多 256 个快照。快照仍在内存里。稀疏文件的空洞不占数据页。
- **交互和进程**第 09 课起命令行缓冲区 4 KiB，最多 128 个参数。第 12 课起共用路径规范化逻辑。第 15 课起 `execve` 的所有参数文本合计 4 KiB，包含各字符串的末尾零字节。一次用户态 `readdir` 仍然最多返回 64 条，当前 Shell 没有分页列目录。
- **内存与资源组**第 16 课起有 4,096 个逻辑交换槽，另预留 256 个物理页处理压缩失败的情况。第 18 课起最多 1,024 个资源组，包含根组，演示任务回收后释放其组。资源记账演示尚未接入所有分配和调度路径。

## 怎么验证

在对应课程分支的仓库根目录执行。`-j6` 允许 Make 同时运行最多 6 个构建任务。`-s` 省略命令回显。

```bash
make -s -j6 test-all
make -s -j6 test-smp SMP=64
make -s -j6 test-all MEM=128M DISK_MIB=4
make -s -j6 BUILD_DIR=build/large MEM=2G DISK_MIB=4096 shell
python3 scripts/check_course.py -j 6
```

1. `test-all` 在默认环境验收当前课。Python 启动 QEMU、收集串口和判断失败。内核与用户态自检直接访问任务、页表和队列。新增的结果以 `[limits]` 开头。
2. 第 03 课起，`test-smp SMP=64` 检查 64 核上线后关闭 QEMU。`test-smp-wide` 使用独立目录和 128 个启动槽，要求 65 核上线并收到跨字广播中断。核数远多于宿主机可用线程时，完整的自旋锁争用实验可能很慢。
3. 第 06 课起，用 `MEM=128M DISK_MIB=4` 可以复测原来的小内存和小磁盘。自动测试使用一次性镜像，重启检查会复用同一张盘。
4. 第 10 课起，示例用单独的 `BUILD_DIR` 运行交互模式，`MEM=2G` 是 2 GiB RAM，`DISK_MIB=4096` 是 4 GiB 新盘。`run` 和 `debug` 共用 `build/run-课号.img`，`shell` 使用 `build/disk-课号.img`。已有镜像不会自动扩容。旧的 `run.img` 和 `disk.img` 保留原样。第 06 课起，仅在超级块全零时自动初始化。非零且无法识别的超级块会导致挂载失败，课程没有旧盘迁移工具。请只在副本上试验。
5. `check_course.py` 导出所有已提交的 `course/lesson-XX` 本地分支到临时目录进行回归。第 00 课的工作区不包含后面各课的源文件。

### 为什么要看边界

- 第 04 课为一次 `wake_all` 登记 65 个模拟待切出任务和一个回调，核对每个任务的状态以及回调次数。原先的 32 个临时槽会漏掉后续任务。
- 第 06 课先填满初始软限制，再提升至 2,048，验证 1,024 和 2,047 号描述符。调低限制后，高号描述符仍然有效，再检查复制、关闭和低号复用。另一个实验写入 65 页和文件末字节，执行 `fsync`，丢弃页缓存后再读。这样可以抓到只写回第一批脏页的问题。
- 第 07 课用 65 个待接收子连接检查队列满时的拒绝行为。第 08 课填满管道，读出一页再写入一页，检查回绕顺序。
- 第 09 课实际填满 SQ 和 CQ，确认不会覆盖未消费项。第 19 课注册 16,384 个描述符，检查超限和替换失败。第 12 课起还会通过串口创建、写入并读取一个文件名恰好为 255 字节的文件。
- 第 16 课检查交换槽耗尽与归还。第 17 课在 1 GiB 稀疏文件的最后一页上做快照，覆盖原内容，确认快照仍保存旧值。这不需要分配 1 GiB 物理内存。

## 回收、容量和 Linux 程序实验

每条命令都在相应课的分支根目录执行。单项实验在各自的构建目录中启用专用编译选项。`make test-all` 使用常规配置，不需要联网。用 `git show course/lesson-20:docs/linux-abi.md` 可以在第 00 课查看 Linux 实验步骤。

| 起始课 | 命令 | 重点看什么 |
| --- | --- | --- |
| 03 | `make -s -j6 test-smp-wide` | `65/65` 和 `cross-word IPI`。CPU 64 使用第二个 64 位字的第 0 位，SBI 同时需要这一组的起始编号 |
| 03 | `make -s -j6 run SMP=16` | 在第 03 课执行。让 16 个核运行完整的自旋锁、SeqLock、RCU 和中断广播实验，等到关机 |
| 05 | `make -s -j6 test-vma` | `insert`、`lookup1024` 和 `release` 分别是创建、1,024 次查找和整段解除映射的计时器刻度 |
| 06 | `make -s -j6 test-p6` | 描述符增长、脏页写回失败后重试、日志恢复与磁盘保护 |
| 08 | `make -s -j6 test-p8` | 在回调已挂接时触发一次就绪通知，检查同一个节点只入队一次。再检查 LT、ET 和多连接 TCP |
| 16 | `make -s -j6 test-reclaim` | `128M` 来宾中运行子进程、换出、读回、回收交换槽、后台写回文件，最后正常关机 |
| 20 | `make -s -j6 test-linux` | 先执行 `make prepare-linux`、`make prepare-sqlite` 和 `make prepare-tcc`。同一批静态/动态 ELF 与 TinyCC 工具链在 Linux 和 1、4、8 核 MiniOS 上比较 43 个案例的输出与退出状态 |
| 20 | `make -s -j6 test-stress STRESS_ROUNDS=5 MEM=128M` | 每轮用新磁盘在 1、4、8 核分别启动一次。检查在线核数、阶段自检和关机结果 |

### 为什么要分别测查找和释放

在 `kernel/src/tests/process.cpp` 的 `measure_vmas` 下断点。第 05 课的基线按降序插入 64、1,024、16,384 个单页区间。主线还测升序、固定置换及交替插入与查找。每两个区域之间各留一页，确保不会合并。第一个查询可能包括建树时间，之后的 1,023 次查询复用索引。计时结束再检查每个区域和每个空洞，释放后要求链表为空。详见[结果及测量边界](pipeline-results.md)。

### 写回失败时谁还持有数据

第 06 课起，从 `kernel/src/fs/page_cache.cpp` 的 `evict_one` 跟到 `writeback_page_unlocked`。先在锁内给候选页增加引用，再放锁做 I/O。写回失败时恢复脏标记。写回过程中再次变脏或被别人引用时也保留该页。

元数据用单槽 WAL。暂存超限会取消整笔提交。提交记录已写入后，先写目标块，再更新日志序号，最后清日志头。任一步失败时禁止新事务覆盖这条记录。`journal::replay()` 返回负值表示失败，0 表示无已提交事务，1 表示成功恢复了一笔。故障注入检查这三处写入分别失败后还能重试。

Python 只操作临时盘。第一次开机后写入一笔带 CRC 的已提交记录，第二次开机核对目标块内容和清零的日志头。再分别破坏数据块和超级块，预期内核拒绝挂载并停止，脚本核对盘头五块保持原样。这里验证的是模拟设备报告的 I/O 错误与重启动作，未模拟真实硬盘掉电时的缓存乱序。

### 第 16 课的三道内存水位

1. 可用页少于 `low` 时，文件缓存未命中或用户缺页会唤醒 `kswapd`。它只处理无人使用的文件缓存，每批最多 32 页，一次唤醒最多 8 批。达到 `high` 或没有进展时停止。
2. 可用页降到 `min` 时，用户缺页路径先尝试回收文件缓存，再尝试当前地址空间独占的匿名页。最多两轮，给刚被访问过的页面一次机会。底层 Buddy 分配仍直接返回成功或失败。
3. 没有足够可用页时结束当前缺页任务，状态为 `-9`，保留内核用页。这个路径和单独演示的全局 OOM 打分函数分开。压力实验让子进程逐页写入 160 MiB 映射并回读，父进程检查退出码、交换槽归还和后续运行。文件实验确认从后端重新读取时数据一致且缓存未命中次数增加。

磁盘格式、Sv39 和一个地址空间对应一个用户任务的约束保持不变。跨版本迁移、Sv48、NUMA 和完整 Linux 用户态仍在本系列实验之外。


## 第三轮 Linux 兼容新增预算

| 资源 | 当前值 | 边界 |
| --- | --- | --- |
| 路径解析 | 4,096 字节路径，255 字节分量；符号链接最多 40 层 | VFS 跟随中间链接和打开/stat 的末级链接；`lstat`/`readlinkat`/`unlinkat` 保留链接本身 |
| 用户页表稀疏映射 | 8 MiB = 2,048 个虚拟页；测试只写 3 页 | 测试页表页单独计数：申请后 1（根表），三页缺页后 5（根表 + 1 个一级表 + 3 个二级表），解除映射后数据页为 0、表页保留到地址空间销毁 |
| PTY/控制终端 | 8 个槽位；每槽输入和输出各 4 KiB；每会话一个控制终端 | `/dev/ptmx`、`/dev/pts/N`、`/dev/tty`；默认规范模式、回显、ISIG，支持原始模式、`TIOCSCTTY`、前台进程组、`SIGTTIN`/`SIGTTOU`；非 packet mode |
| 信号队列 | 每进程和每线程最多 64 条；标准信号按位合并 | 实时信号 32..64 按到达顺序排队，传递 `siginfo` 的 pid/uid/value/code；队列满返回 `EAGAIN` |
| 补充组、capabilities 与身份 | 每进程最多 64 个附加组；capability 集合为 effective/permitted/inheritable/bounding/ambient 5 个 64 位掩码（内核/进程规则有效位到 bit 40）；文件 capability xattr 支持 v1/v2/v3；securebits 支持 8 位（4 个功能位和 4 个锁定）；fsuid/fsgid 与 uid/euid/suid、gid/egid/sgid 分离，`CAP_FS_MASK` 随 fsuid 进出 root 调整 effective | `setgroups` 需要 `CAP_SETGID`；fork 继承 capability 集合、组列表和 securebits，uid 变化按 Linux `cap_emulate_setxuid` 调整。VFS 使用 `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`/`CAP_FOWNER`/`CAP_CHOWN`/`CAP_SETFCAP`/`CAP_FSETID`；支持 `capget`/`capset` v1-v3（Linux permitted/inheritable 约束）、`prctl` ambient/bounding/securebits/keepcaps、`setfsuid`/`setfsgid`、setuid/setgid 执行位与权限清除；`/proc` 根目录枚举最多 64 个唯一 PID，并提供 `uptime`/`version`/`filesystems`/`locks` 与可写的 `sys/kernel/hostname`/`domainname`，`/proc/<pid>` 提供 `status`、`stat`、`comm`、`cmdline`、`environ`、`auxv`、`cwd`、`root`、`exe`、`maps`、`limits`、`oom_score_adj`、`oom_score`、`timerslack_ns`、`statm`、`coredump_filter`、`wchan`、最多 128 个 `fd`/`fdinfo` 编号以及 `uid_map`/`gid_map`/`setgroups`/`mounts`/`mountinfo`；`wchan` 对非睡眠任务输出不带换行的 `0`、对睡眠任务输出稳定等待通道标签（`pipe`/`wait_child`/`sleep_ticks`/`futex`/`epoll`/`process` 等），`status` 输出身份（含 fsuid/fsgid）与能力字段，并包含 `NoNewPrivs`、`Seccomp`、`Seccomp_filters`（实际模式与过滤链计数）和 `Threads`，身份和组按读取者用户命名空间映射，`stat` 输出 52 个 Linux 编号字段（扩展统计字段默认 0），`cmdline`/`environ` 各保存最多 4,096 字节 argv/envp，`comm` 与 `PR_GET/SET_NAME` 使用 15 字符任务名，`PR_GET/SET_PDEATHSIG` 投递父进程退出信号，`PR_GET/SET_NO_NEW_PRIVS` 阻止 exec 提权且单向/fork 继承，`PR_GET_AUXV` 返回 RV64 66 个 u64（528 字节）启动辅助向量，`PR_GET/SET_TIMING` 仅统计模式 0，`PR_GET/SET_SECCOMP` 支持严格模式与经典 BPF 过滤（见下），`PR_GET/SET_THP_DISABLE` 与 `PR_GET/SET_IO_FLUSHER` 保存状态（IO_FLUSHER 需初始命名空间 CAP_SYS_RESOURCE），`PR_GET/SET_DUMPABLE` 保存 dumpable 状态（credential ID 变化或 exec 提权清零、普通 exec 恢复 1，已关联 coredump 生成：dumpable=0 不写 core；ptrace 核心见下，其他 ptrace 请求/选项仍受限），`PR_GET/SET_TIMERSLACK` 保存每任务 timer slack（默认 50000 ns、0 复位、fork/exec 继承），`/proc/<pid>/timerslack_ns` 支持读写（跨进程写需 `CAP_SYS_NICE`），`PR_GET/SET_CHILD_SUBREAPER` 将孤儿重挂到最近存活祖先 subreaper（fork 不继承、exec 保留），`PR_SET_VMA(PR_SET_VMA_ANON_NAME)` 为匿名 VMA 设置最多 79 字符名称（拒绝非法字符/未对齐/坏指针/过长名称），`/proc/<pid>/maps` 输出 `[anon:<name>]`，`PR_GET_TID_ADDRESS` 返回 `clear_child_tid`，`oom_score_adj` 范围 -1000..1000，`oom_score` 为 0..2000 的归一化分值，`statm` 的 size/resident 分别来自 VMA 页总数与 RSS（其余 5 个字段为 0），`coredump_filter` 默认 0x33、9 位有效掩码 0x1ff、base 0 解析并以 8 位十六进制输出且由 ELF core 生成使用，`fdinfo` 输出 pos/flags/mnt_id/ino，`/proc/<pid>/task` 列出同进程线程 TID（最多 128 项）并提供 `task/<tid>` 视图，动态 procfs 路径每次查找重新校验 inode；`maps`/`limits` 输出上限 4,096 字节，`limits` 只覆盖 `RLIMIT_NOFILE`。支持 `unshare(CLONE_NEWUSER)`（可与 `CLONE_NEWNS`/`CLONE_NEWPID`/`CLONE_NEWUTS`/`CLONE_NEWIPC`/`CLONE_NEWNET`/`CLONE_NEWTIME`/`CLONE_NEWCGROUP` 组合）、fork-like `clone(CLONE_NEWUSER|SIGCHLD, 0, 0, 0, 0)`（可与上述命名空间标志组合，`CLONE_NEWTIME` 除外）与 `setns(fd, CLONE_NEWUSER)`（`/proc/<pid>/ns/user` 描述符与 `user:[<数字>]` readlink，单线程校验、目标 CAP_SYS_ADMIN、切换后重置 securebits/capability）、每命名空间最多 8 项 uid/gid 映射区间（映射只能成功写入一次）、`setgroups` allow/deny 状态与自映射规则，fork 继承并计数释放；文件权限与 stat 使用命名空间映射，VFS 能力仅对 UID/GID 均可映射到当前命名空间的 inode 生效；uid 切换的 root 判定使用当前命名空间 root UID；tmpfs 挂载保留所属用户命名空间并在挂载根 inode 使用挂载者 fsuid/fsgid；overlayfs 挂载（`lowerdir` 最多 8 层、从左到右优先级递减，upper/work 同 superblock、workdir 为空，`userxattr` 选择 user/trusted overlay xattr 命名空间，支持 `redirect_dir=off|on|follow|nofollow` 与 `metacopy=on|off`，拒绝 `metacopy=on` 缺 `redirect_dir=on` 及 `userxattr` 与 redirect/metacopy 组合）的 superblock 记录挂载者用户命名空间及全部下层 superblock 以失效目录项，根 inode 继承上层元数据/xattr，多下层 lookup 取首个存在对象、readdir 合并全部层并跳过上层及更高优先级下层遮蔽项与 whiteout，whiteout 遮蔽全部下层，上层目录带 `user.overlay.opaque`/`trusted.overlay.opaque`=`y` 时按 opaque 目录忽略下层，upper redirect xattr 在 follow/on 下重定向后备路径、off/nofollow 返回 `EPERM`，`redirect_dir=on` 支持目录 rename 写入相对/绝对 redirect xattr 并 whiteout 旧名，`metacopy=on` 支持元数据-only copy-up（上层稀疏文件同长度并带 metacopy xattr，读取下层 data backing，首次数据写入/截断完整物化并清除 xattr），内部 overlay xattr 从联合视图剥离，lookup/create/mkdir/copy-up 同步后备元数据和 xattr，overlay ACL/文件 capability 在后备与 overlay 命名空间间转换并支持 `set_metadata`/`set_times`/`store_xattrs` 同步上层；ACL 命名 ID 在调用者与文件系统命名空间间转换，文件 capability v2/v3 rootid 保存在文件系统命名空间，读取/执行时检查调用者命名空间映射与 root UID 并在不满足时返回 `EOVERFLOW` 或忽略 capability。支持嵌套至 32 层 PID 命名空间的 `unshare(CLONE_NEWPID)`、`setns(fd, CLONE_NEWPID)` 与 `/proc/<pid>/ns/pid`（根 ID 4026531836、子 ID 从 4026532000、子进程 PID 从 1 开始、各级祖先 PID 映射、跨命名空间父 PID 为 0、单线程限制、fork/描述符/退出引用释放；非根 PID 1 进程退出时清理同命名空间及后代命名空间任务）；支持挂载命名空间的 `unshare(CLONE_NEWNS)`、`setns(fd, CLONE_NEWNS)` 与 `/proc/<pid>/ns/mnt`（根 ID 4026531841、子 ID 从 4026532000、同视图共享后备引用、setns 校验单线程/目标所属用户命名空间 CAP_SYS_ADMIN/当前用户命名空间 CAP_SYS_CHROOT 并立即切换任务、fork 继承与引用释放）；每个挂载命名空间有独立挂载表（上限 16 项），支持 `mount`/`umount2` 在已存在目录挂载/卸载 `tmpfs`/`ramfs`（需要所属用户命名空间 CAP_SYS_ADMIN；`tmpfs` 支持 `mode=`/`uid=`/`gid=` 设置根 inode、`nr_inodes=` 限制 inode 总数（超限 `ENOSPC`）与 `size=` 限制数据页总数（接受十进制/十六进制、K/M/G/T/P/E 后缀及内存百分比，按页向上取整，`size=0` 不限制；写路径按页预留，超限部分写入后返回 `ENOSPC`，覆盖已有页/截断/删除/替换归还配额；目录和符号链接元数据不计入页上限，共享可写映射超额在写回时报错），`ramfs` 支持 `mode=`；支持 `MS_RDONLY`/`MS_NOSUID`/`MS_NOEXEC`/`MS_NOSYMFOLLOW` 等 flags 与 `MS_REMOUNT`，`MS_NOATIME`/`MS_NODIRATIME`/`MS_RELATIME`/`MS_STRICTATIME` 实际影响 atime 更新（默认 relatime，strictatime 总是更新，noatime 跳过，nodiratime 跳过目录），`MS_SYNCHRONOUS`/`MS_NODEV` 仅保存；普通卸载对活动打开文件/VMA/子挂载/目标任务 cwd 占用返回 `EBUSY`，`MNT_DETACH` 脱离并在最后外部 inode 引用释放后回收文件树；`MNT_FORCE` 在 tmpfs 上仍检查忙碌，`MNT_EXPIRE` 支持两阶段过期、访问清除和与 FORCE/DETACH 互斥 `EINVAL`，`UMOUNT_NOFOLLOW` 拒绝末级符号链接（`EINVAL`）；同一路径允许堆叠多个 tmpfs/bind 挂载并按住挂载点 dentry 链取顶层，普通及 `MNT_DETACH` 逐层移除顶层，传播覆盖同路径 peer；挂载 flags 随共享 superblock 在克隆命名空间副本间共享；支持目录和常规文件 `MS_BIND` 及 `MS_BIND|MS_REC` 递归 bind（非递归隐藏源子树子挂载；绑定根 `..` 返回目标父目录），支持 `MS_MOVE` 移动 private/shared/slave/unbindable 挂载及其子挂载，支持 `MS_SHARED`/`MS_PRIVATE`/`MS_SLAVE`/`MS_UNBINDABLE` 及 `MS_REC`（shared 双向 peer 传播、slave 单向、shared+slave 混合、private/unbindable 停止传播，unbindable 拒绝作为 bind 源）；挂载点保存相对 `fs_root` 和 peer/master 组，传播按相对 `fs_root` 路径映射到所有存活挂载表的挂载点（包含不同路径、bind 子目录、递归 bind 嵌套挂载和移动后路径）；未实现其他文件系统类型、其他剩余挂载选项）；支持 UTS 命名空间的 `unshare(CLONE_NEWUTS)`、`setns(fd, CLONE_NEWUTS)`、`/proc/<pid>/ns/uts`、`uname`、`sethostname` 和 `setdomainname`（根 ID 4026531838、hostname/domainname 最长 64 字节、所属用户命名空间 CAP_SYS_ADMIN、fork 继承与引用释放，支持 `/proc/sys/kernel/hostname`/`domainname` 读写同一 UTS 状态）；支持 IPC 命名空间的 `unshare(CLONE_NEWIPC)`、`setns(fd, CLONE_NEWIPC)`、`/proc/<pid>/ns/ipc` 及隔离的 System V 消息队列（根 ID 4026531839；每命名空间 8 个队列、每队列 8 条消息、每条文本 256 字节、队列上限 1,024 字节，支持 `msgget`/`msgsnd`/`msgrcv`/`msgctl` 的创建/排他/非阻塞/截断/排除/删除/设置/状态与阻塞等待；所属用户命名空间 CAP_SYS_ADMIN、fork 继承与引用释放）；支持网络命名空间的 `unshare(CLONE_NEWNET)`、`setns(fd, CLONE_NEWNET)` 与 `/proc/<pid>/ns/net`（根 ID 4026531840、子 ID 从 4026532000、独立回环端口游标/收发统计、`NetworkRef` 套接字引用生命周期、所属用户命名空间 CAP_SYS_ADMIN、当前仅回环接口，未实现接口配置或外部设备隔离）；支持时间命名空间的 `unshare(CLONE_NEWTIME)`、`setns(fd, CLONE_NEWTIME)`、`/proc/<pid>/ns/time`/`time_for_children` 与 `/proc/<pid>/timens_offsets`，以及 RV64 435 号 `clone3`（`clone_args` 最短 64/完整 88 字节，`flags=0` 普通 fork、命名空间标志与 `CLONE_NEWTIME` 任意组合，或 `CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD` 线程必需组合加可选 `CLONE_SETTLS`/`CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID`/`CLONE_CHILD_CLEARTID`/`CLONE_SYSVSEM`/`CLONE_DETACHED`；线程要求 `exit_signal=0`、显式 `stack`/`stack_size`、可写栈顶与 TID/TLS 地址，共享 mm/fd/信号处理并在退出清零 clear_tid；`exit_signal <= 64`，legacy `clone` 的 CSIGNAL 低字节与 `CLONE_NEWTIME` 重叠，按 Linux ABI 通过 `clone3` 表达；`clone3` 支持 `CLONE_PIDFD`（带 `FD_CLOEXEC` 的 pidfd）、`CLONE_PARENT`/`CLONE_PTRACE`/`CLONE_UNTRACED`（legacy fork-like clone 同步支持，`CLONE_PARENT` 要求有父进程且 clone3 `exit_signal=0`，`CLONE_PTRACE` 自动继承跟踪者并在首次用户态前停止，`CLONE_UNTRACED` 抑制 fork 事件与自动跟踪）、多级 `set_tid`（从最深层目标 PID 命名空间向祖先排列，支持与 `CLONE_NEWPID` 组合，要求 CAP_SYS_ADMIN，目标命名空间无 PID 1 时只能指定 1、已有 PID 1 时必须 >1 且未占用，拒绝 0/UINT32_MAX/重复/越界数量并推进各级及全局 PID 分配游标）与 `CLONE_INTO_CGROUP`（cgroup2 目录 fd、CAP_SYS_ADMIN）；支持 `pidfd_open`（`PIDFD_NONBLOCK`/`PIDFD_THREAD`、FD_CLOEXEC、非 leader TID 无 `PIDFD_THREAD` 返回 `EINVAL`、`O_RDWR`/`O_EXCL` 文件标志、poll 按进程/线程退出报告 `EPOLLIN`/`EPOLLHUP` 并唤醒 epoll）、`pidfd_send_signal`（`PIDFD_SIGNAL_THREAD`/`THREAD_GROUP`/`PROCESS_GROUP` 及互斥校验、默认按 pidfd 类型选择线程/线程组、完整 128 字节 `siginfo_t` 与 signo 校验、非自身或进程组正 `si_code`/`SI_TKILL` 返回 `EPERM`、默认 `SI_USER`/`SI_TKILL`、sig 0 检查、退出后 `ESRCH`）/`pidfd_getfd`（flags=0、同 UID/root/CAP_SYS_PTRACE、支持进程与线程目标、复制目标 fd 并设置 FD_CLOEXEC、共享打开文件描述、EBADF/EINVAL/EPERM/ESRCH）；`fcntl(F_SETFL)` 忽略 `O_LARGEFILE`/访问模式位并保留 `O_RDWR`，支持 `O_APPEND`/`O_NONBLOCK`；支持 `PIDFD_GET_*_NAMESPACE` 返回带 `FD_CLOEXEC` 的独立命名空间描述符以及 pidfd fdinfo `Pid`/`NSpid` 视图；未实现 `CLONE_VFORK`/`CLONE_VM`（非线程）等其他 clone flags）（根 ID 4026531834、子 ID 从 4026532000；每命名空间保存 monotonic/boottime 纳秒偏移，允许范围约 ±146 年且保持时钟非负；首个进程进入或 setns 后锁定；`clock_gettime` 对 MONOTONIC/RAW/COARSE 与 BOOTTIME/ALARM 应用偏移、`/proc/uptime` 使用 boottime 偏移；未实现 `timer_settime`/`timerfd_settime`/`clock_nanosleep` 偏移）；支持 cgroup 命名空间的 `unshare(CLONE_NEWCGROUP)`、`setns(fd, CLONE_NEWCGROUP)`、`/proc/<pid>/ns/cgroup`（根 ID 4026531835、子 ID 从 4026532000）与 `/proc/<pid>/cgroup`（捕获任务当前 Cgroup 为根，按相对命名空间根的层级路径输出）；支持 Cgroup 层次（父/子链表、稳定 id、层级引用、深度上限 16、重名拒绝、最后一个引用释放回收）、全局层次版本与 `external_version` 目录项失效；支持 `mount("none", target, "cgroup2", 0, ...)` 并捕获当前 cgroup 命名空间根作为视图根（要求挂载命名空间与 cgroup 命名空间所属用户命名空间 `CAP_SYS_ADMIN`），每个挂载独立 superblock；cgroupfs 提供 `cgroup.procs`/`cgroup.threads`（每文件快照最多 4096 字节/128 个 PID）、`cgroup.controllers`、`cgroup.subtree_control`、`memory.max`/`memory.current`（4 KiB 页与字节换算）、`cpu.max`（10 ms 节拍与微秒换算）、`cgroup.type`、`cgroup.events` 及目录 mkdir/rmdir/readdir，支持层次/挂载视图隔离；未实现控制器按层级强制委派、cgroup 迁移线程组跨 PID 命名空间的全部边界语义和更多 cgroup v2 控制文件；支持 IPC 命名空间内的 System V 信号量（每命名空间 8 个信号量集、每集 8 个信号量、值 0..32767、单次 `semop` 最多 32 项、`SEM_UNDO` 64 条固定记录、`semtimedop` 按 100 Hz 节拍超时，支持 `IPC_STAT`/`IPC_SET`/`IPC_RMID` 与 `GETPID`/`GETVAL`/`GETALL`/`GETNCNT`/`GETZCNT`/`SETVAL`/`SETALL`）与共享内存（每命名空间 8 段、每段最多 64 页/256 KiB，匿名 tmpfs 按需分页，`SHM_RDONLY`/`SHM_RND`、共享文件 VMA、`shm_nattch` 按地址空间映射统计、`SHM_DEST` 延迟回收、`SHM_LOCK`/`SHM_UNLOCK` 需 `CAP_IPC_LOCK` 并显示 `SHM_LOCKED`；支持 `IPC_INFO`/`MSG_INFO`/`MSG_STAT`、`SEM_INFO`/`SEM_STAT`、`SHM_INFO`/`SHM_STAT` 状态查询）；未实现其他文件系统类型与剩余挂载选项（overlayfs 支持最多 8 层 lowerdir（含 `::` data-only 下层）、opaque/redirect_dir（含 followdata）/metacopy 及空 workdir，未实现 metacopy verity digest、index/nfs_export 等扩展挂载选项，rename 仅支持目录且不覆盖已有目标）、其余 `prctl` 选项、更多未实现 procfs 视图 |
| seccomp 严格模式与经典 BPF 过滤 | 每线程最多 8 层过滤链（`TSYNC` 在兼容线程间共享并同步），每层 1..4096 条经典 BPF 指令；`seccomp_data` 64 字节、16 项 scratch；`/proc/<pid>/status` 输出该线程模式和过滤链计数；`/proc/seccomp_audit` 固定 32 项环形审计快照，满环覆盖最旧项并累计 dropped；每个监听器固定 16 个待处理用户通知槽位（超出并发上限的 USER_NOTIF 返回 `ENOSYS`），通知请求/响应/ADDFD 请求结构分别为 80/24/24 字节，监听 fd 带 `FD_CLOEXEC` | `prctl(PR_GET/SET_SECCOMP)` 与 RV64 277 号 `seccomp` 支持 strict/filter、`GET_ACTION_AVAIL`、`GET_NOTIF_SIZES`（80/24/64），filter 接受 `TSYNC`/`TSYNC_ESRCH`/`LOG`/`SPEC_ALLOW`/`NEW_LISTENER`/`WAIT_KILLABLE_RECV`/`RESTART_BEFORE_RECV` 并按 Linux 校验 flags 组合（`WAIT_KILLABLE_RECV` 或 `RESTART_BEFORE_RECV` 缺 `NEW_LISTENER`、`TSYNC`+`NEW_LISTENER` 缺 `TSYNC_ESRCH`、未知 flags 返回 `EINVAL`）；按 Linux 校验 `seccomp_data` 对齐/边界、长度、跳转、scratch 初始化、除零和常量移位，并按 Linux 拒绝 `MOD`/未知动作等；filter 权限要求 `no_new_privs` 或当前用户命名空间 `CAP_SYS_ADMIN`，strict 不需要该权限。每线程过滤链在 fork/线程创建时引用计数继承、exec 保留、任务退出释放；`TSYNC` 允许 disabled 或祖先链线程并传播 `no_new_privs`，冲突返回 TID 或 `-ESRCH`；动作优先级按最新到最旧评估并保留同优先级的较新动作；`TRACE`/`USER_NOTIF` 在无 tracer/通知器时返回 `ENOSYS`，`KILL_PROCESS` 经 coredump 路径以 `SIGSYS` 终止整个进程，`KILL_THREAD` 仅结束当前线程并在最后线程时生成 core 后终止进程，`TRAP` 投递自定义 `siginfo`（`si_code=1`、`si_errno=filter data`、`si_call_addr`、`si_syscall`、`si_arch`）并允许 `SA_SIGINFO` 处理器返回原 `a0` 参数，未捕获时进入 coredump 默认动作；strict 违规仅以 `SIGKILL` 终止违规线程（最后线程时进程退出）；`actions_logged` 默认记录全部 7 个动作名（写需初始用户命名空间 `CAP_SYS_ADMIN`，拒绝 `allow`/未知名称），`RET_LOG`/`KILL_*` 按 mask 记录，`ERRNO`/`TRAP`/`TRACE`/`USER_NOTIF` 仅在命中的过滤器带 `LOG` flag 时记录；监听器支持 `RECV`/`SEND`/`ID_VALID`/`SET_FLAGS`/`ADDFD`、伪造返回值/错误或 `CONTINUE` 继续原 syscall、监听关闭返回 `ENOSYS`、默认接收前信号中断 `EINTR`、`WAIT_KILLABLE_RECV` 在 RECV 后忽略非致命信号、`RESTART_BEFORE_RECV` 在通知仍为 INIT（含失败 RECV 恢复 INIT）时因信号中断撤回挂起通知并让处理器正常返回后无条件重入原 syscall（不受 `SA_RESTART` 限制、重新评估过滤链并生成新通知，RECV 后仍按默认/`WAIT_KILLABLE_RECV` 规则，致命信号仍终止，撤回后监听器等待无 INIT 返回 `ENOENT`）；`ADDFD` 仅接受 `SETFD`/`SEND` 与 `newfd_flags=O_CLOEXEC`，非 SETFD 要求 newfd=0，从监听者 fd 表复制独立引用到目标 fd 表，SETFD 在成功时原子替换旧编号且失败保留旧目标，SEND 原子回复目标 fd 编号，目标软描述符上限返回 `EBADF`、硬上限 65536 超过返回 `EMFILE`；`SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP` 在通知生成与 `SEND` 回复时把唤醒任务排入当前 CPU（其他唤醒保持普通调度）；seccomp TRACE 经通用 ptrace 核心处理（见下）；filter flags 已覆盖 Linux 当前定义的全部 7 个，审计仅保留本地环而无 Linux audit netlink；`/proc/seccomp_audit` 为 MiniOS 观测扩展 |
| ptrace 核心 | 每线程独立跟踪状态；跟踪者进程退出时解除跟踪并恢复被停止任务，被跟踪子进程/工作线程退出保留僵尸状态供跟踪者 `waitpid` 回收，父进程退出时不会自动回收被跟踪子进程；软件单步断点只在单线程目标上使用（多线程 `PTRACE_SINGLESTEP` 返回 `EIO`，自环返回 `EIO`）；`mm::ptrace_read_memory`/`write_memory` 最多按页解析缺页、打破 COW 并拒绝写共享只读映射；`PTRACE_PEEKDATA`/`POKEDATA` 读写 8 字节字；寄存器集固定 32 个 RV64 通用寄存器（`NT_PRSTATUS` 256 字节）与 32 个 D 扩展浮点寄存器加 fcsr/填充（`NT_PRFPREG` 264 字节）；`siginfo_t` 128 字节、信号掩码 8 字节、`ptrace_syscall_info` 88 字节；跟踪权限检查为同 UID、root 或 `CAP_SYS_PTRACE` | 支持 `TRACEME`、`ATTACH`/`SEIZE`、`DETACH`（可选注入信号）、`INTERRUPT`（仅 SEIZE）、`CONT`/`SYSCALL`/`SINGLESTEP`、`PEEKTEXT`/`PEEKDATA`/`POKETEXT`/`POKEDATA`、`GETREGS`/`SETREGS`、`GETREGSET`/`SETREGSET(NT_PRSTATUS/NT_PRFPREG)`、`SETOPTIONS(TRACESYSGOOD/TRACEFORK/TRACECLONE/TRACEEXEC/TRACEEXIT/TRACESECCOMP/EXITKILL/SUSPEND_SECCOMP)`、`GETEVENTMSG`、`EXITKILL`（跟踪者退出时向被跟踪任务发送 `SIGKILL`）、`SUSPEND_SECCOMP`（跟踪者需初始用户命名空间 `CAP_SYS_ADMIN`、自身 seccomp DISABLED 且未被挂起；挂起目标严格/过滤链评估，分离或跟踪者退出恢复）、`TRACEFORK`/`TRACECLONE`/`TRACEEXEC`/`TRACEEXIT` 事件停止与自动跟踪子任务（fork/clone 事件消息为子 PID，子任务继承跟踪者/选项并在首次返回用户态前以 `SIGSTOP`/`SI_USER` 或 SEIZE 的 `PTRACE_EVENT_STOP`/`SIGTRAP` 停止；exec 提交新映像后以旧 TID 停止，非 SEIZE 未启用 `TRACEEXEC` 时投递 `SIGTRAP`；exit 在资源清理前以 `(status&0xff)<<8` 或信号号停止并允许恢复/分离）、寄存器集按 8 字节对齐校验并支持 0 长度/前缀截断/部分写入（未写字段保留）、`GETSIGINFO`/`SETSIGINFO`（128 字节 `siginfo_t`，保存每次停止的 last_siginfo，为 syscall/事件/INTERRUPT/ATTACH 停止合成与 Linux 一致的 `SIGTRAP`/`SIGSTOP` 信息；`SETSIGINFO` 修改同号信号投递内容，换号按 `SI_USER` 重建，同步故障停止同样可修改并传入处理器）、`PEEKSIGINFO`（线程/共享待处理队列只读快照，支持 `off`/`nr`/`PTRACE_PEEKSIGINFO_SHARED`，校验非法 flags/nr 与部分复制 `EFAULT`）、`GETSIGMASK`/`SETSIGMASK`（addr 必须 8 字节，返回 blocked 或暂停中的 saved mask，设置时清除不可屏蔽 `SIGKILL`/`SIGSTOP` 与 restore 状态）、`LISTEN`（仅 SEIZE 且当前停止为 `PTRACE_EVENT_STOP` 时进入 listening，`PTRACE_INTERRUPT` 可重新进入 STOP trap，非 SEIZE/非 STOP 返回 `EIO`，重复请求返回 `ESRCH`）、`KILL`（向已跟踪目标发送 `SIGKILL`，不要求目标停止）、`GET_SYSCALL_INFO`（88 字节 `ptrace_syscall_info`：`NONE`/`ENTRY`/`EXIT`/`SECCOMP`，按用户大小截断写入并返回实际长度 24/80/33/84）、`SECCOMP_GET_FILTER`/`GET_METADATA`（要求跟踪者 `CAP_SYS_ADMIN` 且自身 seccomp DISABLED，目标为 FILTER 模式；索引 0 为最新过滤器，返回指令数并复制 cBPF 指令/输出 LOG flag，支持大小截断与 `ENOENT`/`EINVAL`/`EFAULT`）；syscall 入口/出口停止支持 `TRACESYSGOOD`（`SIGTRAP|0x80`）、入口改写 syscall 号/参数与负数 syscall 号跳过为 `-ENOSYS`；所有未屏蔽待处理信号（含被忽略信号，SIGKILL 除外）产生 signal-delivery-stop 并支持抑制/注入，同步故障与用户 `ebreak` 进入停止；`waitpid` 无需 `WUNTRACED` 报告 ptrace 停止，支持按线程 TID/`-1`/进程组匹配并回收被跟踪工作线程退出；MiniOS 用 `c.ebreak` 实现压缩指令、条件分支、JAL/JALR、`ecall` 的软件单步（`GETREGS`/`SETREGS` 与单步为 MiniOS 扩展，Linux 6.12 RISC-V 对 `GETREGS`/`SINGLESTEP` 返回 `EIO`）；`PEEKUSER`/`POKEUSER`/`GETFPREGS`/`SETFPREGS` 与 Linux RISC-V 一致返回 `EIO`；未实现 `TRACEVFORK`/`TRACEVFORKDONE` 等其余选项、`LISTEN` 的完整异步 group-stop/continue 事件重停、完整 group-stop/`PTRACE_SEIZE` 既有停止态细节与完整 dumpable/Yama/LSM/命名空间权限规则 |
| coredump 与 `core_pattern` | 路径模式最长 127 字节；单次 ELF64 core 最大 16 MiB、最多 128 个 `PT_LOAD`，notes 固定为 PRSTATUS/PRPSINFO/FPREGSET(264B)/SIGINFO(128B)/AUXV/NT_FILE（最多 32 个文件映射、2048 字节）；采样前终止同进程其他线程并最多等待 100 ticks 使活动成员只剩当前线程 | 默认 `core_pattern="core"`、`core_uses_pid=0`；支持 `%p`/`%P`/`%i`/`%I`/`%u`/`%g`/`%s`/`%t`/`%h`/`%e`/`%%`，相对路径按任务 cwd 解析；支持 `|` 管道 helper（最多 32 个参数，helper 为当前挂载命名空间内可读的 RV64 ELF（静态 ET_EXEC/PIE 或带 `PT_INTERP` 的动态程序，helper 与解释器镜像各上限 2 MiB，动态链接共享库由运行时经 VFS 装载），stdin 接 core 管道，helper 进程不可转储，写端关闭后有界等待 500 ticks，超时 SIGKILL 回收）；写 sysctl 需初始用户命名空间 CAP_SYS_ADMIN；按 `coredump_filter` 选择 VMA；匿名映射截短到最后一个驻留页且缺失页零填充，文件映射按完整 VMA 范围导出且缺失文件页经页缓存读取后备文件内容、越界或读取失败页零填充；`PR_SET_DUMPABLE(0)` 抑制写入；支持读写映射路径随 VMA 复制/拆分保存并导出 NT_FILE；支持 `@`/`@@` AF_UNIX `SOCK_STREAM` 套接字 helper（路径绝对、小于 108 字节、禁止空格与 `..`；内核内部套接字与进程 AF_UNIX 路径名套接字共用 32 KiB 接收环和等待队列；`@` 写 core 后 `SHUT_WR`；`@@` 使用 32 字节 `coredump_req`、16/24 字节 `coredump_ack` 与 u32 mark，支持 KERNEL/USERSPACE/REJECT/WAIT/MEMORY_TYPES，WAIT 有界 500 ticks；不接受未广告的 RECORDS/SPARSE）；Linux 进程 core 标准 notes 已全部覆盖，Linux ABI 无独立 VM/VMA note 类型，VMA 信息由 PT_LOAD/NT_FILE/NT_AUXV 表示；`RLIMIT_CORE` 除 Linux 对照测试外未实现 |
| 扩展属性、POSIX ACL 与时间戳 | 每 inode 最多 128 项 xattr，名字 255 字节、单值 64 KiB（与 Linux `XATTR_SIZE_MAX` 一致）、名字与值总计 128 KiB；ACL 最多 8,191 项（由 64 KiB 值上限推导）；时间戳为纳秒值 | `user.*`、`trusted.*`、`security.capability`、`system.posix_acl_access/default` 支持完整 12 个路径/fd 调用；ACL 按 owner/named user/group/mask/other 规则检查，默认 ACL 创建继承并与 `chmod` 同步；MiniFS 用链式 4 KiB 块保存扩展属性（逻辑编码 v2 支持 32 位值长度并兼容 v1；链块 24 字节头，最多 64 块；新块先直接写入，inode 指针/位图/组描述符在同一 WAL 事务提交并释放旧链），inode 保留字段低 32 位存链首块号、高 32 位存 100 Hz atime 节拍（约 497 天回绕）。`stat`/`statx` 以 10 MHz timebase（100 ns 粒度）产生非零 atime/mtime/ctime；`utimensat` 可精确设置；MiniFS 以 100 Hz 节拍持久化 mtime/ctime/atime（读路径在 close/fsync 延迟刷新），tmpfs atime 为内存值。超过单值上限返回 `E2BIG`，条目数/总字节容量不足返回 `ENOSPC`；目录/PID 全量枚举受上述 64 个 PID/128 个 FD 快照上限约束 |
| IPv6 | 回环 `::1` 的 TCP/UDP；外部静态地址 `fd00::1/64`、回退网关 `fd00::2`；RA/SLAAC 前缀最多 8 项、默认路由器最多 8 项 | 外部 UDP/TCP、ICMPv6 与 NDP 邻居请求/通告可用；启动发送 RS 并按 1 秒重试最多 4 次，解析 RA 的 on-link/autonomous 前缀并生成 EUI-64 动态地址，默认路由器用于离链路目的地址；解析路由器 lifetime 与前缀 valid/preferred lifetime，按 100 Hz 节拍设置截止时间并在周期任务及查询时清理过期前缀/动态地址/默认路由器，源地址选择优先 preferred；支持 Hop-by-Hop(0)、Routing(43)、Fragment(44)、Destination Options(60) 扩展首部链（最多 8 项）；非原子 IPv6 分片重组使用 4 个并发槽位、最大 1,600 字节、10 秒超时，拒绝非尾分片非 8 字节对齐及重叠/越界/不一致分片，重组后继续解析后续扩展首部；邻居表 16 项，待解析队列每邻居 8 包、最多 5 次重试。支持 IPv6 UDP 组播成员管理：每套接字最多 8 个组、单外部接口（索引 0/1/2）、每次最多向 8 个匹配套接字投递，网络层最多跟踪 16 个外部接口 MLD 组成员，`IPV6_MULTICAST_LOOP` 默认开启、`IPV6_MULTICAST_HOPS` 默认 1，Ethernet 组播 MAC 为 `33:33` 加组地址低 4 字节；支持 MLDv2 Speaker：首个/最后一个外部组成员触发带 Hop-by-Hop Router Alert 的 MLDv2 报告，响应 MLDv1/v2 查询；源特定组播/源过滤(SSM)、MLDv1 报告模式、跨路由组播、AH/ESP 和公网路由未实现；离线测试用 QEMU socket 网卡连接 Python Ethernet peer，Linux 来宾使用缓存中的 virtio-net 模块 |
| TCP/UDP 套接字 | 每个流式套接字固定 32,784 字节接收环，对象本身 360 字节 | 接收窗口受 32 KiB 环限制；正常关闭后的 TIME_WAIT 套接字保留到 30 秒定时器。尾延迟测试同时建立 32 条快连接和 1 条慢连接，峰值多出 67 个流套接字，固定内存峰值 2,220,648 字节（每连接 33,144 字节）；不计重传/乱序临时分段 |
| 动态 ELF、SQLite 与 TinyCC | 单个可执行文件最大 2 MiB；动态解释器、共享库、头和静态归档经 VFS 提供 | `prepare-linux` 准备 `/lib/ld-musl-riscv64.so.1`；`prepare-sqlite` 准备 SQLite 3.50.4 amalgamation；`prepare-tcc` 准备 TinyCC 0.9.27（`tcc` 22 KiB、`libtcc.so` 266 KiB）、`libtcc1.a` 63 KiB、裁剪后的静态 musl `libc.a` 79 KiB 和 6 个最小头文件。来宾编译产物约 9 KiB；SQLite 测试 605 KiB，覆盖 WAL、多进程锁、删除 `-shm` 后恢复、三个并发写者、持快照读者、`SIGKILL` 中途写入回滚、`wal_checkpoint(TRUNCATE)` 和 `integrity_check`，但不覆盖真实掉电；TCC 只编译 C 子集，不是 C++20/自举工具链 |
| POSIX 记录锁 | 256 条全局记录；每条记录为进程拥有者的半开字节区间 | `fcntl` 的 `F_GETLK`/`F_SETLK`/`F_SETLKW` 支持冲突查询、非阻塞失败和等待；区间可拆分/截断，锁在关闭任一相关 fd、`dup3` 替换、`CLOEXEC` 关闭或最后一个线程退出时释放；`F_SETLKW` 在信号/取消时返回 `EINTR`；`/proc/locks` 输出最多 64 条当前 POSIX 锁快照；不含 OFD 锁 |
| trace 模式 | 每类 tracepoint 有界 64 条记录 | `OFF`/`COUNT`/`FULL` 三种模式，`FULL` 超限累计丢失数；记录缓冲是固定内存，不分配堆内存 |
| 写入乱序与扇区撕裂模型 | 最多 20 个脏块的确定性写回缓存；4 KiB 块由 8 个 512 字节扇区组成 | 测试模型在每次屏障内逆序写回；故障模式在前 N 个完整块后停止，并可只写入前 2 KiB 模拟撕裂。`test-cold-cache` 覆盖 20 个中断位置、22 次独立启动；这是软件设备模型，不等同于真实磁盘/虚拟化缓存掉电验证 |
| 设备节点 | devfs 提供 null、zero、tty、console、ptmx、pts、urandom、random | `urandom`/`random` 为内核伪随机 xorshift 源，不承诺外部熵质量或阻塞语义 |
