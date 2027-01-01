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


### 密钥环公钥验签与加密（待验证）

密钥载荷为不超过 2048 字节的 DER X.509 证书。公钥查询和验签只使用所选证书，不构建信任链。每次调用单独分配 6656 字节工作区，包含证书、最多 4096 字节的消息和最多 512 字节的签名。RSA 模数 1024～4096 位，PSS 盐长度等于摘要长度；ECDSA 签名采用 DER 编码；Ed25519 输入原消息。该接口不导入私钥。

RSA 加密要求 2048～4096 位公钥，复用同一工作区。模数占 `k` 字节时，PKCS#1 v1.5 明文最长 `k-11` 字节，OAEP-SHA256 最长 `k-66` 字节，密文均为 `k` 字节。OAEP 使用空标签和 MGF1-SHA256。兼容模式的非零填充最多抽取 16 批、每批 64 字节，无法凑足时不交付密文。暂不提供私钥解密和签名。

### 密钥通知队列（待验证）

全机至多 128 条密钥订阅，每个通知管道最多 16 条筛选规则。每个管道在创建时预留 512 个记录槽，容量只允许设置一次，接受 1～512 并向上取整到 32 的倍数。设置前不保存事件。密钥事件 16 字节，移除和丢失提示 8 字节；不传输密钥载荷。连续溢出合为一次丢失提示，位置在缺口之前最后一条保留记录之后。生产者不等待空间。尚无其他通知源。

### 同步块调度的范围（待验证）

`io.latency` 只在同级竞争者间提供尽力保护，无法抢占已经提交的请求。成功传输的延迟用 1/8 权重更新指数移动平均，最小样本为 1 微秒。反馈窗口为目标的 16 倍，最短 100 毫秒、最长 1 秒；空闲一个窗口后下一笔重新建立均值。连续 8 次优先选择改变原加权顺序后，下一次先服务最早请求。该机制不调整设备队列深度，也不承诺实时截止时间。

每个 CPU 最多一个同步请求，关中断等待，队列节点在提交者内核栈上。选择下一请求最多比较等待 CPU 数乘 16 层；单设备同时只处理一个请求。仅有一个候选时直接服务，多个候选才按权重分配请求次数。两个各自只发一个同步请求的写者可能交替运行，权重不保证实际字节带宽或最长等待时间。刷盘、故障模型和同块冲突限制重排范围；MiniFS 脏页归属待统一验证。

### 已删除的 cgroup（待验证）

成功删除目录立即释放层级创建额度。只要打开的目录、控制文件、缓存 inode 或计费对象仍持有引用，组就可能保留在 `nr_dying_descendants` 中。此时原祖先继续持有对应统计，新建的同名组有独立身份。每次删除和最终释放各更新至多 16 个祖先。

### 内存和交换计费路径（待验证）

每次申请或归还按根到叶的顺序锁定至多 17 个组（根加 16 层），使用固定大小的栈数组。内核对象在所属组内合计字节再向上取整至页，父组累加各组的页数。交换槽持有原组引用直到最后一个映射释放；已删除目录的组仍向原祖先计费，不能通过删组重新取得预算。计费路径不申请内存或等待设备。

降低上限后，现有资源在正常释放前仍计费，超限时拒绝新申请。写上限操作没有同步回收或主动选择牺牲进程。进程迁组不搬迁既有地址空间和内核对象的费用。

### 随机数来源和预算（待验证）

启动时从 QEMU `virtio-rng-device` 请求 48 字节：32 字节熵输入及 16 字节 nonce。信任宿主提供的随机源。队列和种子占两个固定 DMA 页，队列有 8 个描述符，一次只提交一个请求。短完成共用 1 秒等待预算；设备复位也有独立的 1 秒上限。完成长度非法、描述符不符、种子全为同一字节或复位超时均停用随机服务。常量字节检查只能识别简单的设备故障。

HMAC_DRBG 使用 SHA-256，每次最多生成 256 字节并更新状态。两次成功播种间至多接受 2⁴⁸ 次非空请求。CPU 0 每隔 60 秒请求 48 字节新熵，每个节拍最多处理一次完成，不轮询等待。整批预算 1 秒。逾期仍由设备持有的描述符继续等待归还，归还后整批丢弃；描述符或长度错误永久停用该队列。全同字节及与上次接受样本相同的输入被丢弃。重新播种失败时保留原状态和剩余请求额度。没有虚拟机克隆检测，恢复快照可能重复生成器状态；不要据此部署生产密钥服务。

### ESP 的 RFC 4106 约束（待验证）

GCM 使用 4 字节盐和 8 字节显式 IV。与 CTR 共用启动内的 IV 分配器，密钥管理端仍须为不同算法、方向和每次启动分配独立密钥。AAD 长度为 8 或 12 字节，认证标签为 8、12 或 16 字节，ESP 负载按 4 字节对齐。GHASH 逐块处理，密文与认证数据分别补零，使用固定大小栈缓冲。内核不自动协商密钥或按标签长度配置换钥周期，部署方应优先使用完整标签并设置 SA 寿命。

### ESP 的 RFC 3686 约束（待验证）

AES-CTR 的 16、24、32 字节 AES 密钥后附 4 字节盐。每包显式 IV 占 8 字节，包内 32 位大端块计数从 1 开始，尾部按 4 字节对齐。出站 IV 使用本次启动内独立的 64 位递增序号与随机掩码，更新重放窗口、删除 SA 或清空状态表均不重置。无可信初始随机源、IV 空间用尽或 SA 序号耗尽时拒绝发送。跨启动和双向通信要求管理端分配新密钥和盐；系统不持久化 IV 序号，也不替代密钥协商。

### IPC 时间（待验证）

状态时间为实时时钟的整秒快照，后续时钟调整不追溯已有时间。`semtimedop` 相对超时向上取整至 100 Hz 节拍，在乘法和加法之前检查上界。超过可表示范围的有限等待饱和到 `UINT64_MAX - 1`，`UINT64_MAX` 保留给无超时等待。

### 共享内存锁定额度（待验证）

`RLIMIT_MEMLOCK` 的软硬上限默认各 8 MiB。进程共享一对限制，fork 复制，exec 保留。锁定按整页向上取整，在全机 128 个账户中按用户命名空间和实际 UID 汇总。每级父账户按创建该用户命名空间时的属主和软限制检查。先在 IPC 锁内取得计费锁，逐级累计，任一层拒绝时撤销已累计的部分；账户表用满也返回 `ENOMEM`。解锁、删除后的最终解除及命名空间销毁都按锁定者身份归还，修改属主不转移已有费用。

### 共享内存映射引用（待验证）

每个已发布的 VMA 持有一个原 IPC 命名空间引用。新增映射时先持地址空间锁，再取 IPC 锁。状态读取只需 IPC 锁即可获取附加数。解除时使用原 VMA 链表节点暂存待释放对象，离开地址空间锁后才执行可能触发最终销毁的关闭。最后一个进程离开地址空间时扫描一次 VMA；线程和 `/proc` 的临时引用不增加进程数。

### 锁定共享内存的回收保护（待验证）

改变锁定状态时先取 IPC 命名空间锁，再取页缓存锁，遍历段内已有缓存页（至多 64 页），沿各自计费链调整 `unevictable`。选页和写回后摘链都在页缓存锁内核对同一状态，直接回收、后台回收和仅限干净页的回收均跳过锁定页。允许显式同步，最终销毁可以释放锁定页。稀疏区按需分配，锁定时不预取。

### 共享内存分段解除（待验证）

`shmdt` 在地址空间锁内顺序扫描一次 VMA，按虚拟起点减文件页偏移匹配原附加地址，并要求后备对象相同。每个命中片段整段撤销，直接使用当前 VMA 的驻留分类，不重建索引，不分配分割节点。中间的其他映射保留。

### 共享内存固定附加（待验证）

附加期间在 IPC 锁内固定段槽，释放锁后进入地址空间操作。`IPC_RMID` 可移除键，正在附加的线程退出这条路径前不会复用段槽。替换最多需要新 VMA 与左右两个分割节点；边界不合法或缺少节点时保留原映射。每个映射独立保留初始写和执行权限上限，分割和 fork 沿用原限制。

### System V IPC 身份映射（待验证）

对象内部保存内核 UID、GID，权限检查仍使用这些编号。三类状态结构共用 48 字节的 RV64 `ipc64_perm`。读写转换最多扫描现有用户命名空间的映射区间，不分配内存。未映射的属主或创建者读为 65534，`IPC_SET` 不接受无法映射的编号或全 1 的无效编号，失败时保留原权限和容量。

### `/proc/sysvipc` 快照（待验证）

每个打开文件描述持有 IPC、PID 和用户命名空间引用及 4 KiB 文本缓冲。每表最多 8 个对象，按最长表的 16 列预留每行 384 字节并在编译期约束容量。偏移为零时重新生成，后续短读沿用快照。共享内存段的附加数直接取段内计数，驻留统计每段最多检查 64 个偏移。表中不包含消息正文或共享内存内容。

### IPC 用量统计（待验证）

每个 System V 共享内存段最多 64 个基础页。统计时先锁定 tmpfs 后备索引，再在页缓存锁内取得 64 位偏移掩码，每个有缓存或有后备的偏移只算一次。查询不分配内存，不触发读盘或缺页。共享内存没有独立交换后端，`shm_swp` 为 0。

### IPC 进程号（待验证）

复用 `sched::JobId`，每个消息队列和共享内存段各保存两个身份，每个信号量成员保存一个。全命名空间最多 96 份身份快照，包含命名空间编号以区分同层的不同子树，不持有任务指针。命名空间对象的编译期大小上限为 64 KiB。查询不需要扫描任务表；更新最多遍历 32 层 PID 命名空间。`shm_lpid` 跟随共享内存 VMA 的建立和解除更新。

### System V 信号量撤销（待验证）

全机最多 64 条非零撤销记录，每条固定 IPC 命名空间引用。按撤销上下文、命名空间、集合和成员区分。每次操作模拟最多 8 个值和 8 个调整；提交时先核对可用容量，允许复用本次抵消的记录。集合值和调整在命名空间锁内一起发布，调整记录表锁始终在其后取得。

最后一个共享者退出时先临时固定命名空间，再按正常锁序逐集合取出、应用并释放记录。`SETVAL`、`SETALL` 和删除集合不会被先前取出的旧调整覆盖。退出过程不分配内存，最坏情况下每个集合重新扫描固定的 64 条记录。

### System V 消息容量（待验证）

每个 IPC 命名空间最多 8 个队列，每队列最多 8 条消息，每条文本最多 256 字节。`msg_qbytes` 可在 0～1024 字节内修改，现有消息始终可读。新增消息必须同时满足固定的 8 条限制、条数不超过 `msg_qbytes`、文本总字节不超过 `msg_qbytes`。等待中的发送者在接收、改限额或删队列后重新检查状态。

### System V 消息快照（待验证）

`MSG_COPY` 直接索引已有的队列数组，复用普通接收的单条消息栈缓冲。预读用户缓冲区最多 256 字节，取得 IPC 命名空间锁后检查读权限并复制选中消息，释放锁后才写回用户空间。复制不腾出队列空间，不唤醒发送者。并发消费或删队列不影响已取得的快照。

### 创建线程并取得 pidfd（待验证）

创建进程和线程共用 pidfd 槽位预留与取消逻辑。复制页表后在任务表锁外处理父地址空间的写时复制，锁内重新检查目标组和输出映射，写入描述符编号并绑定身份后才允许子任务运行。安装描述符前，其他线程查不到预留槽。线程目标受调用者当前资源域限制，显式指定目标时在预留和发布两个阶段检查委派边界。

### 创建时的组归属（待验证）

创建子任务时先锁定层级和父线程成员关系，取得亲和性、目标组引用和 PID 额度，再复制地址空间和文件表。未指定目标组时，发布前发现父线程已迁移则撤销准备并返回 `EAGAIN`。显式目标使用其资源域承担新地址空间的 RSS；`CLONE_VM` 仍共享既有地址空间。普通 fork 沿用源地址空间的计费归属。失败回滚当前用量，保留历史峰值和拒绝事件。

### 线程组迁移（待验证）

先锁定任务表，按写者的 PID 命名空间选择目标。层级锁内校验资源域、委派边界和内部进程约束，同时保留首个成员的目标组引用及任务计数。后续成员沿固定的线程组链迁移，完成后统一唤醒等待解冻的任务。迁移没有使用跨越两次任务表扫描的裸指针。权限和目标合法性检查在任何成员移动前完成；各成员的调度与统计变更仍按线程依次生效。

### 冻结完成状态（待验证）

用户线程发布、最后一次切出、迁移及进入或离开冻结点时，沿不可变祖先链更新存活和到达冻结点的线程数。迁移先更新两条路径，再比较共同祖先的最终状态。成员锁在前，子树计数锁在后；读取 `cgroup.events` 时在计数锁内取状态和版本。空子组继承有效冻结请求；只冻结子组不会把父组报告为已冻结。

可冻结等待包括管道、套接字等可中断 I/O、epoll、futex、信号、定时器、文件记录锁、System V IPC、子进程和跟踪停止等。唤醒后先退出原等待队列，再按当前层级决定是否继续停留。超时时钟继续前进。内核线程不计入完成条件，未标记的内核临界区和设备操作须运行到下一个冻结点。

读取最坏遍历一条祖先链。冻结请求变更时检查有打开观察者的组，最坏开销为观察组数乘以深度；成员变更对受影响路径上的观察组逐个检查。每组最多排队一次，持有独立引用至锁外唤醒结束。仅 `populated` 或 `frozen` 的实际变化推进版本，多次变化可合并。

### 工作集历史（待验证）

匿名页的淘汰记录跟随交换槽。文件缓存全机最多 256 个记录节点，每个覆盖同一 inode 连续对齐的 8 个页偏移。记录以单调分配的 inode 代号、偏移范围和槽位识别页面，不持有对象指针。截断等整体失效操作撤销代号，旧记录不能命中新内容。不同范围映射到同一节点时按需覆盖，可能漏计较早的重新装入。代号耗尽后新 inode 不再记录。回收路径不为保存历史申请内存。

淘汰和近期重新激活各推进一次计费组及祖先的计数器。再次装入时，若仍归原组且间隔小于当前匿名映射和可回收文件缓存的总页数，则计入激活；连续的淘汰和重新装入至少有一页窗口。锁定的文件页不激活。曾经命中、从非活跃链表提升或因近期重新装入而激活的页，再次激活时计入恢复。该窗口未模拟 Linux 的交换可用量判定、多代 LRU 或动态扫描成本。

### 单节点内存统计（待验证）

当前所有页均位于节点 0。`memory.numa_stat` 和 `memory.stat` 使用同一组锁和分类公式，每次从偏移 0 读取时生成独立的 4 KiB 快照，续读沿用原快照。分别打开两个文件期间若有计费变化，两个读数可能不同。`pgdemote_*` 统计内存层之间的页迁移，单节点下为零。显式大页的节点用量仍见 `hugetlb.2MB.numa_stat`。

### 匿名页活跃度（待验证）

每个地址空间和组各维护一个非活跃匿名映射页数。反向映射锁串行化首次绑定、链表迁移及映射增删；组用量沿固定的计费链更新。每次页帧换链的开销与该帧的映射数和计费层数成正比，读取无需扫描链表。共享帧按 RSS 口径逐映射计数，部分换出仅扣除已摘下的映射。大页按 4 KiB 子页登记，访问位在拆分前由同一大页共享。

### 回收与缺页事件（待验证）

每组按来源分别累计扫描及回收页数。扫描从候选通过保护和范围检查后开始计数；写回失败、换出失败或扫描时发现页面已被访问，只增加扫描量。匿名页按帧计数，最后一个反向映射移除后才计入回收。显式请求单列为 `proactive`。未单独计费的缓存和地址空间事件归根组。

`pgfault` 统计成功处理的缺页，已有权限可直接重试的翻译不重复计数。`pgmajfault` 包含交换恢复以及需要从块后端填充缓存的文件缺页。MiniOS 以缓存未命中并调用块后端为判据，无法区分后端内部的稀疏空洞补零与实际设备读取。交换统计包含内存压缩槽及预留页框。

### 主动回收偏好（待验证）

`memory.reclaim` 在每一轮保护级别内按 `swappiness / 200` 将目标页数分配给匿名页，四舍五入到整页。文件或匿名页不足时可由另一类补足；0 严格限定文件缓存，`max` 严格限定匿名页。未指定时先回收文件缓存。该比例决定单次回收预算，未模拟 Linux 根据历史回收成本动态调节扫描量的算法。

真正的根组也可回收未单独计费的页面。子树回收按地址空间或缓存固定的计费链筛选，不越过命名空间根，不回收其他组共享的匿名帧。只在所有参数解析成功后开始回收；部分回收后返回 `EAGAIN` 不撤销已经完成的工作。

### 驻留映射分类（待验证）

MiniOS 的 RSS 配额按地址空间中的驻留映射计费。`file_mapped` 包括文件页与 tmpfs 页的驻留翻译，同一帧的不同别名或独立子地址空间分别计数，`CLONE_VM` 共享计数。`file` 汇总映射、已计费缓存和 tmpfs 后备块，`shmem` 汇总其中的 tmpfs 部分。这些数值反映现有配额归属，不能当作去重后的物理占用。

`anon_thp` 是 `anon` 中仍由 2 MiB 一级叶项覆盖的字节数。拆分后保留基础页的驻留计费，解除映射时才扣减相应 RSS。显式 HugeTLB 和 tmpfs 后备大页单列。地址空间和每组各维护驻留分类，变更按祖先深度更新，不为读取 `memory.stat` 遍历页表。

### 压缩交换（待验证）

每个 4 KiB 交换槽先尝试 RLE 压缩，压缩结果上限为 1024 字节。`memory.zswap.current` 统计实际载荷长度，排除分配器内部碎片。压缩载荷和其他内核分配在所有者组内合并取整，计入 `memory.current`。压缩缓冲区不重复记作回收线程的 slab。交换槽仍占用 `memory.swap.current` 中的整页份额，fork 共享槽在最后一个引用解除时才归还两项用量。

入池前检查本组和所有祖先的既有压缩字节。达到 `memory.zswap.max` 后拒绝新对象，跨过阈值的最后一个对象可保留。调低上限不驱逐已有对象。若压缩不合适、分配失败或额外内存超限，只有整个计费链允许 `writeback` 时才能使用全机 256 个预留原始页框。MiniOS 没有磁盘交换区，也不会将已有压缩槽异步写入磁盘。

### 组内核页与缓存分类（待验证）

内核页用途写在伙伴块头的已有填充区，页描述符仍为 48 字节。申请与归还时沿同一计费链更新字节数，先检查全部祖先，再发布各分类。每组新增 8 个 64 位分类计数；`memory.stat` 在一把组锁内取快照，不遍历页表或全局页缓存。`kernel_stack` 是计费内核栈块大小，`pagetables` 含独立根页表；`slab` 包括尚未单列的通用内核分配。

除驻留映射外，`file` 也统计实际计费的缓存和 tmpfs 后备块。tmpfs 同时保留缓存与独立后备时两者都占内存，都计入 `shmem`。`shmem_thp` 是其中 2 MiB 后备块的字节数。`file_dirty` 和 `file_writeback` 是缓存状态，不额外占用配额。共享根挂载的未计费缓存不会因写回请求归属而计入写入者的内存。

文件缓存仍使用一条 LRU。首次装入的页归入 `inactive_file`，再次命中后转入 `active_file`。回收从尾部向前扫描，遇到符合回收条件的活跃页先将其降为非活跃，优先选择原本非活跃的页；只有活跃候选时选择其中最旧的一页。写回期间重新命中会取消本次摘链。锁定的 System V 缓存页单列为 `unevictable`，解锁后归入 `inactive_file`。页表映射和短期借用也会阻止回收，但不改变这三个分类。

### overlayfs 实例标识（待验证）

`uuid=off` 仅用于所有层共用同一超级块的挂载，多文件系统时回退到 `null`。`auto` 和 `on` 先读取上层根已有的 16 字节 UUID。属性缺失且上层根有非空 `trusted.overlay.impure`（`userxattr` 时为 `user.overlay.impure`），只有 `on` 主动补建。新建使用系统随机源和仅创建标志，竞争时读取已经发布的值。属性格式异常、无法读写或随机源不可用时回退到 `null`，保留已有属性。

MiniOS 按上层根记录混合内容，首次复制或识别合并目录时尝试设置标记。后端不支持属性或调用者无法写标记时仍允许原有文件操作。`off` 和 `null` 在 MiniOS 私有句柄中都使用全零实例字段；句柄格式仍不与 Linux 互通。

### overlayfs 套接字复制（待验证）

复制 Unix 套接字节点只需要上层 inode、名字、属性及可选索引，不复制连接、监听队列或内核套接字指针。索引复用要求指向同一上层 inode。上层节点准备失败时按对象身份撤销新名字，保留下层对象。符号链接与套接字走节点查找，跳过普通文件打开。尚无设备节点和命名管道的同类索引。

### overlayfs 非目录改名（待验证）

普通文件、符号链接与套接字节点改名要求 tmpfs 上层。路径写锁内尝试取得源和目标的 I/O 锁，竞争时返回 `EAGAIN`，避免阻塞正在进入后备路径的写者。预先构造上层、相对路径、数据路径以及每层的目标候选名。短名遮挡固定 `.wh.` 目录项，超长名固定上层目录；撤销或清除时不再分配路径。后备改名失败时合并视图保留两个原名；为复制而创建的上层副本及父目录可能保留。复制普通文件的成本随内容大小增长，`metacopy` 文件在移动前补齐数据。

### 整个文件系统的同步（待验证）

`syncfs` 持页缓存锁扫描两遍全局缓存链表，仅为目标超级块的脏页及正在写回的页分配一个指针数组。每页各固定一份缓存页和 inode 引用，释放缓存锁后按 inode 写回锁串行提交。分配失败返回 `ENOMEM`，保留错误游标。部分写回失败仍处理其余页和屏障，未成功的脏页可重试。快照完成后新写脏的页留给后续同步。

MiniFS 在文件系统锁内扫描已缓存 inode 的待提交访问时间；失败时保留最新待写时间。`fsync` 仍只处理本 inode 的延迟时间。每个打开文件描述新增一个 64 位超级块错误游标；只有上层 `syncfs` 观察到错误后才解除新建 `volatile` 挂载的错误限制。已有挂载保留创建时的序号。

### MiniFS 脏页与 I/O 计费（待验证）

每个缓存页增加一个指针。只有使用块设备写回的后端在首次写脏时取得组引用，重复修改不增加引用。写回时引用交给当前尝试，失败后交还仍有效的脏页；成功或丢弃后释放。原组可在脏页存在时删除，祖先由不可变的计费链保活。组名复用不转移旧页的账目。缓存内存归属仍按分配时的规则处理。

设备传输按实际完成的字节和操作次数累计，包含写回回调中的元数据读写。回收选择脏页时逐级检查尚未到期的读写预留，每次只取一把组锁。后台线程没有其他候选时按最早到期时间等待，最多 10 个节拍复查一次，新压力可提前唤醒。显式同步允许在调用内突发；跨组同步消耗原组后续预算，不把另一组的限额套在同步调用者上。删组清除本级限额，保留仍在线祖先的预留。此策略按每轮首次写脏的页归属，未模拟 Linux 的 inode 所有者切换算法。

### 写回线程的内存余量（待验证）

最低水位 `min` 至少 64 页。写回线程的匿名页、换入页、私有文件副本和写时复制数据页可以使用 `min` 以下 32 页（128 KiB），全机共用，`/proc/vmstat` 中的 `io_flusher_min` 是 `min - 32`。伙伴锁内按整块检查分配后的剩余页数。此下限只约束用户缺页数据块，不为内核元数据或文件缓存预分配物理页。透明大页仍使用普通下限；显式 HugeTLB 按独立池处理。组内存和交换额度照常生效。

标记线程的缓存容量回收、缺页回收和按组回收均跳过脏页与写回中的页。干净页在缓存锁内检查并摘链，锁外完成回收统计和引用归还。显式读写和同步仍可发起 I/O，后台线程保留写回职责。

### 进程与线程目录快照（待验证）

可见编号不超过 64 个时使用 256 字节栈缓冲区。超过时在任务表锁外按首次计数的两倍分配编号数组，重新取得一次完整快照。若二次计数超出预留容量则返回 `EAGAIN`，分配失败返回 `ENOMEM`。只保存数字，不保存任务指针。释放任务表锁后按编号堆排序，再填充 VFS 目录快照。单次排序时间上界为 O(n log n)，额外编号空间为 O(n)。

### 进程资源视图（待验证）

`FDSize` 是已经分配的槽位数，首次分配 32 个，倍增至 65536 个。目录枚举在表锁内扫描槽位，把编号写入 VFS 的目录快照缓冲区，释放表锁后格式化名称。缓冲区不足时 VFS 重新扩容并完整枚举，分配失败返回错误。快照只在本次打开的目录内有效，回到偏移零可刷新。

`VmPTE` 按 4 KiB 统计用户半区的一级和零级页表，排除根页表、内核共享半区以及用户数据页。读取 `status` 时持地址空间锁，最多检查 256 个用户根槽位及每个已分配的一级目录的 512 个槽位，不扫描零级叶项，不分配内存。`CoreDumping` 在转储流程进入时增加活动计数，所有返回路径自动释放。

### 匿名透明大页策略（待验证）

每个地址空间保存一个受地址空间锁保护的策略字。只有带大页提示、完整覆盖对齐 2 MiB 范围且尚未建立底层页表的匿名映射才尝试透明大页。禁用时直接分配 4 KiB 页；重新启用只影响以后的缺页，已建立的映射不会自动合并或拆分。普通模式和仅允许显式提示的模式在当前按提示分配的实现上具有相同的候选范围。

2 MiB 候选按 512 个普通页向 cgroup 申请。若祖先额度不够，可选申请不增加拒绝或 `max` 事件，随后按一页重新申请，最终失败才走普通缺页拒绝路径。显式 HugeTLB 和 tmpfs 的文件后备块策略独立于该开关。

### 能力集合快照（待验证）

`capget` 查询自身直接读取，查询其他 TID 时在任务表锁内按调用者 PID 命名空间查找，最多遍历一次任务表。快照最多 24 字节，按任务表锁、进程能力锁的顺序获取，释放锁后再写用户内存。MiniOS 仍按进程保存能力集合，同一线程组内不同 TID 读到共享的能力状态；尚未实现 Linux 的逐线程独立凭证。

### System V IPC 访问检查（待验证）

三类 IPC 对象在命名空间锁内读取所有者、创建者、两组 GID 和模式。权限检查只遍历调用进程的补充组及所属用户命名空间的祖先，不分配内存。对象的所有者或创建者使用所有者权限位，匹配当前组或创建组使用组权限位，其余使用其他用户权限位。`CAP_IPC_OWNER` 与 `CAP_NET_ADMIN` 分开，原有对象数、共享内存页数和信号量操作数上限不变。

### IPv6 组播转发预算（待验证）

每个方向占用现有策略表中两条精确的 UDP `(源, 组)` 规则和一条隧道 SA。支持 `ff0e`、`ff1e`、`ff3e` 开头的地址；只有以太网和单层 AH 或 ESP 隧道两个方向，每个输入包最多增加一个 `SkBuff`。原包保留给本机，出口仍受 1500 字节 MTU 和邻居队列限制。复制失败、跳数不足、超限、来源与入口不符时放弃转发，不对该组发送 ICMP 错误。

以太网入口要求源地址属于直连前缀，目的 MAC 与 IPv6 组地址对应。隧道入口要求内层源不属于直连前缀，隧道身份须与 FWD 模板匹配。转发策略不自动加入 MLD 组；启用了组播侦听的上游设备仍须把对应流量送到本机。未实现 IPv4 组播转发、PIM、多个出口复制或 Linux `MRT6_*` 管理接口。

### 单播转发预算（待验证）

只有初始网络命名空间拥有外部网卡，转发复用同一接口、IPv4 直连网段与默认网关、IPv6 前缀与默认路由器，以及现有 ARP/NDP 队列。两个地址族默认都关闭。仅处理目的 MAC 为本机的单播帧，支持基本 IP 头承载的 TCP、UDP、ICMP 错误或回显及过境 AH/ESP。链路本地、回环、组播、分片、IPv4 选项、未支持的 IPv6 扩展头不走单播转发。没有通用路由表、转发分片或路径 MTU 缓存。

出口 MTU 为 1500 字节。封装前从外到内扣除隧道、AH、ESP、UDP 封装、认证码和块对齐开销，连同 14 字节以太网头在原有 1800 字节缓冲区内安排位置。最多 6 层，每层记录 64 位 SA 身份，不持有密钥或表项指针。跳数耗尽、IPv4 置 DF 的超限包和 IPv6 超限包可触发 ICMP，每个地址族每个时钟滴答最多发一条，不对 ICMP 错误再报错。IPv4 未置 DF 时超限丢弃。

### MDWE 继承范围（待验证）

每个地址空间保存一个 MDWE 标志字。线程及 `CLONE_VM` 调用者共享限制；fork 与 exec 创建新地址空间时继承默认限制，启用 `PR_MDWE_NO_INHERIT` 时新地址空间从零开始。该策略不改变原有 ELF 段权限校验，也不撤销已存在的可执行映射。

### 进程内存计数（待验证）

用量按 4 KiB 映射页计，同一物理页的两个映射分别计数。透明大页按 512 页计入 RSS，显式大页单列 `HugetlbPages`。tmpfs 缓存页计入 `RssShmem`，其他文件缓存页计入 `RssFile`，私有写时复制后的页和加载器直接分配的 ELF 页计入 `RssAnon`。`VmExe` 统计加载器安装的可执行段，含解释器；`VmStk` 包括初始栈和向下扩张映射。峰值随地址空间保存，fork 从继承的当前值开始，`CLONE_VM` 共享。不同文件分次读取可能观察到不同时间的状态。

### 进程状态快照（待验证）

每个进程和终端槽各保存一份进程组和会话身份。每份身份最多记录 33 个 32 位编号和对应的 64 位命名空间标识；不保留组长任务指针。离开原命名空间可见范围后显示 0。终端设置前台组只接受本会话内的已存在组。

`NStgid` 与 `NSpid` 最多各有 33 个编号（初始命名空间加 32 层）。观察范围由读取任务的 PID 命名空间决定。跟踪关系按进程保存，`TracerPid` 为可见的跟踪进程组长编号。信号位图各覆盖 64 种信号，同号实时信号排队多次仍只占一位。

### 信号发送权限（待验证）

持有任务表锁时先取得发送者 UID 和 `CAP_KILL` 快照，再逐目标读取实际 UID、保存 UID 和用户命名空间。两端凭证锁不嵌套，入队前已释放。用户命名空间所有者对其创建的空间及后代有相应权限。普通信号按接收者命名空间投影发送者 PID 和 UID；祖先发送者在子 PID 命名空间中显示为 0。终端信号与内核启动的辅助进程超时清理使用独立内核路径。当前凭证仍由线程组共享。

### 子进程信号（待验证）

通知按接收者的 PID 和用户命名空间生成。最终退出报告线程组累计用户态及内核态节拍，不包含子孙进程；跟踪停止及工作线程退出取当事线程计数。`SIGCHLD` 沿用普通信号合并规则，已有同号待处理信号时保留首次载荷。队列容量不足或通知合并时，仍可用等待接口读取子进程状态。独立跟踪者首先收到退出通知，实际父进程在跟踪者消费退出事件或退出后收到通知。

### 退出信号与等待归属（待验证）

任务表锁保护父线程和跟踪线程的全局 TID。创建者退出时，仍在组内的线程接管其子进程；`CLONE_PARENT` 沿用创建者的父线程和退出信号。跟踪线程退出时解除它建立的跟踪关系。非组长执行新映像并接管组长 PID 时更新等待归属。子进程执行新映像或转交给其他进程收养时，退出信号重置为 `SIGCHLD`。父进程执行新映像后，旧子进程的实际通知改用 `SIGCHLD`，等待分类仍看子进程记录的退出信号。仅 `SIGCHLD` 通知受 `SA_NOCLDWAIT` 和显式忽略该信号的自动收割规则约束。

### 子进程事件和收割（待验证）

`waitid` 每次扫描跟踪目标、已退出的被跟踪线程和子进程链。在任务表锁内选定事件、取得身份及资源快照，锁外释放已摘除的对象并写回用户空间。`WNOWAIT` 不清除停止、继续或退出状态，不转移用量。普通等待消费后遇到写回失败会丢失该次事件。`P_PIDFD` 在等待期间持有打开文件引用，按 PID 对象匹配。进程组和数字 PID 按每次扫描时可见的编号匹配。

常规文件、管道或套接字成功写出完整内核 ELF 流后，匹配的终止信号报告 `CLD_DUMPED`；写入失败、禁用转储或完全交由用户空间生成时报告 `CLD_KILLED`。流写入成功不保证后端持久化。

### pidfd 引用和等待队列（待验证）

每个被观察的 PID 按需分配一个身份对象，任务和各打开文件描述分别持有引用。对象包含独立等待队列，不持有任务、进程或文件表引用。退出、收割和非组长 exec 替换旧 TID 时唤醒观察者，最后一个引用释放时销毁队列。查询按身份线性扫描任务表，`fdinfo` 在锁内复制查看者可见的各级 PID；`pidfd_getfd` 固定文件表后在任务表锁外取得文件引用。命名空间 ioctl 先分配空文件，在任务表锁内完成身份匹配、授权和命名空间引用获取。

### 进程计时（待验证）

`times` 在任务表锁内汇总线程组和已收割子进程，锁外写回。单个 CPU 的计时中断推进全机节拍，各核为运行中的线程记账，精度为 10 毫秒。多线程累计 CPU 时间可以超过经过时间。MiniOS 以启动时为返回值原点，跨系统比较时使用差值。

### 资源用量快照（待验证）

`getrusage` 和 `wait4` 使用同一份线程计数。用户和内核时间按 100 Hz 节拍换算；块用量按每线程的读写字节分别除以 512 向下取整。查询线程组时累加各线程及已退出成员的计数。RSS 峰值按最大值合并，保留历次 exec 前地址空间的峰值。`RUSAGE_CHILDREN` 仅在最终收割时累计，包含子进程已收割的后代。

地址空间在 RSS 增加时发布峰值，任务表读者无需获取地址空间锁。每个被跟踪的退出线程在等待队列和资源清理路径各保留一个引用，最后释放者归还任务对象。原始等待状态地址沿用 MiniOS 的收割前预检查，用量地址按 Linux 在取得事件后才写入。

### 任务缺页与处理器时间（待验证）

仅在完成缺页处理且当前线程使用该地址空间时累计。交换恢复及调用块后端填充缓存的文件缺页计入 `majflt`，其他成功缺页计入 `minflt`。权限失败、直接重试、装载尚未发布的地址空间以及调试器访问其他地址空间不计入当前线程。透明大页按一次成功缺页计算。

每次本核定时中断按保存的 RISC-V `sstatus.SPP` 区分用户态与内核态，精度为 10 毫秒。短于一个节拍的工作可能不产生样本。线程及进程 CPU 时钟仍返回两类时间之和。进程汇总时固定成员列表并逐线程取样。

### 任务 I/O 计数（待验证）

每线程维护 7 个 64 位累计值，单次更新在独立的计数器锁内完成。进程视图在任务表锁内逐线程取样，期间其他线程仍可完成 I/O。线程被摘出成员表、非组长 exec 接替组长和父进程最终收割子进程时合并计数。停止、继续和仅由跟踪者接收的通知不重复累计。

打开文件时在任务表锁内分配或复用目标对象的 64 位标识，标识用尽后新目标返回 `EOVERFLOW`。打开的视图不持有任务引用。首次读取及回卷后重新检查访问权限并按标识查找，最坏时间与任务数和线程组大小成正比。短读沿用同一份 4 KiB 快照。

`read_bytes` 包括当前任务发起的成功块读取，可能包含元数据和预读。`write_bytes` 按 MiniFS 首次写脏的整页和成功直接写入的有效字节计数，`cancelled_write_bytes` 归实际丢弃未写回脏页的线程。内存文件系统的缓存修改不计为块写入。数值与设备端实际写出的日志、重试和元数据字节数可能不同。

### 调度统计精度（待验证）

调度器按线程累计 64 位微秒值，`schedstat` 将时间换算为纳秒。运行时间包括当前尚未结束的时间片及期间处理的中断；排队时间从任务进入可运行队列累计到调入，不包含阻塞睡眠。每次实际切换计数一次，原任务继续运行时不增加切换数。没有按 Linux 的独立运行队列时钟扣除硬中断耗时。

### cpuset 分区预算（待验证）

分区通知按组保留一个等待队列和一个待通知链表节点，同一组的连续变更可以合并。每个打开文件描述保存已读版本，读取快照期间发生的下一次变更保持待处理。撤销委派或删除组会使原有分区文件描述失效。当前只接入 epoll，未提供 inotify 接口。

分区使用既有逻辑 CPU 位图和 16 层层级上限。配置时自顶向下计算独占集合，检查兄弟组重叠，按子组遍历顺序分配；不在调度热路径遍历 cgroup 树。每个出让 CPU 的分区至少留一个在线 CPU，即使组内暂时没有进程，也避免并发迁入任务失去可运行核。Linux 在部分空分区中允许分尽全部 CPU。`isolated` 控制任务选核及负载均衡，未迁移设备中断或实现 CPU 热插拔。该项尚待统一验证。

### 压力触发器预算

全机最多同时注册 64 个 cgroup PSI 触发器，超出返回 `ENOSPC`。CPU 0 每个定时器节拍检查一次活动描述符，100 Hz 下粒度约 10 毫秒。扫描不分配内存，成本随注册数量和唤醒的订阅数量增长。每个触发器记录当前窗口累计量和前一窗口按重叠时间折算的累计量；按一次通知间隔至少一个窗口限速，期间达到的阈值合并为一次延期通知。`cgroup.pressure=0` 停止本组采样，定时器观察到停计后丢弃未达阈值的样本和延期请求，已送达的事件仍可取走。

`irq.pressure` 统计非空闲任务被最外层中断占用的微秒数。多核累计值可以超过墙钟时间，平均值上限为 100%。没有 Linux 的独立实时采样线程、逐 CPU 加权汇总和 `/proc/pressure` 全局文件；短于一个节拍的窗口只能按实际采样间隔观察。

### 显式大页预算

`hugetlbfs`（待验证）使用 2 MiB 块。单个文件的逻辑大小沿用 tmpfs 的 1 GiB 上限，空洞读取返回零，实际分配受全机 16 张及 cgroup 上限约束。使用前须先把文件扩展到覆盖完整映射。共享预留和数据随文件保留到截断或最后一个 inode 引用释放，私有副本随映射释放。未实现挂载级 `size`、`min_size`、`fallocate` 或 1 GiB 页。

匿名共享大页（待验证）每个映射对象最多记录 16 个实际分配的块。即使申请更大的 `MAP_NORESERVE` 区间，也只为已触页的位置记录块。每个 VMA 持有对象引用，每个已安装的页表项另持有物理块引用。对象跨 fork 和 VMA 分割保留，部分解除映射或 `MADV_DONTNEED` 不释放对象中的块；最后一个 VMA 及物理引用释放后归还预留和驻留费用。

固定地址替换（待验证）在撤销旧映射之前先分配新描述符和预留块。旧、新预留短时同时占用全机和分组额度；额度不足时返回 `ENOMEM` 并保留旧地址内容。`MAP_NORESERVE` 跳过新预留，缺页时仍受额度限制。

`MINIOS_MM_HUGETLB_POOL_LIMIT` 限制全机最多同时持有 16 张 2 MiB 显式大页（32 MiB）。每张取自伙伴分配器的一个连续 9 阶块。启动时持久池为空，允许临时分配 16 张。持久池调整（待验证）优先接纳已有临时页，再分配空闲块，连续内存不足时只保留实际获得的数量。缩小时先归还空闲块，在用的超额块在最后释放时归还。池中空闲块没有 cgroup 费用，复用时在首次映射前清零。

`/proc/meminfo` 的 `HugePages_Total` 包括持久和临时块，`HugePages_Free` 包括池中空闲块与已预留、尚未缺页的块，`HugePages_Rsvd` 只计后者，`HugePages_Surp` 等于总量减去持久池大小。进程 `HugetlbPages` 只统计已映射的显式大页。普通透明大页仍走原有 RSS 与可拆分页路径。

预留和驻留分别沿发起任务的资源域向祖先检查限额，迁组后两项可能归属不同组。预留在首次访问后继续计数，最后一次物理引用释放时归还。占用尚未清零的组不能删除。未使用的私有预留不随 fork 复制；子进程首次访问和写时复制会另取块。`memory_hugetlb_accounting` 使新驻留页同时计入本组和祖先的 `memory.current`、`memory.stat` 的 `hugetlb` 和 `memory.max`，重新挂载不追溯既有页。整页 `MADV_DONTNEED` 解除现有翻译，再次访问可能重新申请物理块。

### VirtIO 块读重试上限

`make test-blkdebug` 需要支持 `blkdebug` 的 `iotype` 过滤和 QMP 块统计的 QEMU（本次验证为 10.2.2）。每次 4 KiB 读只有收到完整的 `VIRTIO_BLK_S_IOERR` 应答才重试一次，持续失败后保留调用者缓冲区。超时、完成通知丢失、内核主动注入的读失败、写请求和刷盘请求都不自动重试。设备错误耗时计入同一次 I/O 压力采样。四次启动的注入条件、设备失败数和内容校验见[验收记录](next-progress.md#virtio-块设备错误对照)。

## 第三轮 Linux 兼容新增预算

| 资源 | 当前值 | 边界 |
| --- | --- | --- |
| 路径解析 | 4,096 字节路径，255 字节分量；符号链接最多 40 层 | VFS 跟随中间链接和打开/stat 的末级链接；`lstat`/`readlinkat`/`unlinkat` 保留链接本身 |
| 用户页表稀疏映射 | 8 MiB = 2,048 个虚拟页；测试只写 3 页 | 测试页表页单独计数：申请后 1（根表），三页缺页后 5（根表 + 1 个一级表 + 3 个二级表），解除映射后数据页为 0、表页保留到地址空间销毁 |
| PTY/控制终端 | 8 个槽位；每槽输入和输出各 4 KiB；每会话一个控制终端 | `/dev/ptmx`、`/dev/pts/N`、`/dev/tty`；默认规范模式、回显、ISIG，支持原始模式、`TIOCSCTTY`、前台进程组、`SIGTTIN`/`SIGTTOU`；非 packet mode |
| 信号队列 | 每进程和每线程最多 64 条；标准信号按位合并 | 实时信号 32..64 按到达顺序排队，传递 `siginfo` 的 pid/uid/value/code；队列满返回 `EAGAIN` |
| 补充组、capabilities 与身份 | 每进程最多 64 个附加组；capability 集合为 effective/permitted/inheritable/bounding/ambient 5 个 64 位掩码（内核/进程规则有效位到 bit 40）；文件 capability xattr 支持 v1/v2/v3；securebits 支持 8 位（4 个功能位和 4 个锁定）；fsuid/fsgid 与 uid/euid/suid、gid/egid/sgid 分离，`CAP_FS_MASK` 随 fsuid 进出 root 调整 effective | `setgroups` 需要 `CAP_SETGID`；fork 继承 capability 集合、组列表和 securebits，uid 变化按 Linux `cap_emulate_setxuid` 调整。VFS 使用 `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`/`CAP_FOWNER`/`CAP_CHOWN`/`CAP_SETFCAP`/`CAP_FSETID`；支持 `capget`/`capset` v1-v3（Linux permitted/inheritable 约束）、`prctl` ambient/bounding/securebits/keepcaps、`setfsuid`/`setfsgid`、setuid/setgid 执行位与权限清除；`/proc` 根目录按可见线程组组长编号枚举（动态快照待验证），并提供 `uptime`/`version`/`filesystems`/`locks` 与可写的 `sys/kernel/hostname`/`domainname`，`/proc/<pid>` 提供 `status`、`stat`、`comm`、`cmdline`、`environ`、`auxv`、`cwd`、`root`、`exe`、`maps`、`limits`、`oom_score_adj`、`oom_score`、`timerslack_ns`、`statm`、`coredump_filter`、`wchan`、按已打开编号枚举的 `fd`/`fdinfo`（扩容待验证）以及 `uid_map`/`gid_map`/`setgroups`/`mounts`/`mountinfo`；`wchan` 对非睡眠任务输出不带换行的 `0`、对睡眠任务输出稳定等待通道标签（`pipe`/`wait_child`/`sleep_ticks`/`futex`/`epoll`/`process` 等），`status` 输出身份（含 fsuid/fsgid）与能力字段，并包含 `NoNewPrivs`、`Seccomp`、`Seccomp_filters`（实际模式与过滤链计数）和 `Threads`，身份和组按读取者用户命名空间映射，`stat` 输出 52 个 Linux 编号字段（含 utime 运行节拍、starttime 创建节拍、vsize/rss、rsslim 无限、blocked 信号掩码、processor 与僵尸 exit_code；第 10～17 字段已接入缺页及处理器计时（待验证），未跟踪字段为 0），`cmdline`/`environ` 各保存最多 4,096 字节 argv/envp，`comm` 与 `PR_GET/SET_NAME` 使用 15 字符任务名，`PR_GET/SET_PDEATHSIG` 投递父进程退出信号，`PR_GET/SET_NO_NEW_PRIVS` 阻止 exec 提权且单向/fork 继承，`PR_GET_AUXV` 返回 RV64 66 个 u64（528 字节）启动辅助向量，`PR_GET/SET_TIMING` 仅统计模式 0，`PR_GET/SET_SECCOMP` 支持严格模式与经典 BPF 过滤（见下），`PR_GET/SET_THP_DISABLE` 已接入匿名缺页策略（待统一验证），`PR_GET/SET_IO_FLUSHER` 控制回收和基础页余量（待验证）（IO_FLUSHER 需初始命名空间 CAP_SYS_RESOURCE），`PR_GET/SET_DUMPABLE` 保存 dumpable 状态（credential ID 变化或 exec 提权清零、普通 exec 恢复 1，已关联 coredump 生成：dumpable=0 不写 core；ptrace 核心见下，其他 ptrace 请求/选项仍受限），`PR_GET/SET_TIMERSLACK` 保存每任务 timer slack（默认 50000 ns、0 复位、fork/exec 继承），`/proc/<pid>/timerslack_ns` 支持读写（跨进程写需 `CAP_SYS_NICE`），`PR_GET/SET_CHILD_SUBREAPER` 将孤儿重挂到最近存活祖先 subreaper（fork 不继承、exec 保留），`PR_SET_VMA(PR_SET_VMA_ANON_NAME)` 为匿名 VMA 设置最多 79 字符名称（拒绝非法字符/未对齐/坏指针/过长名称），`/proc/<pid>/maps` 输出 `[anon:<name>]`，`PR_GET_TID_ADDRESS` 返回 `clear_child_tid`，`oom_score_adj` 范围 -1000..1000，`oom_score` 为 0..2000 的归一化分值，`statm` 的 size/resident 分别来自 VMA 页总数与 RSS，开发版补充 shared、text 和 data（待验证），`coredump_filter` 默认 0x33、9 位有效掩码 0x1ff、base 0 解析并以 8 位十六进制输出且由 ELF core 生成使用，`fdinfo` 输出 pos/flags/mnt_id/ino，`/proc/<pid>/task` 列出同进程线程 TID（最多 128 项）并提供 `task/<tid>` 视图，动态 procfs 路径每次查找重新校验 inode；`maps`/`limits` 输出上限 4,096 字节，`limits` 覆盖 `RLIMIT_NOFILE` 和 `RLIMIT_MEMLOCK`（后者待验证）。支持 `unshare(CLONE_NEWUSER)`（可与 `CLONE_NEWNS`/`CLONE_NEWPID`/`CLONE_NEWUTS`/`CLONE_NEWIPC`/`CLONE_NEWNET`/`CLONE_NEWTIME`/`CLONE_NEWCGROUP` 组合）、fork-like `clone(CLONE_NEWUSER|SIGCHLD, 0, 0, 0, 0)`（可与上述命名空间标志组合，`CLONE_NEWTIME` 除外）与 `setns(fd, CLONE_NEWUSER)`（`/proc/<pid>/ns/user` 描述符与 `user:[<数字>]` readlink，单线程校验、目标 CAP_SYS_ADMIN、切换后重置 securebits/capability）、每命名空间最多 8 项 uid/gid 映射区间（映射只能成功写入一次）、`setgroups` allow/deny 状态与自映射规则，fork 继承并计数释放；文件权限与 stat 使用命名空间映射，VFS 能力仅对 UID/GID 均可映射到当前命名空间的 inode 生效；uid 切换的 root 判定使用当前命名空间 root UID；tmpfs 挂载保留所属用户命名空间并在挂载根 inode 使用挂载者 fsuid/fsgid；overlayfs 挂载（`lowerdir` 或可重复 `lowerdir+`/`datadir+` 最多 8 层、从左到右优先级递减，普通层不得跟随 data 层，data-only 要求 metacopy 且未显式指定 redirect_dir 时自动 followdata，upper/work 同 superblock、workdir 为空（index 启用时可为仅含 `index` 目录），`userxattr` 选择 user/trusted overlay xattr 命名空间，支持 `redirect_dir=off|on|follow|nofollow`、`metacopy=on|off`、`default_permissions` 无值惰性开关（Linux 6.12 语义）、`verity=off|on|require`（`verity=on`/`require` 自动启用 metacopy 与 redirect_dir，拒绝显式 `metacopy=off`、`userxattr` 与显式非 on 的 `redirect_dir` 冲突；tmpfs 普通文件支持 `FS_IOC_ENABLE_VERITY`/`FS_IOC_MEASURE_VERITY`/`FS_IOC_ENABLE_VERITY`（接受并校验 `sig_ptr`/`sig_size`，上限 16128 字节，坏指针 `EFAULT`、超限 `EMSGSIZE`，可选内置签名原样持久化且不参与 descriptor 摘要计算）、`FS_IOC_READ_VERITY_METADATA`（SHA-256/SHA-512 Merkle 树 + descriptor 摘要，salt 零填充至压缩块，按 pread 语义读取 descriptor（`sig_size` 为 0）、根到叶 Merkle 树块与可选内置签名类型 3，无签名 `ENODATA`）、`FS_IOC_GETFLAGS` 返回 `FS_VERITY_FL`、`statx` 报告 `STATX_ATTR_VERITY`，启用后阻止写入/截断，`verity=require` 仅在无 fs-verity lower 上回退完整 copy-up，`verity=on` 元数据 copy-up 写空或带摘要 metacopy xattr，已有 metacopy 文件校验 xattr 结构/算法/实际摘要并在缺摘要或不匹配时返回 `EIO`；启用时缓存完整 Merkle 树，读路径逐页校验页内全部数据块并在损坏时返回 `EIO`，mmap 缺页校验失败以 `SIGBUS` 失败，`O_DIRECT` 读回退缓冲校验；MiniFS 持久化文件将 verity 元数据保存于隐藏内部 xattr（v2 记录携带可选内置签名并兼容 v1 记录读取）并在重启后校验、按需重建 Merkle 树与恢复签名，内部 xattr 不暴露给用户且不随 overlay copy-up 复制；支持 `.fs-verity` 密钥环与内置签名 PKCS#7 验签：内核维护根密钥环（固定序列号、最多 8 张 2 KiB DER X.509 证书、按描述更新），提供 RV64 217/219 `add_key`/`keyctl` 子集（`KEYCTL_GET_KEYRING_ID`/`JOIN_SESSION_KEYRING`/`UPDATE`/`REVOKE`/`CHOWN`/`SETPERM`/`DESCRIBE`/`CLEAR`/`LINK`/`UNLINK`/`SEARCH`/`READ`/`SET_TIMEOUT`/`INVALIDATE`/`RESTRICT_KEYRING`/`MOVE`/`CAPABILITIES`（支持 `keyring`/`asymmetric`/`user` 类型，自定义密钥环最多 24 个对象/每环最多 16 项/最多 8 张 2 KiB 证书，描述最长 63 字节；`DESCRIBE`/`READ` 支持密钥、证书与密钥环序列号，描述行为 `<type>;<uid>;<gid>;<perm8hex>;<desc>\n`、读取返回 DER/用户载荷/密钥环序列号数组；`UNLINK`/`CLEAR` 移除并释放无引用对象；`LINK`/`MOVE`（含 `KEYCTL_MOVE_EXCL` 与同描述替换）/递归 `SEARCH`/密钥环限制；`KEYCTL_SET_TIMEOUT` 按 100 Hz 节拍使有效秒数后过期，读取/描述/搜索/更新返回 `EKEYEXPIRED`，`<=0` 清除过期；`KEYCTL_GET_SECURITY` 校验 VIEW 权限后返回 1 并在给定可写缓冲写入空安全标签 NUL（无 LSM；坏指针 `EFAULT`、缺失密钥 `ENOKEY`）；`KEYCTL_SESSION_TO_PARENT` 要求父进程非 init 且单线程、父子有效 uid/gid 相同且非 SUID/SGID、子会话环具备 LINK 权限且 UID 匹配、父旧会话环 UID 匹配，将新会话环延迟到父进程下次系统调用返回前生效并释放旧引用，同会话返回 0；`request_key`（RV64 218）按 `KEYCTL_SET_REQKEY_KEYRING` 选择线程/进程/会话/用户/用户会话密钥环搜索，命中直接返回，未命中且提供 callout 时创建构造中 `user` 键和 `.request_key_auth` 授权键（描述为目标序列号十六进制、载荷为 callout、权限 `0b010000`、UID/GID 为调用者 fsuid/fsgid）并通过当前挂载命名空间的 `/sbin/request-key create <key> <uid> <gid> <thread> <process> <session>` 启动 helper（独立会话环含授权键、有界超时终止并回收）；`KEYCTL_ASSUME_AUTHORITY` 校验授权键并让线程以 `KEY_SPEC_REQKEY_AUTH_KEY` 读取 callout，`KEYCTL_INSTANTIATE`/`INSTANTIATE_IOV`/`NEGATE`/`REJECT` 校验授权键目标序列号后实例化/负实例化目标键并按正数 ringid 或 `KEY_SPEC_REQUESTOR_KEYRING`（request_key 目标环）链接，成功后自动解除授权并失效授权键；负实例键按超时和错误码在后续搜索中返回对应负错误，helper 缺失返回 `ENOENT`，helper 未完成目标键会被释放并返回 `ENOKEY`；`request_key` 搜索路径也包含已假定授权键记录的请求者密钥环；`KEYCTL_JOIN_SESSION_KEYRING`、线程/进程/会话/用户/用户会话特殊密钥环及 fork 会话继承、进程和线程销毁释放引用、`KEYCTL_CAPABILITIES` 返回 2 字节，开发版 `0xeb,0x04` 含公钥操作、通知、持久密钥环和移动能力（待验证）、`KEYCTL_GET_PERSISTENT`（按 UID 创建/复用 `_persistent.<UID>` 持久密钥环并链接到目标环，默认 3 天过期并按成功获取重置，跨会话/进程保留，校验 UID 调整权限、目标环写权限与限制；Linux 参考内核未启用 `CONFIG_PERSISTENT_KEYRINGS`，仅 MiniOS 专属分支验证）；撤销/失效后描述/读取/搜索及同描述更新返回 `EKEYREVOKED`，撤销/过期证书不参与验签），初始用户命名空间 `CAP_SYS_ADMIN` 可绕过权限检查，其他调用者按 owner/group/other 权限位校验；受限密钥环拒绝追加和链接）；`FS_IOC_ENABLE_VERITY` 对内置签名按 `FSVerity` + le16 算法/摘要长度 + 文件摘要的 formatted digest 验证 DER PKCS#7 分离签名（RSA PKCS#1 v1.5、RSA-PSS、ECDSA P-256/P-384/P-521/secp256k1/brainpoolP160r1/brainpoolP192r1/brainpoolP224r1/brainpoolP256r1/brainpoolP320r1/brainpoolP384r1/brainpoolP512r1/brainpoolP160t1/brainpoolP192t1/brainpoolP224t1/brainpoolP256t1/brainpoolP320t1/brainpoolP384t1/brainpoolP512t1/prime192v1/secp192k1/secp112r1/secp112r2/secp128r1/secp128r2/secp160k1/secp160r1/secp160r2/prime192v2/prime192v3/prime239v1/prime239v2/prime239v3/secp224r1/secp224k1（均支持 SHA-256/SHA-512）与 Ed25519（SHA-512 digestAlgorithm，Edwards25519 曲线与 SHA-512(R||A||M) 标量约减），支持 signedAttrs 的 `messageDigest`/`contentType` 与无 signedAttrs，P-256/P-384/P-521/secp256k1/brainpoolP160r1/brainpoolP192r1/brainpoolP224r1/brainpoolP256r1/brainpoolP320r1/brainpoolP384r1/brainpoolP512r1/brainpoolP160t1/brainpoolP192t1/brainpoolP224t1/brainpoolP256t1/brainpoolP320t1/brainpoolP384t1/brainpoolP512t1/prime192v1/secp192k1/secp112r1/secp112r2/secp128r1/secp128r2/secp160k1/secp160r1/secp160r2/prime192v2/prime192v3/prime239v1/prime239v2/prime239v3/secp224r1/secp224k1 公钥点支持未压缩 0x04 与压缩 0x02/0x03（按 x³+ax+b 模 p 平方根恢复 y（p≡3 mod 4 用指数，p≡1 mod 4 用 Tonelli-Shanks）并校验平方、y 非零与奇偶前缀），验证 EC 点曲线、按曲线阶位宽截断摘要（含 161 位阶 secp160 系列）与 DER r/s 范围；支持 PKCS#7 内嵌与受信任证书链校验：按 issuer/subject 名称匹配构建链、检查 CA 证书 basicConstraints 与 pathLenConstraint、逐级验证 X.509 证书签名（RSA PKCS#1 v1.5 SHA-256/SHA-512、ECDSA SHA-256/SHA-512、Ed25519），缺少信任锚/中间证书返回未知密钥，非 CA、路径长度超限或证书签名错误拒绝；支持 PKCS#7 [1] 内嵌 X.509 CRL（按 issuer 匹配、用签发 CA 公钥验证 CRL 签名并检查叶/中间证书序列号是否在 revokedCertificates 中，吊销或 CRL 签名/结构错误拒绝，无匹配 CRL 时按原证书链验证）；空密钥环 `ENOKEY`、畸形 `EBADMSG`、摘要不匹配/错误密钥 `EKEYREJECTED`、不支持的算法 `EOPNOTSUPP`），打开 verity 文件时重新验证签名，`/proc/sys/fs/verity/require_signatures`（0/1，写需初始用户命名空间 `CAP_SYS_ADMIN`）要求未签名 verity 文件返回 `EPERM`；MiniFS 重启恢复的内置签名在打开时沿用同一验证；未实现其余命名曲线（如 SM2 与二进制域曲线）、在线 CRL/OCSP 分发与其余 keyrings ABI（私钥签名和解密等），Linux 参考 tmpfs 不支持 fs-verity）以及 `lowerdir+`/`datadir+` 顺序追加普通层/data 层（`lowerdir` 与新增写法按替换/拒绝混用）、`index=off|on`/`nfs_export=off|on`（默认 off；`index=on` 创建/校验 `workdir/index` 与 upper 根 origin、index 目录 upper 句柄 xattr，copy-up 后备文件/目录写私有 32 字节（含 uuid/类型/inode）句柄格式 origin xattr；`nfs_export=on` 自动启用 index 并为 copy-up 的常规文件和目录在 index 目录按句柄 64 位十六进制名创建索引项，常规项为上层硬链接、目录项含 upper 句柄；拒绝显式 `nfs_export=on,index=off`/`nfs_export=on,metacopy=on`，`verity=on` 隐含 metacopy 时自动关闭 nfs_export；支持 tmpfs 12 字节/type=1 与 overlay `nfs_export=on` 36 字节/type=248 持久化句柄及 `name_to_handle_at`/`open_by_handle_at`（前 32 字节为含 overlay uuid、类型、inode 与下层索引的私有后备 inode 句柄，后 4 字节为 `OVF1` 标记；解码按 upper 根或指定 lower 层递归扫描 inode 相对路径并经联合 lookup 校验类型与来源，lower 句柄优先经 work/index 的 origin/upper 索引映射到 copy-up 后对象，常规文件、符号链接与套接字（待验证）的索引项为上层硬链接、目录项含 upper 句柄，目录 rename copy-up 写入 origin 并创建索引项；支持同路径或跨挂载路径重挂载后复用旧句柄，删除/遮蔽返回 `ESTALE`，无挂载内句柄表上限，支持 `AT_EMPTY_PATH`（按 fd 编码当前 inode 与 mount_id）），index 项覆盖常规文件、目录、copy-up 符号链接及套接字（待验证））、`uuid=off|null|auto|on`（默认 auto；auto/on 按上层状态读取或生成并持久化上层根 16 字节 `trusted/user.overlay.uuid`，off/null 不设置该 xattr 且句柄 uuid 字段置零，impure 与多文件系统回退待验证，未实现跨内核句柄兼容）、`xino=off|auto|on`（默认 auto；跨 superblock 时按不同 fs 数量计算高位并把 fsid 编码进下层 st_ino，xino=off 或同 superblock 文件保留原始 inode，跨 superblock 的 xino=off 目录与高位溢出目录使用挂载内非持久 inode（溢出目录位于最低 xino 位保留范围），溢出非目录保留后备 inode）与顶层 `volatile` 开关（每次挂载创建 `workdir/work` 并递归清理遗留临时文件与目录，非空 `workdir/work/incompat` 返回 `EINVAL`；创建 `work/incompat/volatile/dirty` 标记，采样上层超级块写回错误序号并拒绝存在未观察错误的 volatile 挂载，同步无新错误时跳过后备同步、出现新错误后持续报告失败；上层 `syncfs(2)` 确认未观察错误（待验证）））的 superblock 记录挂载者用户命名空间及全部下层 superblock 以失效目录项，根 inode 继承上层元数据/xattr，多下层 lookup 取首个存在对象、readdir 合并全部层并跳过上层及更高优先级下层遮蔽项与 whiteout，whiteout 遮蔽全部下层，上层目录带 `user.overlay.opaque`/`trusted.overlay.opaque`=`y` 时按 opaque 目录忽略下层，upper redirect xattr 在 follow/on 下重定向后备路径、off/nofollow 返回 `EPERM`，`redirect_dir=on` 支持目录 rename 写入相对/绝对 redirect xattr 并 whiteout 旧名，`metacopy=on` 支持元数据-only copy-up（上层稀疏文件同长度并带 metacopy xattr，读取下层 data backing，首次数据写入/截断完整物化并清除 xattr），内部 overlay xattr 从联合视图剥离，lookup/create/mkdir/copy-up 同步后备元数据和 xattr，overlay ACL/文件 capability 在后备与 overlay 命名空间间转换并支持 `set_metadata`/`set_times`/`store_xattrs` 同步上层；ACL 命名 ID 在调用者与文件系统命名空间间转换，文件 capability v2/v3 rootid 保存在文件系统命名空间，读取/执行时检查调用者命名空间映射与 root UID 并在不满足时返回 `EOVERFLOW` 或忽略 capability。支持嵌套至 32 层 PID 命名空间的 `unshare(CLONE_NEWPID)`、`setns(fd, CLONE_NEWPID)` 与 `/proc/<pid>/ns/pid`（根 ID 4026531836、子 ID 从 4026532000、子进程 PID 从 1 开始、各级祖先 PID 映射、跨命名空间父 PID 为 0、单线程限制、fork/描述符/退出引用释放；非根 PID 1 进程退出时清理同命名空间及后代命名空间任务）；支持挂载命名空间的 `unshare(CLONE_NEWNS)`、`setns(fd, CLONE_NEWNS)` 与 `/proc/<pid>/ns/mnt`（根 ID 4026531841、子 ID 从 4026532000、同视图共享后备引用、setns 校验单线程/目标所属用户命名空间 CAP_SYS_ADMIN/当前用户命名空间 CAP_SYS_CHROOT 并立即切换任务、fork 继承与引用释放）；每个挂载命名空间有独立挂载表（上限 16 项），支持 `mount`/`umount2` 在已存在目录挂载/卸载 `tmpfs`/`ramfs`（需要所属用户命名空间 CAP_SYS_ADMIN；`tmpfs` 支持 `mode=`/`uid=`/`gid=` 设置根 inode、`nr_inodes=` 限制 inode 总数（接受 k/m/g 后缀，`nr_inodes=0` 不限制，超限 `ENOSPC`）、`nr_blocks=` 与 `size=` 限制数据页总数（`nr_blocks` 以页为单位并接受 k/m/g 后缀，`size=` 接受十进制/十六进制、K/M/G/T/P/E 后缀及内存百分比，按页向上取整，二者为 0 不限制；写路径按页预留，超限部分写入后返回 `ENOSPC`，覆盖已有页/截断/删除/替换归还配额；目录和符号链接元数据不计入页上限，共享可写映射超额在写回时报错）、`noswap` 标志（记录禁止交换属性，当前 tmpfs 页缓存不在换出路径）、`huge=never|always|within_size|advise`（校验并保存策略；`always` 在首次写入新的 2 MiB 对齐区间时实际分配连续 order-9 2 MiB Buddy 块作为 tmpfs 后端数据页，`within_size` 仅在文件长度已覆盖完整 2 MiB 区间时分配，`never` 以及未获得 `MADV_HUGEPAGE` 提示的 `advise` 使用 4 KiB 页；文件映射 `MADV_HUGEPAGE`/`MADV_NOHUGEPAGE` 按 VMA 范围设置/清除匿名 `HUGEPAGE` 标志并维护 tmpfs inode 级 `hugepage_advised` 提示（提示为 inode 级，同一 inode 多个映射最后调用生效），`huge=advise` 在提示后写回时分配 2 MiB 后端块；大页后端按 512 页计入 `size`/`nr_blocks` 配额，配额不足或 order-9 分配失败时回退 4 KiB 并计数，部分截断保留块、整块释放归还配额与 Buddy，重写已截断页复用保留块；页缓存和 mmap 仍使用独立 4 KiB 页；`/proc/vmstat` 输出 `tmpfs_huge_active`/`tmpfs_huge_alloc`/`tmpfs_huge_fallback`）、`mpol=default|local|prefer:0|bind:0|interleave|interleave:0`（单 NUMA 节点 0 策略校验，固定 Linux 参考内核未启用 CONFIG_NUMA 时 `mpol=` 返回 `EINVAL`），`ramfs` 支持 `mode=`；支持 `MS_RDONLY`/`MS_NOSUID`/`MS_NOEXEC`/`MS_NOSYMFOLLOW` 等 flags 与 `MS_REMOUNT`，`MS_NOATIME`/`MS_NODIRATIME`/`MS_RELATIME`/`MS_STRICTATIME` 实际影响 atime 更新（默认 relatime，strictatime 总是更新，noatime 跳过，nodiratime 跳过目录），`MS_SYNCHRONOUS`/`MS_NODEV` 仅保存；普通卸载对活动打开文件/VMA/子挂载/目标任务 cwd 占用返回 `EBUSY`，`MNT_DETACH` 脱离并在最后外部 inode 引用释放后回收文件树；`MNT_FORCE` 在 tmpfs 上仍检查忙碌，`MNT_EXPIRE` 支持两阶段过期、访问清除和与 FORCE/DETACH 互斥 `EINVAL`，`UMOUNT_NOFOLLOW` 拒绝末级符号链接（`EINVAL`）；同一路径允许堆叠多个 tmpfs/bind 挂载并按住挂载点 dentry 链取顶层，普通及 `MNT_DETACH` 逐层移除顶层，传播覆盖同路径 peer；挂载 flags 随共享 superblock 在克隆命名空间副本间共享；支持目录和常规文件 `MS_BIND` 及 `MS_BIND|MS_REC` 递归 bind（非递归隐藏源子树子挂载；绑定根 `..` 返回目标父目录），支持 `MS_MOVE` 移动 private/shared/slave/unbindable 挂载及其子挂载，支持 `MS_SHARED`/`MS_PRIVATE`/`MS_SLAVE`/`MS_UNBINDABLE` 及 `MS_REC`（shared 双向 peer 传播、slave 单向、shared+slave 混合、private/unbindable 停止传播，unbindable 拒绝作为 bind 源）；挂载点保存相对 `fs_root` 和 peer/master 组，传播按相对 `fs_root` 路径映射到所有存活挂载表的挂载点（包含不同路径、bind 子目录、递归 bind 嵌套挂载和移动后路径）；未实现其他文件系统类型、其他剩余挂载选项）；支持 UTS 命名空间的 `unshare(CLONE_NEWUTS)`、`setns(fd, CLONE_NEWUTS)`、`/proc/<pid>/ns/uts`、`uname`、`sethostname` 和 `setdomainname`（根 ID 4026531838、hostname/domainname 最长 64 字节、所属用户命名空间 CAP_SYS_ADMIN、fork 继承与引用释放，支持 `/proc/sys/kernel/hostname`/`domainname` 读写同一 UTS 状态）；支持 IPC 命名空间的 `unshare(CLONE_NEWIPC)`、`setns(fd, CLONE_NEWIPC)`、`/proc/<pid>/ns/ipc` 及隔离的 System V 消息队列（根 ID 4026531839；每命名空间 8 个队列、每队列 8 条消息、每条文本 256 字节、队列上限 1,024 字节，支持 `msgget`/`msgsnd`/`msgrcv`/`msgctl` 的创建/排他/非阻塞/截断/排除/删除/设置/状态与阻塞等待；所属用户命名空间 CAP_SYS_ADMIN、fork 继承与引用释放）；支持网络命名空间的 `unshare(CLONE_NEWNET)`、`setns(fd, CLONE_NEWNET)` 与 `/proc/<pid>/ns/net`（根 ID 4026531840、子 ID 从 4026532000、独立回环端口游标/收发统计、`NetworkRef` 套接字引用生命周期、所属用户命名空间 CAP_SYS_ADMIN、当前仅回环接口，未实现接口配置或外部设备隔离）；支持时间命名空间的 `unshare(CLONE_NEWTIME)`、`setns(fd, CLONE_NEWTIME)`、`/proc/<pid>/ns/time`/`time_for_children` 与 `/proc/<pid>/timens_offsets`，以及 RV64 435 号 `clone3`（`clone_args` 最短 64/完整 88 字节，`flags=0` 普通 fork、命名空间标志与 `CLONE_NEWTIME` 任意组合，或 `CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD` 线程必需组合加可选 `CLONE_SETTLS`/`CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID`/`CLONE_CHILD_CLEARTID`/`CLONE_SYSVSEM`/`CLONE_DETACHED`；线程要求 `exit_signal=0`、显式 `stack`/`stack_size`、可写栈顶与 TID/TLS 地址，共享 mm/fd/信号处理并在退出清零 clear_tid；非线程 `clone`/`clone3` 支持 `CLONE_VM` 共享地址空间：MmStruct 以原子引用计数跨独立进程共享，子进程保留独立 Process/PID/信号表；未带 `CLONE_FILES` 时克隆 fd 表，带 `CLONE_FILES` 时以引用计数共享 fd 表（子进程新增/关闭 fd 对父进程可见，exec 在表被共享时先克隆解除共享再关闭 CLOEXEC 项，最后一个进程释放表），legacy `clone(CLONE_VM|SIGCHLD, stack, ...)` 接受独立子栈，clone3 校验 `stack`/`stack_size` 同为零或同时给出并按 `stack+stack_size` 设置栈顶（仅一项或溢出 `EINVAL`、栈顶不可写 `EFAULT`），支持与 `CLONE_VFORK`/`CLONE_PARENT`/`CLONE_PTRACE`/`CLONE_UNTRACED`/`CLONE_INTO_CGROUP`/命名空间组合，`execve` 仅替换当前进程 mm 并释放旧引用，最后一个引用释放页表；非线程 `CLONE_FS` 共享 FsContext（cwd/umask 通过原子引用计数共享，`chdir`/`umask` 对共享进程双向可见，`CLONE_FS` 与 `CLONE_NEWUSER`/`CLONE_NEWNS` 组合返回 `EINVAL`），`execve` 保留共享 fs 上下文；非线程 `CLONE_SIGHAND` 需与 `CLONE_VM` 同时使用，SignalHandlers 以原子引用计数共享 sigaction 处理表（一方的 `sigaction` 修改对另一方可见，无 `CLONE_VM` 返回 `EINVAL`），`execve` 在表共享时先克隆解除共享并重置捕获信号为默认、保留忽略处理；clone3 支持 `CLONE_CLEAR_SIGHAND`（子进程复制处理表后仅保留 `SIG_IGN` 而将其他处理重置为默认，与 `CLONE_SIGHAND` 组合返回 `EINVAL`）；`exit_signal <= 64`，legacy `clone` 的 CSIGNAL 低字节与 `CLONE_NEWTIME` 重叠，按 Linux ABI 通过 `clone3` 表达；`clone3` 支持 `CLONE_PIDFD`（带 `FD_CLOEXEC` 的 pidfd）、`CLONE_PARENT`/`CLONE_PTRACE`/`CLONE_UNTRACED`（legacy fork-like clone 同步支持，`CLONE_PARENT` 要求有父进程且 clone3 `exit_signal=0`，`CLONE_PTRACE` 自动继承跟踪者并在首次用户态前停止，`CLONE_UNTRACED` 抑制 fork 事件与自动跟踪，`CLONE_VFORK` 让父任务等待子任务 exec/exit，未带 `CLONE_VM` 时以 COW 复制地址空间、带 `CLONE_VM` 时共享地址空间（仅响应 `SIGKILL`/显式取消中断等待））、多级 `set_tid`（从最深层目标 PID 命名空间向祖先排列，支持与 `CLONE_NEWPID` 组合，要求 CAP_SYS_ADMIN，目标命名空间无 PID 1 时只能指定 1、已有 PID 1 时必须 >1 且未占用，拒绝 0/UINT32_MAX/重复/越界数量并推进各级及全局 PID 分配游标）与 `CLONE_INTO_CGROUP`（cgroup2 目录 fd、CAP_SYS_ADMIN）；支持 `pidfd_open`（`PIDFD_NONBLOCK`/`PIDFD_THREAD`、FD_CLOEXEC、非 leader TID 无 `PIDFD_THREAD` 返回 `EINVAL`、`O_RDWR`/`O_EXCL` 文件标志、poll 按进程/线程退出报告 `EPOLLIN`/`EPOLLHUP` 并唤醒 epoll）、`pidfd_send_signal`（`PIDFD_SIGNAL_THREAD`/`THREAD_GROUP`/`PROCESS_GROUP` 及互斥校验、默认按 pidfd 类型选择线程/线程组、完整 128 字节 `siginfo_t` 与 signo 校验、非自身或进程组正 `si_code`/`SI_TKILL` 返回 `EPERM`、默认 `SI_USER`/`SI_TKILL`、sig 0 检查、退出后 `ESRCH`）/`pidfd_getfd`（flags=0、同 UID/root/CAP_SYS_PTRACE、支持进程与线程目标、复制目标 fd 并设置 FD_CLOEXEC、共享打开文件描述、EBADF/EINVAL/EPERM/ESRCH）；`fcntl(F_SETFL)` 忽略 `O_LARGEFILE`/访问模式位并保留 `O_RDWR`，支持 `O_APPEND`/`O_NONBLOCK`；支持 `PIDFD_GET_*_NAMESPACE` 返回带 `FD_CLOEXEC` 的独立命名空间描述符以及 pidfd fdinfo `Pid`/`NSpid` 视图；legacy/clone3 支持 `CLONE_IO` 共享引用计数 IoContext（供 io_context 生命周期共享；AIO 调用未实现）与非线程 `CLONE_SYSVSEM` 共享引用计数 SemUndoContext 的 System V `SEM_UNDO` 列表（共享进程退出仅递减存活引用，最后持有者退出或 `unshare(CLONE_SYSVSEM)` 时应用合并调整并清空；未带 flag 的子进程获得空列表）；公开 clone flags 均已覆盖（`CLONE_DETACHED` 按旧 ABI 忽略，`CLONE_NEWTIME` 通过 clone3 表达；非线程 `CLONE_VM`/`CLONE_FILES`/`CLONE_FS`/`CLONE_SIGHAND`、`CLONE_CLEAR_SIGHAND` 及与 `CLONE_VFORK` 的组合已支持，`CLONE_VFORK` 保持 fork-like clone 的父子等待与 TRACEVFORK/TRACEVFORKDONE 事件）；`unshare` 支持 `CLONE_FS`/`CLONE_FILES` 拆分共享 cwd/umask 与 fd 表、`CLONE_SIGHAND`/`CLONE_VM`/`CLONE_THREAD` 在单线程未共享 VM 时无操作且线程化或共享 VM 返回 `EINVAL`，`CLONE_NEWNS`/`CLONE_NEWUSER` 隐含 `CLONE_FS`、`CLONE_NEWIPC` 隐含 `CLONE_SYSVSEM`，`unshare(0)` 无操作）（根 ID 4026531834、子 ID 从 4026532000；每命名空间保存 monotonic/boottime 纳秒偏移，允许范围约 ±146 年且保持时钟非负；首个进程进入或 setns 后锁定；`clock_gettime` 对 MONOTONIC/RAW/COARSE 与 BOOTTIME/ALARM 应用偏移、`/proc/uptime` 使用 boottime 偏移；支持 `nanosleep`/`clock_nanosleep` 相对/绝对等待、`timerfd_create`/`timerfd_settime`/`timerfd_gettime` 匿名定时器文件（`O_NONBLOCK`/`O_CLOEXEC`、epoll/read、相对/绝对/周期计数）及 `timer_create`/`timer_settime`/`timer_gettime`/`timer_getoverrun`/`timer_delete` POSIX 定时器（每进程最多 64 个、`SIGEV_SIGNAL`/`SIGEV_NONE`/`SIGEV_THREAD_ID`、默认 SIGALRM，MONOTONIC/BOOTTIME 绝对截止时间应用时间命名空间偏移，100 Hz 节拍扫描，周期到期合并 overrun；`SIGEV_THREAD_ID` 要求 TID 为当前线程组存活线程，0/不存在/其他进程返回 `EINVAL`，到期向目标线程投递线程定向 `siginfo`，线程退出后不再投递；`CLOCK_PROCESS_CPUTIME_ID`/`CLOCK_THREAD_CPUTIME_ID` 以 100 Hz 进程/线程运行节拍计量，`clock_gettime` 返回累计节拍时间，POSIX 定时器支持相对/绝对 CPU 截止时间与周期（精度 10 ms），`timerfd_create` 拒绝 CPU 时钟返回 `EINVAL`；内核 `SIGEV_THREAD` 按 Linux 返回 `EINVAL`；支持 `clock_settime(CLOCK_REALTIME)`（需初始用户命名空间 `CAP_SYS_TIME`，全局 realtime 偏移独立于时间命名空间偏移）及 `TFD_TIMER_CANCEL_ON_SET`（实时时钟绝对值 timerfd 在时钟跳变后 `poll` 就绪、`read` 返回 `ECANCELED` 并解除定时器，未设置该标志的绝对 realtime 定时器按偏移保持原用户截止时间））；支持 cgroup 命名空间的 `unshare(CLONE_NEWCGROUP)`、`setns(fd, CLONE_NEWCGROUP)`、`/proc/<pid>/ns/cgroup`（根 ID 4026531835、子 ID 从 4026532000）与 `/proc/<pid>/cgroup`（捕获任务当前 Cgroup 为根，按相对命名空间根的层级路径输出）；支持 Cgroup 层次（父/子链表、稳定 id、层级引用、深度上限 16、重名拒绝、最后一个引用释放回收）、全局层次版本与 `external_version` 目录项失效；支持 `mount("none", target, "cgroup2", 0, ...)` 并捕获当前 cgroup 命名空间根作为视图根（要求挂载命名空间与 cgroup 命名空间所属用户命名空间 `CAP_SYS_ADMIN`），每个挂载独立 superblock；cgroupfs 提供 `cgroup.procs`/`cgroup.threads`（每文件快照最多 4096 字节/128 个 PID）、`cgroup.controllers`（根 cpuset/cpu/io/memory/hugetlb/pids，子组继承父 `subtree_control` 可见集合）、`cgroup.subtree_control`（`+`/`-` 增量更新；未知控制器 `EINVAL`、未分发控制器 `ENOENT`、子组仍启用禁用 `EBUSY`、含任务非根组启用域控制器 memory、io 或 hugetlb 返回 `EBUSY`、含域控制器组拒绝迁入任务，cpuset、cpu 与 pids 可线程化，允许与任务并存）、`memory.max`/`memory.current`/`memory.peak`/`memory.events`/`memory.events.local`/`memory.high`/`memory.low`/`memory.min`/`memory.reclaim`/`memory.oom.group`（4 KiB 页与字节换算、生命周期峰值、按打开描述符局部重置与事件计数；`memory.events` 的 low/high/max/oom/oom_kill/oom_group_kill 默认向祖先累计、`memory.events.local` 仅计本组；`memory.high` 接受 `max`/字节/大小后缀并向下取整页，超过阈值累计事件并按批次限流返回用户态路径且计入内存压力；`memory.low`/`memory.min` 接受 `max`/字节/大小后缀并向下取整页（默认 0，非法值 `EINVAL`），`memory.min` 为硬保护、`memory.low` 为软保护，先回收未受保护的文件页与匿名页，仍不足时才回收仅受 low 保护的页，每次成功回收一帧累计一次 low 事件；`memory.reclaim` 为写专属文件（读取返回 `EINVAL`），空写/0 页成功，接受字节/大小后缀并回收目标组及后代拥有的匿名页与私有挂载页缓存，回收不足返回 `EAGAIN`；`memory.oom.group` 为非根 memory 控制器文件，接受 0/1 且非法值返回 `EINVAL`，根组隐藏）、`cgroup.pressure`（默认 1，仅本组生效，写 0 隐藏资源压力文件并停计，写 1 恢复并保留历史累计值；非数字 `EINVAL`、超出 0/1 返回 `ERANGE`）、`cpu.pressure`/`memory.pressure`/`io.pressure`（根组、未委派控制器的组和线程化组均可见，输出 `some`/`full` 两行 `avg10/avg60/avg300/total`，平均值为 Q31 固定点指数衰减、`total` 为微秒；CPU 运行队列等待计入 some、CPU 配额节流等待计入 some+full，内存直接回收、memory.high 限流与 memory.max 缺页 OOM 计入压力；同步 VirtIO 块读写和刷盘的调度排队、从通知到完成或超时的等待及 `io.max` 限速等待计入 some，按采样结束时任务所在组向启用统计的祖先累计，只有单任务子树同时计 full；Linux 参考内核未启用 PSI，压力文件仅由 MiniOS 专属分支验证）、`cpu.max`/`cpu.max.burst`/`cpu.weight`/`cpu.weight.nice`/`cpu.idle`/`cpu.uclamp.min`/`cpu.uclamp.max`/`cpu.stat`/`cpu.stat.local`（非根资源控制文件；`cpu.max` 接受 `max`/配额 1000 us..`MAX_BW` 与 1000..1000000 us 周期或单值仅改配额并保留微秒级回读；调度按 10 ms 节拍，`cpu.stat` 聚合本组及全部后代的 usage/nr_periods/nr_throttled/throttled_usec/nr_bursts/burst_usec（饱和加法），`cpu.stat.local` 仅输出本组 `throttled_usec`；`cpu.max.burst` 校验不超过有限配额且 `quota+burst<=MAX_BW`，周期空闲额度累计至 burst 上限并允许额外节拍消耗、记录 burst 统计；`cpu.weight` 1..10000 与 `cpu.weight.nice` -20..19 按 Linux 系数/权重表互换，idle 时显示 weight 1/nice 19 并拒绝权重写入、退出 idle 恢复默认 100；任务有效权重按所属 cgroup 层级权重缩放（未实现独立组调度实体归一化）；`cpu.idle` 0/1 设置最低权重与任务 idle 标记，公平队列有普通任务时跳过 idle 任务；`cpu.uclamp.min/max` 保存并校验 0..100.00 百分比或 `max`（两位小数舍入、无 DVFS/容量模型，仅保存 ABI 值）；根组不暴露非根资源控制文件但保留 cpu.stat/cpu.stat.local/memory.stat）、`pids.max`/`pids.current`/`pids.peak`/`pids.events`/`pids.events.local`（根组隐藏 pids 文件；`pids.max` 接受 `max` 或 0..4194304 的十进制值，否则 `EINVAL`；按任务含线程沿父链累计 `pids.current` 并更新 `pids.peak`，`fork`/`clone` 检查父链上限，超额返回 `EAGAIN` ；默认在触及上限的组及祖先累计 `pids.events`，仅在触限组累计 `pids.events.local`。启用 `pids_localevents` 时，两文件都改读发起组的历次失败数（未委派时归最近启用 pids 的祖先），层级事件暂停累计，重新挂载恢复默认后仍能读到先前的层级计数。祖先拒绝时 `pids.current` 不变，通过下层检查的组保留试计的 `pids.peak`；任务迁移允许暂时超过上限，迁出后计数下降但峰值保留）、`memory.stat`（只读输出 anon/file/kernel/kernel_stack/pagetables/slab/active_anon 等标准键，内核页、文件缓存和驻留映射已分类，回收、缺页、交换及工作集计数已接入（待验证），`memory.numa_stat` 单列节点 0）、`cgroup.max.depth`/`cgroup.max.descendants`（默认 `max`，接受十进制、八进制和十六进制非负整数，2147483647 读作 `max`；非法格式 `EINVAL`，负数或超界 `ERANGE`。新建组逐级检查所有祖先的相对深度和存活后代总数，超额返回 `EAGAIN`；下调不删除现有组。MiniOS 从根组向下最多 16 层）、`cgroup.stat`（输出存活后代数 `nr_descendants` 和删除后仍有引用的后代数 `nr_dying_descendants`，后者待验证，不输出 nr_subsys_* 等额外内核子系统计数）、`memory.swap.current`/`memory.swap.max`/`memory.swap.high`/`memory.swap.peak`/`memory.swap.events`（memory 控制器可用时暴露；current 为当前交换槽计费字节，max/high 默认 `max` 并接受 `max` 或字节值按 4 KiB 向上取整、0 生效、非法值 `EINVAL`，peak 为交换用量峰值字节，按打开文件描述符维护局部水位：未写或新建描述符读取生命周期峰值，写非空字符串将当前描述符重置为当前交换用量并保留其他已重置描述符已观察峰值，后续同描述符读取取自身基线与共享局部水位的最大值，dup/fork 共享状态、close 注销，events 输出 `high`/`max`/`fail`；MiniOS vmscan 每个换出槽按首个非 root 归属 cgroup 单次计费，共享槽经 fork 复制引用保持计费直至最后引用释放，max 拒绝时页面保持驻留且 max/fail 事件各加 1，跨越 high 阈值时累计 high 事件，超过 high 后的内存/交换计费按过载比例累计到当前任务待限流批次（至少 64 页/批，按 cgroup 及祖先最大过载计算），返回用户态路径可被终止信号打断地睡眠（HZ=100、每次最多 2 秒、≤1 tick 跳过），交换池满或槽写入失败增加 fail；不实现按每个共享映射分别计费；`memory.peak` 与 `memory.swap.peak` 共用按打开文件描述符独立的局部水位机制（无重置全局生命周期峰值的接口））、`cgroup.freeze`/`cgroup.kill`/`cgroup.events`（根组隐藏 freeze/kill；freeze 读写自身请求，接受 0/1，非数字 `EINVAL`、越界 `ERANGE`，任务在冻结点按自身及祖先冻结状态阻塞于全局等待队列，解冻或移出冻结组时唤醒；kill 只接受 1 且读取返回 `EACCES`，写 1 递归向子树全部线程组投递内核 `SIGKILL`，冻结任务可被杀死且 kill 期间新 fork 继承终止标记；`cgroup.events` 输出 `populated` 与按存活用户线程汇总的 `frozen`（待验证））、`cgroup.type`（非根文件，四态 `domain`/`domain threaded`/`domain invalid`/`threaded`；写 `threaded` 单向进入线程模式，要求目标子树为空且无域控制器、父级为有效域/线程化组且线程域根满足可成为线程根条件，非法拓扑/非空/域控制器返回 `EOPNOTSUPP`、非法字符串 `EINVAL`；线程化子组使父级成为 `domain threaded`，线程域下未线程化子组为 `domain invalid` 并拒绝控制器启用与任务迁移 `EOPNOTSUPP`）、线程子树仅暴露已委派的 cpuset/cpu/pids（memory、io 和 hugetlb 控制器文件隐藏），线程域/线程化组禁止启用域控制器 memory、io 和 hugetlb（`EOPNOTSUPP`），线程根/线程化组允许启用线程化控制器与任务并存、普通域仍执行无内部进程约束；`cgroup.procs` 在线程域汇总子树进程、线程化组读取返回 `EOPNOTSUPP`，写入按整个线程组迁移；`cgroup.threads` 按线程列出并仅允许同一资源域（线程域根）内迁移单线程，跨域返回 `EOPNOTSUPP`；两文件写入均接受 PID 0 表示当前进程/线程，非零 PID 按写者当前 PID 命名空间解析（跨 PID 命名空间仅能定位该命名空间可见的目标，不可见/不存在返回 `ESRCH`），写权限要求挂载所属用户命名空间 `CAP_SYS_ADMIN`；线程化组写 `cgroup.kill` 返回 `EOPNOTSUPP`；内存/交换与内核分配计费归属线程域根；控制器文件按父级分发条件暴露及目录 mkdir/rmdir/readdir，支持层次/挂载视图隔离；支持 cgroup2 挂载选项 `nsdelegate`（仅初始 cgroup 命名空间可设置/清除系统级 delegation 边界；命名空间根上非 delegatable 文件写返回 `EPERM`，迁移源/目标任一不在 cgroup 命名空间根子树返回 `ENOENT`），`memory.oom.group` 在用户缺页触及 `memory.max` 或全局 OOM 时从任务所属线程域根向上选择最近启用组并递归向子树任务投递 `SIGKILL`（`memory.events` 的 `oom`/`oom_kill`/`oom_group_kill` 同步累计到祖先；`bind_memory_group` 等非缺页计费失败未接入组 OOM）；`memory.low`/`memory.min` 从回收目标的直接子组起逐层受父级额度约束。超额时按各子树实际用量与声明额度的较小值按比例分配，向下取整到页。`memory_recursiveprot` 将剩余额度按未受保护用量递归分配；`memory_localevents` 使后续内存事件仅在发生组计数，保留已有累计值。两项均由初始 cgroup 命名空间挂载或重新挂载时设置。回收按候选页采样各组用量，未实现 Linux 按超额比例调整扫描速率，跨组共享匿名帧保守跳过；`memory.current` 与交换用量按子树计费，`memory.high` 和 `memory.swap.high` 按超限祖先中的最长延迟节流（待统一验证）；`memory.reclaim` 仅回收目标组及后代拥有的匿名页与私有挂载页缓存（共享根页缓存不按子组回收），显式目标组自身绕过 `memory.low`/`memory.min`、其后代仍受保护，不保证立即达到 Linux 全量回收覆盖；I/O 控制器支持单个 VirtIO 块设备（沿用 MiniFS `statx` 的 `0:1`），`io.stat` 将成功读写的字节数与次数按提交任务所在组向上累计（MiniFS 写回按首次写脏组，待验证），刷盘不计为写请求，无 discard。`io.max` 支持 rbps/wbps/riops/wiops 和 `max`，普通请求在返回用户态时沿组及祖先预留带宽与操作次数，跨组和后台写回按原组预留（待验证）；允许系统调用内突发，以 10 毫秒节拍延迟返回，`io.weight` 和 `io.latency` 已接入同步队列（待统一验证），已接入 MiniFS 后台写回归属（待验证）；`cpuset.cpus`/`cpuset.mems` 和各自的 `.effective` 支持十进制列表及闭区间，内存节点仅 0；空集合或与祖先无交集时继承父组有效集合。初次入队、唤醒、切换和跨核窃取遵守有效 CPU 集合。`sched_setaffinity`/`sched_getaffinity`、`getcpu` 和 `/proc/<pid>/status` 的 CPU/内存节点掩码及列表可见；独占 CPU 和分区根已加入开发分支，待统一验证；未实现 CPU 热插拔、跨节点页迁移、rdma 等其余控制器；`irq.pressure` 仅输出 `full`，四类压力文件均可配置 `EPOLLPRI` 阈值通知；I/O 压力不含设备锁本身的获取时间、内存盘和未排队的缓存命中，未按 Linux 调度状态推算多任务同时停顿，根组及多任务组的 I/O 仅计 some；CPU pressure 的普通运行队列等待只计 some（full 仅覆盖 CPU 配额节流等待），内存压力覆盖直接回收、memory.high 限流与 memory.max 缺页 OOM；`cpu.weight` 的调度影响通过按 cgroup 层级缩放任务有效权重实现，不含独立组调度实体归一化；`cpu.uclamp.*` 仅保存/校验百分比请求（无 DVFS/CPU 容量模型）；支持 IPC 命名空间内的 System V 信号量（每命名空间 8 个信号量集、每集 8 个信号量、值 0..32767、单次 `semop` 最多 32 项、`SEM_UNDO` 64 条固定记录（fork 子进程获得空列表，`CLONE_SYSVSEM` 共享列表按存活进程引用计数延迟到最后持有者退出时应用）、`semtimedop` 按 100 Hz 节拍超时，支持 `IPC_STAT`/`IPC_SET`/`IPC_RMID` 与 `GETPID`/`GETVAL`/`GETALL`/`GETNCNT`/`GETZCNT`/`SETVAL`/`SETALL`）与共享内存（每命名空间 8 段、每段最多 64 页/256 KiB，匿名 tmpfs 按需分页，`SHM_RDONLY`/`SHM_RND`、共享文件 VMA、`shm_nattch` 按地址空间映射统计、`SHM_DEST` 延迟回收、`SHM_LOCK`/`SHM_UNLOCK` 按能力或属主和额度授权并显示 `SHM_LOCKED`（待验证）；支持 `IPC_INFO`/`MSG_INFO`/`MSG_STAT`、`SEM_INFO`/`SEM_STAT`、`SHM_INFO`/`SHM_STAT` 状态查询）；未实现其他文件系统类型与剩余挂载选项（overlayfs 支持最多 8 层 lowerdir（含 `::`、`lowerdir+`/`datadir+` data-only 下层）、opaque/redirect_dir（含 followdata）/metacopy、`default_permissions` 惰性开关、`index`/`nfs_export`、`uuid`/`xino`/`volatile` 选项及索引目录/项语义和 workdir（index 启用时可复用 `index` 目录），支持 lower/upper 符号链接 lookup/readlink、upper 创建/删除与 copy-up/元数据同步（`nfs_export` 下创建符号链接硬链接索引项）以及 upper Unix socket 节点创建/删除与经 merged 路径绑定连接（符号链接和普通文件改名待验证，套接字复制及索引待验证），fs-verity 内置签名已支持 `.fs-verity` 密钥环与 PKCS#7 RSA PKCS#1 v1.5/SHA-256/SHA-512 验签（未实现其余命名曲线（如 SM2 与二进制域曲线）、在线 CRL/OCSP 分发与其余 keyrings ABI（私钥签名和解密等）），rename 仅支持目录且不覆盖已有目标）、其余 `prctl` 选项（Yama `PR_SET_PTRACER` 已支持）、更多未实现 procfs 视图 |
| seccomp 严格模式与经典 BPF 过滤 | 每线程最多 8 层过滤链（`TSYNC` 在兼容线程间共享并同步），每层 1..4096 条经典 BPF 指令；`seccomp_data` 64 字节、16 项 scratch；`/proc/<pid>/status` 输出该线程模式和过滤链计数；`/proc/seccomp_audit` 固定 32 项环形审计快照，满环覆盖最旧项并累计 dropped；每个监听器固定 16 个待处理用户通知槽位（超出并发上限的 USER_NOTIF 返回 `ENOSYS`），通知请求/响应/ADDFD 请求结构分别为 80/24/24 字节，监听 fd 带 `FD_CLOEXEC` | `prctl(PR_GET/SET_SECCOMP)` 与 RV64 277 号 `seccomp` 支持 strict/filter、`GET_ACTION_AVAIL`、`GET_NOTIF_SIZES`（80/24/64），filter 接受 `TSYNC`/`TSYNC_ESRCH`/`LOG`/`SPEC_ALLOW`/`NEW_LISTENER`/`WAIT_KILLABLE_RECV`/`RESTART_BEFORE_RECV` 并按 Linux 校验 flags 组合（`WAIT_KILLABLE_RECV` 或 `RESTART_BEFORE_RECV` 缺 `NEW_LISTENER`、`TSYNC`+`NEW_LISTENER` 缺 `TSYNC_ESRCH`、未知 flags 返回 `EINVAL`）；按 Linux 校验 `seccomp_data` 对齐/边界、长度、跳转、scratch 初始化、除零和常量移位，并按 Linux 拒绝 `MOD`/未知动作等；filter 权限要求 `no_new_privs` 或当前用户命名空间 `CAP_SYS_ADMIN`，strict 不需要该权限。每线程过滤链在 fork/线程创建时引用计数继承、exec 保留、任务退出释放；`TSYNC` 允许 disabled 或祖先链线程并传播 `no_new_privs`，冲突返回 TID 或 `-ESRCH`；动作优先级按最新到最旧评估并保留同优先级的较新动作；`TRACE`/`USER_NOTIF` 在无 tracer/通知器时返回 `ENOSYS`，`KILL_PROCESS` 经 coredump 路径以 `SIGSYS` 终止整个进程，`KILL_THREAD` 仅结束当前线程并在最后线程时生成 core 后终止进程，`TRAP` 投递自定义 `siginfo`（`si_code=1`、`si_errno=filter data`、`si_call_addr`、`si_syscall`、`si_arch`）并允许 `SA_SIGINFO` 处理器返回原 `a0` 参数，未捕获时进入 coredump 默认动作；strict 违规仅以 `SIGKILL` 终止违规线程（最后线程时进程退出）；`actions_logged` 默认记录全部 7 个动作名（写需初始用户命名空间 `CAP_SYS_ADMIN`，拒绝 `allow`/未知名称），`RET_LOG`/`KILL_*` 按 mask 记录，`ERRNO`/`TRAP`/`TRACE`/`USER_NOTIF` 仅在命中的过滤器带 `LOG` flag 时记录；监听器支持 `RECV`/`SEND`/`ID_VALID`/`SET_FLAGS`/`ADDFD`、伪造返回值/错误或 `CONTINUE` 继续原 syscall、监听关闭返回 `ENOSYS`、默认接收前信号中断 `EINTR`、`WAIT_KILLABLE_RECV` 在 RECV 后忽略非致命信号、`RESTART_BEFORE_RECV` 在通知仍为 INIT（含失败 RECV 恢复 INIT）时因信号中断撤回挂起通知并让处理器正常返回后无条件重入原 syscall（不受 `SA_RESTART` 限制、重新评估过滤链并生成新通知，RECV 后仍按默认/`WAIT_KILLABLE_RECV` 规则，致命信号仍终止，撤回后监听器等待无 INIT 返回 `ENOENT`）；`ADDFD` 仅接受 `SETFD`/`SEND` 与 `newfd_flags=O_CLOEXEC`，非 SETFD 要求 newfd=0，从监听者 fd 表复制独立引用到目标 fd 表，SETFD 在成功时原子替换旧编号且失败保留旧目标，SEND 原子回复目标 fd 编号，目标软描述符上限返回 `EBADF`、硬上限 65536 超过返回 `EMFILE`；`SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP` 在通知生成与 `SEND` 回复时把唤醒任务排入当前 CPU（其他唤醒保持普通调度）；seccomp TRACE 经通用 ptrace 核心处理（见下）；filter flags 已覆盖 Linux 当前定义的全部 7 个，审计仅保留本地环而无 Linux audit netlink；`/proc/seccomp_audit` 为 MiniOS 观测扩展 |
| ptrace 核心 | 每线程独立跟踪状态；跟踪者进程退出时解除跟踪并恢复被停止任务，被跟踪子进程/工作线程退出保留僵尸状态供跟踪者 `waitpid` 回收，父进程退出时不会自动回收被跟踪子进程；软件单步断点只在单线程目标上使用（多线程 `PTRACE_SINGLESTEP` 返回 `EIO`，自环返回 `EIO`）；`mm::ptrace_read_memory`/`write_memory` 最多按页解析缺页、打破 COW 并拒绝写共享只读映射；`PTRACE_PEEKDATA`/`POKEDATA` 读写 8 字节字；寄存器集固定 32 个 RV64 通用寄存器（`NT_PRSTATUS` 256 字节）与 32 个 D 扩展浮点寄存器加 fcsr/填充（`NT_PRFPREG` 264 字节）；`siginfo_t` 128 字节、信号掩码 8 字节、`ptrace_syscall_info` 88 字节；跟踪权限检查为同 UID、root 或 `CAP_SYS_PTRACE` | 支持 `TRACEME`、`ATTACH`/`SEIZE`、`DETACH`（可选注入信号）、`INTERRUPT`（仅 SEIZE）、`CONT`/`SYSCALL`/`SINGLESTEP`、`PEEKTEXT`/`PEEKDATA`/`POKETEXT`/`POKEDATA`、`GETREGS`/`SETREGS`、`GETREGSET`/`SETREGSET(NT_PRSTATUS/NT_PRFPREG)`、`SETOPTIONS(TRACESYSGOOD/TRACEFORK/TRACEVFORK/TRACECLONE/TRACEEXEC/TRACEVFORKDONE/TRACEEXIT/TRACESECCOMP/EXITKILL/SUSPEND_SECCOMP)`、`GETEVENTMSG`、`EXITKILL`（跟踪者退出时向被跟踪任务发送 `SIGKILL`）、`SUSPEND_SECCOMP`（跟踪者需初始用户命名空间 `CAP_SYS_ADMIN`、自身 seccomp DISABLED 且未被挂起；挂起目标严格/过滤链评估，分离或跟踪者退出恢复）、`TRACEFORK`/`TRACEVFORK`/`TRACECLONE`/`TRACEEXEC`/`TRACEVFORKDONE`/`TRACEEXIT` 事件停止与自动跟踪子任务（fork/vfork/clone 事件消息为子 PID，子任务继承跟踪者/选项并在首次返回用户态前以 `SIGSTOP`/`SI_USER` 或 SEIZE 的 `PTRACE_EVENT_STOP`/`SIGTRAP` 停止；`CLONE_VFORK`（不含 `CLONE_VM`）父任务先以 VFORK 事件停止、待子任务 exec 成功或退出（先完成 TRACEEXIT 停止）后恢复并以 VFORK_DONE 事件停止且消息仍为子 PID，父任务仅响应 `SIGKILL`/显式取消解除子任务等待者指针并跳过 VFORK_DONE；exec 提交新映像后以旧 TID 停止，非 SEIZE 未启用 `TRACEEXEC` 时投递 `SIGTRAP`；exit 在资源清理前以 `(status&0xff)<<8` 或信号号停止并允许恢复/分离）、寄存器集按 8 字节对齐校验并支持 0 长度/前缀截断/部分写入（未写字段保留）、`GETSIGINFO`/`SETSIGINFO`（128 字节 `siginfo_t`，保存每次停止的 last_siginfo，为 syscall/事件/INTERRUPT/ATTACH 停止合成与 Linux 一致的 `SIGTRAP`/`SIGSTOP` 信息；`SETSIGINFO` 修改同号信号投递内容，换号按 `SI_USER` 重建，同步故障停止同样可修改并传入处理器）、`PEEKSIGINFO`（线程/共享待处理队列只读快照，支持 `off`/`nr`/`PTRACE_PEEKSIGINFO_SHARED`，校验非法 flags/nr 与部分复制 `EFAULT`）、`GETSIGMASK`/`SETSIGMASK`（addr 必须 8 字节，返回 blocked 或暂停中的 saved mask，设置时清除不可屏蔽 `SIGKILL`/`SIGSTOP` 与 restore 状态）、`LISTEN`（仅 SEIZE 且当前停止为 `PTRACE_EVENT_STOP` 时进入 listening：不再作为 wait 停止报告；seized 任务处理默认停止信号时产生 `PTRACE_EVENT_STOP` 组停止 trap，`WSTOPSIG`/`siginfo.si_signo` 为停止信号、`si_pid`/`si_uid` 为任务 PID/UID、`si_code=(PTRACE_EVENT_STOP<<8)|停止信号`；listening 中或已停止时的 `SIGCONT`/组停止状态变化会清除组停止并设置异步 trap，listening 任务立即以 `PTRACE_EVENT_STOP`/`SIGTRAP`（`si_code=(PTRACE_EVENT_STOP<<8)|SIGTRAP`）重新报告，非 listening 的 sticky 通知在下次 `PTRACE_CONT` 后重停；`PTRACE_INTERRUPT` 可重新进入 STOP trap，非 SEIZE 或非 STOP 停止返回 `EIO`，重复 LISTEN/其它停止态请求返回 `ESRCH`）、`KILL`（向已跟踪目标发送 `SIGKILL`，不要求目标停止）、`GET_SYSCALL_INFO`（88 字节 `ptrace_syscall_info`：`NONE`/`ENTRY`/`EXIT`/`SECCOMP`，按用户大小截断写入并返回实际长度 24/80/33/84）、`SECCOMP_GET_FILTER`/`GET_METADATA`（要求跟踪者 `CAP_SYS_ADMIN` 且自身 seccomp DISABLED，目标为 FILTER 模式；索引 0 为最新过滤器，返回指令数并复制 cBPF 指令/输出 LOG flag，支持大小截断与 `ENOENT`/`EINVAL`/`EFAULT`）；syscall 入口/出口停止支持 `TRACESYSGOOD`（`SIGTRAP|0x80`）、入口改写 syscall 号/参数与负数 syscall 号跳过为 `-ENOSYS`；所有未屏蔽待处理信号（含被忽略信号，SIGKILL 除外）产生 signal-delivery-stop 并支持抑制/注入，同步故障与用户 `ebreak` 进入停止；`waitpid` 无需 `WUNTRACED` 报告 ptrace 停止，支持按线程 TID/`-1`/进程组匹配并回收被跟踪工作线程退出；MiniOS 用 `c.ebreak` 实现压缩指令、条件分支、JAL/JALR、`ecall` 的软件单步（`GETREGS`/`SETREGS` 与单步为 MiniOS 扩展，Linux 6.12 RISC-V 对 `GETREGS`/`SINGLESTEP` 返回 `EIO`）；`PEEKUSER`/`POKEUSER`/`GETFPREGS`/`SETFPREGS` 与 Linux RISC-V 一致返回 `EIO`；权限检查按 Unix uid/gid 凭证三元组或目标用户命名空间 `CAP_SYS_PTRACE`、目标 `dumpable`（不可转储时需能力）及 Yama `ptrace_scope`（0 关闭、1 仅后代/`PR_SET_PTRACER` 例外/能力、2 仅能力、3 禁止 attach 且写 3 后锁定）执行，`PR_SET_PTRACER` 支持清除/任意/按当前 PID 命名空间指定跟踪者并用于 `pidfd_getfd` 与命名空间 ioctl 权限检查；未实现其余未列出的 ptrace 选项、其余 group-stop/`PTRACE_SEIZE` 既有停止态细节与 LSM 安全模块钩子 |
| coredump 与 `core_pattern` | 路径模式最长 127 字节；单次 ELF64 core 最大 16 MiB、最多 128 个 `PT_LOAD`，notes 固定为 PRSTATUS/PRPSINFO/FPREGSET(264B)/SIGINFO(128B)/AUXV/NT_FILE（最多 32 个文件映射、2048 字节）；采样前终止同进程其他线程并最多等待 100 ticks 使活动成员只剩当前线程 | 默认 `core_pattern="core"`、`core_uses_pid=0`；支持 `%p`/`%P`/`%i`/`%I`/`%u`/`%g`/`%s`/`%t`/`%h`/`%e`/`%%`，相对路径按任务 cwd 解析；支持 `|` 管道 helper（最多 32 个参数，helper 为当前挂载命名空间内可读的 RV64 ELF（静态 ET_EXEC/PIE 或带 `PT_INTERP` 的动态程序，helper 与解释器镜像各上限 2 MiB，动态链接共享库由运行时经 VFS 装载），stdin 接 core 管道，helper 进程不可转储，写端关闭后有界等待 500 ticks，超时 SIGKILL 回收）；写 sysctl 需初始用户命名空间 CAP_SYS_ADMIN；按 `coredump_filter` 选择 VMA；匿名映射截短到最后一个驻留页且缺失页零填充，文件映射按完整 VMA 范围导出且缺失文件页经页缓存读取后备文件内容、越界或读取失败页零填充；`PR_SET_DUMPABLE(0)` 抑制写入；支持读写映射路径随 VMA 复制/拆分保存并导出 NT_FILE；支持 `@`/`@@` AF_UNIX `SOCK_STREAM` 套接字 helper（路径绝对、小于 108 字节、禁止空格与 `..`；内核内部套接字与进程 AF_UNIX 路径名套接字共用 32 KiB 接收环和等待队列；`@` 写 core 后 `SHUT_WR`；`@@` 使用 32 字节 `coredump_req`、16/24 字节 `coredump_ack` 与 u32 mark，支持 KERNEL/USERSPACE/REJECT/WAIT/MEMORY_TYPES，WAIT 有界 500 ticks；不接受未广告的 RECORDS/SPARSE）；Linux 进程 core 标准 notes 已全部覆盖，Linux ABI 无独立 VM/VMA note 类型，VMA 信息由 PT_LOAD/NT_FILE/NT_AUXV 表示；`RLIMIT_CORE` 除 Linux 对照测试外未实现 |
| 扩展属性、POSIX ACL 与时间戳 | 每 inode 最多 128 项 xattr，名字 255 字节、单值 64 KiB（与 Linux `XATTR_SIZE_MAX` 一致）、名字与值总计 128 KiB；ACL 最多 8,191 项（由 64 KiB 值上限推导）；时间戳为纳秒值 | `user.*`、`trusted.*`、`security.capability`、`system.posix_acl_access/default` 支持完整 12 个路径/fd 调用；ACL 按 owner/named user/group/mask/other 规则检查，默认 ACL 创建继承并与 `chmod` 同步；MiniFS 用链式 4 KiB 块保存扩展属性（逻辑编码 v2 支持 32 位值长度并兼容 v1；链块 24 字节头，最多 64 块；新块先直接写入，inode 指针/位图/组描述符在同一 WAL 事务提交并释放旧链），inode 保留字段低 32 位存链首块号、高 32 位存 100 Hz atime 节拍（约 497 天回绕）。`stat`/`statx` 以 10 MHz timebase（100 ns 粒度）产生非零 atime/mtime/ctime；`utimensat` 可精确设置；MiniFS 以 100 Hz 节拍持久化 mtime/ctime/atime（读路径在 close/fsync 延迟刷新），tmpfs atime 为内存值。超过单值上限返回 `E2BIG`，条目数/总字节容量不足返回 `ENOSPC`；进程、线程与文件描述符目录使用动态快照（待验证） |
| IPv6 | 回环 `::1` 的 TCP/UDP；外部静态地址 `fd00::1/64`、回退网关 `fd00::2`；RA/SLAAC 前缀最多 8 项、默认路由器最多 8 项 | 外部 UDP/TCP、ICMPv6 与 NDP 邻居请求/通告可用；启动发送 RS 并按 1 秒重试最多 4 次，解析 RA 的 on-link/autonomous 前缀并生成 EUI-64 动态地址，默认路由器用于离链路目的地址；解析路由器 lifetime 与前缀 valid/preferred lifetime，按 100 Hz 节拍设置截止时间并在周期任务及查询时清理过期前缀/动态地址/默认路由器，源地址选择优先 preferred；支持 Hop-by-Hop(0)、Routing(43)、Fragment(44)、Destination Options(60) 扩展首部链（最多 8 项）；非原子 IPv6 分片重组使用 4 个并发槽位、最大 1,600 字节、10 秒超时，拒绝非尾分片非 8 字节对齐及重叠/越界/不一致分片，重组后继续解析后续扩展首部；邻居表 16 项，待解析队列每邻居 8 包、最多 5 次重试。支持 IPv6 UDP 组播成员管理：每套接字最多 8 个组、单外部接口（索引 0/1/2）、每次最多向 8 个匹配套接字投递，网络层最多跟踪 16 个外部接口 MLD 组成员，`IPV6_MULTICAST_LOOP` 默认开启、`IPV6_MULTICAST_HOPS` 默认 1，Ethernet 组播 MAC 为 `33:33` 加组地址低 4 字节；支持 MLDv2 Speaker：首个/最后一个外部组成员触发带 Hop-by-Hop Router Alert 的 MLDv2 报告，响应 MLDv1/v2 查询；支持 MLDv1 兼容报告模式：收到 24 字节 MLDv1 查询后 260 秒内查询响应、首个成员加入报告和最后成员离开 Done 均使用 MLDv1（带 Router Alert 与 ff02::2 目的地址）；支持源特定组播通道加入/离开（`MCAST_JOIN_SOURCE_GROUP`/`MCAST_LEAVE_SOURCE_GROUP`，按组记录加入源并只向匹配源投递，每套接字每组成员最多 4 个源，非法组播/未指定源 `EINVAL`、坏接口 `ENODEV`）；支持 `MCAST_BLOCK_SOURCE`/`MCAST_UNBLOCK_SOURCE`（ASM 排除源列表）与 `MCAST_MSFILTER`（include/exclude 模式与最多 4 个源，非法模式/重复源 `EINVAL`）；MLDv2 报告携带组播源列表（SSM 加入发送 CHANGE_TO_INCLUDE 源记录，block/unblock/MSFILTER 变化发送对应源记录，源数量网络字节序）；已通过 MiniOS `/proc/net/xfrm_state` 文本接口配置 IPv6 传输/隧道模式 SAD/SA（最多 8 项，支持 `add ah|esp <daddr-hex32> <spi-hex> <auth-key-hex> `-`/`<crypt-key-hex>` [auth_bits] [tunnel <src-hex32> <dst-hex32>] [sha384|sha512] [esn]`、`del`、`flush` 与状态/统计读取（状态行输出 `tunnel` 字段）；`tunnel` 出站封装内层 IPv6 头及 AH/ESP、入站解封装后递归处理内层 IPv6（最多 4 层），`esn` 只在线路发送低 32 位序列、高 32 位按 RFC 4302/4303 大端隐式追加到 AH/ESP ICV 输入，接收端按 64 序列窗口推导序列子空间并维护 64 位抗重放窗口，需初始用户命名空间 `CAP_SYS_ADMIN`；AH 使用 HMAC-SHA256/384/512 ICV（96 位至摘要长度截断，默认 128 位），ESP 使用 AES-128/192/256-CBC（crypt-key 长度 16/24/32 字节）与 HMAC-SHA256/384/512 ICV（`/proc` 行尾可用 `sha384`/`sha512` 选择认证摘要，默认 SHA256），无策略时出站按目的地址匹配首个 SA；存在策略时按首个匹配的 SPD 执行 `allow`（绕过 SA）/`block`（静默丢弃）/`ipsec`（要求匹配 SA，否则丢弃），策略支持 `policy add|del <in|out|both|fwd> <src>/<prefix> <dst>/<prefix> <proto|any> <sport|any> <dport|any> <allow|block|ipsec> [ah|esp [tunnel|transport] | [ah|esp[:tunnel|:transport]][,<tmpl>...]]`、`policy flush`（`fwd` 用于单播与 IPv6 隧道组播，待统一验证）、最多 16 项及源/目的前缀、协议和端口选择器（入站 `ipsec` 按模板序列逆序匹配已解封装 AH/ESP 协议与模式，统计 `policy_drop`）；入站按目的地址/SPI/协议匹配并维护每 SA 64 序列抗重放窗口（重复/过旧序列丢弃并计入 `ah_replay`/`esp_replay`，仅 ICV/解密/填充验证通过的包更新窗口），无 SA 或 ICV/填充错误时静默丢弃并计数）；另提供 `AF_NETLINK`/`NETLINK_XFRM` 最小子集（`SOCK_RAW`/`SOCK_DGRAM`、bind/getsockname/sendto/recvfrom、需初始用户命名空间 `CAP_SYS_ADMIN` 的 NEWSA/UPDSA/DELSA/GETSA/DUMP/FLUSHSA 与 NEWPOLICY/UPDPOLICY/DELPOLICY/GETPOLICY/DUMP/FLUSHPOLICY；支持 IPv6/IPv4 传输/隧道模式 AH/ESP 的 `XFRMA_ALG_AUTH`/`XFRMA_ALG_AUTH_TRUNC`/`XFRMA_ALG_CRYPT` 算法属性、`XFRMA_REPLAY_ESN_VAL`/`XFRM_STATE_ESN`、`XFRMA_TMPL` 1 至 6 个 `xfrm_user_tmpl` 数组元素的 in/out/fwd 策略（按模板顺序保存/回报协议、模式、reqid、SPI 与端点，GET/DUMP/POLEXPIRE/ACQUIRE/MIGRATE 保留模板序列；数据面按序解析并应用 ESP 链及最外层或后接隧道的 AH（非最外层 AH 后接传输模式丢弃），模板缺失丢弃并计数，入站校验模板序列）、ACK/`NLMSG_ERROR`/`NLMSG_DONE` 多段回复、组 1/2/5/7（ACQUIRE/EXPIRE/AEVENTS/MIGRATE）订阅与缺 SA/过期/更新时 `XFRM_MSG_ACQUIRE`/`XFRM_MSG_EXPIRE`/`XFRM_MSG_NEWAE` 广播、`NEWAE`/`GETAE` 及 `LTIME_VAL`/`REPLAY_VAL`/`REPLAY_THRESH`/`ETIMER_THRESH`/`SA_EXTRA_FLAGS` 属性）；另提供 PF_KEY 最小子集（`AF_KEY`/`PF_KEY_V2` `SOCK_RAW`，创建需 `CAP_NET_ADMIN`，`SADB_GETSPI`/`ADD`/`UPDATE`/`DELETE`/`GET`/`DUMP`/`FLUSH` 与 `SADB_X_SPDADD`/`SPDUPDATE`/`SPDDELETE`/`SPDDELETE2`/`SPDGET`/`SPDDUMP`/`SPDFLUSH`，IPv6 传输/隧道与 IPv4 传输/隧道 AH/ESP HMAC-SHA256/384/512 / ESP AES-128/192/256-CBC SA、1 至 6 模板（transport/tunnel）策略与优先级（支持 reqid、模板端点地址与 SPI，inbound/outbound/fwd 方向，fwd 单播与 IPv6 隧道组播转发待统一验证；`SADB_X_SPDADD`/`SPDUPDATE`/`SPDGET`/`SPDDUMP`/`SPDEXPIRE`/`ACQUIRE`/`MIGRATE` 保存、回报并迁移完整模板序列），`GET`/`DUMP` 返回密钥而写操作不回传密钥，错误经 `sadb_msg_errno` 返回；`SADB_GETSPI` 与 NETLINK_XFRM `ALLOCSPI` 按请求 SPI 范围（缺省 0x100..0x0fffffff）分配未占用 SPI 并建立 LARVAL SA（GET/DUMP 可见、无密钥、数据面跳过），`SADB_UPDATE`/NETLINK_XFRM `UPDSA` 提供密钥后转为 MATURE；PF_KEY SA 支持 NAT-T 扩展 `SADB_X_EXT_NAT_T_TYPE`（仅 `UDP_ENCAP_ESPINUDP=2`）、`SADB_X_EXT_NAT_T_SPORT`/`DPORT` 与 `SADB_X_EXT_NAT_T_OA` 解析，GET/DUMP/EXPIRE 回报 TYPE/SPORT/DPORT（OA 不回传）；PF_KEY `SADB_X_MIGRATE` 解析选择器与 IPSEC 策略中 1 至 6 对旧/新 `sadb_x_ipsecrequest`（含 IPv4/IPv6 sockaddr 对、reqid 与协议/模式一致性）及可选 `SADB_X_EXT_KMADDRESS`，原子校验重复/空新地址/策略模板/状态碰撞并迁移匹配 SA 的源/目的与隧道端点（保留 SPI/密钥/计数/lifetime）同时更新策略模板端点/协议/模式，向全部 PF_KEY 套接字广播完整 `SADB_X_MIGRATE` 消息（含选择器地址、可选 KMADDRESS、IPSEC 策略扩展及全部旧/新 bundle，seq/pid 为 0），失败时按请求序列返回基础错误响应；SA 支持非零有限 lifetime（hard/soft 字节/包计数与 add/use 秒，PF_KEY 0 或最大值为无限，NETLINK_XFRM 用 `UINT64_MAX` 表示无限），GET/DUMP 返回配置与当前计数/时间，软过期广播 DYING 并保持可用一次、硬过期移除 SA 并广播 DEAD，NETLINK_XFRM 在 `XfrmUsersaInfo.lft/curlft` 报告并在组 2 广播 `XFRM_MSG_EXPIRE`（`xfrm_user_expire.hard` 区分软/硬）；SPD/策略支持非零有限 lifetime（hard/soft 字节/包计数与 add/use 秒，PF_KEY `SADB_X_SPDADD`/`SPDUPDATE` 与 NETLINK_XFRM `NEWPOLICY`/`UPDPOLICY` 保存并在 `SPDGET`/`SPDDUMP`/`GETPOLICY` 的 `lft/curlft` 回报，匹配流量统计字节/包与使用时间，软过期广播并保持策略（每 30 秒重发软提醒）、硬过期移除策略，NETLINK_XFRM 向 EXPIRE 组 2 广播 `XFRM_MSG_POLEXPIRE`（`xfrm_user_polexpire.hard` 区分软/硬并附带 `XFRMA_POLICY_TYPE` 与模板），并支持用户发送 `XFRM_MSG_POLEXPIRE` 请求模拟软/硬过期；PF_KEY 以 MiniOS 扩展 `SADB_X_SPDEXPIRE` 向全部 PF_KEY 套接字广播策略快照，硬过期后策略已移除且 `SPDGET` 返回 `ENOENT`，Linux 6.12 `af_key` 的 `key_notify_policy_expire` 为空实现）；NETLINK_XFRM 支持 `MIGRATE`（解析 1 至 6 个 `xfrm_user_migrate` bundle，原子校验重复/空新地址/策略模板/状态碰撞并对全部匹配 SA 与策略模板迁移，向 MIGRATE 组 7 广播每个 bundle 一个 `XFRMA_MIGRATE` 属性及 KMADDRESS/POLICY_TYPE）、`MIGRATE_STATE`（按 family/daddr/SPI/proto 与 `old_mark` 精确查找单个 SA，迁移到新端点/地址族/reqid/selector，支持 `UPDATE_H2H_SEL` 从新端点派生主机选择器并保留旧选择器其余字段与 `CLEAR_OFFLOAD` 空操作，保留密钥/序列/计数/lifetime；支持 `XFRMA_MARK` 更新 mark 并校验通配碰撞、`XFRMA_ENCAP` 更新或 type=0 移除（同步清除 mtimer/NAT keepalive）、`XFRMA_SET_MARK`/`XFRMA_SET_MARK_MASK`、`XFRMA_MTIMER_THRESH`（要求有效 ENCAP 且 SA_DIR 非 OUT，并作为 NAT-T 入站源地址/端口变更映射事件的节流秒数，向 NETLINK_XFRM MAPPING 组 8 广播 `xfrm_user_mapping` 并经 PF_KEY 广播 `SADB_X_NAT_T_NEW_MAPPING`）与 `XFRMA_NAT_KEEPALIVE_INTERVAL`（非零要求 ENCAP，控制出站 NAT-T SA 空闲 keepalive 间隔），向 MIGRATE 组 7 广播带实际 `new_sel`、按请求附带的 `XFRMA_MARK`、继承/更新/移除哨兵 `XFRMA_ENCAP`、`XFRMA_SET_MARK`/`SET_MARK_MASK`、`MTIMER_THRESH`/`NAT_KEEPALIVE_INTERVAL` 与 `XFRMA_SA_DIR` 的事件；`XFRMA_OFFLOAD_DEV` 等未支持属性返回 `EOPNOTSUPP`）、`GETSADINFO`/`GETSPDINFO`（固定单桶计数与 SAD/SPD 统计属性；`GETSPDINFO` 返回 IPv4/IPv6 哈希前缀阈值属性，`NEWSPDINFO` 可配置并校验阈值，默认 32/32 与 128/128）、`SETDEFAULT`/`GETDEFAULT`（配置/查询无匹配策略时的 in/out/fwd 默认动作，fwd 待统一验证）、`GETSA` DUMP 的 `XFRMA_ADDRESS_FILTER` 源/目的前缀过滤、`NEWSA`/`UPDSA`/`GETSA` 保存/回报 selector、reqid、`XFRMA_SA_DIR`、`XFRMA_MARK`（校验 `(value & mask) == value`，状态/策略精确 mark 查询与状态通配 mark 冲突检查，数据面按流 mark 与 `(flow_mark & mask) == value` 匹配，支持 IPv4/IPv6 套接字 `SO_MARK` 读写（设置需 `CAP_NET_ADMIN`，入站包 mark 固定 0））、`XFRMA_ALG_AUTH`/`XFRMA_ALG_AUTH_TRUNC` 与 `XFRMA_ALG_CRYPT`（认证支持 `hmac(sha256)`/`hmac(sha384)`/`hmac(sha512)` 且截断上限分别为 256/384/512 位、96 位起 32 位步进；ESP 加密支持 `cbc(aes)` 128/192/256 位密钥和 `rfc3686(ctr(aes))` 160/224/288 位密钥材料，`XFRMA_ALG_AEAD` 支持 `rfc4106(gcm(aes))`（CTR 和 GCM 待验证））、`XFRMA_ENCAP`（仅 `UDP_ENCAP_ESPINUDP=2`；已支持 IPv4/IPv6 ESP 传输/隧道模式 NAT-T UDP 封装与按入站 `UDP_ENCAP` 套接字解封装，并支持 UDP `UDP_ENCAP`（SOL_UDP option 100）读写）、`XFRMA_SEC_CTX`（8 字节头 + 至多 64 字节上下文，校验 `len/ctx_len`；单条 NETLINK_XFRM 消息缓冲上限 768 字节）、`XFRMA_SET_MARK`/`XFRMA_SET_MARK_MASK`（缺省 mask `0xffffffff`）、`XFRMA_MTIMER_THRESH`（要求有效 ENCAP 且 SA_DIR 非 OUT，并作为 NAT-T 源地址/端口变更映射事件的节流秒数）与 `XFRMA_NAT_KEEPALIVE_INTERVAL`（`NEWSA`/`UPDSA` 非零要求 ENCAP 且 `SA_DIR=OUT`；ESP NAT-T SA 在最近流量后达到间隔时由周期任务直接发送单字节 `0xff` UDP keepalive，源/目的地址取自 SA、端口取自 ENCAP、mark 取自 `XFRMA_SET_MARK`，流量更新最近使用时间），NAT-T 入站源地址/端口变更按 `mapping_maxage` 节流向 NETLINK_XFRM MAPPING 组 8 广播 `xfrm_user_mapping` 并经 PF_KEY 广播 `SADB_X_NAT_T_NEW_MAPPING`（均携带旧/新源地址与端口），`GETSA`/`DUMP` 回报上述完整状态属性，`EXPIRE` 事件回报 `XFRMA_MARK` 与 `XFRMA_SA_DIR`；策略 `NEWPOLICY`/`UPDPOLICY` 支持 in/out/fwd 方向（`fwd` 独立检查单播与 IPv6 隧道组播，待统一验证）并保存/回报 `XFRMA_MARK` 与 `XFRMA_SEC_CTX`（`NEWPOLICY` 已存在返回 `EEXIST`，`UPDPOLICY` 存在替换、不存在创建），selector 路径查找/删除/`POLEXPIRE` 按精确 mark 与安全上下文匹配（index 路径校验方向与 mark）并在 `GETPOLICY`/`DUMP`/`POLEXPIRE`/`ACQUIRE` 事件回报，（`GETPOLICY`/`DUMP`/`POLEXPIRE`/`MIGRATE` 同样支持 FWD 方向并在 `GETSPDINFO` 统计 `fwdcnt`/`fwdscnt`），并修正全部 Linux UAPI 消息编号；以及 `NEWAE`/`GETAE` 与 `xfrm_aevent_id`（均按精确 mark 查找并带回 `XFRMA_MARK`/`XFRMA_SA_DIR`）：GETAE 总是返回 `XFRMA_LTIME_VAL`/`XFRMA_REPLAY_VAL` 并按 flags 附带阈值，NEWAE 可更新当前 lifetime、replay 状态、阈值与 `XFRMA_SA_EXTRA_FLAGS` 并向 AEVENTS 组广播 `XFRM_AE_CU` 事件，NEWSA/UPDSA 保存阈值和额外标志；入站 replay 序列相对上次事件累计达到 `REPLAY_THRESH`（0 禁用）或事件计时达到 `ETIMER_THRESH` 秒时向 AEVENTS 组广播带 `XFRM_AE_RVAL|CR` / `XFRM_AE_LVAL|CE` 的 `XFRM_MSG_NEWAE` 事件；MiniOS `ipv6` 专属回归覆盖 SA/SP CRUD/DUMP、优先级与错误码、PF_KEY `SADB_REGISTER` 算法能力回复（3 项认证算法 SHA2-256/384/512 与 AES-CBC 128..256 位密钥、AES-CTR 160..288 位密钥材料和三种 AES-GCM 标签长度（CTR 和 GCM 待验证））与协议订阅、缺 SA 时 `SADB_ACQUIRE` 异步广播（IPv4 隧道策略模板）、PF_KEY `SADB_GETSPI` 与 NETLINK_XFRM `ALLOCSPI` LARVAL SPI 分配/升级、NETLINK_XFRM 组 1/2/5/7/8 订阅、缺 SA 时 `XFRM_MSG_ACQUIRE`、软/硬过期时 `XFRM_MSG_EXPIRE` 与 `NEWAE` 更新时 `XFRM_AE_CU` 事件广播、`NEWAE`/`GETAE`（`LTIME_VAL`/`REPLAY_VAL`/`REPLAY_THRESH`/`ETIMER_THRESH`/`SA_EXTRA_FLAGS`）、NETLINK_XFRM 单/多模板策略配置/查询（多模板数组 2 至 6 个模板的 CRUD/GET/DUMP、reqid/SPI/端点保持、更新与删除、非法长度/模板数/模式/协议/地址族错误码、双模板迁移，以及 ESP+AH 双模板 IPv4 回环数据面与缺少模板 SA 时丢弃计数）、PF_KEY/NETLINK_XFRM 的 IPv4 SA/策略配置（含 FWD 策略 CRUD/GET/DUMP/SPDINFO 计数/软硬 POLEXPIRE 事件、PF_KEY 广播方向 3 与 NETLINK_XFRM/PF_KEY FWD 策略迁移、`/proc` `fwd` 解析/格式化/删除，以及仅存在 FWD 策略时本机 IPv4/IPv6 回环仍按 SA 处理）、PF_KEY 配置后的 AH 双向实际流量、PF_KEY `SADB_X_SPDADD`/`SPDUPDATE`/`SPDGET`/`SPDDELETE` 多模板（reqid 与隧道端点地址往返、超过 6 模板与非法协议拒绝）、`/proc` 多模板 `esp,ah:tunnel` 及单模板 `ah tunnel` 解析/格式化/删除、PF_KEY `SADB_X_MIGRATE` 单/多 bundle（含 6 bundle 广播、KMADDRESS 与碰撞原子失败）隧道端点迁移与迁移后流量、PF_KEY/NETLINK_XFRM 非零有限 lifetime（hard/soft 包/字节/时间）与 `SADB_EXPIRE`/`XFRM_MSG_EXPIRE` 通知、策略 lifetime（包计数软/硬触发与 add 时间 1/2 秒软/硬过期）及 `SADB_X_SPDEXPIRE`/`XFRM_MSG_POLEXPIRE` 事件与 `XFRM_MSG_POLEXPIRE` 请求处理、NETLINK_XFRM `NEWAE`/`GETAE`（lifetime/replay/阈值/SA_EXTRA_FLAGS、AEVENTS 更新事件与 replay/事件计时阈值超限 AEVENT）、`MIGRATE` 单/多 bundle（含 6 bundle 事件上限、KMADDRESS 与碰撞原子失败）端点迁移与组 7 事件、`MIGRATE_STATE` 显式/派生选择器迁移与组 7 事件（含 `old_mark` 精确查找、`MARK`/`ENCAP`/`SET_MARK`/`SET_MARK_MASK`/`MTIMER_THRESH`/`NAT_KEEPALIVE_INTERVAL` 更新/校验与 encap type=0 移除事件）、NETLINK_XFRM `NEWSA`/`UPDSA`/`GETSA`/`DUMP`/`EXPIRE` 的 `MARK`/`ENCAP`/`SEC_CTX`/`SET_MARK`/`MTIMER_THRESH`/`NAT_KEEPALIVE_INTERVAL` 属性与精确 mark GET/DEL/GETAE/NEWAE、`NEWPOLICY`/`UPDPOLICY`/`GETPOLICY`/`DUMP`/`POLEXPIRE` 的 mark/sec_ctx 保存/回报/替换/创建与 `EEXIST`、mark 与 sec_ctx 身份区分、mark 策略不拦截未标记 IPv4 回环流量、`SO_MARK` 套接字选项读写/非法长度与已标记/未标记 IPv4 回环流量按 mark 策略放行/丢弃、Linux UAPI 消息编号与 REPORT/MAPPING EINVAL、`GETSADINFO`/`GETSPDINFO` 与 `NEWSPDINFO` IPv4/IPv6 阈值、`SETDEFAULT`/`GETDEFAULT` 默认策略与 `GETSA` DUMP 地址过滤、IPv4 回环 AH/ESP 传输与隧道实际收发及 block 丢弃、IPv4 传输/隧道与 IPv6 peer 往返 ESP NAT-T UDP 封装/解封装（含 `UDP_ENCAP` 选项读写/非法值/封装端口不向普通 UDP 套接字投递、源端口变更 MAPPING 事件字段与 `mapping_maxage` 节流、PF_KEY NAT-T 扩展 ADD/GET 回报/非法类型拒绝及配置后 IPv4 回环 NAT-T 流量、NAT keepalive 非出站/缺封装拒绝与出站状态空闲后收到单字节 0xff UDP keepalive、NETLINK_XFRM `hmac(sha512)`/AES-256 SA 属性回报与非法截断/密钥长度拒绝、PF_KEY SHA-512/AES-256 SA ADD/GET 回报与非法算法/密钥长度拒绝、`/proc` 配置 HMAC-SHA512/AES-256 与 HMAC-SHA384/AES-192 后经离线 peer 双向回显））；未实现 PF_KEY 其余消息/扩展/异步通知（LSM/身份/每套接字所有权等；NAT-T 已支持状态 `SADB_X_EXT_NAT_T_TYPE`/`SPORT`/`DPORT` 保存/回报、`SADB_X_EXT_NAT_T_OA` 解析校验与 `SADB_X_NAT_T_NEW_MAPPING` 广播；策略过期通知 `SADB_X_SPDEXPIRE` 为 MiniOS 扩展，Linux 6.12 为空实现）、NETLINK_XFRM 其余消息/边界（REPORT/MAPPING 请求返回 `EINVAL`；MIGRATE_STATE 的 `XFRMA_OFFLOAD_DEV` 等未支持属性返回 `EOPNOTSUPP`；LSM 安全上下文强制未实现（NAT-T ESP-in-UDP 基本数据面已支持，源地址/端口变更按 `mapping_maxage` 节流向 NETLINK_XFRM MAPPING 组 8 与 PF_KEY `SADB_X_NAT_T_NEW_MAPPING` 广播映射事件，并已实现出站 SA 空闲 keepalive 定时器），`XFRMA_SEC_CTX` 仅保存/校验/回报且上下文上限 64 字节；已支持 IPv4/IPv6 套接字出站 `SO_MARK` 流 mark 分类（策略/状态匹配与 TCP/UDP 重传保留；AF_UNIX/PF_KEY/NETLINK 未实现），本地 IN 与入站 SA 查询仍用 mark 0，认证解封装后的 `SET_MARK` 参与 FWD 和后续 OUT（待统一验证），未接入 netfilter；NEWSADINFO 在 Linux 中仅作为 GETSADINFO 回复类型而非请求）、其余 IPsec 算法（如 3DES/CAST/BLOWFISH/SM4、SHA1/MD5）、密钥协商、通用多接口组播路由和公网路由；离线测试用 QEMU socket 网卡连接 Python Ethernet peer，Linux 来宾使用缓存中的 virtio-net 模块 |
| TCP/UDP 套接字 | 每个流式套接字固定 32,784 字节接收环，对象本身 360 字节 | 接收窗口受 32 KiB 环限制；正常关闭后的 TIME_WAIT 套接字保留到 30 秒定时器。尾延迟测试同时建立 32 条快连接和 1 条慢连接，峰值多出 67 个流套接字，固定内存峰值 2,220,648 字节（每连接 33,144 字节）；不计重传/乱序临时分段 |
| 动态 ELF、SQLite 与 TinyCC | 单个可执行文件最大 2 MiB；动态解释器、共享库、头和静态归档经 VFS 提供 | `prepare-linux` 准备 `/lib/ld-musl-riscv64.so.1`；`prepare-sqlite` 准备 SQLite 3.50.4 amalgamation；`prepare-tcc` 准备 TinyCC 0.9.27（`tcc` 22 KiB、`libtcc.so` 266 KiB）、`libtcc1.a` 63 KiB、裁剪后的静态 musl `libc.a` 79 KiB 和 6 个最小头文件。来宾编译产物约 9 KiB；SQLite 测试 605 KiB，覆盖 WAL、多进程锁、删除 `-shm` 后恢复、三个并发写者、持快照读者、`SIGKILL` 中途写入回滚、`wal_checkpoint(TRUNCATE)` 和 `integrity_check`；`make test-sqlite-stress` 在 4 核、128 MiB 来宾与 128 MiB 一次性镜像上强制 8,192 次双进程写锁冲突，提交 16,384 次，每 32 轮截断 WAL，单次获取写锁的时延保存为微秒，按最近秩统计分位数。随后重建数据库，三个写者共享 8,192 次提交预算，WAL 达到 64 页时自动尝试检查点。每次申请写锁最多尝试 200,000 次，遇到 `SQLITE_BUSY` 或 `SQLITE_LOCKED` 主动让出 CPU。两个阶段共用 300 秒超时。要求每个写者均有进展、实际出现锁冲突、重开后总账与分账一致，时延和 Jain 公平指数只作测量；`test-sqlite-fault` 另在 MiniFS 上以块层写失败、乱序写回和 4 KiB 撕裂模型动态扫描写失败断点（本次观测 73 个）及乱序/撕裂各 20 个断点，共 114 次独立启动、113 次恢复，验证 WAL 尾部恢复、完整性和提交可见性，但仍不覆盖真实硬件/介质掉电；TCC 只编译 C 子集，不是 C++20/自举工具链 |
| POSIX 记录锁 | 256 条全局记录；每条记录为进程拥有者的半开字节区间 | `fcntl` 的 `F_GETLK`/`F_SETLK`/`F_SETLKW` 支持冲突查询、非阻塞失败和等待；区间可拆分/截断，锁在关闭任一相关 fd、`dup3` 替换、`CLOEXEC` 关闭或最后一个线程退出时释放；`F_SETLKW` 在信号/取消时返回 `EINTR`；`/proc/locks` 输出最多 64 条当前 POSIX 锁快照；不含 OFD 锁 |
| trace 模式 | 每类 tracepoint 有界 64 条记录 | `OFF`/`COUNT`/`FULL` 三种模式，`FULL` 超限累计丢失数；记录缓冲是固定内存，不分配堆内存 |
| 写入乱序与扇区撕裂模型 | 最多 20 个脏块的确定性写回缓存；4 KiB 块由 8 个 512 字节扇区组成 | 测试模型在每次屏障内逆序写回；故障模式在前 N 个完整块后停止，并可只写入前 2 KiB 模拟撕裂。`test-cold-cache` 覆盖 20 个中断位置、22 次独立启动；`test-sqlite-fault` 在 MiniFS 上的 SQLite WAL 事务中复用同一设备模型，动态覆盖写失败断点（本次观测 73 个）及乱序/撕裂各 20 个断点；这些都是软件设备模型，不等同于真实磁盘/虚拟化缓存掉电或介质故障验证 |
| 设备节点 | devfs 提供 null、zero、tty、console、ptmx、pts、urandom、random | `urandom`/`random` 与 `getrandom` 共用由 VirtIO RNG 周期性重新播种的 HMAC_DRBG，待统一验证 |
