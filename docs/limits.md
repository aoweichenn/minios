# minios 的容量、单位与验证方法

课程以 Linux v6.12 的 RV64、4 KiB 基础页为参照。看表时先确认起始课号。早期分支只包含已经讲到的功能。可以先用 `git show course/lesson-09:kernel/include/io/io_uring.hpp` 查看后续接口，不必切课。

## 哪些数字来自 Linux

| 起始课 | 资源 | minios 采用的值 | 对照和边界 |
| --- | --- | --- | --- |
| 00 | CPU 槽位 | 8 → 64 | [RISC-V Kconfig 的 NR_CPUS](https://github.com/torvalds/linux/blob/v6.12/arch/riscv/Kconfig#L435-L442) 给出 RV64 默认配置。汇编和 C++ 共用 `MNOS_MAX_CPUS`，64 个 16 KiB 启动栈共占 1 MiB。第 03 课开始多核上线，需要连续的 hart ID 和单个 64 位 CPU 位图 |
| 05 | 用户栈 | 64 或 128 KiB → 8 MiB | 取 [`_STK_LIM`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/resource.h#L59) 的值。每进程预留虚拟范围，只预映射顶部两页，其余按需建立。内核任务栈仍为 16 KiB |
| 06 | 文件描述符 | 64 → 1,024 | 取 Linux [`INR_OPEN_CUR`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/fs.h#L33-L34) 的初始软限制。课程把它用作表容量，合法编号 0 到 1,023，普通用户文件从 3 开始。尚无 `setrlimit` 或动态软硬限制 |
| 06 | 路径和名称 | 路径 4,096 字节，单个分量 255 字节 | 对照 [`PATH_MAX` 和 `NAME_MAX`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/limits.h)。路径容量包含结尾零字节，名称长度不含它。按字节计数。VFS、tmpfs、CoW 和用户目录项采用相同名称容量，磁盘格式的例外见下文 |
| 07 | TCP 监听队列 | 16 → 4,096 | 取 [`somaxconn` 默认值](https://docs.kernel.org/networking/ip-sysctl.html#tcp-variables)。调用者可指定较小的 backlog，课程将请求限制在 1 到 4,096。待接收连接按需挂链，去掉了全局 64 个套接字的静态表。半连接与待 accept 连接仍共用队列，查找为线性扫描 |
| 08 | 管道 | 1 页 → 16 页，合计 64 KiB | 参照 [`PIPE_DEF_BUFFERS`](https://github.com/torvalds/linux/blob/v6.12/include/linux/pipe_fs_i.h#L5) 和 [`PIPE_BUF`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/limits.h#L14)。管道使用一块连续的 16 页缓冲区，单次至多 4,096 字节的写入等待足够空间后一次提交。没有动态调整管道页数的系统调用 |
| 09 | io_uring | SQ 从固定 32 项改为 1 到 32,768 项，CQ 容量为 SQ 的两倍 | 参照 Linux [队列容量](https://github.com/torvalds/linux/blob/v6.12/io_uring/io_uring.c#L103-L104)。课程默认申请 256 项，`uring_setup(flags, entries)` 向上取整到二次幂。仅支持内核内单生产者、单消费者。满 CQ 暂停处理新请求，收割后再次调用 `uring_enter` |
| 09 | Mini-BPF | 64 → 4,096 条指令 | 使用 [`BPF_MAXINSNS`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/bpf_common.h#L49-L51)。指令集和验证器是课程子集，不能据此推断 Linux 所有 eBPF 程序都有这个限制 |
| 19 | 注册缓冲区 | 8 → 16,384 项 | 取 [`IORING_MAX_REG_BUFFERS`](https://github.com/torvalds/linux/blob/v6.12/io_uring/rsrc.c#L32-L33)。按实际注册数量分配描述符，失败保留旧表。只登记由调用者持有的缓冲区，未实现用户页锁定 |

从第 05 课起，内核与用户程序通过 `shared/include/abi/limits.hpp` 共享接口常量。第 15 课起 `shared/include/abi/dirent.hpp` 定义同一份目录项结构。修改 ABI 后应同时重建内核和用户程序，旧的 ELF 不能混用。

## 哪些是课程自己的预算

- **虚拟机**默认 1 GiB 内存。第 00 到 02 课启动 1 个核，第 03 课起常规验收使用 4 个核。改 `MEM` 会改变实际模拟内存。`SMP` 控制手动启动和单独的上线检查，完整回归仍按各课固定核数核对预期值。
- **磁盘**第 06 到 09 课默认 128 MiB，一页位图有 32,768 位，每位对应 4 KiB，刚好覆盖 128 MiB。第 10 课起默认 1 GiB。第 11 课的 v3 格式在此容量下有 8 个块组、65,536 个 inode。稀疏文件按写入分配宿主机空间。
- **持久化格式**保留 minifs 的 64 字节磁盘目录项。v1 和 v2 的文件名最多 57 字节，v3 最多 58 字节，超长创建会失败。不要直接给名字数组扩容，否则同一块中的记录布局会改变。OverlayFS 的根路径仍限 63 字节，白化文件名还要容纳 `.wh.` 前缀。
- **内存文件**第 06 课起 tmpfs 用两级索引，每级 512 项，单文件逻辑长度可达 1 GiB。页缓存目标从 64 页调至 4,096 页，即 16 MiB，`fsync` 覆盖该文件的全部待写回页。第 17 课的 CoW 文件同样支持 1 GiB 逻辑长度，数据池最多 32,768 块即 128 MiB，每个根最多 1,024 个文件，最多 256 个快照。快照仍在内存里。稀疏文件的空洞不占数据页。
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
2. 第 03 课起，`test-smp` 只检查指定核数全部上线，随后主动关闭 QEMU。核数远多于宿主机可用线程时，完整的自旋锁争用实验可能很慢。
3. 第 06 课起，用 `MEM=128M DISK_MIB=4` 可以复测原来的小内存和小磁盘。自动测试使用一次性镜像，重启检查会复用同一张盘。
4. 第 10 课起，示例用单独的 `BUILD_DIR` 运行交互模式，`MEM=2G` 是 2 GiB RAM，`DISK_MIB=4096` 是 4 GiB 新盘。`run` 和 `debug` 共用 `build/run-课号.img`，`shell` 使用 `build/disk-课号.img`。已有镜像不会自动扩容。旧的 `run.img` 和 `disk.img` 保留原样。跨格式手动复制镜像仍可能触发内核重新格式化，请勿在原盘上试验。
5. `check_course.py` 导出所有已提交的 `course/lesson-XX` 本地分支到临时目录进行回归。第 00 课的工作区不包含后面各课的源文件。

### 为什么要看边界

- 第 04 课为一次 `wake_all` 登记 65 个模拟待切出任务和一个回调，核对每个任务的状态以及回调次数。原先的 32 个临时槽会漏掉后续任务。
- 第 06 课填满描述符表，再关闭并复用低号位置。另一个实验写入 65 页和文件末字节，执行 `fsync`，丢弃页缓存后再读。这样可以抓到只写回第一批脏页的问题。
- 第 07 课用 65 个待接收子连接检查队列满时的拒绝行为。第 08 课填满管道，读出一页再写入一页，检查回绕顺序。
- 第 09 课实际填满 SQ 和 CQ，确认不会覆盖未消费项。第 19 课注册 16,384 个描述符，检查超限和替换失败。第 12 课起还会通过串口创建、写入并读取一个文件名恰好为 255 字节的文件。
- 第 16 课检查交换槽耗尽与归还。第 17 课在 1 GiB 稀疏文件的最后一页上做快照，覆盖原内容，确认快照仍保存旧值。这不需要分配 1 GiB 物理内存。
