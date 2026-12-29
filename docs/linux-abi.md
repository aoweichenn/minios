# 第 20 课　让同一份 RV64 程序在两个内核上运行

先看 [smoke.S](../linux-lab/smoke.S)。从栈顶读出 `argc`，把文件描述符、数据地址、字节数放入 `a0` 到 `a2`，把 `write` 的编号 64 放入 `a7`。执行 `ecall` 后 `a0` 应为 9。程序还检查浮点寄存器和舍入模式，然后通过 93 号调用以 37 退出。非零退出码能检验父进程是否真的取到了子进程的结果。

## 复现实验

在仓库根目录执行。需要 Python 3、Make、带 RISC-V 后端的 Clang 和 LLD、`qemu-system-riscv64` 及其默认 OpenSBI 固件。

```bash
make -s -j6 test-all
make prepare-linux
make -s -j6 test-linux
```

- `test-all` 离线运行，包括原始汇编程序在 minios 上的自检。`-s` 省去构建命令回显，`-j6` 允许同时运行 6 个构建任务。
- `prepare-linux` 只在缺少缓存时从清华镜像下载 Alpine 3.22 riscv64 的 `musl-dev-1.2.5-r13.apk`、`busybox-static-1.37.0-r24.apk` 和 `linux-lts-6.12.123-r0.apk`。[准备脚本](../scripts/prepare_linux.py)核对固定的 SHA-256，只提取指定的头文件、启动文件、库、BusyBox 和内核。缓存默认位于 `~/.cache/minios/rv64-alpine-3.22`。不会把外部二进制加入仓库。
- 如果镜像已轮换版本，用 `make prepare-linux LINUX_PACKAGES=/path/to/apks` 指向包含上述三个原版 APK 的目录。另选解包路径时，准备和运行都传 `LINUX_ROOT=/path/to/root`。已有解包目录视为用户提供的可信输入。`LLVM_BIN` 可指定 LLVM 的可执行文件目录，`QEMU` 可指定模拟器路径。
- `test-linux` 使用来宾内部的回环网络，不依赖外部服务。[Python 驱动](../scripts/test_linux.py)把三份静态 ELF 的 SHA-256 打到终端。它先把程序装进 initramfs 并启动 RV64 Linux，再把同一批文件嵌入实验内核启动 minios。两边都运行用户态代码。脚本核对案例名称、顺序、换行和退出码，串口的回车符会统一去除。Linux 启动一次作为参照。MiniOS 在 1、4、8 核各用一块新磁盘运行，还会检查实际上线的 CPU 数和全部自检完成标记。四份日志位于 `build/linux/` 下，依次是 `linux.log`、`minios-1.log`、`minios.log`、`minios-8.log`。

| 程序 | 期望输出，均含末尾换行 | 退出码 | 可以发现的问题 |
| --- | --- | --- | --- |
| `/raw` | `raw-rv64` | 37 | 栈顶参数、寄存器保存、系统调用和退出状态 |
| `/musl` | `static-musl` | 0 | 辅助向量、`ENOENT`、软限制提至 2,048、复制到 1,024 号描述符、跨 64 KiB 的 `writev`、读写位置、创建与截断、并发追加、TLS 和线程同步 |
| `/musl exit-group` | `exit-group` | 23 | 工作线程发起整组退出，唤醒阻塞的组长，父任务只回收一次 |
| `/busybox echo busybox-echo` | `busybox-echo` | 0 | 参数和标准输出 |
| `/busybox cat /tmp/abi/input` | `busybox-cat` | 0 | 按绝对路径打开并输出真实文件 |
| `/busybox ls -1 --color=never /tmp/abi` | `input` | 0 | 文件属性和目录项布局，`-1` 每行一项，`--color=never` 禁用颜色 |
| `/busybox sh -c 'echo busybox-shell'` | `busybox-shell` | 0 | `-c` 执行一条内建命令，使用浮点指令的代码能正常返回 |
| `/musl pipes` | `pipe-ok` | 0 | 复制标准输出，最后一个写端关闭后，父进程在 wait 前读到 EOF |
| `/musl faults` | `faults-ok` | 0 | 错误方向、非法地址、共享偏移、表满、执行失败、非阻塞和读端提前关闭 |
| `/musl short` | `short-ok` | 0 | 1 KiB 短传输 |
| `/musl bulk` | `bulk-ok` | 0 | 8 MiB 逐字节校验，累计 2,048 次写入 |
| `/musl records` | `records-ok` | 0 | 两个写进程各发 48 条记录，核对四种记录长度的边界 |
| `/musl http` | `http-ok` | 0 | UDP 报文、TCP 建连、epoll、拒绝连接和错误清除、半关闭、慢读者和 4 份 64 KiB 响应 |
| `/musl routes` | `routes-ok` | 0 | 256 个已绑定的端口，8 个进程各自收发和核对 1,024 个报文 |
| `/musl rename` | `rename-ok` | 0 | 拒绝覆盖、替换后旧名字消失、已打开文件仍指向原对象 |
| `/musl signals` | `signals-ok` | 0 | 备用栈、屏蔽与恢复、定向投递、同步取信号、epoll_pwait 中断和 SIGPIPE |
| `/musl jobs` | `jobs-ok` | 0 | 会话、进程组、停止、继续和终止状态 |
| `/musl orphan` | `orphan-ok` | 0 | 失去父进程后托管、挂断和继续暂停的作业、忽略 SIGCHLD 后自动回收 |
| `/musl execleader` | `exec-ok` | 0 | 组长执行新程序，其他线程退出 |
| `/musl execworker` | `exec-ok` | 0 | 工作线程接管原进程号，失败的执行保留原线程组 |
| `/musl threadfork` | `threadfork-ok` | 0 | 从工作线程创建并等待子进程 |
| `/musl spread` | `spread-ok` | 0 | 16 个进程共 4,096 次主动让出 CPU |
| BusyBox 三段管道 | `2` | 0 | 核对错误文件为空，读回计数文件，检查子进程已回收 |

用户态网络和进程测试分别见 [http.cpp](../linux-lab/http.cpp) 与 [process.cpp](../linux-lab/process.cpp)。[服务、存储与进程实验](services-storage-process.md)解释 23 个用例中的新增部分、冷启动恢复及多核测量方法。

管道用例见 [pipe.cpp](../linux-lab/pipe.cpp)。[实验记录](pipeline-results.md)列出输入、命令、错误路径和实测耗时。程序在测试镜像中安装，正常课程启动不要求额外的 Linux 软件包。

### 怎样复核文件位置

[对照程序](../linux-lab/hello.cpp)的 `check_file_io` 使用两个系统各自提供的空文件 `/tmp/linux-sample`。

1. 用 `writev` 依次写入 65,537 字节和一个尾字节 `c`。预期写入 65,538 字节。只检查前 64 KiB 会漏掉第一段的最后一个字节 `b` 和第二段。
2. 用 `O_RDWR | O_APPEND` 重新打开，第一次读取应得到开头的 `a`。读后偏移是 1，此时写入 `d` 应追加到文件末尾。
3. 只读打开后一次请求 65,539 字节，比较整段数据与最后两个字节。任一步不符，程序返回 8。用 `make -s -j6 test-linux` 可同时检查两个系统的退出码和输出。

### 怎样复核创建与截断

看 `check_create_truncate`。程序先写入 8 字节的 `original`，把文件描述符软上限降至 3，随后尝试带 `O_TRUNC` 打开。标准输入、输出和错误占用了全部名额，因此应收到 `EMFILE`。调回上限后重新读取，8 个字节必须原样保留。再用 `O_RDONLY | O_TRUNC` 成功打开，读取应返回 0，写入应报告 `EBADF`。前一次失败没有截断，后一次成功也没有授予写权限。可在 [FdTable::open_fd](../kernel/src/fs/fd_table.cpp) 观察分配槽位与截断的先后顺序。

### 怎样复核线程和并发追加

1. 从 `check_threads` 开始。每轮创建 4 个线程，重复 4 轮。每个线程有自己的 TID、栈和线程局部存储 TLS，同时共享 PID、地址空间和文件表。一个线程关闭的描述符，在主线程再次关闭应得到 `EBADF`。
2. 先检查等待值不匹配返回 `EAGAIN`，相对超时返回 `ETIMEDOUT`。随后各线程通过 futex 等待同一个启动标记，在互斥锁保护下分别自增 64 次。每轮合计 256 次。跟读 [wait_word 和 wake_word](../kernel/src/proc/linux_threads.cpp)，留意检查旧值和加入等待队列为何需要同一把锁。
3. 每个线程用独立的追加描述符写 8 条记录。一条记录由两个 1,025 字节的向量组成，两个向量都填入该线程的标记。每轮读回应有 `4 × 8 × 2,050 = 65,600` 字节，每条记录内部必须是同一标记。只核对总长度无法发现两个写入者交错。内核通过 [FileWriter](../kernel/src/fs/vfs.cpp) 保持一次系统调用的写入次序。
4. 查看 `clear_tid` 和 `sched::wait_pid`。线程退出时清零注册的用户字并唤醒等待者，最后一个工作线程释放完内核栈后，父进程才可回收组长。每次实验结束还会核对内核任务数。

## 从入口跟到退出

1. `kernel/src/proc/elf.cpp` 加载 ELF64，记录程序头表。`kernel/src/proc/exec.cpp` 中的 `elf::linux_stack` 构造 16 字节对齐的启动栈，依次放置 `argc`、`argv`、环境和辅助向量。可以对照 [Linux 6.12 的 create_elf_tables](https://github.com/torvalds/linux/blob/v6.12/fs/binfmt_elf.c)。
2. 调度器按地址空间的 `linux_abi` 标志开启用户浮点状态。陷入内核时 `trap_entry.S` 按 `sstatus.FS` 保存并恢复 32 个浮点寄存器和 `fcsr`。旧的 288 字节布局扩到 560 字节，通用寄存器偏移不变。
3. `kernel/src/proc/syscall.cpp` 先区分课程 ABI 和 Linux ABI。`linux_abi::dispatch` 使用 [RV64 对应的通用系统调用号](https://github.com/torvalds/linux/blob/v6.12/include/uapi/asm-generic/unistd.h)，失败返回负的 errno。`stat` 结构长 128 字节，`st_size` 在偏移 48，参见 [asm-generic/stat.h](https://github.com/torvalds/linux/blob/v6.12/include/uapi/asm-generic/stat.h)。
4. 在 `proc::linux_abi::dispatch` 打断点，查看 `frame.regs[17]` 和 `frame.regs[10]`。在 `execute` 中看 `wait_pid` 取回的状态。程序输出位于 `[abi] begin` 与 `[abi] exit` 之间。

## 接口边界

| 接口 | 当前行为与缺口 |
| --- | --- |
| `openat`、`newfstatat`、`fstat` | 绝对路径支持访问模式、`O_CREAT`、`O_EXCL`、`O_TRUNC`、`O_APPEND` 和 `O_DIRECTORY`。原生接口截断仍要求可写。未实现完整相对路径、权限与时间戳语义 |
| `read`、`sendfile` | 管道一次最多读取一页连续前缀。普通文件分块读取。遇到错误时先报告已传输字节数。未传输时保留后端提供的错误码。没有细分原因的后端错误统一报告 `EIO`。`sendfile` 仅支持未指定偏移、输出到字符设备。输出到管道时返回 `EINVAL`，BusyBox 会改用普通读写 |
| `getdents64`、`lseek` | 第一次枚举建立目录快照，记录按 8 字节对齐。只在成功复制完整记录后推进位置。`SEEK_SET` 回到 0 时丢弃旧快照 |
| `write`、`writev`、`ioctl` | 普通文件、管道、流式套接字和串口可写。`writev` 最多 1,024 段。总量上限为 `0x7ffff000` 字节。0、1、2 是真实表项，均支持重定向。非交互测试的初始标准输入返回 EOF。`ioctl` 返回 `-ENOTTY` |
| `pipe2`、`dup`、`dup3` | 管道创建支持 `O_CLOEXEC`、`O_NONBLOCK`。没有读者时投递 SIGPIPE，忽略或屏蔽该信号时写入返回 EPIPE |
| `execve`、`wait4` | 组长或工作线程可装载最大 1 MiB 的静态 ELF。参数和环境合计最多 128 项、4 KiB 文本，还须装入两页初始栈。可按 PID 或进程组等待，也可等待任一子进程。支持 WNOHANG、WUNTRACED、WCONTINUED，不返回资源统计 |
| `fcntl`、`prlimit64` | 支持 `F_DUPFD`、`F_DUPFD_CLOEXEC`、`F_GETFD`、`F_SETFD`、部分 `F_GETFL` 和当前进程的 `RLIMIT_NOFILE`，硬限制固定为 65,536 |
| `brk`、`mmap`、`mprotect`、`munmap` | 课程堆、部分私有匿名映射、线程栈预留与权限变更。缺少动态链接器和完整映射标志 |
| `clone`、`gettid`、`set_tid_address`、`exit_group` | 组长或工作线程可用 `clone(SIGCHLD, 0)` 创建写时复制子进程。支持静态 musl 使用的同组线程、TLS、父子 TID 写入、退出清零和唤醒。其他 `clone` 组合受限 |
| `futex`、`rt_sigprocmask` | 对齐的 32 位用户字支持 WAIT 和 WAKE，按地址空间和地址匹配，超时向上取整到时钟节拍。缺少跨进程共享键和 PI futex |
| TCP 与 UDP | IPv4 流支持 bind、listen、accept、accept4、connect、shutdown、收发及地址查询。UDP 使用 sendto、recvfrom，发送上限 1,472 字节。支持部分选项，未覆盖 UDP connect、IPv6 和全部消息标志 |
| epoll_create1、epoll_ctl、epoll_pwait | 支持管道和套接字，水平与边沿触发，一次返回至多 32 项。临时信号屏蔽字按 RV64 内核的 8 字节接收。未实现嵌套、ONESHOT 和 pwait2 |
| renameat2 | 仅绝对路径，支持普通改名与 RENAME_NOREPLACE。tmpfs 和 MiniFS 可原子替换，跨文件系统返回 EXDEV |
| kill、tkill、tgkill、rt_sig*、sigaltstack | 支持捕获、忽略、屏蔽、等待、备用栈和处理函数返回。按信号编号合并待处理位，缺少实时信号逐条排队和完整 siginfo 载荷 |
| 进程组和会话 | setpgid、getpgid、setsid、getsid、组信号、孤儿托管和停止作业恢复。测试进程没有交互式控制终端 |
| 其他调用 | 未实现的编号返回 `-ENOSYS`。本实验没有覆盖任意发行版程序、动态链接和带控制终端的交互式作业管理 |
