# 第 20 课　让同一份 RV64 程序在两个内核上运行

先看 [smoke.S](../linux-lab/smoke.S)。从栈顶读出 `argc`，把文件描述符、数据地址、字节数放入 `a0` 到 `a2`，把 `write` 的编号 64 放入 `a7`。执行 `ecall` 后 `a0` 应为 9。程序还检查浮点寄存器和舍入模式，然后通过 93 号调用以 37 退出。非零退出码能检验父进程是否真的取到了子进程的结果。

## 复现实验

在仓库根目录执行。需要 Python 3、Make、带 RISC-V 后端的 Clang 和 LLD、`qemu-system-riscv64` 及其默认 OpenSBI 固件。

```bash
make -s -j6 test-all
make prepare-linux
make prepare-sqlite
make prepare-tcc
make -s -j6 test-linux
```

- `test-all` 离线运行，包括原始汇编程序在 minios 上的自检。`-s` 省去构建命令回显，`-j6` 允许同时运行 6 个构建任务。
- `prepare-linux` 只在缺少缓存时下载并校验固定版本的 Alpine 3.22 riscv64 `musl-dev`、`musl`（动态加载器和共享 libc）、`busybox-static` 与 `linux-lts` 包。[准备脚本](../scripts/prepare_linux.py)核对每个包的 SHA-256，只提取指定的头文件、启动文件、库、BusyBox、动态加载器、内核以及 Linux 对照测试加载 virtio-net 所需的 6 个固定模块（`virtio_ring`、`virtio`、`virtio_mmio`、`failover`、`net_failover`、`virtio_net`）。缓存默认位于 `~/.cache/minios/rv64-alpine-3.22`。已有不完整缓存会只补齐缺少的白名单文件；镜像源失败时回退到 Alpine 官方 CDN。不会把外部二进制加入仓库。
- `prepare-sqlite` 准备固定版本的 SQLite 3.50.4 amalgamation（`sqlite3.c`、`sqlite3.h`），核对 ZIP 的 SHA-256 后解包到 `~/.cache/minios/sqlite-amalgamation-3500400`；也可用 `SQLITE_ARCHIVE=/path/to/sqlite-amalgamation-3500400.zip` 完全离线准备。`test-linux` 编译时用 `-DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_OMIT_SHARED_CACHE` 等选项生成静态 RV64 测试程序，保留 SQLite 的 WAL 支持。
- `prepare-tcc` 下载并校验固定版本的 Alpine 3.22 riscv64 `tcc`、`tcc-libs` 和 `tcc-libs-static`，从 `prepare-linux` 的缓存复制 `crt1.o`/`crti.o`/`crtn.o` 和最小头文件集合，并用 `llvm-ar`/`llvm-strip` 从固定 musl 的 `libc.a` 裁剪出 19 个对象组成最小静态运行库。缓存默认位于 `~/.cache/minios/rv64-tcc-0.9.27`；`TCC_ROOT` 和 `TCC_PACKAGES` 可分别指定缓存和离线 APK 目录，`LLVM_BIN` 指定工具链。
- 如果镜像已轮换版本，用 `make prepare-linux LINUX_PACKAGES=/path/to/apks` 指向包含上述三个原版 APK 的目录。另选解包路径时，准备和运行都传 `LINUX_ROOT=/path/to/root`。已有解包目录视为用户提供的可信输入。`LLVM_BIN` 可指定 LLVM 的可执行文件目录，`QEMU` 可指定模拟器路径。
- `test-linux` 使用来宾内部的回环网络，不依赖外部服务。[Python 驱动](../scripts/test_linux.py)把静态程序、BusyBox 和动态程序的 SHA-256 打到终端。它先把程序、动态加载器、共享库、TinyCC、最小 musl 静态运行库、头文件和 virtio-net 模块装进 initramfs，并使用 QEMU socket 网卡（用户网卡关闭 IPv6）与 Python Ethernet peer（离线 NDP/DNS/UDP、RA/SLAAC）启动 RV64 Linux，再把同一批文件嵌入实验内核启动 minios。两边都运行用户态代码。脚本核对 42 个案例的名称、顺序、换行和退出码，串口的回车符会统一去除。Linux 启动一次作为参照。MiniOS 在 1、4、8 核各用一块新磁盘运行，还会检查实际上线的 CPU 数和全部自检完成标记。四份日志位于 `build/linux/` 下，依次是 `linux.log`、`minios-1.log`、`minios.log`、`minios-8.log`。

| 程序 | 期望输出，均含末尾换行 | 退出码 | 可以发现的问题 |
| --- | --- | --- | --- |
| `/raw` | `raw-rv64` | 37 | 栈顶参数、寄存器保存、系统调用和退出状态 |
| `/musl` | `static-musl` | 0 | 辅助向量、`ENOENT`、软限制提至 2,048、复制到 1,024 号描述符、跨 64 KiB 的 `writev`、读写位置、创建与截断、并发追加、TLS 和线程同步 |
| `/musl exit-group` | `exit-group` | 23 | 工作线程发起整组退出，唤醒阻塞的组长，父任务只回收一次 |
| `/busybox echo busybox-echo` | `busybox-echo` | 0 | 参数和标准输出 |
| `/busybox cat /tmp/abi/input` | `busybox-cat` | 0 | 按绝对路径打开并输出真实文件 |
| `/busybox ls -1 --color=never /tmp/abi` | `input` | 0 | 文件属性和目录项布局，`-1` 每行一项，`--color=never` 禁用颜色 |
| `/musl paths` | `paths-ok` | 0 | 相对路径、`chdir`/`getcwd`、`openat` 与目录描述符、`fchdir`、`rename`/`unlinkat` |
| `/musl mmap` | `mmap-ok` | 0 | 匿名与文件映射、私有/共享、保护变更、`PROT_NONE`、`MAP_FIXED`/`MAP_FIXED_NOREPLACE`、`msync` 和解除映射 |
| `/musl symlinks` | `symlinks-ok` | 0 | 符号链接创建、读取、相对与目录遍历、悬空链接配合 `O_CREAT`、环路 `ELOOP`、硬链接和 `lstat` |
| `/musl permissions` | `permissions-ok` | 0 | `setresuid`/`setresgid`/`setuid`、`setgroups`/`getgroups`、所有者/主组/附加组权限、`umask`、`chmod`/`fchmodat`、`chown` 拒绝和 `access` |
| `/musl timestamps` | `timestamps-ok` | 0 | `stat`/`statx` 返回非零 atime/mtime/ctime；`utimensat` 精确设置、`UTIME_OMIT`、读更新 atime、写更新 mtime/ctime、`chmod` 更新 ctime |
| `/musl capabilities` | `capabilities-ok` | 0 | `capget`/`capset` v3 capability 集合；分别丢弃 `CAP_DAC_OVERRIDE`、`CAP_CHOWN`、`CAP_FOWNER`、`CAP_SETUID`、`CAP_SETGID` 后验证 VFS 权限、`chown`、`chmod`、`setuid`、`setgid` 被拒并可恢复 |
| `/musl xattr` | `xattr-ok` | 0 | 四组 xattr 路径/fd/符号链接调用与错误码、user/trusted 命名空间；POSIX access ACL 的命名用户/组/mask/其他权限、`chmod` 同步、失效 ACL 校验、默认 ACL 在创建文件和目录时的继承、MiniFS xattr 存取 |
| `/musl filecaps` | `filecaps-ok` | 0 | `security.capability` v1/v2/v3 校验与存取、非 root 设置被拒；非 root 执行带 effective/非 effective 文件位的副本；ambient capability 跨普通 exec 保留、遇到带 capabilities 文件时清除、`prctl` 错误路径 |
| `/musl procinfo` | `procinfo-ok` | 0 | `/proc/self/status` 与 `/proc/<pid>/status` 的 Name/Umask/Uid/Gid/Groups/Cap* 字段；降权子进程的 2 个附加组与清空后的 capability；`/proc` 列出 `self` 和数字 PID，`/proc/<pid>` 列出 `status`/`stat`/`comm`/`cmdline`/`environ`/`maps`/`limits`/`fd`/`fdinfo` 等条目；`/proc/<pid>/maps` 反映固定匿名映射和 `mprotect` 后的权限，`/proc/<pid>/limits` 的 Max open files 与 `getrlimit` 一致，`/proc/<pid>/fd` 列出打开编号且 `readlink` 返回文件路径，关闭后的编号返回 `ENOENT`；`/proc/<pid>/cmdline` 以 NUL 分隔返回 argv（校验当前进程及 execve 后进程），`/proc/<pid>/environ` 返回 execve 传入的 NUL 分隔环境变量，`/proc/<pid>/stat` 校验 52 个字段、PID/PPID/进程组/会话/线程数和状态，`/proc/<pid>/fdinfo/<fd>` 校验 pos/flags/mnt_id/ino 与打开文件一致；`/proc/<pid>/oom_score_adj` 校验读写/范围与非法输入、fork 子进程继承；execve 后进程校验 `comm`、`prctl(PR_GET_NAME/PR_SET_NAME)` 和 16 字节名称缓冲；`PR_GET/SET_PDEATHSIG` 校验父进程退出后向子进程投递 `SIGUSR1`；`PR_GET/SET_DUMPABLE` 校验默认值、非法值 `EINVAL`、fork 继承、setresgid/setresuid 后清零及普通 exec 重置为 1；`PR_GET/SET_TIMERSLACK` 校验默认 50000 ns、设置/清零复位、fork 继承、exec 保留，以及 `/proc/self/timerslack_ns` 读写、非法值 `EINVAL`、写入 0 复位；`/proc/self/statm` 校验 7 个字段、size/resident 及映射并写入 2 页后的增量；`/proc/self/oom_score` 校验 0..2000 范围、`oom_score_adj=-1000` 得 0、`+1000` 后分值上升；`/proc/self/coredump_filter` 校验 8 位十六进制格式、十六进制/八进制/十进制解析、9 位掩码、溢出 `ERANGE`、非法输入 `EINVAL` 和 fork 继承；`PR_GET_AUXV` 校验 528 字节（RV64 66 个 u64）返回长度、PHDR/PHENT/PHNUM/PAGESZ/ENTRY/UID/EUID/GID/EGID/EXECFN/AT_NULL 条目、短缓冲截断与零长度行为及空指针 `EFAULT`，并在 execve 后再次校验辅助向量；`PR_GET/SET_TIMING`、`PR_GET_SECCOMP`、`PR_GET/SET_THP_DISABLE`（含 fork/exec 继承与非法参数）和 `PR_GET/SET_IO_FLUSHER`（含非 root `EPERM`）校验；`/proc/self/status` 校验 `Threads`/`NoNewPrivs`/`Seccomp` 字段及 `PR_SET_NO_NEW_PRIVS` 后 `NoNewPrivs: 1`；不存在 PID/FD 返回 `ENOENT` |
| `/musl securebits` | `securebits-ok` | 0 | `PR_GET/SET_SECUREBITS`、`PR_GET/SET_KEEPCAPS`、`PR_GET/SET_NO_NEW_PRIVS`（单向开启、非法参数拒绝、fork 继承）、`setfsuid`/`setfsgid` 与锁定位；fsuid/fsgid 切换清除 dumpable；setuid/setgid（含缺组执行位）、root 执行 setuid、setuid+file capability 混合；`no_new_privs` 执行 setuid+effective file capability 文件时不提升 UID/GID/capability 且在 secureexec 时清除 PDEATHSIG，普通文件 exec 保留 PDEATHSIG；NOROOT、KEEP_CAPS、NO_SETUID_FIXUP、NO_CAP_AMBIENT_RAISE、fork 继承、非 root 拒绝；chown 清除 setuid 与文件 capability |
| `/musl userns` | `userns-ok` | 0 | `unshare(CLONE_NEWUSER)` 后未映射身份为 65534、能力为完整集合；父进程写 `/proc/<pid>/uid_map` 与 `gid_map` 的 8 项以内多区间映射（1000→0、2000→1），读取 self/数字 PID 映射、拒绝第二次写入；`getuid`/`getresuid`/`getgroups`/`status`/`stat` 反映命名空间内 ID，创建文件由父进程观察到内核全局 UID；capability 按 inode UID/GID 是否在进程命名空间可映射决定是否可用于权限绕过，未映射 inode 返回溢出 ID 与 `EACCES`；子进程自写单项映射、`setgroups` deny 后写 `gid_map`、拒绝重新 allow，映射后 `setgroups` 被拒，`setresuid` 使用命名空间 ID；另以 `clone(CLONE_NEWUSER|SIGCHLD, 0, 0, 0, 0)` 创建子进程，验证未映射 UID 65534、完整能力、父进程写 3000→0 映射、子进程内再 fork 继承命名空间、创建文件由父进程看到全局 UID 0；spawn owner 创建 4000→0 映射后，joiner 先对 `/proc/self/ns/user` 和 `/proc/<owner>/ns/user` 执行 `readlink`，验证 `user:[<数字>]` 格式且根/子命名空间 id 不同；随后打开描述符，验证普通文件 fd 返回 `EINVAL`、`setns(fd, CLONE_NEWUSER)` 切入后 UID/GID 4000 与完整能力/uid_map、重复切换 `EINVAL`、切回根命名空间 `EPERM`，创建文件由父进程看到全局 UID 0；PID 命名空间场景验证 `/proc/self/ns/pid` 的 `pid:[<id>]` 格式与描述符、`setns(pid_fd, CLONE_NEWUSER)` 返回 `EINVAL`、`setns(pid_fd, CLONE_NEWPID)`、`unshare(CLONE_NEWPID)` 后父进程 PID 不变、子进程 PID 1/PPID 0 且命名空间 ID 不同、孙进程 PID 2/PPID 1 并由命名空间内子进程等待状态 42、`setns(root_pid_fd, CLONE_NEWPID)` 后下一子进程恢复根 PID 命名空间 PID/PPID；挂载命名空间场景验证 `/proc/self/ns/mnt` 的 `mnt:[<id>]` 格式与目录项、普通文件 fd 和错误 `nstype` 返回 `EINVAL`、同命名空间 `setns` 成功、`unshare(CLONE_NEWNS)` 后当前命名空间 ID 改变、fork 子进程继承新 ID、`setns(root_mnt_fd, CLONE_NEWNS)` 立即切回根命名空间、通过描述符重新进入已离开但由 fd 持有的子命名空间并再次切回根命名空间、父进程命名空间不受子进程影响；UTS 命名空间场景验证 `/proc/self/ns/uts` 的 `uts:[<id>]` 格式与目录项、普通文件 fd 和错误 `nstype` 返回 `EINVAL`、同命名空间 `setns` 成功、`unshare(CLONE_NEWUTS)` 后新命名空间继承原 hostname/domainname 且 ID 改变、`sethostname`/`setdomainname` 更新并同步 `uname`/`gethostname`、超长返回 `EINVAL` 与不可读地址返回 `EFAULT`、fork 子进程继承新 UTS 命名空间、`setns(root_uts_fd, CLONE_NEWUTS)` 立即恢复根 hostname/domainname、离开后通过描述符重入子命名空间并再次切回根命名空间、父进程 hostname/domainname 不受影响 |
| `/musl dynamic` | `dyn-ok` 后 `dynamic-ok` | 0 | ELF `PT_INTERP`、`AT_BASE`、`ld-musl` 加载共享 `libdyn.so`，以及解释器缺失返回 `ENOENT` |
| `/musl compile` | `guest-c-ok` 后 `compile-ok` | 0 | 来宾内写入 C 源文件，调用动态 `/usr/bin/tcc` 和最小头文件/静态 musl 运行库生成 `/tmp/guest-out`，再执行并输出 `guest-c-ok` |
| `/musl tty` | `tty-ok` | 0 | `/dev/ptmx`、`/dev/pts/N`、termios 与原始/规范读写、`/dev/tty`、`TIOCSCTTY`、前台组、Ctrl-C 与后台 `SIGTTIN`/`SIGCONT` |
| `/musl ipv6` | `ipv6-ok` | 0 | AF_INET6 回环 `::1` 的 UDP/TCP；外部 IPv6 `fd00::1/64` 上通过 NDP 邻居发现访问 `fd00::53` 的离线 DNS 应答、`fd00::1234` 的 UDP/TCP 回显；接收 RA 后在 `fd00:2::/64` 的 EUI-64 动态地址上访问 `fd00:2::53` DNS、`fd00:2::1234` UDP/TCP 回显，并经 RA 默认路由器访问 `fd00:3::1234`；通过携带 Hop-by-Hop、Routing(segments_left=0)、原子 Fragment 和 Destination Options 扩展首部链的 UDP 回显校验 IPv6 扩展首部解析；通过 Hop-by-Hop 后接非原子 Fragment 与 Destination Options、乱序到达且尾分片长度非 8 字节倍数的分片 UDP 回显校验分片重组；IPv6 组播用例校验 `IPV6_MULTICAST_LOOP/HOPS` 默认值与读写，`IPV6_JOIN_GROUP`/`LEAVE_GROUP` 及重复加入 `EADDRINUSE`、非法组 `EINVAL`、无效接口 `ENODEV`、重复离开 `EADDRNOTAVAIL`，本地回环组播回显、经离线 peer 的 `ff02::1234` 组播回显以及离开后不再接收；随后通过离线控制报文收到路由器/前缀生命周期均为 2 秒的 RA，先验证 `fd00:4::/64` SLAAC 地址可回显，等待过期后再验证动态前缀地址和默认路由器路由均不再回显（测试使用 QEMU socket 网卡与 Python Ethernet peer，Linux 来宾加载 virtio-net 模块） |
| `/busybox sh -c 'echo busybox-shell'` | `busybox-shell` | 0 | `-c` 执行一条内建命令，使用浮点指令的代码能正常返回 |
| `/musl pipes` | `pipe-ok` | 0 | 复制标准输出，最后一个写端关闭后，父进程在 wait 前读到 EOF |
| `/musl faults` | `faults-ok` | 0 | 错误方向、非法地址、共享偏移、表满、执行失败、非阻塞和读端提前关闭 |
| `/musl short` | `short-ok` | 0 | 1 KiB 短传输 |
| `/musl bulk` | `bulk-ok` | 0 | 8 MiB 逐字节校验，累计 2,048 次写入 |
| `/musl records` | `records-ok` | 0 | 两个写进程各发 48 条记录，核对四种记录长度的边界 |
| `/musl http` | `http-ok` | 0 | UDP 报文、TCP 建连、epoll、拒绝连接和错误清除、半关闭、慢读者和 4 份 64 KiB 响应 |
| `/musl tail` | `tail-ok` | 0 | 32 条快连接按 2 ms 间隔发送 512 个 4 KiB 请求，同时保留 1 个慢读者；输出 p50/p99/max、超时数和内核套接字固定内存样本 |
| `/musl routes` | `routes-ok` | 0 | 256 个已绑定的端口，8 个进程各自收发和核对 1,024 个报文 |
| `/musl rename` | `rename-ok` | 0 | 拒绝覆盖、替换后旧名字消失、已打开文件仍指向原对象 |
| `/musl signals` | `signals-ok` | 0 | 备用栈、屏蔽与恢复、定向投递、同步取信号、epoll_pwait 中断和 SIGPIPE |
| `/musl realtime` | `realtime-ok` | 0 | 实时信号逐条排队、FIFO `siginfo`（`si_code`/`si_pid`/`si_uid`/`si_value`）、`rt_sigqueueinfo`/`rt_tgsigqueueinfo` 和 `SA_RESTART` |
| `/musl jobs` | `jobs-ok` | 0 | 会话、进程组、停止、继续和终止状态 |
| `/musl orphan` | `orphan-ok` | 0 | 失去父进程后托管、挂断和继续暂停的作业、忽略 SIGCHLD 后自动回收；`PR_SET/GET_CHILD_SUBREAPER` 非零设置、获取与非法指针 `EFAULT`、fork 不继承、中间父进程退出后最近祖先 subreaper 收养并可通过 `getppid`/`waitpid` 观察孙进程退出 |
| `/musl execleader` | `exec-ok` | 0 | 组长执行新程序，其他线程退出 |
| `/musl execworker` | `exec-ok` | 0 | 工作线程接管原进程号，失败的执行保留原线程组 |
| `/musl threadfork` | `threadfork-ok` | 0 | 从工作线程创建并等待子进程 |
| `/musl spread` | `spread-ok` | 0 | 16 个进程共 4,096 次主动让出 CPU |
| `/musl recycle` | `recycle-ok` | 0 | 32 轮 fork/exec `/bin/cat`/wait 后任务数回收，用于较长轮次资源检查 |
| BusyBox 三段管道 | `2` | 0 | 核对错误文件为空，读回计数文件，检查子进程已回收 |
| `/sqlite` | `sqlite-ok` | 0 | SQLite 3.50.4：直接 `fcntl` 记录锁冲突/`F_GETLK`/`F_SETLK`/关闭和进程退出释放；WAL 模式下未关闭子进程保留 WAL、删除 `-shm` 后重建恢复；一个读者保持快照时三个并发写进程各提交 8 笔 `BEGIN IMMEDIATE` 事务，随后核对行数、`integrity_check` 与 `PRAGMA wal_checkpoint(TRUNCATE)`；另用 `SIGKILL` 强杀持未提交写事务的子进程并验证回滚、锁释放和后续写入 |

用户态网络、文件系统、动态加载、终端、信号、进程、尾延迟和来宾编译测试分别见 [http.cpp](../linux-lab/http.cpp)、[fs.cpp](../linux-lab/fs.cpp)、[mmap.cpp](../linux-lab/mmap.cpp)、[ipv6.cpp](../linux-lab/ipv6.cpp)、[tty.cpp](../linux-lab/tty.cpp)、[process.cpp](../linux-lab/process.cpp)、[tail.cpp](../linux-lab/tail.cpp) 与 [compile.cpp](../linux-lab/compile.cpp)。[逐项验收记录](next-progress.md)汇总这些新增能力、SQLite WAL/多进程锁、来宾内编译和仍未覆盖的边界。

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
| `openat`、`newfstatat`、`fstat`、`statx` | 支持相对于当前工作目录或目录 fd 的路径、`O_CREAT`/`O_EXCL`/`O_TRUNC`/`O_APPEND`/`O_DIRECTORY`/`O_NOFOLLOW`/`O_NONBLOCK`、`AT_SYMLINK_NOFOLLOW`、`AT_EMPTY_PATH`、符号链接解析与 `ELOOP`。权限按所有者/主组/最多 64 个附加组/其他位、`umask` 或 access ACL 规则检查；进程保存 effective/permitted/inheritable/bounding/ambient capability 集合（`capget`/`capset` v3），VFS 使用 `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`/`CAP_FOWNER`/`CAP_CHOWN`/`CAP_SETFCAP` 等能力位，fork 继承，uid 变化按 securebits/keepcaps 规则调整；`chmod`/`chown` 可持久化到 tmpfs 与 MiniFS。`stat`/`statx` 的 atime/mtime/ctime 由单调时钟提供非零纳秒时间戳，读、写、截断、创建、链接和元数据变更分别刷新；`utimensat` 支持 `UTIME_NOW`/`UTIME_OMIT` 和 owner/root 权限检查；MiniFS 持久化 mtime/ctime/atime 节拍（atime 在读路径延迟到 close/fsync 写回，磁盘粒度为 100 Hz）与 xattr 块。支持 `prctl(PR_CAPBSET_READ/DROP)`、`PR_GET/SET_SECUREBITS`、`PR_GET/SET_KEEPCAPS`、`PR_GET/SET_NO_NEW_PRIVS`（fork 继承，exec 阻止 setuid/setgid 与文件 capability 提权）、`setfsuid`/`setfsgid`、securebits、setuid/setgid 执行位和模式位 `07777`；VFS 权限与创建使用独立 fsuid/fsgid，`CAP_FS_MASK` 随 fsuid 进出 root 调整 effective；chown/非特权写清除 setuid/setgid 与文件 capabilities；UID/GID 参数、创建、stat 与权限检查按当前用户命名空间映射，能力仅对 UID/GID 均可映射到当前命名空间的 inode 生效 |
| `setxattr`/`lsetxattr`/`fsetxattr`、`getxattr`/`lgetxattr`/`fgetxattr`、`listxattr`/`llistxattr`/`flistxattr`、`removexattr`/`lremovexattr`/`fremovexattr` | 支持 `user.*`、`trusted.*`、`security.capability`、`system.posix_acl_access` 与 `system.posix_acl_default`；`XATTR_CREATE`/`XATTR_REPLACE`、权限/所有者/`CAP_SETFCAP`/`CAP_SYS_ADMIN` 检查、符号链接规则与错误码。单 inode 最多 8 项、名字 255 字节、单值 1,024 字节、总计 2,048 字节；ACL 最多 16 项并执行规范顺序与 mask 校验；默认 ACL 在文件和目录创建时继承，ACL 与 `chmod` 双向同步；MiniFS 以 4 KiB WAL 块持久化扩展属性。超出容量的值返回 `E2BIG` 或 `ENOSPC`，ACL/属性集合不能动态扩容 |
| `read`、`write`、`pread64`、`pwrite64`、`fsync`、`ftruncate`、`truncate`、`sendfile` | 管道一次最多读取一页连续前缀，普通文件按显式偏移读写并保留共享打开描述符位置。`fsync`/`fdatasync` 触发页缓存写回。`sendfile` 仅支持未指定偏移、输出到字符设备；输出到管道返回 `EINVAL` |
| `getdents64`、`lseek`、`fcntl` | 目录快照按 8 字节对齐并只在完整复制后推进。`fcntl` 支持描述符标志、部分 `F_GETFL`/`F_SETFL`、`F_DUPFD`、`F_DUPFD_CLOEXEC`；POSIX 记录锁支持按进程归属的字节范围 `F_GETLK`/`F_SETLK`/`F_SETLKW`，冲突返回 `EAGAIN` 或报告 `l_pid`/范围，解锁可拆分区间；关闭任一指向该 inode 的描述符、替换目标、执行 `CLOEXEC` 关闭或进程退出时释放；固定 256 条记录，不分配堆内存；未实现 OFD 锁、进程共享可等待的 `/proc/locks` 枚举或完整 POSIX 锁继承语义 |
| `ioctl` | 支持终端 `TCGETS`/`TCSETS*`、`TIOCGPGRP`/`TIOCSPGRP`/`TIOCSCTTY`、`TIOCGWINSZ`/`TIOCSWINSZ`、`TIOCGPTN`/`TIOCSPTLCK`、`TIOCGSID`、`TIOCNOTTY`、`FIONREAD` 和 `TCFLSH`；其他设备命令返回 `-ENOTTY` |
| `pipe2`、`dup`、`dup3` | 管道创建支持 `O_CLOEXEC`、`O_NONBLOCK`。没有读者时投递 SIGPIPE，忽略或屏蔽该信号时写入返回 EPIPE |
| `execve`、`wait4` | 支持 ET_EXEC 与 ET_DYN/PIE、`PT_INTERP` 动态解释器（`AT_BASE`、`AT_ENTRY`）和最小 `/lib` 根文件系统；解释器或共享库缺失在执行前失败并保留原进程。执行主程序时读取 inode uid/gid/mode 与 `security.capability`：按 `bprm_fill_uid` 应用 setuid 和带组执行位的 setgid，按文件 permitted/inheritable/effective、进程 inheritable/bounding/ambient 计算新 capability 集合，遵循 NOROOT、KEEP_CAPS 清除和 ambient 清除规则。程序文件最大 2 MiB，参数和环境合计最多 128 项、4 KiB 文本，须装入两页初始栈。可按 PID/进程组等待或等待任一子进程，支持 `WNOHANG`/`WUNTRACED`/`WCONTINUED`；不返回资源统计，不实现 shebang 脚本。来宾内 TinyCC 使用自带头文件和裁剪后的静态 musl 对象编译 C 子集，不支持 C++20 内核自举 |
| `brk`、`mmap`、`mprotect`、`munmap`、`msync` | 支持匿名与 Page Cache 文件映射、私有/共享、`MAP_FIXED`/`MAP_FIXED_NOREPLACE`、`PROT_NONE`、读写执行权限变更和解除映射；仍执行课程 W^X 限制（拒绝同时写和执行）。未实现 `MAP_GROWSDOWN` 自动扩张、`mremap`、稀疏文件尾页 SIGBUS 语义和 NUMA |
| `clone`、`gettid`、`set_tid_address`、`exit_group` | 组长或工作线程可用 `clone(SIGCHLD, 0)` 创建写时复制子进程。支持静态 musl 使用的同组线程、TLS、父子 TID 写入、退出清零和唤醒。其他 `clone` 组合受限 |
| `futex`、`rt_sigprocmask` | 对齐的 32 位用户字支持 WAIT 和 WAKE，按地址空间和地址匹配，超时向上取整到时钟节拍。缺少跨进程共享键和 PI futex |
| `kill`、`tkill`、`tgkill`、`rt_sig*`、`sigaltstack` | 支持捕获、忽略、屏蔽、等待、备用栈、处理函数返回和 `sigqueue` 载荷。标准信号按编号合并，实时信号（32..64）逐条排队，每进程/线程队列最多 64 项；完整传递 `si_pid`/`si_uid`/`si_value`/`si_code` 并计数溢出失败（`EAGAIN`）。`SA_RESTART` 和阻塞调用中断规则覆盖读写、等待和套接字路径；缺少 POSIX 消息队列、timer_create 和全部 `sigaction` 标志 |
| TCP 与 UDP | 支持 IPv4 与 IPv6 回环 `::1`；外部 IPv6 支持静态 `fd00::1/64`、Ethernet 收发、NDP 邻居请求/通告、ICMPv6 Echo、UDP 收发（包括离线 DNS 查询与回显）和 TCP 客户端/服务端收发与重传（包括离线 TCP 回显）。启动发送 RS，解析 RA 的 on-link/autonomous 前缀（最多 8 项）并按 EUI-64 配置动态地址，解析默认路由器（最多 8 项），所有本地地址均可用于 UDP/TCP 收发和绑定；解析 RA 的路由器生命周期和前缀 valid/preferred 生命周期，按 100 Hz 时钟老化并清理过期前缀/SLAAC 地址和默认路由器，源地址选择优先 preferred 地址、仅在无 preferred 匹配时使用已弃用地址；默认网关在无 RA 路由器时回退 `fd00::2`，邻居表 16 项、待解析队列每邻居 8 包。支持 IPv6 Hop-by-Hop(0)、Routing(43)、Fragment(44) 和 Destination Options(60) 扩展首部链跳过/校验（最多 8 项，分片支持原子及非原子重组：4 个并发槽位、最大重组 1,600 字节、10 秒超时，校验分片对齐/偏移/重叠/长度并继续解析重组后的扩展首部）；支持 IPv6 UDP 组播成员管理（每套接字最多 8 个组，校验单接口索引，组播加入/离开、`IPV6_MULTICAST_LOOP` 本地回环与 `IPV6_MULTICAST_HOPS` 发送跳数，Ethernet 组播 MAC `33:33`，最多 8 个匹配接收套接字）；AH/ESP、扩展选项语义、源过滤/MLD 与组播路由和公网路由尚未实现；IPv4/IPv6 流支持 bind/listen/accept/accept4/connect/shutdown/收发及地址查询；UDP 支持 sendto/recvfrom 和 connect 后 send/recv 过滤，发送上限 1,472 字节。支持 `SO_REUSEADDR`、`SO_ERROR`、`SO_TYPE`、`SO_ACCEPTCONN` 等部分选项；未覆盖 UDP connect 之外的完整 UDP 错误队列、跨路由组播、PMTU、拥塞控制高级选项 |
| epoll_create1、epoll_ctl、epoll_pwait | 支持管道、终端和套接字，水平与边沿触发，一次返回至多 32 项。临时信号屏蔽字按 RV64 内核的 8 字节接收。未实现嵌套、ONESHOT 和 pwait2 |
| renameat2、unlinkat、mkdirat、symlinkat、linkat、readlinkat | 支持相对路径和目录 fd，支持普通改名/RENAME_NOREPLACE、符号链接和硬链接、`AT_REMOVEDIR`、`AT_SYMLINK_FOLLOW`/`AT_SYMLINK_NOFOLLOW`；tmpfs 与 MiniFS 可原子替换，跨文件系统返回 `EXDEV` |
| 进程组、会话与控制终端 | 支持 `setsid` 的组首约束、PTY 主/从端、`/dev/pts/N` 动态节点、termios 规范化/原始模式/回显/ISIG、`/dev/tty`、`TIOCSCTTY`、前台进程组和 `SIGTTIN`/`SIGTTOU` 作业控制。PTY 槽位固定 8 个，输入/输出各 4 KiB；未实现 packet mode、所有 termios 控制字符和外部串口终端 |
| `/dev` 设备 | devfs 提供 `/dev/null`、`/dev/zero`、`/dev/tty`、`/dev/console`、`/dev/ptmx`、`/dev/pts/N`、`/dev/urandom` 和 `/dev/random`（伪随机源，非硬件熵）；无 devtmpfs 动态设备枚举 |
| `/proc` 与身份 | procfs 保留 meminfo/stat/mounts/vmstat/cgroups，并新增动态 `/proc/self/status` 与 `/proc/<pid>/status`，输出 Name/Umask/State/Tgid/Pid/PPid/Uid/Gid/Groups/CapInh/CapPrm/CapEff/CapBnd/CapAmb（Uid/Gid 第四列为 fsuid/fsgid，身份与检查组按读取者用户命名空间映射）；`/proc` 根目录 readdir 列出静态文件、`self` 和最多 64 个唯一任务 PID，`/proc/<pid>` 目录 readdir 列出 `status`、`stat`、`comm`、`cmdline`、`environ`、`maps`、`limits`、`fd`、`fdinfo`、`ns`、`oom_score_adj`、`oom_score`、`timerslack_ns`、`statm`、`coredump_filter`、`uid_map`、`gid_map` 和 `setgroups`；`ns` 目录提供 `user`、`pid`、`mnt` 与 `uts` 描述符：`user` 供 `setns(fd, CLONE_NEWUSER)`，`readlink` 返回 `user:[<namespace-id>]`（根命名空间固定 4026531837，子命名空间从 4026532000 单调分配）；`pid` 供 `setns(fd, CLONE_NEWPID)`，`readlink` 返回 `pid:[<id>]`（根命名空间固定 4026531836，子命名空间从 4026532000 单调分配）；`mnt` 供 `setns(fd, CLONE_NEWNS)`，`readlink` 返回 `mnt:[<id>]`（根命名空间固定 4026531841，子命名空间从 4026532000 单调分配）；`uts` 供 `setns(fd, CLONE_NEWUTS)`，`readlink` 返回 `uts:[<id>]`（根命名空间固定 4026531838，子命名空间从 4026532000 单调分配）；打开描述符持有对应命名空间引用；`maps` 从任务 `MmStruct` 的 VMA 生成地址、权限、共享标志、文件偏移和 inode，`limits` 输出 Max open files 软硬上限（仅跟踪 `RLIMIT_NOFILE`），`fd`/`fdinfo` 目录最多列出 128 个打开编号，`fd` 通过 `readlink` 返回文件路径或 `pipe`/`socket`/`anon_inode` 标记，`fdinfo` 输出 pos/flags/mnt_id/ino；`cmdline`/`environ` 分别保存 execve argv/envp 的 NUL 分隔文本（各上限 4,096 字节），`comm` 输出任务名，`stat` 输出与 Linux 编号一致的 52 个字段（大部分扩展统计字段为 0，comm 来自任务名）；`status` 包含 `NoNewPrivs`、`Seccomp`（固定 0）和 `Threads` 字段；支持 `unshare(CLONE_NEWUSER)`、fork-like `clone(CLONE_NEWUSER|SIGCHLD, 0, 0, 0, 0)`、`setns(fd, CLONE_NEWUSER)`（目标由 `/proc/<pid>/ns/user` 打开，校验单线程、目标能力和切换后完整 capability/securebits 重置）以及每命名空间最多 8 项 uid/gid 映射区间、映射只写一次、`setgroups` allow/deny 文件与子进程自映射，fork 继承命名空间；支持初始 PID 命名空间内的 `unshare(CLONE_NEWPID)` 与 `setns(fd, CLONE_NEWPID)`（目标须为当前 PID 命名空间或其后代，校验单线程与当前用户命名空间 CAP_SYS_ADMIN；只影响后续 fork，子进程 PID 从 1 开始且跨命名空间父 PID 为 0，fork 继承 PID 命名空间，退出/回收释放引用；当前仅支持一层 PID 命名空间、未实现 PID 1 退出杀组、嵌套命名空间及独立网络命名空间语义）；支持初始/当前挂载命名空间的 `unshare(CLONE_NEWNS)` 与 `setns(fd, CLONE_NEWNS)`（新命名空间拥有独立 ID 并共享挂载视图后备，fork 继承并计数释放；`setns` 立即切换当前任务，校验单线程、目标命名空间所属用户命名空间 `CAP_SYS_ADMIN` 与当前用户命名空间 `CAP_SYS_CHROOT`；同命名空间 `setns` 成功且保持引用；当前挂载表与挂载传播仍为全局，尚未提供 `mount`/`umount` 及每命名空间挂载树差异）；支持 UTS 命名空间的 `unshare(CLONE_NEWUTS)`、`setns(fd, CLONE_NEWUTS)`、`/proc/<pid>/ns/uts` 以及 `uname`/`sethostname`/`setdomainname`（hostname/domainname 最长 64 字节，长度越界返回 `EINVAL`、不可读用户地址返回 `EFAULT`；修改需要当前 UTS 命名空间所属用户命名空间 `CAP_SYS_ADMIN`；`setns` 立即切换并校验单线程、目标所属用户命名空间与当前用户命名空间 `CAP_SYS_ADMIN`，fork 继承并计数释放）；`prctl` 支持 `PR_CAP_AMBIENT` 四子命令、`PR_CAPBSET_READ/DROP`、`PR_GET/SET_SECUREBITS`、`PR_GET/SET_KEEPCAPS`、`PR_GET/SET_NAME`（16 字节缓冲、名称截断到 15 字符并同步 Status/Stat/Comm）、`PR_GET/SET_PDEATHSIG`（父进程最后线程退出时向子进程投递信号，secureexec 清除）、`PR_GET/SET_NO_NEW_PRIVS`（单向开启、fork 继承，exec 抑制 setuid/setgid 与文件 capability 提权）、`PR_GET/SET_DUMPABLE`（默认 1、fork 继承，credential ID 变化或 exec 提权清零、普通 exec 恢复 1，尚未关联 coredump/ptrace 与 `/proc/<pid>` 属主变化）、`PR_GET/SET_TIMERSLACK`（默认 50000 ns、0 复位，fork/exec 继承；`/proc/<pid>/timerslack_ns` 支持读写，修改其他进程需 `CAP_SYS_NICE`）、`PR_GET_AUXV`（保存 RV64 528 字节/66 u64 启动辅助向量并支持短缓冲截断，零长度只返回大小）、`PR_GET/SET_TIMING`（仅统计计时模式 0）、`PR_GET_SECCOMP`（当前无 seccomp 过滤器固定返回 0，未实现 `PR_SET_SECCOMP`）、`PR_GET/SET_THP_DISABLE`（保存 0/1 状态，fork/exec 继承，尚未接入实际 THP 策略）和 `PR_GET/SET_IO_FLUSHER`（要求初始命名空间 `CAP_SYS_RESOURCE`，保存 0/1 状态，尚未接入内存分配保留策略）和 `PR_GET/SET_CHILD_SUBREAPER`（非零开启、fork 不继承、exec 保留；父进程退出后孤儿转交给最近存活祖先 subreaper，否则按原逻辑由 init 托管）；`oom_score_adj` 读写范围 -1000..1000、fork 继承，修改其他进程需要 `CAP_SYS_RESOURCE`；`oom_score` 按 Linux 公式由 RSS+Swap 页数与总可管理页数归一化并叠加 `oom_score_adj`（输出范围 0..2000）；`statm` 输出 7 个字段，size 来自 VMA 虚拟页总数、resident 来自 RSS，shared/text/lib/data/dt 暂未单独统计输出 0；`coredump_filter` 默认 `0x33`、fork/exec 继承，读写 8 位十六进制文本，按 base 0（0x 十六进制/前导 0 八进制/十进制）解析并掩码到 9 位（`0x1ff`），溢出返回 `ERANGE`、非法返回 `EINVAL`，写其他进程要求 `CAP_SYS_ADMIN`（尚未关联实际 coredump 生成，权限用能力近似 Linux ptrace 检查）；未实现 `mount`/`umount` 与每挂载命名空间独立挂载树/传播、其他非 user 命名空间类型（如 IPC/NET）的 `unshare`/`setns`、带其他 clone 标志的用户命名空间组合、嵌套 PID 命名空间/PID 1 退出清理、独立网络命名空间语义、挂载 superblock/ACL/文件 capability 的完整命名空间语义以及 `/proc/<pid>` 的 coredump 写入 |
| `uname`、`sethostname`、`setdomainname` | 实现 RV64 通用系统调用号 160/161/162：`uname` 返回 390 字节六字段 `new_utsname`（`sysname=Linux`、`machine=riscv64`、固定 MiniOS `release`/`version`、`nodename`/`domainname` 来自当前 UTS 命名空间）；`sethostname`/`setdomainname` 写入不超过 64 字节并补零，当前 UTS 命名空间所属用户命名空间需有 `CAP_SYS_ADMIN`。未提供 `/proc/sys/kernel/hostname` 等 sysctl |
| 其他调用 | 未实现的编号返回 `-ENOSYS`。SQLite 验证已覆盖 WAL、多进程 `fcntl` 锁、未关闭连接后重建共享内存恢复、三个并发写者、持快照读者、强杀未提交写者和 `wal_checkpoint(TRUNCATE)`，但未验证真实设备掉电、长时间锁竞争和介质故障；来宾内 TinyCC 只覆盖小 C 程序和最小根文件系统，不构成 C++20/自举工具链，也不保证任意发行版动态程序；外部 IPv6 覆盖静态配置与 RA/SLAAC 动态地址的离线 Ethernet peer，包括 RA 前缀/默认路由器生命周期老化与过期清理、基础扩展首部链解析、非原子分片重组及单链路 IPv6 组播成员/回显，未覆盖 AH/ESP、MLD/组播路由、公网路由和真实 DNS；文件 capability/ambient/ACL/bounding/securebits/setuid 执行规则、fsuid/fsgid 与最小用户命名空间（unshare/uid_map/gid_map/setgroups）及初始 PID 命名空间（unshare/setns/ns-pid）、初始挂载命名空间身份/描述符（unshare/setns/ns-mnt）、UTS 命名空间（unshare/setns/ns-uts/uname/hostname/domainname）已覆盖；其他命名空间类型（IPC/NET）、每挂载命名空间独立挂载树、嵌套 PID 命名空间与完整命名空间化文件语义未实现 |
