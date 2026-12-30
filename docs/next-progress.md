# 第三轮路线图逐项验收（dev/next）

本记录对应 [第 20 课之后的演进规划](roadmap-next.md) 中第二轮列出的未完成边界，以及九个方向表和真实应用表中的可验证项目。下面按规划文件逐项核对，给出实现位置、回归入口、已取得的证据和仍然保留的边界。所有命令都在仓库根目录执行；测试输出以本节记录时的实际运行结果为准。

## 已完成并纳入自动对照

| 规划项 | 实现与行为 | 回归入口与证据 |
| --- | --- | --- |
| 相对路径、工作目录、目录 fd | 进程保存规范化 `cwd`；`openat`/`newfstatat`/`unlinkat`/`mkdirat`/`symlinkat`/`linkat`/`readlinkat`/`renameat2`/`fchmodat`/`fchownat` 支持 `AT_FDCWD` 和目录 fd；`chdir`/`fchdir`/`getcwd` 校验目录与搜索权限；路径解析支持 `.`、`..`、跨越挂载与 `/dev` 节点 | `linux-lab/fs.cpp` 的 `paths` 用例；`make -s -j6 test-linux` 在 1/4/8 核通过与 Linux 相同的 37 个案例 |
| 进程 capabilities | 进程保存 `cap_effective`/`cap_permitted`/`cap_inheritable`（41 位有效范围），fork 继承、切到非 root euid 时清空；新增 Linux 90/91 号 `capget`/`capset`（v1/v2/v3 头格式、基本“effective 必须属于 permitted”约束）；VFS 权限、`chmod`/`chown`、`utimensat`、`setuid`/`setresgid`、`setgroups` 使用 `CAP_DAC_OVERRIDE`、`CAP_DAC_READ_SEARCH`、`CAP_FOWNER`、`CAP_CHOWN`、`CAP_SETUID`、`CAP_SETGID` | `linux-lab/fs.cpp` 的 `capabilities` 用例逐项丢弃并恢复五个能力位，验证 VFS 拒绝/允许、`chown`/`chmod`/`setuid`/`setgid` 行为；Linux 与 MiniOS 1/4/8 核输出 `capabilities-ok` |
| 符号链接 | Inode 新增符号链接类型；tmpfs 持久化目标字符串；VFS 在打开和中间路径跟随，`lstat`/`readlinkat`/`unlinkat` 可观察或删除链接本身；支持相对目标、悬空链接 `O_CREAT`、目录链接、40 层 `ELOOP` 限制和硬链接 | `linux-lab/fs.cpp` 的 `symlinks` 用例；内核 `make check-*` 和 Linux 对照通过 |
| 非零时间戳与 `utimensat` | Inode 保存纳秒 atime/mtime/ctime；tmpfs 创建和 MiniFS 从磁盘节拍恢复非零初始值，读、写、截断、创建、符号链接、硬链接、`chmod`/`chown` 刷新对应时间；`stat`/`statx` 填充 atime/mtime/ctime；新增 `utimensat`（`UTIME_NOW`/`UTIME_OMIT`、owner/root 检查）和 MiniFS `set_times` 元数据 WAL | `linux-lab/fs.cpp` 的 `timestamps` 用例：初始非零、精确设置、`statx` 时间位、`UTIME_OMIT`、读/写更新、`chmod` 更新 ctime；Linux 与 MiniOS 1/4/8 核输出 `timestamps-ok` |
| 用户、组、权限与元数据 | 进程保存 `uid/euid/suid/gid/egid/sgid/umask` 和最多 16 个附加组，fork 继承；VFS 按所有者/主组/附加组/其他位检查搜索、读写、创建、删除、改名和链接；`chmod`/`fchmod`/`fchmodat`/`chown`/`fchownat`/`access`/`setuid`/`setgid`/`setresuid`/`setresgid`/`setgroups`/`getgroups` 可用；MiniFS 在 inode 元数据中持久化 mode/uid/gid | `linux-lab/fs.cpp` 的 `permissions` 用例（root 设置附加组后降权到 1000，验证附加组可读、非 root 改组被拒、`getgroups` 计数/列表/`EINVAL`、`EACCES`、`umask`、`fchmodat`、`chown` 拒绝）；`make -s -j6 test-linux` 通过 |
| Linux 文件映射 | `mmap` 支持匿名/文件、私有/共享、`MAP_FIXED`/`MAP_FIXED_NOREPLACE`、`PROT_NONE`、`mmap` hint 回退；`mprotect`、`munmap`、`msync` 校验范围，文件页使用 Page Cache，私有写走 COW；保留课程 W^X 限制 | `linux-lab/mmap.cpp` 的 `mmap` 用例（匿名读写/权限/`PROT_NONE`、文件共享和私有、固定地址替换与 `EEXIST`、错误参数）；`make -s -j6 test-linux` 通过 |
| ELF 解释器、共享库与最小根文件系统 | `elf::load_binary` 支持 ET_EXEC/ET_DYN 与 load bias；`exec` 解析 `PT_INTERP`，先装载解释器再装载主程序，缺失解释器返回 `ENOENT` 并保留原进程；`linux_stack` 提供 `AT_BASE`/`AT_ENTRY`/主程序 `AT_PHDR`；tmpfs 提供 `/lib/ld-musl-riscv64.so.1`、`/lib/libdyn.so` 和 `/dyn` | `linux-lab/dyn.cpp`、`dynlib.cpp` 与 `process.cpp` 的 `dynamic` 用例；Linux 与 MiniOS 均输出 `dyn-ok`/`dynamic-ok`，`dyn_missing` 返回 `ENOENT` |
| 来宾内编译并运行 C 程序 | 新增 `scripts/prepare_tcc.py` 和 `make prepare-tcc`：准备固定版本 Alpine `tcc` 0.9.27（动态 `/usr/bin/tcc` + `libtcc.so`）、`libtcc1.a`、最小头文件（`unistd.h`/`string.h`/`strings.h`/`features.h`/`bits/{alltypes,posix}.h`）以及从固定 musl `libc.a` 裁剪并去掉调试信息的 19 个目标组成的最小静态运行库。来宾程序 `/musl compile` 写入 `/tmp/guest.c`，执行 `/usr/bin/tcc -B/usr/lib -I/usr/include -L/usr/lib -o /tmp/guest-out /tmp/guest.c`，再执行产物并核对输出 | `linux-lab/compile.cpp`；`make prepare-tcc && make -s -j6 test-linux`，Linux 与 MiniOS 1/4/8 核均输出 `guest-c-ok`、`compile-ok` 并退出 0。产物约 9 KiB，验证了编译器、汇编器/链接器、头文件和运行库协作 |
| 外部 IPv6/NDP、RA/SLAAC 与离线 DNS/UDP/TCP | `SockAddr` 扩展 16 字节 IPv6 地址；使能外部 `fd00::1/64`、网关 `fd00::2`、NDP 邻居请求/通告、ICMPv6 Echo、外部 UDP 和 TCP 状态/重传路径（`tcp_send_segment`、接收段和 RTO 批次携带完整 SockAddr）；实现 RS/RA 处理：启动发送 RS，解析 RA 的 on-link/autonomous 前缀（最多 8 项）和默认路由器（最多 8 项），按 EUI-64 生成 SLAAC 地址并按目的前缀选择源地址和路由，全部本地地址（静态 + SLAAC）可用于 UDP/TCP 收发与监听绑定。新增离线 Python Ethernet peer（`scripts/ipv6_peer.py`）提供 NDP、确定性 DNS（AAAA `fd00::1234`）、`fd00::2::/64` SLAAC 地址上的 DNS/UDP/TCP 回显、经 RA 默认路由器转发的 `fd00:3::1234` UDP 回显，并让 Linux 来宾加载固定缓存的 virtio-net 模块；QEMU 用户网卡关闭 IPv6 避免其 RA 干扰。`test_linux.py` 用 QEMU socket 网卡组把两者接到同一 peer。`ipv6` 用例校验外部 DNS、UDP/TCP 回显、SLAAC 动态地址上的 DNS/UDP/TCP 回显和默认路由 | `make -s -j6 test-linux` 在 Linux 与 MiniOS 1/4/8 核均输出 `ipv6-ok`；未实现 RA 生命周期老化、组播路由、IPv6 扩展首部和公网 DNS，测试不依赖公网 |
| 控制终端、PTY 与作业控制 | 新增 devfs、8 个固定 PTY 槽位（每槽 4 KiB 输入/输出缓冲）、`/dev/ptmx`、动态 `/dev/pts/N`、`/dev/tty`、termios 规范/原始模式、回显、ISIG 控制字符、EOF/擦除；`setsid` 清除控制终端，`TIOCSCTTY` 建立会话控制终端，`tcgetpgrp`/`tcsetpgrp` 设置前台组；后台读发送 `SIGTTIN`、`TOSTOP` 写发送 `SIGTTOU` | `linux-lab/tty.cpp` 的 `tty` 用例（原始/规范 I/O、`/dev/tty`、前台组、Ctrl-C、后台 `SIGTTIN` 停止/`SIGCONT` 继续、`/dev/null`/`/dev/zero`）；`make -s -j6 test-linux` 1/4/8 核通过 |
| 实时信号队列与重启 | 每进程和每线程有 64 项信号队列；标准信号合并、实时信号逐条 FIFO；保存并传递 `si_code`/`si_pid`/`si_uid`/`si_value`；支持 `rt_sigqueueinfo`/`rt_tgsigqueueinfo`、队列溢出 `EAGAIN`；阻塞读写的中断与 `SA_RESTART` 规则已补充回归 | `linux-lab/process.cpp` 的 `realtime` 用例（同一实时信号 FIFO 值、直接 `rt_tgsigqueueinfo`、不同信号分开投递、`SA_RESTART` 重启与无重启 `EINTR`）；Linux/MiniOS 输出一致 |
| 固定到达速率尾延迟、慢读者与更大连接规模 | `linux-lab/tail.cpp` 建立 32 条快连接和 1 条慢连接（慢读者读取 256 KiB）；32 个客户端按 2 ms 目标间隔各发 16 个 4 KiB 请求，共 512 个样本；逐请求记录延迟、分位和超时数。内核 `net::take_socket_usage` 统计活跃/峰值流套接字与接收环，测试校验峰值新增 67 个流套接字、无超时，并输出固定内存峰值 | `make -s -j6 test-linux` 每轮输出 `[tail-perf] fast_connections=32 requests=512 slow_bytes=262144 ... timeouts=0` 和 `[measure] tail-memory ... fixed_bytes=2220648 per_connection_bytes=33144`。该轮记录（外部 IPv6 版本，Linux/MiniOS 使用离线 virtio-net/Socket peer）以最终 `test-linux` 日志为准：1/4/8 核与 Linux 单核均输出 `timeouts=0`，固定内存峰值 2,220,648 字节。超时门槛为 0，分位只记录不断言固定阈值 |
| IPv6 回环与 UDP 连接 | `SockAddr` 增加地址族；新增 IPv6 `::1` 回环 TCP/UDP 收发和 IPv6 伪首部校验；UDP `connect` 后 `send`/`recv` 使用对端并且接收侧过滤来源，`getsockname`/`getpeername` 返回 IPv6 地址 | `linux-lab/ipv6.cpp` 的 `ipv6` 用例；`linux-lab/http.cpp` 的 `datagram` 扩充 UDP `connect` 检查；`make -s -j6 test-linux` 通过 |
| 存储写入乱序与扇区撕裂模型 | `drivers::virtio_blk` 新增测试专用易失写回缓存：最多 20 个脏块，`flush` 逆序提交；可让前 N 个完整块成功，随后中止并模拟掉电，`torn=true` 时只写入当前 4 KiB 块的前 2 KiB。新增 `COLD_SRC=kernel/src/tests/cold_cache.cpp` 构建和宿主驱动 `scripts/test_cold_cache.py`，覆盖 10 个乱序截断位置、10 个撕裂位置，再加无故障完成；启动后检查日志回放、旧/新名字和内容、空闲块/inode 与幂等重放 | `make -s -j6 test-cold-cache` 输出 20 个 `[cold-cache] recovered cut=... committed=...` 和 `[OK] 20 cuts, 22 independent boots, reordered/torn write cache`；原 `make -s -j6 test-cold` 保持通过 |
| SQLite WAL 与多进程记录锁 | 新增 `proc/detail/linux_lock.hpp`、`proc/linux_lock.cpp`：256 条固定表项、按进程拥有者和字节区间管理 `F_GETLK`/`F_SETLK`/`F_SETLKW`，支持冲突范围/`l_pid` 报告、区间拆分和 `EAGAIN`，在关闭相关 fds、`dup3` 替换、执行 `CLOEXEC` 关闭和进程最后线程退出时释放。SQLite 测试改为保留 WAL：直接验证 `fcntl` 冲突、非重叠成功、关闭和进程退出释放；子进程写入后不关闭连接退出，删除 `-shm` 后重建并核对 WAL 恢复/`integrity_check`；两个并发写进程各提交 12 笔 `BEGIN IMMEDIATE` 事务，核对总行数与完整性 | `linux-lab/sqlite_test.cpp`；`make prepare-sqlite && make -s -j6 test-linux`，Linux 与 MiniOS 1/4/8 核全部输出 `sqlite-ok`；`test-linux` 37 个案例通过 |
| 8 MiB 稀疏映射实验 | 独立页表申请 8 MiB（2,048 个虚拟页），只写第一、中间、最后一页；分别统计数据页和用户页表页；解除映射后验证无残留翻译与数据页 | 内核 `kernel/src/tests/process.cpp` 的 `test_sparse_8mib`；`make -s -j6 test-all MEM=128M` 输出 `[limits] sparse 8 MiB (virtual=2048 data=3 tables=1/5/5): PASS` |
| 可观测性三种模式与长期轮次检查 | 追加 trace 模式：`OFF` 不计数、`COUNT` 只累计命中、`FULL` 执行 BPF 并在 64 项有界环形缓冲记录，超过容量累计丢失数；提供重置、计数查询和记录复制；Linux 增加 32 轮 fork/exec/wait 资源回收用例；保留既有 WAL 故障重放和 `test-stress` 重复启动 | `kernel/src/tests/bpf.cpp` 的 `trace modes` 检查输出 `[observe] trace modes ...: PASS`；`linux-lab/process.cpp` 的 `recycle` 用例；`make -s -j6 test-all MEM=128M` 与 `make -s -j6 test-linux` 通过 |
| 多核与资源隔离分项证据 | 保留 [服务、存储与进程实验](services-storage-process.md) 的 1/4/8 核 `test-scale` 吞吐/查找/调度让出数据，以及 cgroup 内存/CPU 配额自检和私有挂载隔离；本轮增加 `tail` 预请求分位与套接字固定内存样本，使任务等待和每连接成本可与吞吐量分项报告 | `make -s -j6 test-scale SCALE_ROUNDS=5`、`make -s -j6 test-stress STRESS_ROUNDS=5 MEM=128M`、`make -s -j6 test-all MEM=128M`；`[container] private mounts and kernel memory charges: PASS` |

## 尚未完成或仍受限的规划边界

这些项目没有通过伪造代码或扩大既有测试宣称已完成，保留为后续明确工作：

| 规划项 | 当前状态与证据 |
| --- | --- |
| 外部 IPv6 公网路由与真实 DNS | 已支持静态地址与 RA/SLAAC 前缀地址下的外部 IPv6 NDP、ICMPv6 Echo、UDP、TCP、RA 默认路由器路由和离线确定性 DNS/TCP/UDP 回显；未实现 RA 生命周期老化、组播路由、IPv6 扩展首部、公网路由或真实公网 DNS。离线 peer 的 DNS 应答是确定性测试服务，不代表递归解析器能力 |
| SQLite 真实掉电与压力边界 | 已覆盖 WAL 恢复、未关闭连接后的 `-shm` 重建、跨进程记录锁和两个并发写者；尚未在真实设备掉电模型上验证 WAL 尾部帧、并发检查点/读者压力、锁竞争延迟和进程异常中途被杀的所有边界 |
| 真实设备缓存与介质故障 | `test-cold-cache` 用确定性软件模型覆盖屏障内逆序和 4 KiB 块部分扇区落盘；真实 SD/SSD 的缓存策略、介质坏块和错误报告仍需硬件或 QEMU 块层故障工具对照 |
| 完整身份语义 | 支持主组、有效/附加组、进程 capability 集合以及非零 `stat`/`statx` 时间戳；尚未实现 ACL、文件 capability xattr、ambient capabilities、完整 exec capability 转换、用户命名空间、组列表扩容或 `/proc/<pid>/status` 的完整身份字段；MiniFS 的 atime 不持久化 |
| 用 MiniOS 构建自身（自举） | 来宾内已有可编译并运行小 C 程序的 TinyCC + 最小 musl 静态运行库，但当前镜像没有 C++20 编译器、LLD、`make`、完整内核源码树和构建所需的头文件/磁盘空间；单个可执行文件上限仍为 1 MiB，内核通过 `user_embed.S` 嵌入工具链。自举需要另行设计大工具链注入（磁盘或共享文件系统）和分阶段构建，不在本轮伪造 |

## 复现命令

```bash
make -s -j6 test-all MEM=128M
make prepare-linux
make prepare-sqlite
make prepare-tcc
make -s -j6 test-linux
make -s -j6 test-cold
make -s -j6 test-cold-cache
make -s -j6 check-format check-constants check-flow check-layers check-headers check-contracts
make -s tidy LLVM_BIN=/opt/llvm-23/bin
```

一次记录的 `make -s -j6 test-all MEM=128M` 结果为 75 个宿主测试、123 项串口检查和全部阶段自检通过；其中 8 MiB 实验输出 `virtual=2048 data=3 tables=1/5/5`，trace 512 次事件的一次采样为 `off/count/full ticks=199/614/665`（不同启动会有波动，测试只要求记录数/丢失数正确，不把计时当门槛）。`make -s -j6 test-linux` 在同一轮验证 Linux 与 MiniOS 1/4/8 核的 37 个案例全部一致，包含 `timestamps-ok`、`compile-ok`、`tty-ok`、`ipv6-ok`（含外部 NDP/DNS/UDP/TCP、RA/SLAAC 和默认路由）、`recycle-ok` 和 `sqlite-ok`。`test-scale`、`test-stress` 和 `test-cold` 可按 [limits.md](limits.md) 和 [services-storage-process.md](services-storage-process.md) 复测。SQLite、TinyCC 和 Linux 测试材料只通过准备脚本写入用户缓存，不把外部二进制纳入仓库。
