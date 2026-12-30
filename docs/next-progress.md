# 第三轮路线图逐项验收（dev/next）

本记录对应 [第 20 课之后的演进规划](roadmap-next.md) 中第二轮列出的未完成边界，以及九个方向表和真实应用表中的可验证项目。下面按规划文件逐项核对，给出实现位置、回归入口、已取得的证据和仍然保留的边界。所有命令都在仓库根目录执行；测试输出以本节记录时的实际运行结果为准。

## 已完成并纳入自动对照

| 规划项 | 实现与行为 | 回归入口与证据 |
| --- | --- | --- |
| 相对路径、工作目录、目录 fd | 进程保存规范化 `cwd`；`openat`/`newfstatat`/`unlinkat`/`mkdirat`/`symlinkat`/`linkat`/`readlinkat`/`renameat2`/`fchmodat`/`fchownat` 支持 `AT_FDCWD` 和目录 fd；`chdir`/`fchdir`/`getcwd` 校验目录与搜索权限；路径解析支持 `.`、`..`、跨越挂载与 `/dev` 节点 | `linux-lab/fs.cpp` 的 `paths` 用例；`make -s -j6 test-linux` 在 1/4/8 核通过与 Linux 相同的 33 个案例 |
| 符号链接 | Inode 新增符号链接类型；tmpfs 持久化目标字符串；VFS 在打开和中间路径跟随，`lstat`/`readlinkat`/`unlinkat` 可观察或删除链接本身；支持相对目标、悬空链接 `O_CREAT`、目录链接、40 层 `ELOOP` 限制和硬链接 | `linux-lab/fs.cpp` 的 `symlinks` 用例；内核 `make check-*` 和 Linux 对照通过 |
| 用户、组、权限与元数据 | 进程保存 `uid/euid/suid/gid/egid/sgid/umask`，fork 继承；VFS 按所有者/主组/其他位检查搜索、读写、创建、删除、改名和链接；`chmod`/`fchmod`/`fchmodat`/`chown`/`fchownat`/`access`/`setuid`/`setgid`/`setresuid`/`setresgid` 可用；MiniFS 在 inode 元数据中持久化 mode/uid/gid | `linux-lab/fs.cpp` 的 `permissions` 用例（root 创建文件后降权到 1000，验证 `EACCES`、`umask`、`fchmodat`、`chown` 拒绝）；`make -s -j6 test-linux` 通过 |
| Linux 文件映射 | `mmap` 支持匿名/文件、私有/共享、`MAP_FIXED`/`MAP_FIXED_NOREPLACE`、`PROT_NONE`、`mmap` hint 回退；`mprotect`、`munmap`、`msync` 校验范围，文件页使用 Page Cache，私有写走 COW；保留课程 W^X 限制 | `linux-lab/mmap.cpp` 的 `mmap` 用例（匿名读写/权限/`PROT_NONE`、文件共享和私有、固定地址替换与 `EEXIST`、错误参数）；`make -s -j6 test-linux` 通过 |
| ELF 解释器、共享库与最小根文件系统 | `elf::load_binary` 支持 ET_EXEC/ET_DYN 与 load bias；`exec` 解析 `PT_INTERP`，先装载解释器再装载主程序，缺失解释器返回 `ENOENT` 并保留原进程；`linux_stack` 提供 `AT_BASE`/`AT_ENTRY`/主程序 `AT_PHDR`；devfs 与 tmpfs 提供 `/lib/ld-musl-riscv64.so.1`、`/lib/libdyn.so` 和 `/dyn` | `linux-lab/dyn.cpp`、`dynlib.cpp` 与 `process.cpp` 的 `dynamic` 用例；Linux 与 MiniOS 均输出 `dyn-ok`/`dynamic-ok`，`dyn_missing` 返回 `ENOENT` |
| 控制终端、PTY 与作业控制 | 新增 devfs、8 个固定 PTY 槽位（每槽 4 KiB 输入/输出缓冲）、`/dev/ptmx`、动态 `/dev/pts/N`、`/dev/tty`、termios 规范/原始模式、回显、ISIG 控制字符、EOF/擦除；`setsid` 清除控制终端，`TIOCSCTTY` 建立会话控制终端，`tcgetpgrp`/`tcsetpgrp` 设置前台组；后台读发送 `SIGTTIN`、`TOSTOP` 写发送 `SIGTTOU` | `linux-lab/tty.cpp` 的 `tty` 用例（原始/规范 I/O、`/dev/tty`、前台组、Ctrl-C、后台 `SIGTTIN` 停止/`SIGCONT` 继续、`/dev/null`/`/dev/zero`）；`make -s -j6 test-linux` 1/4/8 核通过 |
| 实时信号队列与重启 | 每进程和每线程有 64 项信号队列；标准信号合并、实时信号逐条 FIFO；保存并传递 `si_code`/`si_pid`/`si_uid`/`si_value`；支持 `rt_sigqueueinfo`/`rt_tgsigqueueinfo`、队列溢出 `EAGAIN`；阻塞读写的中断与 `SA_RESTART` 规则已补充回归 | `linux-lab/process.cpp` 的 `realtime` 用例（同一实时信号 FIFO 值、直接 `rt_tgsigqueueinfo`、不同信号分开投递、`SA_RESTART` 重启与无重启 `EINTR`）；Linux/MiniOS 输出一致 |
| IPv6 回环与 UDP 连接 | `SockAddr` 增加地址族；新增 IPv6 `::1` 回环 TCP/UDP 收发和 IPv6 伪首部校验；UDP `connect` 后 `send`/`recv` 使用对端并且接收侧过滤来源，`getsockname`/`getpeername` 返回 IPv6 地址 | `linux-lab/ipv6.cpp` 的 `ipv6` 用例；`linux-lab/http.cpp` 的 `datagram` 扩充 UDP `connect` 检查；`make -s -j6 test-linux` 通过 |
| SQLite 单进程 | 新增固定版本 SQLite 3.50.4 amalgamation 准备脚本和 RV64 静态单进程测试程序；补齐 `pread64`/`pwrite64`、`fsync`/`fdatasync`、`ftruncate`/`truncate`、`fcntl` 锁查询、`clock_gettime`、`gettimeofday`、`getrandom`、`/dev/urandom` 等路径；测试建表、插入、更新、关闭重开、排序查询和清理 | `linux-lab/sqlite_test.cpp`；`make prepare-sqlite && make -s -j6 test-linux`，Linux 与 MiniOS 1/4/8 核输出 `sqlite-ok` |
| 8 MiB 稀疏映射实验 | 独立页表申请 8 MiB（2,048 个虚拟页），只写第一、中间、最后一页；分别统计数据页和用户页表页；解除映射后验证无残留翻译与数据页 | 内核 `kernel/src/tests/process.cpp` 的 `test_sparse_8mib`；`make -s -j6 test-all MEM=128M` 输出 `[limits] sparse 8 MiB (virtual=2048 data=3 tables=1/5/5): PASS` |
| 可观测性三种模式与长期轮次检查 | 追加 trace 模式：`OFF` 不计数、`COUNT` 只累计命中、`FULL` 执行 BPF 并在 64 项有界环形缓冲记录，超过容量累计丢失数；提供重置、计数查询和记录复制；Linux 增加 32 轮 fork/exec/wait 资源回收用例；保留既有 WAL 故障重放和 `test-stress` 重复启动 | `kernel/src/tests/bpf.cpp` 的 `trace modes` 检查输出 `[observe] trace modes ...: PASS`；`linux-lab/process.cpp` 的 `recycle` 用例；`make -s -j6 test-all MEM=128M` 与 `make -s -j6 test-linux` 通过 |

## 尚未完成或仍受限的规划边界

这些项目没有通过伪造代码或扩大既有测试宣称已完成，保留为后续明确工作：

| 规划项 | 当前状态与证据 |
| --- | --- |
| 存储写入重排与扇区撕裂模型 | 已有 WAL 逐写入失败点注入、冷启动 11 个中断位置和损坏元数据拒挂测试（`test-cold`、`test_phase6.py`），但块设备仍是同步请求，没有在主机/驱动中实现写入重排、部分扇区写入（torn sector）或设备乱序刷新的确定性模型 |
| 固定到达速率尾延迟与外部网络 | 已有慢读者 HTTP、256 端口/8 进程 UDP 路由和 1/4/8 核 `test-scale` 端到端数据；尚未增加按固定请求间隔采样逐请求 p50/p99、连接数放大到更大规模以及公网 IPv6/NDP/外网 DNS 的可重复离线实验脚本。IPv6 当前仅支持回环 `::1`，不支持外部 IPv6 路由 |
| 附加组与完整身份语义 | 主组和有效组已保存并参与权限检查；`setgroups`/`getgroups` 尚未维护附加组表，`stat` 时间戳保持零，未实现 ACL、capabilities 或用户命名空间 |
| 来宾内编译 C 与自举 | 当前缓存只提供 musl 静态/动态运行库和 SQLite amalgamation，没有可嵌入来宾的 RV64 C 编译器、汇编器、链接器、头文件和构建驱动器；因此规划中的“来宾内编译一个 C 程序”和“用 MiniOS 构建自身”未完成，也没有以大目标为名降低上述功能验证标准 |
| SQLite 多进程与掉电保证 | 当前验证为单进程、禁用 WAL 的普通文件建表/提交/重开；`fcntl` 锁查询是单进程接受语义，不能据此推出多进程锁冲突、WAL 并发或真实掉电恢复正确 |

## 复现命令

```bash
make -s -j6 test-all MEM=128M
make prepare-linux
make prepare-sqlite
make -s -j6 test-linux
make -s -j6 check-format check-constants check-flow check-layers check-headers check-contracts
make -s tidy LLVM_BIN=/opt/llvm-23/bin
```

一次记录的 `make -s -j6 test-all MEM=128M` 结果为 75 个宿主测试、123 项串口检查和全部阶段自检通过；其中 8 MiB 实验输出 `virtual=2048 data=3 tables=1/5/5`，trace 512 次事件的一次采样为 `off/count/full ticks=199/614/665`（不同启动会有波动，测试只要求记录数/丢失数正确，不把计时当门槛）。`make -s -j6 test-linux` 在同一轮验证 Linux 与 MiniOS 1/4/8 核的 33 个案例全部一致，包含 `tty-ok`、`ipv6-ok`、`recycle-ok` 和 `sqlite-ok`。`test-scale`、`test-stress`、`test-cold` 可按 [limits.md](limits.md) 和 [services-storage-process.md](services-storage-process.md) 继续复测。SQLite 和 Linux 测试文件只通过准备脚本写入用户缓存，不把外部二进制纳入仓库。
