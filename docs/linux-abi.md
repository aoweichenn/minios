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
- `test-linux` 本身不访问网络。[Python 驱动](../scripts/test_linux.py)把三份静态 ELF 的 SHA-256 打到终端。它先把程序装进 initramfs 并启动 RV64 Linux，再把同一批文件嵌入实验内核启动 minios。两边都运行用户态代码。脚本核对案例名称、顺序、换行和退出码，串口的回车符会统一去除。详见 `build/linux/linux.log` 与 `build/linux/minios.log`。

| 程序 | 期望输出，均含末尾换行 | 退出码 | 可以发现的问题 |
| --- | --- | --- | --- |
| `/raw` | `raw-rv64` | 37 | 栈顶参数、寄存器保存、系统调用和退出状态 |
| `/musl` | `static-musl` | 0 | 辅助向量、`ENOENT`、软限制提至 2,048、复制到 1,024 号描述符、跨 64 KiB 的 `writev`、读写位置和追加 |
| `/busybox echo busybox-echo` | `busybox-echo` | 0 | 参数和标准输出 |
| `/busybox cat /tmp/abi/input` | `busybox-cat` | 0 | 按绝对路径打开并输出真实文件 |
| `/busybox ls -1 --color=never /tmp/abi` | `input` | 0 | 文件属性和目录项布局，`-1` 每行一项，`--color=never` 禁用颜色 |
| `/busybox sh -c 'echo busybox-shell'` | `busybox-shell` | 0 | `-c` 执行一条内建命令，使用浮点指令的代码能正常返回 |

### 怎样复核文件位置

[对照程序](../linux-lab/hello.cpp)的 `check_file_io` 使用两个系统各自提供的空文件 `/tmp/linux-sample`。

1. 用 `writev` 依次写入 65,537 字节和一个尾字节 `c`。预期写入 65,538 字节。只检查前 64 KiB 会漏掉第一段的最后一个字节 `b` 和第二段。
2. 用 `O_RDWR | O_APPEND` 重新打开，第一次读取应得到开头的 `a`。读后偏移是 1，此时写入 `d` 应追加到文件末尾。
3. 只读打开后一次请求 65,539 字节，比较整段数据与最后两个字节。任一步不符，程序返回 8。用 `make -s -j6 test-linux` 可同时检查两个系统的退出码和输出。

## 从入口跟到退出

1. `kernel/src/proc/elf.cpp` 加载 ELF64，记录程序头表。`kernel/src/tests/linux_abi.cpp` 中的 `make_stack` 构造 16 字节对齐的启动栈，依次放置 `argc`、`argv`、空环境和辅助向量。可以对照 [Linux 6.12 的 create_elf_tables](https://github.com/torvalds/linux/blob/v6.12/fs/binfmt_elf.c)。
2. 调度器按地址空间的 `linux_abi` 标志开启用户浮点状态。陷入内核时 `trap_entry.S` 按 `sstatus.FS` 保存并恢复 32 个浮点寄存器和 `fcsr`。旧的 288 字节布局扩到 560 字节，通用寄存器偏移不变。
3. `kernel/src/proc/syscall.cpp` 先区分课程 ABI 和 Linux ABI。`linux_abi::dispatch` 使用 [RV64 对应的通用系统调用号](https://github.com/torvalds/linux/blob/v6.12/include/uapi/asm-generic/unistd.h)，失败返回负的 errno。`stat` 结构长 128 字节，`st_size` 在偏移 48，参见 [asm-generic/stat.h](https://github.com/torvalds/linux/blob/v6.12/include/uapi/asm-generic/stat.h)。
4. 在 `proc::linux_abi::dispatch` 打断点，查看 `frame.regs[17]` 和 `frame.regs[10]`。在 `execute` 中看 `wait_pid` 取回的状态。程序输出位于 `[abi] begin` 与 `[abi] exit` 之间。

## 接口边界

| 接口 | 当前行为与缺口 |
| --- | --- |
| `openat`、`newfstatat`、`fstat` | 支持按绝对路径打开已有文件，读写和追加均按访问模式检查。`O_CREAT` 和 `O_TRUNC` 返回 `-EINVAL`，尚无完整相对路径、权限与时间戳语义 |
| `read`、`sendfile`、`getdents64` | 普通文件读取循环使用 512 字节缓冲区，遇到 EOF、短读或错误时停止，`sendfile` 仅支持向串口输出且未指定偏移，目录每批最多 64 项，目录未变动时可按已返回的项数继续读取 |
| `write`、`writev`、`ioctl` | 支持普通文件和串口，`writev` 最多接受 1,024 段。读写总量上限为 `0x7ffff000` 字节。标准输出和标准错误共用串口。`ioctl` 返回 `-ENOTTY` |
| `fcntl`、`prlimit64` | 支持 `F_DUPFD` 和当前进程的 `RLIMIT_NOFILE`，硬限制固定为 65,536 |
| `brk`、`mmap`、`munmap` | 仅支持课程堆和部分私有匿名映射，缺少动态链接器和完整映射标志 |
| `set_tid_address`、身份和信号 | 保存清零地址并返回当前 PID，正常退出时尝试写入 0。尚无 futex 唤醒。用户与组 ID 固定为 0。缺少完整信号、线程和作业控制 |
| 其他调用 | 未实现的编号返回 `-ENOSYS`。当前实验不覆盖外部命令、交互式 Shell、管道或任意 Linux 发行版程序 |
