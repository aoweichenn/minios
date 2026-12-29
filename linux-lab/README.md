# Topic E: 真 Linux 6.x (RISC-V 64) 双轨源码对照实验室

[静态 RV64 用户程序对照实验](../docs/linux-abi.md)在仓库根目录运行，使用汇编探针、静态 musl 程序和 BusyBox。参见 [HTTP、进程组与多核实验](../docs/services-storage-process.md)。

下方的源码调试实验独立于 `minios` 内核源码，提供同一套 **QEMU `virt` + OpenSBI + GDB/LLDB** 环境，让你将 `minios` 与真实 **Linux 6.x RISC-V 64 内核** 并排单步对照学习。

## 一、双轨调试速查

两个终端都从 minios 仓库根目录开始。在 `main` 或 `course/lesson-20` 上，使用 `make test-lab` 检查 GDB 能否在内核 ELF 中找到预设断点。

### 轨道 1　单步调试 minios

```bash
# 终端 1。-S 让 QEMU 在执行第一条指令前暂停，等待调试器连接。
make debug SMP=4

# 终端 2。-C 让 Make 读取 linux-lab 目录下的 Makefile。
make -C linux-lab gdb-minios
```

连接后可以在 GDB 中输入 `break _start` 和 `continue`，停在内核入口。GDB 目标会自动加载预设断点，LLDB 目标只负责连接。

### 轨道 2：单步调试真实 Linux 6.x RISC-V 内核
> 如已在 Docker / UTM Fedora VM (`fedora-kernel-lab`) 中编译好带 `CONFIG_DEBUG_INFO=y` 的 RISC-V 64 Linux 6.x `Image` 与 `vmlinux`：

1. 将编译产物放到 `linux-lab/artifacts/`：
   - `linux-lab/artifacts/Image`（压缩/未压缩 RISC-V 内核镜像）
   - `linux-lab/artifacts/vmlinux`（带 DWARF 调试符号的 ELF）
   - `linux-lab/artifacts/initramfs.cpio.gz`（最小 BusyBox 根文件系统）
2. 启动双轨调试：
```bash
# 终端 1：在 QEMU virt 启动真 Linux 6.x 并挂起 GDB stub (tcp::1235)
make -C linux-lab debug-linux

# 终端 2：挂载真 Linux vmlinux 符号并打上 5 大核心路径对照断点
make -C linux-lab gdb-linux
```

## 二、五大核心子系统对照指南

所有单步对照路径、数据结构映射与源码差异已沉淀至 `docs/linux_compare/`：
1. [01_boot_and_trap.md](../docs/linux_compare/01_boot_and_trap.md) — `start_kernel()` ↔ `kmain()`、陷入向量与 `TrapFrame`
2. [02_mm_vmscan_and_fault.md](../docs/linux_compare/02_mm_vmscan_and_fault.md) — `do_page_fault()`、`mm/vmscan.c`、`mm/rmap.c`、`mm/slub.c`、KASAN
3. [03_sched_sync_and_container.md](../docs/linux_compare/03_sched_sync_and_container.md) — EEVDF (`pick_eevdf`)、`qspinlock`/`MCS`、`rtmutex` (PI)、Namespace + Cgroup v2
4. [04_vfs_fs_and_cow.md](../docs/linux_compare/04_vfs_fs_and_cow.md) — `path_lookupat` (RCU-walk)、`jbd2` WAL、`btrfs` CoW 快照、`overlayfs`、`O_DIRECT`/`readahead`
5. [05_net_epoll_iouring_ebpf.md](../docs/linux_compare/05_net_epoll_iouring_ebpf.md) — `sk_buff` / TCP Reno、`eventpoll.c`、`io_uring` (Fixed Buffers / SQPOLL)、`kernel/bpf/verifier.c`

## 教材实验 · 匿名页与写时复制

从含教材脚本的 `main` 仓库根目录运行下列实验。

### 先观察用户指令

在教材仓库根目录运行 `python3 scripts/book_touch.py --walk`。按[镜像准备说明](../docs/labs/observability/README.md)取得本地 Linux Image 后，运行下列命令。

```sh
python3 scripts/book_touch.py --linux "$IMAGE" --walk --sv39 --read-first
python3 scripts/book_linux_fixed.py --linux "$IMAGE" --walk
python3 scripts/book_fork.py --linux "$IMAGE"
python3 scripts/book_fork_span.py --linux "$IMAGE" --range 4095 2
```

自动实验根据用户 ELF 的符号停机，不需要 `vmlinux`。每次生成临时 initramfs。随书记录来自 Debian RV64 6.12.117 系列。可直接看[匿名页与固定读](../docs/labs/observability/samples/)和[创建子进程的实测记录](../docs/labs/fork/)。

### 另做上游 v6.6 的源码调试

本节是需要自己构建同版镜像与符号的扩展练习。它使用 [anon_fault.c](anon_fault.c) 和串口 shell，和自动实验的 `touch.S` 不同。构建主机需有 Linux 上游 v6.6 独立源码副本、内核构建依赖、RISC-V GNU 交叉工具链和静态 C 库、支持 sh 的静态 RV64 BusyBox、cpio 与 gzip。不要把其他版本的符号配给 Debian 镜像。

在构建主机的教材仓库根目录操作。路径不含空白。以下命令会配置指定源码副本，打包会更新 `linux-lab/artifacts/` 中的三个同名文件。

```sh
K=/path/to/linux-v6.6
BB=/path/to/riscv64-static-busybox
export ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu-
make -C "$K" defconfig
"$K/scripts/config" --file "$K/.config" -e DEBUG_KERNEL \
    -d DEBUG_INFO_NONE -e DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT \
    -e BLK_DEV_INITRD -e RD_GZIP -e BINFMT_SCRIPT -d TRANSPARENT_HUGEPAGE
make -C "$K" olddefconfig
grep -E '^CONFIG_(DEBUG_INFO|BLK_DEV_INITRD|RD_GZIP)=y' "$K/.config"
make -C "$K" -j"$(nproc)" Image vmlinux
file "$BB"
bash linux-lab/pack-anon.sh "$K" "$BB"
gzip -dc linux-lab/artifacts/initramfs.cpio.gz | cpio -it
```

检查 `/init`、`/dev/console`、`/bin/busybox`、`/bin/sh` 和 `/bin/anon_fault`。若在另一台机器调试，复制同一轮的 Image、vmlinux 和 initramfs.cpio.gz。确保 GDB 也能找到对应的源码，必要时使用 `set substitute-path`。以下两个终端均从仓库根目录出发。

```sh
cd linux-lab
qemu-system-riscv64 -machine virt -bios default -nographic \
    -smp 1 -m 512M -nic none -kernel artifacts/Image \
    -initrd artifacts/initramfs.cpio.gz \
    -append "console=ttyS0 nokaslr rdinit=/init" \
    -gdb tcp:127.0.0.1:1235 -S
```

```sh
cd linux-lab
gdb-multiarch artifacts/vmlinux
```

在 GDB 中执行 `target remote 127.0.0.1:1235` 和 `continue`。回到串口，在 shell 执行 `/bin/anon_fault`，保存它打印的 PID、first、second。等程序进入读取输入的阶段。在 GDB 终端按 Ctrl+C，把下面示例的前三个数换成本轮实值。

```gdb
set $who = 37
set $lo = 0x3ff7abc000
set $hi = 0x3ff7abd000
break handle_page_fault
condition $bpnum regs->cause == 15 && (regs->badaddr == $lo || regs->badaddr == $hi) && ((struct task_struct *)$tp)->pid == $who
continue
```

串口再按一次回车。每次命中核对 `p/x regs->badaddr`、`p/x regs->epc`、`bt`，然后继续。两个故障地址应差 4096。若形参被优化，改用 `break *handle_page_fault` 在第一条指令处按 ABI 读 `set $r = (struct pt_regs *)$a0`，再检查 `$r->cause` 和 `$r->badaddr`。用 `echo $?` 检查 C 程序退出码。0 表示成功，1 为映射失败，2 为校验失败，3 为页长不符，4 为没有读到输入。

### 课程内核和预置断点

在独立的 `lesson-20` 副本运行 `make build`，可从该目录启动 `qemu-system-riscv64 -machine virt -bios default -nographic -smp 1 -m 512M -kernel build/kernel.elf -gdb tcp:127.0.0.1:1234 -S`。另一终端加载同一份 `build/kernel.elf`，连接 1234，设置 `break mm::do_page_fault`。

本目录原有 `make debug-minios`、`make debug-linux` 使用未限定接口的 TCP 端口。上面的直接命令只绑定回环地址。`make gdb-minios` 与 `make gdb-linux` 在 GDB 分支会加载预设文件，LLDB 分支只连接客体。预设是多个主题的候选位置，按本次符号表择一使用。静态内联、不同版本或没有对应配置都可能让断点不可用。上游 v6.6 拆分页的入口可搜索 `split_huge_page_to_list`。匿名写缺页优先查 `do_page_fault` 和 `handle_page_fault`，与普通访问故障分开。

五个领域的阅读入口分别是[启动](../docs/linux_compare/01_boot_and_trap.md)、[内存](../docs/linux_compare/02_mm_vmscan_and_fault.md)、[调度](../docs/linux_compare/03_sched_sync_and_container.md)、[文件系统](../docs/linux_compare/04_vfs_fs_and_cow.md)和[网络与 I/O](../docs/linux_compare/05_net_epoll_iouring_ebpf.md)。
