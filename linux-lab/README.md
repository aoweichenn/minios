# Topic E: 真 Linux 6.x (RISC-V 64) 双轨源码对照实验室

[静态 RV64 用户程序对照实验](../docs/linux-abi.md)在仓库根目录运行，使用本目录的两个示例程序。

下方的源码调试实验独立于 `minios` 内核源码，提供同一套 **QEMU `virt` + OpenSBI + GDB/LLDB** 环境，让你将 `minios` 与真实 **Linux 6.x RISC-V 64 内核** 并排单步对照学习。

## 一、双轨调试速查

两个终端都从 minios 仓库根目录开始。先切到 `course/lesson-20`，使用 `make test-lab` 检查 GDB 能否在内核 ELF 中找到预设断点。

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
