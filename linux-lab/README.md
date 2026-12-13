# RISC-V 64 双内核实验

## 先观察用户指令

在教材仓库根目录运行 `python3 scripts/book_touch.py --walk`。按[镜像准备说明](../docs/labs/observability/README.md)取得本地 Linux Image 后，运行下列命令。

```sh
python3 scripts/book_touch.py --linux "$IMAGE" --walk --sv39 --read-first
python3 scripts/book_linux_fixed.py --linux "$IMAGE" --walk
python3 scripts/book_fork.py --linux "$IMAGE"
python3 scripts/book_fork_span.py --linux "$IMAGE" --range 4095 2
```

自动实验根据用户 ELF 的符号停机，不需要 `vmlinux`。每次生成临时 initramfs。随书记录来自 Debian RV64 6.12.117 系列。可直接看[匿名页与固定读](../docs/labs/observability/samples/)和[创建子进程的实测记录](../docs/labs/fork/)。

## 另做上游 v6.6 的源码调试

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

## 课程内核和预置断点

在独立的 `lesson-20` 副本运行 `make build`，可从该目录启动 `qemu-system-riscv64 -machine virt -bios default -nographic -smp 1 -m 512M -kernel build/kernel.elf -gdb tcp:127.0.0.1:1234 -S`。另一终端加载同一份 `build/kernel.elf`，连接 1234，设置 `break mm::do_page_fault`。

本目录原有 `make debug-minios`、`make debug-linux` 使用未限定接口的 TCP 端口。上面的直接命令只绑定回环地址。`make gdb-minios` 与 `make gdb-linux` 在 GDB 分支会加载预设文件，LLDB 分支只连接客体。预设是多个主题的候选位置，按本次符号表择一使用。静态内联、不同版本或没有对应配置都可能让断点不可用。上游 v6.6 拆分页的入口可搜索 `split_huge_page_to_list`。匿名写缺页优先查 `do_page_fault` 和 `handle_page_fault`，与普通访问故障分开。

五个领域的阅读入口分别是[启动](../docs/linux_compare/01_boot_and_trap.md)、[内存](../docs/linux_compare/02_mm_vmscan_and_fault.md)、[调度](../docs/linux_compare/03_sched_sync_and_container.md)、[文件系统](../docs/linux_compare/04_vfs_fs_and_cow.md)和[网络与 I/O](../docs/linux_compare/05_net_epoll_iouring_ebpf.md)。
