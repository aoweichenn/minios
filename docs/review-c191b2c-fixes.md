# 主线 c191b2c 审查修复与复测

2026-12-29 在 caw 验证。基线是 `c191b2c`，代码截止 `78998a6`。使用 Clang 22.1.8、QEMU 10.2.2、RV64GC、LP64D 和仓库的 C++20 freestanding 配置，启用 `-O2 -g -fcheck-new`。范围是主线完整内核，历史课次没有纳入本次测试。

## 怎样读这组修改

编号沿用主线审查报告。表里的测试只说明覆盖了所列行为。代码走查和运行结果分开记录。

| 提交 | 关联项 | 主要变化和验证重点 |
| --- | --- | --- |
| `a279abc` | 1、2、13、35、36、41 | 只对硬件中断增减深度，用户断点取指检查访问结果。切换后的任务由一个等待者回收。嵌套 PI 锁保留仍有效的权重提升。增加退出后的中断深度断言和嵌套锁测试。RCU 在读取本核状态前关中断，原报告推断的完整时序没有复现。 |
| `743017f` | 26 | MMIO v2 协商 VERSION_1 并读回 FEATURES_OK，失败时复位。QEMU 新增独立磁盘上的 v2 块设备和网卡启动测试。 |
| `512e3bd` | 23、24 | SQPOLL 对超过未收割请求数的等待直接返回。MiniBPF 在跳转汇合处对已赋值寄存器取交集，同一跟踪点的更新和执行互斥。新增空队列等待和分支赋值用例。 |
| `f7f96c7` | 17–21、27、42 | TCP 跟踪 FIN 和最后确认，限制在途字节，接收窗口重新打开时通知对端。UDP 限制队列并检查非零校验和。绑定检查地址重叠。HTTP 读取到完整头部。回环用例覆盖通配地址冲突、填满 32 KiB 后释放 1 字节、EOF 和最后一次 ACK。 |
| `a6e4154` | 39 | 容器实验分别验证内存或 CPU 配额为零，读取组内统计时持组锁。 |
| `ee52f2a` | 4–12、14–16、22、27–31、33、34、41、43 | VFS 固定对象引用，串行化同名发布，校验文件模式和截断结果。MiniFS 校验磁盘布局、检查日志暂存结果、重试最后关闭时的回收。OverlayFS 固定后备文件，CowFS 在回滚后重新检查名字。目录可分批读取，epoll 由事件或到期唤醒。新增磁盘故障、共享句柄、旧句柄、65 项目录、无效用户缓冲区和偏移检查。 |
| `78998a6` | 3、25、32、37、38、40 | 映射持有 inode 引用，克隆时保留 ABI，防止只读共享映射改为可写。换出时保留未拿到锁的反向映射。ELF 和初始栈登记驻留页和反向映射。KASAN 检查总长度及字段上限。测试覆盖映射拆分、克隆、解除、删除和 ELF 页数。 |

## 已运行的检查

在修复分支根目录执行。复跑时请把日志写到新的临时目录，避免覆盖已有文件。Make 的 `-j6` 允许 6 个构建任务并行，`-s` 隐藏命令回显。QEMU 的 `-smp` 才是虚拟 CPU 数，`-m` 指定虚拟机内存大小。

| 命令 | 结果 |
| --- | --- |
| `make -s -j6 check-format check-constants check-flow check-layers` | 格式、命名、控制流、分层和循环依赖检查通过 |
| `make -s -j6 test-all MEM=128M` | 四核通过，70 个宿主测试和 103 项串口检查 |
| `make -s -j6 test-all MEM=4G` | 四核通过，同样 70 个宿主测试和 103 项串口检查 |
| `make -s -j6 test-linux test-pressure test-reclaim test-boot` | 6 个 Linux 对照的输出及退出码一致。压力测试 12 项、回收测试 15 项通过。关闭启动自测仍可正常引导和关机 |
| `make -s -j6 test-vma MEM=128M` | 14 项通过，包含 64、1024 和 16384 段映射的计时检查 |
| `make -s -j6 test-smp SMP=8` | 8 个 CPU 全部上线 |
| `make -s compdb && git diff --name-only c191b2c -- '*.cpp' \| xargs -P4 -n1 /usr/bin/clang-tidy -p .` | 47 个变更的 C++ 翻译单元通过，无未抑制诊断。保留已有的 NOLINT |
| `git diff --check c191b2c HEAD` | 无空白错误 |

两次全量测试均覆盖旧版和新版 VirtIO、重启持久性、WAL 回放、组数不一致、WAL CRC 错误和未知超级块。后三种异常镜像均拒绝挂载，超级块、日志区和首个组描述符块保持原样。

### 重复启动

1、4、8 核各执行 3 次，9 次均通过。此处使用内存盘。带 VirtIO 磁盘和网卡的验证由上面的全量测试完成。检查串口内容是因为内核 panic 后 QEMU 也可能正常退出。

```bash
set -e
logs=$(mktemp -d)
for cpu in 1 4 8; do
    for trial in 1 2 3; do
        log="$logs/boot-$cpu-$trial.log"
        timeout 35 qemu-system-riscv64 -machine virt -bios default -nographic -smp "$cpu" -m 128M -kernel build/kernel.elf >"$log" 2>&1
        grep -Fq 'All Phases 0..9 self-checks PASSED!' "$log"
        if grep -E 'PANIC|\[FAIL\]' "$log"; then exit 1; fi
    done
done
```

### 逐个提交重新构建

每次用空目录解包，7 个代码提交都能独立编译并完成单核启动自测。

```bash
set -eo pipefail
scratch=$(mktemp -d)
for rev in $(git rev-list --reverse c191b2c..78998a6); do
    mkdir "$scratch/$rev"
    git archive "$rev" | tar -x -C "$scratch/$rev"
    (
        cd "$scratch/$rev"
        make -s -j6 build >build.log 2>&1
        timeout 35 qemu-system-riscv64 -machine virt -bios default -nographic -smp 1 -m 128M -kernel build/kernel.elf >boot.log 2>&1
        grep -Fq 'All Phases 0..9 self-checks PASSED!' boot.log
    )
done
```

## 仍需区分的边界

- **MiniFS 的持久性**。提交记录落盘、原位置尚未写完时，需要先回放。此时复制仍报告失败，移动保留源文件。最后一次关闭失败后的回收队列在内存中，每次创建前重试一项。断电后的孤儿 inode 扫描尚未实现。
- **文件映射和回收**。本轮验证了引用的取得和释放。已安装的共享映射与后续截断、重复脏页写回之间的完整一致性还没有穷尽验证。2 MiB 大页已有 RSS 记账，整页换出及完整反向映射仍未覆盖。
- **调度和容器**。PI 处理同一任务持有多把锁的直接提升，未实现跨任务的链式传递。命名空间和资源组仍由同步演示持有，尚未接入通用 fork 继承、VFS 隔离和系统级配额。
- **课堂接口**。io_uring 仍要求调用方保留借出的文件和缓冲区。Linux ABI 保留只读文件、串口输出和单任务边界。目录游标按可见项计数，并发增删期间没有快照保证。
- **其余低优先级项**。负目录项容量回收、复制失败时删除新建空目标、完整 Shell 重定向和短写处理、任务栈回溯、设备忙等超时和二次初始化没有全部完成。测试未覆盖所有分配失败位置、设备拒绝协商的硬件行为和所有多核运行顺序。
