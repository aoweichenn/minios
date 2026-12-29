# 主线 c191b2c 审查修复与复测

2026-12-29 在 caw 验证。基线是 `c191b2c`，首轮代码截止 `78998a6`，第二轮截止 `710c099`，第三轮独立分支 `fix/main-review` 的代码和验收脚本截止 `d4c73ae`。文件系统三项续修截止 `9ab089a`，最新结果见文末。前三轮使用 Clang 22.1.8、QEMU 10.2.2、RV64GC、LP64D 和仓库的 C++20 freestanding 配置，启用 `-O2 -g -fcheck-new`。范围是主线完整内核，历史课次没有纳入本次测试。

在 `3955cf1` 上继续复查时又复现了九项行为问题。后续的文件身份、重定向、直接 I/O 及异步请求链修复见[主线一致性复查与验收](storage-consistency.md)。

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

## 首轮检查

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

## 续修与回归

以下各组均在同一主线基线上累积。编号 1–43 沿用报告，低优先级条目单独标注。带故障注入的断言只在相应测试配置中生效。

| 提交 | 对应报告 | 验证的行为 |
| --- | --- | --- |
| `e129959` | 30、低 9 | MiniFS 在 WAL 回放后扫描已分配但无链接的 inode。合成重启镜像先复现数据块和 inode 位图仍被占用，修复后同时验证位图和 inode 槽。拒绝超出单链接模型的计数。 |
| `610c9ad`、`004dfe6` | 8、33、低 3–4 | 复制完成或失败都保留源偏移。失败时只删除本次新建、身份一致且仍为空的目标。tmpfs 和 CowFS 均注入读取失败。CowFS 删除后，旧句柄可继续读写、截断和替换，重用同名文件不影响旧句柄或快照。 |
| `295e5de`、`97ce03d` | 3–4、15–16、27、37–38 | 截断和替换撤销缓存映射，重复写回保留后续写入。2 MiB 大页按 512 个子页登记，覆盖整页解除、拆分、克隆、回收和换入。反向映射分配失败时不发布新页，保留原交换槽或写时复制页。部分克隆失败也刷新父页表翻译。 |
| `8d4e629` | 25、39、低 13、17 | 子任务继承 PID、挂载命名空间和资源组。测试用真实用户程序检查父子可见 PID、等待和根目录边界，另测驻留页配额、释放和 CPU 计数。 |
| `1300755` | 12–13、低 2 | 路径查找返回持有引用的目录项。超过 128 个负目录项时优先回收未使用者，等 RCU 读者退出后释放。连续查询 384 个名字时保留仍被借用的项。 |
| `7172adf`、`78a1b93` | 23、27 | 提交队列持有文件引用，完成或取消后释放。后台工作要求数据区有所有者。注入工作线程栈分配失败，验证建队返回失败，并在同次启动中成功重试。 |
| `7c1feb1`、`53b682e`、`1ecdb8a` | 26、43、低 6–8、13–14 | 输出共用串口锁，读取前检查并固定目标映射，非阻塞取字节和复制期间持有地址空间锁。复核跨页复制失败、分段读取 procfs、任务栈范围及 VirtIO 超时计数回绕。 |
| `9e6cb2f` | 42、低 10–12 | DNS 和 HTTP 共用主机名校验，ARP 未命中时由网络线程负责有界重试。覆盖超长、空标签、连字符边界和网关通信。 |
| `95a20e8` | 低 5 | 两个 Shell 的内建命令暂存重定向输出，覆盖同文件重定向、追加、读失败保留旧目标、普通文件 `ls` 以及短写处理。 |
| `c92ae18`、`a33118c` | 9、28、43、低 3 | Linux ABI 可写已有文件。对照程序跨过 64 KiB 边界，读写追加描述符首次读取文件开头，随后写到末尾。四种文件系统验证空追加不改变偏移。见[复现实验](linux-abi.md)。 |
| `dfbacb2` | 36 | 先建立 512 等待 256 的关系，再让 4096 等待 512。验证提升传递给最底层持锁者，释放无关锁不丢失继承权重，两位持锁者最后各自恢复。 |
| `710c099` | 工程约定 | 分开处理目录项分配和检查。procfs 分段读按已读字节计算剩余容量，断言两段之和等于整次读取长度。 |

### 第二轮检查

在 `710c099` 上重新执行以下命令。宿主测试和串口检查分别统计，串口一项可能包含多个内核断言。没有把所有测试都重复计算成独立场景。

| 命令 | 结果 |
| --- | --- |
| `make -s -j6 check-format check-constants check-flow check-layers` | 格式、常量、条件和分层检查通过。分层工具检查 189 个源文件及头文件。 |
| `make -s tidy` | 89 个翻译单元通过，无未抑制诊断。保留原有 NOLINT。 |
| `make -s -j6 test-all MEM=128M` | 70 个宿主测试和 103 项串口检查通过，含两种 VirtIO 传输、重启回放、损坏镜像、交互式 Shell 和 HTTP。 |
| `make -s -j6 test-all MEM=4G` | 70 个宿主测试和 103 项串口检查通过。 |
| `make -s -j6 test-linux test-pressure test-reclaim test-boot` | Linux 对照 6/6，压力 12 项，回收 15 项均通过，关掉启动自测后也正常引导和关机。 |
| `make -s -j6 test-vma MEM=128M` | 14 项通过。 |
| `make -s -j6 test-smp SMP=8` | 8/8 个虚拟 CPU 上线。 |
| `make -s -j6 test-smp-wide` | 65/65 个虚拟 CPU 上线，跨机器字的处理器间中断通过。该目标只验证多核启动和中断。 |
| `git diff --check c191b2c HEAD` | 未发现空白错误。 |

另外用空目录排除旧对象和未跟踪文件的影响。执行下面的构建命令后，在同一目录运行上文“重复启动”的循环。1、4、8 核共 9 次均完成全部阶段自检。随后在此目录执行 `make -s -j6 test-all MEM=128M`，70 个宿主测试和 103 项串口检查再次通过。

```bash
set -eo pipefail
scratch=$(mktemp -d)
git archive 710c099 | tar -x -C "$scratch"
cd "$scratch"
make -s -j6 build
```

## 第三轮实现与回归

在 `fix/main-review` 上继续处理第二轮列出的限制。所有修改针对完整内核。前两轮数字用于追溯，下面只统计本轮实际运行的命令。

### 文件系统和内存

| 提交 | 修复和判据 |
| --- | --- |
| `5650fd6`、`0c56131` | [MiniFS 自检](../kernel/src/tests/filesystems.cpp)在日志头、数据、提交、原位写回、下一序号、清空日志头六处分别注入持久写故障。提交已落盘且设备仍不可写时，`fsync("/mnt")` 必须失败。解除故障后在原挂载上重试，逐字节比较恢复版本。[新目标复制测试](../kernel/src/tests/shell.cpp)逐个中断写入，检查名字完全缺失或指向完整内容。新文件的名字和数据一起发布，省去失败后再删除目标的第二笔写操作。 |
| `979539c`、`8d6c2f0` | 追加的读取、拼接和替换与普通写、截断互斥。4 个内核线程分别追加 16 个标记，按标记逐一计数。新的 musl 并发实验在修复前触发退出码 10，一条 `writev` 的内部缓冲区分块可能交错。修复后每个调用只固定一次文件引用，整条记录连续写入。 |
| `66cfc1a`、`fb0a208` | 用户 Shell 在 `fork` 前开始暂存标准输出，等外部程序成功退出并释放引用后才提交。[交互测试](../scripts/test_shell.py)运行 `hello` 的覆盖、追加以及无效 ELF，检查失败后旧目标仍存在。目录枚举按打开的文件保存快照，覆盖首批 64 项之后的目录变更、回到起点重读、失败与真正 EOF 的区分，以及用户 Shell 列出 70 项。 |
| `67c2fd5` | 共享页写回前撤销所有相关映射的写权限并刷新地址翻译。后续首次存储重新标脏，不增加驻留页计数。[共享页实验](../kernel/src/tests/reclaim.cpp)检查无修改的再次同步不增加写回次数，修改后用直接读取核对后备数据。 |
| `e254027`、`8250c01`、`1ce17d9` | 按任务注入第 N 次堆或整页分配失败，覆盖管道两端、临时文件、异步环、tmpfs 创建及缓存和直接读取。[复制分配实验](../kernel/src/tests/filesystems.cpp)覆盖 4 次堆分配和 4 次整页分配，逐次检查源和目标偏移、原内容、资源组内核字节及引用数，然后重试。原生系统调用保留 `-1` 约定，Linux 层保留已知的 `ENOMEM`、`EFBIG`、`ENOSPC` 等错误，后端没有细分原因时返回 `EIO`。 |

### 并发、设备和容器

| 提交 | 实现和判据 |
| --- | --- |
| `7c4e2c8` | RCU 每核序号的奇偶性表示外层读区是否活动。写者以加 2 保持奇偶性，等待原有读者退出。[多核自检](../kernel/src/tests/smp.cpp)固定嵌套读者并核对宽限期结束时的退出计数。旧实现也通过了这个调度顺序，原报告推测的完整竞态没有稳定复现。 |
| `9e07397`、`3fc690f` | [异步环自检](../kernel/src/tests/io.cpp)用 3 个提交者和 3 个收割者，在深度 8 的环上分别验证普通模式和后台轮询的 192 个请求。逐项核对编号恰好完成一次。另测链式取消、阻塞管道读写、UDP 接收和执行者睡眠时销毁。管道和套接字被其他读者抢先取走数据后会重新等待。 |
| `b422828`、`40c43ed` | 注入一次完成通知丢失。设备确认复位后再复用 DMA 内存，重新协商队列，再读回磁盘字节或检查网关往返。MMIO 两个版本和 PCI 块设备分别启动，PCI 使用独立镜像，重启恢复沿用原 MMIO 磁盘。 |
| `2b1bedb`、`b766aab`、`8250c01` | Linux 绝对路径支持创建、独占、截断和目录限制。文件表已满时先返回错误，避免先截断。静态 musl 实测线程创建、TLS、共享描述符、互斥锁、futex 等待与唤醒、超时、退出清零和整组退出。详见 [7 个对照案例和计算过程](linux-abi.md)。 |
| `0704f69`、`3e36386`、`2c5d703` | 每个容器使用独立 tmpfs 上层。私有目录支持创建、非空拒删、清空后删除。按分配者计入内核堆、栈、页表、私有文件页和管道。子任务退出后核对父任务仍持有的缓存，最后一个引用释放后核对资源组回收。 |
| `782ef3c`、`3fc690f` | 容器回环域隔离 TCP、UDP、ICMP 和端口分配。[网络自检](../kernel/src/tests/network.cpp)检查宿主和容器可绑定同一端口、UDP 第 65 个报文在队列满时丢弃、排空后恢复，以及 TCP 窗口重新打开。未注册的内存套接字单独检查确认范围、复位和重传、乱序队列释放。 |
| `8c0da7e`、`d4c73ae` | 新增 [test-stress](../scripts/test_stress.py)，每次检查 CPU 实际上线数、内核断言、重点串口标记、进程退出状态和超时。最后单独整理分配、摘链和用户复制操作，把它们从判断条件中拆出。 |

### 用干净目录复测

在修复分支执行下列命令。前两条 Make 命令检查实际工作树。随后从指定提交导出源码，其余构建都在新的空目录中完成。`test-linux` 使用已准备好的本地 Alpine 工具和内核缓存，准备方法见 [Linux 实验](linux-abi.md)。

```bash
set -eo pipefail
make -s -j6 check-format check-constants check-flow check-layers
make -s tidy
git diff --check c191b2c HEAD
scratch=$(mktemp -d)
git archive d4c73ae | tar -x -C "$scratch"
cd "$scratch"
make -s -j6 test-all MEM=128M
make -s -j6 test-all MEM=4G
make -s -j6 test-linux test-pressure test-reclaim test-boot
make -s -j6 test-vma MEM=128M
make -s -j6 test-smp SMP=8
make -s -j6 test-smp-wide
make -s -j6 test-stress STRESS_ROUNDS=5 MEM=128M
for round in 1 2 3
do
    make -s -j6 test-linux
done
```

| 验收 | 实际结果 |
| --- | --- |
| 格式、常量、条件、分层、空白 | 全部通过。分层工具扫描 191 个源文件和头文件。 |
| `tidy` | 90 个翻译单元通过，无未抑制诊断。工具报告 2 处已有的 `NOLINT`。 |
| `test-all` | 128 MiB 和 4 GiB 各通过 70 个宿主测试与 113 项串口检查。包括交互式 Shell、HTTP、VirtIO、重启恢复以及三类损坏镜像的拒挂检查。 |
| `test-linux` | 1、4、8 核各 7 个案例的输出和退出状态与 Linux 一致。另连续复跑三轮，9 次 MiniOS 启动的对照结果均一致。 |
| `test-pressure`、`test-reclaim`、`test-boot` | 压力 12 项、回收 15 项通过。关闭启动自测后正常引导和关机。 |
| `test-vma` | 128 MiB 下 14 项通过。 |
| `test-smp`、`test-smp-wide` | 8/8 和 65/65 核上线。65 核跨机器字 IPI 通过。这里只验证启动和处理器间中断。 |
| `test-stress` | 每轮使用 1、4、8 核各启动一次。5 轮共 15/15 次通过，每次使用新磁盘。逐次串口记录在导出目录的 `build/stress/`。 |

## 文件系统三项续修与复测

2026-12-29 从主线 `d4b9442` 建立 `fix/fs-review-final`。这一轮使用 Clang 23.1.8 和 QEMU 10.2.2。基线 `make -s -j6 test-all MEM=128M` 通过了 70 个宿主测试与 113 项串口检查。下面的故障是在补充回归用例后复现的。

### 16．写回错误如何报告

原先在缓存淘汰失败后，如果下次淘汰成功，旧句柄再调用 `fsync` 就看不到第一次失败。另一个用例在写回失败后调用 `invalidate_inode`，发现脏页被直接移除。

`5159057` 让 [页缓存](../kernel/src/fs/page_cache.cpp)记录每个 inode 最近一次写回失败的序号。独立打开的文件分别报告一次，`dup` 或 `fork` 共享同一份报告进度。两个同步点之间的多次失败合并报告。新打开的文件跳过历史错误。报告过的失败不会阻止下次同步成功。

`9ab089a` 区分了两种操作。`invalidate_inode` 在存在脏页、正在写回的页、被借用或映射的页时返回失败并保留整个缓存集合。只有销毁、截断和替换旧版本使用 `discard_inode`。非零截断先同步，失败时中止。[内核测试](../kernel/src/tests/filesystems.cpp)覆盖 tmpfs 首次回写分配失败、MiniFS 磁盘写入失败和 OverlayFS 后备文件转发，并在重试后读回数据。

### 30．提交后同步失败如何处理

`9b4bf26` 将 [三种结果](../shared/include/abi/file_result.hpp)从 MiniFS 传递到 VFS、原生系统调用以及内核和用户态 Shell。范围是复制、替换及重定向结束。此前一个已经提交的目标与未提交的目标返回相同的失败值。

| 返回值 | 目标状态 | 调用者操作 |
| --- | --- | --- |
| `-1` | 未发布，原目标保持不变或新名字不存在 | 保留源，排除故障后可重新执行 |
| `-2` | 已发布完整内容，仍需同步 | 保留源，执行 `fsync <目标路径>`。禁止重复追加 |
| `0` | 已完成 | `mv` 才可删除源 |

[断点测试](../kernel/src/tests/shell.cpp)依次中断创建新目标时的磁盘写入，核对返回值、日志状态、目标长度及跨页尾字节。在首次待同步的位置运行 `mv`，确认源仍存在。另对原目标追加一个字节，提交前每个断点都核对旧内容，提交后只重试同步，清除干净的页缓存后检查长度与内容。

另在 `git archive 9ab089a` 导出的一次性镜像验证用户态返回值。仅在复制和重定向结束系统调用期间，于 WAL 提交记录落盘后、原位写回前调用 `drivers::virtio_blk::set_crash_after_writes(1)`，系统调用返回前解除故障。插桩没有进入主线。使用 `make -s -j6 build INTERACTIVE=1 BUILD_DIR=build/interactive` 构建，按 `scripts/test_shell.py` 的方式用 128 MiB 和独立磁盘启动，依次输入以下命令。

```text
write /tmp/trial move-proof
mv /tmp/trial /mnt/trial
fsync /mnt/trial
cat /tmp/trial
cat /mnt/trial
write /mnt/append trial-
echo once >> /mnt/append
fsync /mnt/append
fsync /mnt/append
cat /mnt/append
poweroff
```

`mv` 和 `>>` 各提示一次目标已更新、同步待完成。前两次 `cat` 都输出 `move-proof`，最后一次输出 `trial-once`。三次 `fsync` 都未报错。

### 34．OverlayFS 删除长名字

原来 251 字节的名字能删除，252 和 255 字节的名字加上 `.wh.` 后超过 255 字节上限。`bca7715` 保留已有的短名标记。前缀放不下时，[OverlayFS](../kernel/src/fs/overlayfs.cpp)在 tmpfs 上层目录中保存原名，按完整字节串匹配。查询、目录合并和重建共用这条规则。记录随上层目录回收，不修改下层。

[内核测试](../kernel/src/tests/filesystems.cpp)验证仅有下层目录时的删除、同前缀同长度的不同名字、上层标记分配失败、上层删除失败后撤销标记、负缓存淘汰、目录枚举及同名重建。[用户态交互测试](../scripts/test_shell.py)验证三个长度边界。首次批量发送新增命令时串口接收队列溢出，改为逐条等待提示符，保留 30 秒总超时。

### 复测命令和实际结果

在修复分支执行静态检查，随后导出纯源码，避免复用工作树中的构建产物。

```bash
set -eo pipefail
make -s -j6 check-format check-constants check-flow check-layers check-contracts
make -s tidy
git diff --check d4b9442 HEAD
scratch=$(mktemp -d)
git archive 9ab089a | tar -x -C "$scratch"
cd "$scratch"
make -s -j6 test-all MEM=128M
make -s -j6 test-all MEM=4G
make -s -j6 test-linux test-pressure test-reclaim test-boot
make -s -j6 test-vma MEM=128M
make -s -j6 test-smp SMP=8
make -s -j6 test-smp-wide
make -s -j6 test-stress STRESS_ROUNDS=5 MEM=128M
```

| 验收 | 结果 |
| --- | --- |
| 静态检查 | 格式、常量、条件、193 个文件的分层检查、6 组 C++20 正反例和空白检查通过。`clang-tidy` 处理 90 个编译单元，仅有 2 处已有的 `NOLINT` 抑制。 |
| `test-all` | 128 MiB 和 4 GiB 各通过 70 个宿主测试和 117 项串口检查，另通过 Shell 交互、HTTP、设备与磁盘重启恢复测试。 |
| Linux 对照、压力、回收、启动、VMA | 1、4、8 核各通过 7 个 Linux ABI 对照案例。压力 12 项、回收 15 项、VMA 14 项通过。关闭启动自测后正常引导并关机。 |
| 多核 | 8/8 核和 65/65 核上线，65 核跨机器字 IPI 通过。1、4、8 核各 5 轮压力启动，共 15/15 次通过。 |

### 使用边界

- 写入缓存成功后仍需检查 `fsync` 的结果。只有看到待同步提示才按上述步骤单独重试同步。持续的设备故障可能使同步一直失败。`fsync <路径>` 打开已有目标，不创建文件。恢复期间应保持目标路径指向同一文件。
- 长名遮挡记录保存在当前支持的 tmpfs 上层。65 核测试仅验证启动和处理器间中断。
- 容器只有独立回环网络。共享镜像缓存由宿主承担。每个地址空间的驻留映射分别计费，内核小对象按分配尺寸类合计后折算成页。最后一个网络对象或缓存引用释放前，对应资源仍可能计费。
- 目录快照的内存随目录项数量增长。对同一打开文件回到起点后重新枚举才能看到后续变化。io_uring 支持并发提交和收割，同一环按顺序执行，普通文件请求开始后不可强制撤销。已经传输的字节按实际数量完成。调用者须在销毁环前停止其他提交和收割。
- Linux 兼容范围见[接口表](linux-abi.md)。所有运行结果来自 QEMU。重复运行不能穷举多核时序、所有内存分配点和所有断电位置，未做物理设备验收。
