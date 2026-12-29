# 从调用者开始读代码

每次只追一条路径。先写下入口收到什么、成功后哪些状态改变、失败时哪些资源仍由原调用者持有。跑一个正常输入和一个边界输入，再回到实现核对。

## 把约定变成能复现的检查

| 命令 | 检查内容 | 还需要人判断的地方 |
| --- | --- | --- |
| `make check-flow` | 检查 `if`、`while`、经典 `for` 的条件和 `KASSERT` 第一参数。最多出现一个 `&&` 或 `||` | 词法检查不展开宏，也看不出函数有没有写操作。独立错误仍要分开 |
| `make check-layers check-headers` | 头文件是否可以独立编译，包含关系有无越层或环 | 模块之间传递的指针归谁所有 |
| `make check-constants` | 具名常量是否按项目约定书写 | 协议值和容量是否还散落在算法里 |
| `make test-host` | 在主机运行 Python 测试，包括检查器的多行条件、嵌套调用和字符串反例 | 目标机指令、中断和真实页表要交给 QEMU |
| `make -j4 test-all` | 最多四个并行构建任务，运行本分支已有课程的验收 | 一次通过不能证明所有调度顺序都安全 |
| `make check-format tidy` | 对照项目格式和 clang-tidy 配置执行静态检查 | 通过后仍要阅读调用点和失败路径 |

先看 [启动栈约定](../kernel/include/arch/config.hpp) 和 [汇编入口](../kernel/src/arch/riscv64/boot/entry.S)。一个 hart 的栈占多大由同一条定义决定。汇编在进入 C++ 前已经需要这个值，所以这里使用预处理器常量。

## 谁该在串口打印时钟信息

从 [timer.cpp](../kernel/src/arch/riscv64/trap/timer.cpp) 的 `on_tick` 开始看。硬件中断更新计数并安排下一次触发。[interrupts.cpp](../kernel/src/tests/interrupts.cpp) 在测试上下文读取计数，打印观察到的值。打印时间属于观察者，不能当作进入中断的精确时间。将来多个任务共用串口时，中断里的额外输出可能把一条用户命令的结果切开。

运行 `make test-boot`。它为 `BOOT_TESTS=0` 单独编译内核，使用 128 MiB 内存启动并验收正常关机。再运行 `make test-all`，观察默认模式下的断点、计时和回溯结果。关闭启动自测仍会执行 C++ 全局构造，后续课程也可能保留内嵌的用户程序。

## 物理内存与页表的单位

先读[内存工程导读](design.md)，再看 [sv39.hpp](../kernel/include/mm/sv39.hpp)。4 KiB 页内偏移占 12 位，每级索引占 9 位，一张页表有 512 项。一个一级叶项覆盖 `512 × 4096` 字节。PTE 的低 10 位则保存标志和软件位。页偏移、索引宽度和 PTE 标志位宽分别服务于三种操作。试着从这些量推出 `pa_to_pte` 的两个移位方向，再看 `pte_to_pa` 怎样反过来取地址。

## 从一个 hart 到多个 hart

对照 [SMP 初始化](../kernel/src/arch/riscv64/smp.cpp) 和 [SMP 验收](../kernel/src/tests/smp.cpp)。`make test-smp SMP=8` 指定八个虚拟 CPU。`make test-smp-wide` 则跨过第一个 64 位掩码的边界，可以追踪逻辑 CPU 编号怎样变成位图下标。先看上线条件，再看发出的 IPI 由谁确认。

## 调度器怎样表达约束

读 [sched.cpp](../kernel/src/sched/sched.cpp) 和 [scheduler.cpp](../kernel/src/tests/scheduler.cpp)。`copy_name(char (&dst)[Capacity], ...)` 通过数组引用推导实际容量，`requires(Capacity > 0)` 让接口明确需要留出终止字节。再看运行队列，画出任务状态、是否已入队、是否为空闲任务三项信息。记录从哪个分支开始持锁，离开作用域时谁释放锁。

## 从用户缓冲区到缺页

1. 从 [系统调用分发](../kernel/src/proc/syscall.cpp) 找到一次写入，再进入 [user_access.cpp](../kernel/src/proc/user_access.cpp)。外部地址要逐页检查，合法但尚未分配的页可以触发缺页处理。`UserAccessGuard` 将允许 S 态访问用户页的窗口限制在拷贝期间。
2. [vma.cpp](../kernel/src/mm/vma.cpp) 管理允许访问的区间。[page_fault.cpp](../kernel/src/mm/page_fault.cpp) 解释一次访问为什么失败。先根据 `scause` 得到所需权限，再查区间和页表。只读页发生写入时，还要区分写时复制与权限错误。
3. 在 [进程测试](../kernel/src/tests/process.cpp) 的 `measure_vmas` 处设断点。`make test-vma` 可以观察不同区间数量下的查询。`make test-pressure` 在小内存里反复创建、触碰和释放映射。
4. [elf.cpp](../kernel/src/proc/elf.cpp) 先检查程序头表的起点和单项大小，再用剩余字节除以单项大小求可容纳的项数。这样做可以在计算每个偏移前排除整数回绕。ELF 的头部用内核自己的 `memcpy` 读入对齐对象。

## 关闭描述符时谁释放对象

在 [fd_table.cpp](../kernel/src/fs/fd_table.cpp) 的 `close` 里，先在锁内移除表项，再在锁外归还文件引用。另一个描述符可能还指着同一个文件。沿 [vfs.cpp](../kernel/src/fs/vfs.cpp) 追踪路径和挂载，沿 [cache_io.cpp](../kernel/src/fs/cache_io.cpp) 追踪读写与同步。对照 [文件系统测试](../kernel/src/tests/filesystems.cpp) 的复制、关闭和空位复用。挂载失败测试使用临时磁盘，同时比较报错信息和磁盘元数据，避免把拒绝挂载误判成自动格式化成功。

## 追踪一次收包

沿 [VirtIO 网卡](../kernel/src/drivers/virtio_net.cpp)、[IPv4 输入](../kernel/src/net/net.cpp)、[TCP 输入](../kernel/src/net/tcp_socket.cpp) 追踪一个包。依次找出设备缓存容量、报文总长、头长、负载长。先确认本地端口，再匹配对端或选择监听套接字。[网络测试](../kernel/src/tests/network.cpp) 负责构造可重复的收发场景。

## 事件订阅的三个生命周期

在 [epoll.cpp](../kernel/src/fs/epoll.cpp) 里分别找订阅登记、加入就绪链表、取消订阅。删除时需要同时考虑正在执行的检查、等候队列里的回调和目标文件的引用。对照 [events.cpp](../kernel/src/tests/events.cpp)，观察一次事件何时从就绪队列移除。

## 背压和验证

先读 [io.cpp](../kernel/src/tests/io.cpp) 中队列已满的例子，区分能否提交、能否执行、能否取走完成项。再读 [bpf.cpp](../kernel/src/tests/bpf.cpp)，比较验证失败和程序运行失败。先执行一步，再检查它改变的状态，可以从第一条失败的断言确定出错位置。

## 在主机复现，在串口验收

[命令读取器](../shared/src/command.cpp) 对借来的可写缓冲区原地分词，参数指针仅在该行仍有效时可用。`echo "q;ok"` 应保留引号内的分号，`echo missing >` 缺少目标，必须拒绝。先运行 `make test-host`，再运行 `make test-shell BOOT_TESTS=0`。后者通过串口向交互内核发送输入，检查错误后仍能执行下一条命令。主机测试还会检查路径输出容量为零时是否保留哨兵字节。

## 将协议字节与设备分开

[dns.cpp](../kernel/src/net/dns.cpp) 负责收发、来源匹配和缓存。[dns_wire.cpp](../kernel/src/net/dns_wire.cpp) 只借用响应字节并按网络序解码。`Reader` 先检查剩余字节，再推进偏移。运行 `python3 -m unittest discover -s scripts -p test_dns.py`，观察[本机用例](../scripts/test_dns.py)怎样截短报文、跳过非地址记录，以及检查失败时输出仍为原值。这组测试无需访问外部 DNS。解码器跳过名称，不负责验证域名所有权。

## execve 的提交点

先读 [exec.cpp](../kernel/src/proc/exec.cpp) 的 `replace_image`。`PendingImage` 禁止复制，独占新地址空间。`prepare` 先装入程序，再通过新页表翻译地址，写入参数字符串和指针表。失败时析构函数销毁候选地址空间。`commit` 接管任务和寄存器现场，切换页表后才回收旧地址空间。这里的不可复制和析构责任可以直接从类型看出来。

[串口测试](../scripts/test_shell.py) 先检查 `hello first "two words"` 的参数，再执行一个文本文件，并检查后续命令仍能成功。前者检验参数经过分词和跨页表复制后的结果，后者检验子进程仍能报告装载失败。

## 释放锁以后还保留什么

在 [page_fault.cpp](../kernel/src/mm/page_fault.cpp) 的 `FileMapping` 中只保留文件、页偏移和标志。文件读取可能阻塞，所以退出锁的作用域后才访问缓存。重新获取锁后重新查找 VMA，利用 C++20 默认比较逐项复核。旧 VMA 指针不能跨过这段 I/O。比较相等只能说明这三个字段一致，文件对象的生存期仍由文件系统保证。

运行 `make test-reclaim`。在 [reclaim.cpp](../kernel/src/tests/reclaim.cpp) 查看直接回收、内存不足退出和后台写回。检查重新读盘的字节和缓存未命中次数，才能区分从磁盘恢复和仍然命中内存。

## 快照和写时复制

对照 [cowfs.cpp](../kernel/src/fs/cowfs.cpp) 与 [snapshots.cpp](../kernel/src/tests/snapshots.cpp)。创建快照后只改活动文件的一部分，核对两个版本的内容和块引用。这里共享的是文件块，进程写时复制共享的是物理页。比较两处何时加引用、何时分离、何时归还最后一个引用。

## 容器的独立约束

对照 [container.cpp](../kernel/src/proc/container.cpp) 与 [containers.cpp](../kernel/src/tests/containers.cpp)。分别确认命名空间中的 PID、根路径、内存限制和 CPU 配额。计数查询也要遵守保护容器表的锁协议。

## 用同一份 ELF 比较 Linux

`make test-lab` 检查 GDB 能否解析比较实验的断点。`make test-linux` 使用[已经准备好的本地 Linux 环境](linux-abi.md)，在两个系统中执行同一批 ELF，比较标准输出与退出码。样本包括裸系统调用、静态 musl、BusyBox 的四个命令。覆盖范围仅限这些程序实际经过的路径，不能由此推断任意 Linux 程序都能运行。
