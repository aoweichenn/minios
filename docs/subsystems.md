# 从调用者开始读代码

[第 08 课实验 · 用同一根管道区分电平触发和边沿触发](workshop.md)

每次只追一条路径。先写下入口收到什么、成功后哪些状态改变、失败时哪些资源仍由原调用者持有。跑一个正常输入和一个边界输入，再回到实现核对。

## 把约定变成能复现的检查

| 命令 | 检查内容 | 还需要人判断的地方 |
| --- | --- | --- |
| `make check-flow` | 检查 `if`、`while`、经典 `for` 的条件和 `KASSERT` 第一参数。每个判断最多两个逻辑子句 | 可识别赋值、自增减和清单中的短路写操作。宏展开和清单外的副作用要另查 |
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

## 按分支查实验

在仓库根目录运行 `git show course/lesson-08:docs/workshop.md` 可以直接阅读已提交的讲义，不用切换工作区。替换两位课号即可查看对应版本。下表只列截至本课已经引入的内容。

| 课号 | 实验 | 关注点 |
| --- | --- | --- |
| 00 | 从固件交接到第一行可验证的输出 | 先分清三件事。固件给出参数，汇编建立能调用 C++ 的环境，C++ 解释数据并选择输出设备。 |
| 01 | 沿一次断点陷入找回下一条指令 | 用同一个 `sp` 追踪两类信息。陷入帧保存某一瞬间的寄存器，函数帧记录一次普通调用。 |
| 02 | 从 16 个 reg 字节推导可分配页 | 把解析分成三道检查。先证明字节可读，再解释节点含义，最后计算分配器真正能接收的区间。 |
| 03 | 把稀疏 CPU 集合拆成可发送的 IPI | 第 02 课得到 CPU 信息，本课把编号转换成固件能识别的目标。重点是区分编号上界、在线数量、选中数量和已响应数量。 |
| 04 | 调度器怎样在符合条件的任务中选出下一个 | 把“谁可以运行”“选谁”和“怎样切换上下文”分开。前两个问题可以用固定输入在主机上验证。 |
| 05 | 先验证 ELF 加载计划，再向用户地址空间写入 | 文件偏移、用户虚拟地址、物理页框是三种不同的地址。先标单位和可读范围，再看谁负责出错后的回收。 |
| 06 | 一次创建文件必须怎样结束事务 | 把目录项、inode 和预写日志放在同一条时间线上。成功路径要可重放，失败路径要能让下一笔事务继续。 |
| 07 | TCP 收到的字节应该交给谁 | 网络报文可能一次只交付应用数据的一部分。先弄清队列接受了几个字节，再检查处理过程中谁还持有 socket 引用。 |
| 08 | 用同一根管道区分电平触发和边沿触发 | 把“管道里有数据”和“本次等待返回一个事件”画成两列。事件队列保存的是订阅的就绪通知，字节仍在管道中。 |
