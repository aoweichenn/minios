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
