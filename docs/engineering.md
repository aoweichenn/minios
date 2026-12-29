# 从第 00 课开始的工程约定

## 先看资源规格

[回收、容量和 Linux 程序实验](limits.md#回收容量和-linux-程序实验)按课号列出可运行的命令和验证范围。

[Linux 6.12 对照表和边界实验](limits.md)列出了各项设置在哪一课出现、占用多少资源，以及如何改参数和复测。
默认 QEMU 内存为 4 GiB。第 03 课起默认启动 4 核，可以用 `make test-smp SMP=64` 单独验证大核数上线。

用 `make run MEM=128M` 或 `make test-all MEM=128M` 可以切换到小内存。第 02 课增加 `make test-dtb`，第 05 课增加 `make test-pressure`，详见[内存实验](limits.md#复现实验)。

## 先跟一条调用链

从 [entry.S](../kernel/src/arch/riscv64/boot/entry.S) 找到 `call kmain`，再去 [kmain.cpp](../kernel/src/init/kmain.cpp) 找 `init::start_runtime`。继续进入 [boot.cpp](../kernel/src/init/boot.cpp) 查看 `arch::init_percpu`。参阅[工程导读](design.md)。
按住 Ctrl 点击函数名，可以看到 [percpu.hpp](../kernel/include/arch/percpu.hpp) 里的声明。它告诉调用者要提供哪些参数、返回值可以用多久。
实际写 `tp` 的代码在 [percpu.cpp](../kernel/src/arch/riscv64/percpu.cpp)，每个核对应的数组也只在这个文件中可见。

[arch/config.hpp](../kernel/include/arch/config.hpp) 里的 `MINIOS_ARCH_SMP_HART_LIMIT` 同时决定启动栈的份数和数组长度。汇编文件扩展名是大写 `.S`，编译器先运行预处理器，可以读这个宏。`__ASSEMBLER__` 让汇编器跳过后面的 C++ 声明。

## 常量怎么命名

项目自定义的常量一律全大写，依次写 **项目名、模块名、特性名、功能名、用途**，用下划线分隔。复合词可以占多段。

例如 [mm/page.hpp](../kernel/include/mm/page.hpp) 里的 `MINIOS_MM_PAGE_SIZE_BYTES` 可以这样读。

| 项目名 | 模块名 | 特性名 | 功能名 | 用途 |
| --- | --- | --- | --- | --- |
| `MINIOS` | `MM` 内存管理 | `PAGE` 内存页 | `SIZE` 页大小 | `BYTES` 按字节计 |
| `MINIOS` | `ARCH` 体系结构 | `SMP` 多核 | `CPU` 处理器 | `LIMIT` 数量上限 |
| `MINIOS` | `DRIVERS` 驱动 | `UART` 串口 | `LSR` 线路状态寄存器 | `OFFSET` 寄存器偏移 |

用途优先写清单位或含义。例如 `BITS` 表示位数，`MASK` 表示位掩码，`EID` 表示 SBI 扩展编号。
同一数值只在定义处维护。汇编和 C++ 共用 `MINIOS_ARCH_SMP_HART_LIMIT`，C++ 用带类型的 `arch::MINIOS_ARCH_SMP_CPU_LIMIT` 引用它。

规则覆盖 `constexpr` 变量、枚举值、全局只读表、对象式宏、汇编 `.equ`、链接脚本中的数值常量和 Python 脚本的模块常量。
`constexpr` 函数和普通只读局部变量仍用 `snake_case`。工具链符号和 `MEM`、`SMP` 等命令参数保留原名。

`make check-constants` 检查项目名前缀、大写形式和至少五段非空字段。它按课程现有的声明写法扫描源码，每行只声明一个常量。
每段的含义由代码审查确认。`make test-all` 已包含这项检查。

## 加一个模块时怎么放

| 文件 | 负责的内容 |
| --- | --- |
| `kernel/include/drivers/uart.hpp` | 调用串口所需的函数声明和类型 |
| `kernel/src/drivers/uart.cpp` | 寄存器偏移、MMIO 地址、函数体和模块私有状态 |
| `kernel/include/lib/types.hpp` | 基础类型别名，例如 `u64`、`usize` |
| `kernel/include/lib/endian.hpp` | 编译期也能使用的字节反转函数 |
| `kernel/include/mm/page.hpp` | 页大小与页移位数 |
| `kernel/src/arch/riscv64/kernel.ld` | 链接地址、段顺序和链接符号 |

1. 先在 `kernel/include/<模块>/` 写出需要公开的最小接口。头文件要自行包含用到的类型，说明前置条件、所有权、失败语义和并发约束。
2. 在 `kernel/src/<模块>/` 写实现。只供本文件使用的常量、变量和辅助函数放进匿名命名空间。模板、常量表达式和需要内联的寄存器操作可以留在头文件。
3. 用 `#include <drivers/uart.hpp>` 引用。编译选项 `-Ikernel/include` 中的 `-I` 指定搜索根，因此别把 `kernel/include` 再写进 `#include`。
4. 把新 `.cpp` 加到 Makefile 的 `CXX_SRCS`。`-MMD` 让编译器记录源文件依赖的项目头文件，`-MP` 给这些头文件生成空目标。修改头文件后直接运行 `make` 即可。
5. 如果新增模块，在 `.cpp-layers` 声明依赖层级。数值较小的层不能包含较高层的接口。同层也不允许形成头文件循环。检查覆盖源码包含关系，无法证明运行时调用链无环。
6. 为新增行为补上测试。修复故障时先复现，再修改，最后跑全套回归。用单独的提交保存只改格式的变动。

## 如何验收

需要 GNU Make、支持 RISC-V 的 Clang/LLD、LLVM 工具、Python 3.9 及以上和带 OpenSBI 的 `qemu-system-riscv64`。测试只用 Python 标准库。若 LLVM 装在其他位置，可传 `make LLVM_BIN=/实际路径/bin test-all`。

| 命令 | 用途 |
| --- | --- |
| `make -j4 build` | 最多并发 4 个构建任务。生成带符号的 `build/kernel.elf` 和裸镜像 `build/kernel.bin` |
| `make compdb` | 按实际编译参数生成编辑器使用的 `compile_commands.json`。切课或改编译参数后重新生成 |
| `make test` | 检查当前阶段 |
| `make test-p0` | 单独检查第零阶段的 8 项启动日志 |
| `make test-host` | 模拟超时、错误退出和磁盘重启等情形，无需启动虚拟机 |
| `make check-layers` | 检查越层包含、私有路径与循环引用 |
| `make check-headers` | 对每个公开头文件单独做语法检查。`-fsyntax-only` 不生成目标文件 |
| `make check-format` | 以 `.clang-format` 为准检查格式，不修改文件 |
| `make tidy` | 用 `.clang-tidy` 中的静态分析规则检查当前编译单元。驱动里的固定 MMIO 和教学用故障注入等特殊访问在对应代码行标注原因 |
| `make test-all` | 构建并运行本课可用的所有阶段、宿主机测试和工程检查 |
| `make debug` | QEMU 以 `-S` 暂停在第一条指令前，`-gdb tcp::1234` 开放调试端口 |
| `make dump` | 把带源码和符号的反汇编写入 `build/kernel.asm` |

`python3 scripts/test_phase0.py build/kernel.elf` 可以直接复查已有镜像。唯一的位置参数是内核路径。
`QEMU` 可指定模拟器程序，`TIMEOUT_SEC` 控制每次自动启动的超时秒数。失败时先读串口末尾，再看缺少的断言。
每次测试都要求 QEMU 正常退出。即使之前已打印成功标记，内核崩溃或超时也会导致失败。


## 逐课学习

`course/lesson-00` 到 `course/lesson-20` 是本地重构分支。原始标签 `lesson-00` 到 `lesson-20` 保留作对照。
`git switch course/lesson-01` 切到第 01 课。`git diff course/lesson-00..course/lesson-01 -- kernel` 只显示两课之间的内核差异。
切课前先保存手写代码，切课后可用 `make compdb` 更新补全信息。

`make test-all` 验收当前工作区。`python3 scripts/check_course.py -j 6` 会依次将 21 个已提交的本地分支导出到临时目录，每课最多并发 6 项构建任务，然后运行 `make test-all`。不切换分支，也不读取未提交的改动。追加课号可缩小范围，例如 `python3 scripts/check_course.py 0 1 6`。
全课程验收需要 GDB 支持 RISC-V 和 QEMU 的 user 网络后端。

第 04 课的调度器采用原版第 10 课的唤醒修复。一个任务可能还在 CPU 上运行，就收到了另一个核的唤醒通知。此时只能标记它可运行，不能直接重复入队。对照 `Task::state_lock`、`on_cpu` 和 `on_rq` 阅读 `wake_up_task` 与 `finish_task_switch`。第 07 课的 TCP 回环收发会反复走这条路径。

第 03 课起使用 4 核。OpenSBI 可能选择不同的启动核，所以测试检查 `hartid` 和 `cpu_index` 是否一致且在 0 到 3 之间。

用户态程序使用 `user/include` 和 `user/src`，独立编译成 ELF，再由汇编嵌入内核。内核与用户态禁止互相包含头文件。

第 06 课起，`make test-p6` 在临时目录里按课号新建一块稀疏虚拟盘。第一次启动写入数据，第二次启动挂载同一块盘，校验读回的标记。测试结束自动清理，不修改交互磁盘。
第 06 课沿用第 07 课的文件系统缓冲区修复，避免多个 4 KiB 局部数组耗尽 16 KiB 启动栈。编译器会报告大于 2048 字节的单个栈帧，这个阈值不能保证整个调用链不会溢出。

网络测试使用 QEMU 用户网络和本机虚拟网关 `10.0.2.2`。即使只执行 `make test-p0`，模拟器也会提供当前内核所需的完整设备。

课程编号和测试阶段分开。Phase 0 到 9 描述核心子系统，从第 10 课起，新增的串口检查写在 `scripts/lesson.py`。`make shell` 使用 `build/interactive/kernel.elf`，普通自检使用 `build/kernel.elf`。`make clean` 保留虚拟磁盘。

`make utm` 使用 Python 打包交互内核。已有 `build/minios.utm` 时会拒绝覆盖。用 `python3 scripts/make_utm.py build/second.utm` 创建另一个包。默认串口测试覆盖小容量镜像，不能代替 UTM 大容量实验。

`make test-shell` 会等待交互提示符，发送 `echo uart-ok` 和 `poweroff`，检查回显和退出状态。

`make test-lab` 会用 GDB 从 minios ELF 离线解析调试预设的断点。真实 Linux 内核对照实验还需另行提供 [Linux 镜像和符号](../linux-lab/README.md)。
