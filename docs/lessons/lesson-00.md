# Lesson 00：裸机启动底座（OpenSBI / entry.S / kernel.ld / UART / kprintf / DTB）

> - **Git 标签**：`lesson-00`
> - **核心文件**：`kernel/arch/riscv64/boot/entry.S`、`kernel/arch/riscv64/kernel.ld`、`kernel/arch/riscv64/include/arch/csr.hpp`、`kernel/arch/riscv64/include/arch/percpu.hpp`、`kernel/arch/riscv64/sbi.cpp`、`kernel/drivers/uart.cpp`、`kernel/lib/kprintf.cpp`、`kernel/init/kmain.cpp`
> - **对标 Linux 6.x 源码**：`arch/riscv/kernel/head.S`、`arch/riscv/kernel/vmlinux.lds.S`、`arch/riscv/kernel/sbi.c`、`drivers/tty/serial/8250/8250_early.c`、`init/main.c`
> - **本课验收命令**：`make clean && make build && make test`（注：在 `lesson-00` 标签下 `Makefile` 的验收目标为 `make test`；从 `lesson-01` 起新增了分阶段目标 `make test-p0`）

---

## 1. 为什么需要这一层？（问题与架构）

如果你只写过应用层 C++/Go/Java/Python，你可能觉得程序天生就从 `main()` 开始、`printf()` 天生就能打字、全局变量天生就是 `0`。其实这一切都是**操作系统 + C 运行时库（`crt0`/`libc`）**偷偷替你铺好的红毯。

现在我们要自己写操作系统，电脑刚通电时面对的是一片**"四无"荒原**：没有 `libc`（编译参数 `-ffreestanding -nostdlib -nostdinc++`），没有函数调用栈（连调用一个 C++ 函数都会崩溃），静态变量内存里全是垃圾值，屏幕上黑漆漆一片。

在进入代码前，先用 1 分钟建立 4 个零门槛硬件直觉：
- **CPU 特权级（M / S / U-Mode）**：把电脑比作一家银行。**M-Mode（机器态）**是金库总控（运行固件 **OpenSBI**，类似 PC 上的 BIOS/UEFI）；**S-Mode（监管态）**是银行行长（运行我们的操作系统内核 `minios`）；**U-Mode（用户态）**是普通客户（第 5 课的应用程序）。硬件强制低权限不能越级操作高权限资源。
- **寄存器（Registers）与 CSR**：CPU 内部自带 32 个 64 位超高速"草稿格"（通用寄存器），例如 `a0..a7` 负责传函数参数，`sp` 指向当前函数调用栈顶，`fp` 指向当前栈帧，`tp` 留给内核存每核指针；此外还有一组**硬件控制开关**叫 **CSR（Control and Status Registers）**，比如管中断开关的 `sie`/`sstatus`，必须用专门指令 `csrr`/`csrw` 读写。
- **MMIO（内存映射 I/O）**：软件怎么让串口芯片往屏幕打印字符？硬件设计师把串口芯片内部的几个控制寄存器直接"挂"到了特定物理内存地址上（比如 `0x10000000`）。CPU 往这个地址写一个字节 `'A'`，它不会进内存条，而是直接变成电信号从串口发到终端屏幕！
- **开机交接流程**：QEMU `virt` 虚拟主板通电后，先在 M-Mode 运行 OpenSBI（占 `0x80000000 .. 0x801fffff`）。OpenSBI 把我们的内核加载到 `0x80200000`，降权切到 S-Mode，并在 `a0` 里放好**当前 CPU 核号（`hartid`，RISC-V 把一颗硬件核心称为一个 Hart）**、在 `a1` 里放好**硬件清单表（DTB, Device Tree Blob）**的物理地址，然后跳进 `_start`。

```mermaid
flowchart LR
    A["QEMU 通电复位 (M-Mode 金库总控)"] --> B["OpenSBI 固件 (类似 BIOS @ 0x80000000)"]
    B -->|"切入 S-Mode, a0=核号 hartid, a1=硬件清单 DTB"| C["_start (entry.S @ 0x80200000)"]
    C --> D["关中断 / 清零 .bss / 划分每核 16KiB 栈 / fp=0"]
    D --> E["kmain (hartid, dtb_pa, stack_top)"]
    E --> F["初始化串口 UART -> 跑 C++ 全局构造 -> 绑定 tp(PerCpu)"]
    F --> G["查询 SBI 固件 / 校验 DTB 魔数 / 打印段布局 -> 干净关机"]
```

---

## 2. 核心数据结构与硬件协议

### 2.1 链接脚本 `kernel.ld`：给内核代码画"装修平面图"

平时编译程序时，链接器自动决定代码和数据放哪；写内核必须手写 `kernel/arch/riscv64/kernel.ld`，把编译产物分成 4 个经典的 **ELF 段（Section）**，并把 `_start` 精确钉死在 `BASE_ADDRESS = 0x80200000`（OpenSBI 约定的起跳地址），且**每段按 4 KiB（`ALIGN(4096)`）页对齐**，方便第 2 课按页施加硬件读写执行保护：

```text
物理地址
0x0c000000  PLIC 外部中断控制器 (MMIO 硬件窗口)
0x10000000  NS16550A UART0 串口芯片 (MMIO 硬件窗口)
0x80000000  OpenSBI 固件保留区 (2 MiB，S-Mode 内核不可触碰)
0x80200000  __kernel_start / __text_start
            ├── .text   : 机器指令代码（KEEP(*(.text.entry)) 确保 _start 在第 1 字节） [未来映射: R+X]
            ├── .rodata : 字符串常量 + C++ 全局构造函数指针表 .init_array (8B 对齐)     [未来映射: R]
            ├── .data   : 带非零初值的全局变量（如 int x = 42;）                        [未来映射: R+W]
            └── .bss    : 初值为 0 的全局变量（不占磁盘体积，启动时由汇编清零）
                          + .boot_stack（为最多 8 颗核各预留 16 KiB 启动栈，共 128 KiB）[未来映射: R+W]
            __kernel_end
```

### 2.2 OpenSBI 固件调用协议（`kernel/arch/riscv64/sbi.cpp`）

内核在 S-Mode 不能直接拨动 M-Mode 电源开关或底层时钟，需要向 OpenSBI "提工单"——这就是 **SBI 调用**：把扩展号（`eid`）放 `a7`、功能号（`fid`）放 `a6`、参数放 `a0..a5`，执行一条 **`ecall`（环境调用指令，相当于敲响上一级特权层的门）**，OpenSBI 办完后把 `{i64 error, i64 value}` 放回 `a0/a1`。关键扩展包括 `EID_BASE (0x10)`、`EID_TIME`、`EID_IPI`、`EID_RFNC`、`EID_HSM`、`EID_SRST`（关机/重启）。

### 2.3 每核控制块 `PerCpu` 与 `tp` 寄存器绑定（`kernel/arch/riscv64/include/arch/percpu.hpp`）

```cpp
struct alignas(CACHE_LINE_SIZE) PerCpu { // 64 字节对齐，防多核缓存互相干扰
    u64 hartid = 0;               // offset 0 : 硬件核心编号
    u64 cpu_index = 0;            // offset 8 : 内核逻辑编号
    u64 boot_stack_top = 0;       // offset 16: 本核 16 KiB 启动栈顶地址
    u64 irq_depth = 0;            // offset 24: 当前中断嵌套深度
    void *current_task = nullptr; // offset 32: 当前正在运行的线程 Task*
    u64 kernel_sp = 0;            // offset 40: 用户态陷入时要切换到的内核栈顶
    u64 user_sp = 0;              // offset 48: 用户态陷入时暂存的用户栈顶
    bool need_resched = false;    // 是否需要触发抢占调度
};
```

`init_percpu()` 把 `&g_percpus[cpu_index]` 存入 CPU 的 `tp` 寄存器。之后内核任何角落想查"我是哪颗核、我在跑谁"，只需一句 `arch::current_cpu()`——编译成单条读 `tp` 指令，零加锁！

### 2.4 DTB 设备树头部与 NS16550A 串口寄存器

- **DTB（`FdtHeader`）**：相当于主板附赠的一份二进制"硬件配置清单"（写明内存多大、有几颗核）。注意协议规定它采用**大端字节序（高位字节在前）**，而 RISC-V CPU 是小端序，因此读取 `magic`、`totalsize`、`version` 时必须经过 `bswap32()` 翻转字节，合法魔数为 `0xd00dfeedU`。
- **UART0（`BASE_ADDR = 0x10000000ULL`）**：通过偏移访问串口芯片内部寄存器：`REG_THR/REG_RBR (0x00)` 收发字节、`REG_IER (0x01)` 中断开关、`REG_FCR (0x02)` FIFO 开关、`REG_LCR (0x03)` 数据位/波特率锁、`REG_LSR (0x05)` 状态位（`LSR_TX_IDLE = 0x20` 为 1 表示发送缓冲区空闲，可以写入下一个字符）。

---

## 3. 关键代码逐段精读

### 3.1 `entry.S`：从裸机通电到进入 C++ `kmain()`（逐行白话注解）

下面逐行读懂 `kernel/arch/riscv64/boot/entry.S`（在 RISC-V 汇编里：`csrw` 写硬件控制开关，`mv` 复制寄存器，`li` 装入常数，`la` 取标签地址，`sd` 往内存写 8 字节，`bgeu` 无符号大于等于则跳转）：

```asm
.equ MAX_CPUS,        8      # 最多支持 8 颗 CPU 核心
.equ BOOT_STACK_SIZE, 16384  # 每颗核分 16 KiB (16384 字节) 独立栈空间

.section .text.entry, "ax"   # 放进 .text.entry 段，链接脚本保证它在 0x80200000 第 1 字节
.global _start
_start:
    # 1. 启动初期什么都没准备好，先把 S-Mode 中断开关全关掉，sscratch 清零（标记在内核态）
    csrw sie, zero           # 关闭所有 S-Mode 中断使能
    csrw sip, zero           # 清除挂起的中断标志
    csrw sscratch, zero      # sscratch = 0 是贯穿全内核的“正在内核态运行”不变量

    # 2. OpenSBI 把核号放在 a0、DTB 地址放在 a1；赶紧挪到 s1/s2 备份免得后面被覆盖
    mv   s1, a0              # s1 = hartid
    mv   s2, a1              # s2 = dtb_pa
    li   t0, MAX_CPUS        # t0 = 8
    bgeu s1, t0, .Lpark      # 若 hartid >= 8，直接去 .Lpark 死循环休眠（防御越界）

    # 3. 手动把 .bss 段全部刷成 0（C++ 规范要求未显式初始化的全局变量必须为 0！）
    la   t0, __bss_start     # t0 = .bss 起始地址（由 kernel.ld 导出）
    la   t1, __bss_end       # t1 = .bss 结束地址
.Lbss_zero_loop:
    bgeu t0, t1, .Lbss_zero_done  # 如果 t0 >= t1，清零完毕跳出循环
    sd   zero, 0(t0)              # 往地址 t0 写入 8 字节的 0（zero 寄存器恒为 0）
    addi t0, t0, 8                # 指针前进 8 字节
    j    .Lbss_zero_loop          # 跳回循环头
.Lbss_zero_done:

    # 4. 计算本核专属栈顶！注意：函数栈从“高地址向低地址”生长，所以 sp 要指向最高处
    #    公式：sp = __boot_stack_bottom + (hartid + 1) * 16384
    la   t0, __boot_stack_bottom  # t0 = 所有核栈区的底部基址
    addi t1, s1, 1                # t1 = hartid + 1
    li   t2, BOOT_STACK_SIZE      # t2 = 16384
    mul  t1, t1, t2               # t1 = (hartid + 1) * 16384
    add  sp, t0, t1               # 设置栈指针 sp —— 从这一刻起，终于可以调用 C++ 函数了！

    mv   fp, zero            # 帧指针 fp 清零，作为第 1 课调用栈回溯的“终点标志”

    # 5. 按 RISC-V C++ 调用约定装好前 3 个参数，正式跳入 C++ 世界！
    mv   a0, s1              # 第 1 参数：hartid
    mv   a1, s2              # 第 2 参数：dtb_pa
    mv   a2, sp              # 第 3 参数：boot_stack_top
    call kmain               # 调用 kmain(hartid, dtb_pa, boot_stack_top)

.Lpark:
    wfi                      # Wait For Interrupt：让 CPU 低功耗停机等待
    j    .Lpark
```

### 3.2 `kmain.cpp`：启动初始化三部曲与 `.init_array` 探针

进入 `kmain()` 后的前三步顺序极其讲究：
1. **`drivers::uart::init()`**：先配置 NS16550A 串口芯片（关中断 → 写 38.4k 波特率分频值 → 设 8N1 帧格式 → 清空并开启 FIFO），第一时间打通"黑匣子"日志通道；
2. **`run_global_constructors()`**：遍历链接脚本收集的函数指针表 `[__init_array_start, __init_array_end)`，手动调用所有 C++ 全局对象的构造函数。`GlobalCtorProbe g_ctor_probe` 会在构造时写入 `magic = 0xC0FFEE20ULL` 并用 `rdtime` 记录启动时钟滴答，用来向我们证明全局构造真的跑通了；
3. **`arch::init_percpu(hartid, hartid, boot_stack_top)`**：把本核 `PerCpu` 绑定到 `tp`。

随后 `kmain()` 打印 OpenSBI 版本与 5 大扩展探测结果、校验 DTB 魔数 `0xd00dfeed`、打印内核各段 4 KiB 对齐布局，最后调用 `sbi::shutdown()`（优先 `EID_SRST`，不可用则回退旧版 `0x08`）优雅关闭 QEMU。

### 3.3 `kprintf.cpp`：不依赖 `malloc` 的内核格式化输出

由于此时连堆内存（`kmalloc`/`new`）都还没写，`lib::kprintf()` 与 `lib::ksnprintf()` 共享一套纯栈上实现的 `vformat(Sink &sink, ...)`：通过 `Sink` 函数指针区分"往串口发（`uart_emit`）"和"往内存缓冲写（`buf_emit`）"，整数转字符串仅用 32 字节栈数组，对 `INT64_MIN` 专门采用 `static_cast<u64>(-(value + 1)) + 1ULL` 防有符号溢出 UB，并用 `IrqSpinLock g_console_lock` 保护串口不乱序。

---

## 4. 工程踩坑与设计权衡

1. **为什么编译必须指定 `-mcmodel=medany`，用默认 `medlow` 会链接失败？**
   `medlow` 假定程序所有地址都在 `0x00000000 .. 0x7fffffff`（2 GiB 以内），而我们的内核被 OpenSBI 加载在 `0x80200000`，刚好跨过 2 GiB 边界！`-mcmodel=medany` 改用相对于当前指令地址 `PC` 的偏移寻址（`auipc + addi`），只要内核自身不超过 2 GiB，无论加载在 64 位地址空间的哪儿都能完美运行。
2. **为什么链接脚本必须写 `KEEP(*(.text.entry))` 和 `KEEP(*(.init_array))`？**
   `Makefile` 开启了 `--gc-sections`（自动剔除死代码）。链接器如果发现 C++ 代码里没人直接调用 `.init_array` 里的表项，就会好心把所有全局构造函数全部删光！加上 `KEEP()` 就是告诉链接器："这块地盘禁止清理"。
3. **为什么要关掉一堆 C++ 特性（`-fno-exceptions -fno-rtti -fno-threadsafe-statics`）却保留 `-fno-omit-frame-pointer`？**
   - 异常和 RTTI 依赖庞大的标准库运行时，裸机内核里没有它，甚至在 `/DISCARD/` 里直接扔掉了 `.eh_frame*` 异常展开表；
   - 函数里的 `static` 局部对象默认会生成线程安全锁 `__cxa_guard_acquire`，裸机没有这个符号，必须用 `-fno-threadsafe-statics` 关掉；
   - 保留 `-fno-omit-frame-pointer` 是为了强制每个函数在栈上维护 `fp` 链，让第 1 课不需要任何调试符号就能打印出崩溃调用栈！
4. **为什么操作 UART 硬件地址时必须加 `volatile`？**
   观察 `uart.cpp`：`*reinterpret_cast<volatile u8 *>(BASE_ADDR + offset)`。编译器默认认为"内存里的数字只要我没改，就不会自己变"，在 `-O2` 优化下会把 `while ((reg(REG_LSR) & LSR_TX_IDLE) == 0)` 优化成只读一次然后永久死循环！`volatile` 就是警告编译器："这是硬件芯片，它的值随时会自己变化，每次都老老实实去读硬件！"

---

## 5. 与真实 Linux 6.x 内核源码对照

| 机制 | `minios` 实现 | Linux 6.x (RISC-V) 对应源码 | 忠实度与教学简化 |
| :--- | :--- | :--- | :--- |
| **裸机入口** | `kernel/arch/riscv64/boot/entry.S` (`_start`) | `arch/riscv/kernel/head.S` (`_start_kernel`) | OpenSBI 传参契约（`a0=hartid, a1=dtb_pa`）100% 一致；Linux 在 `head.S` 即建早期页表跳高半核，`minios` 拆到 Lesson 02 循序渐进。 |
| **链接脚本** | `kernel/arch/riscv64/kernel.ld` | `arch/riscv/kernel/vmlinux.lds.S` | 均强制 4 KiB 段对齐服务于 `W^X`；Linux 额外提供 `.init.text` 段在开机完成后回收内存。 |
| **Per-CPU 绑定** | `PerCpu` + `tp` (`arch/percpu.hpp`) | `tp` 指向当前 `task_struct` | 思路同源：将 `tp` 寄存器专供内核上下文实现 $O(1)$ 无锁访问。 |
| **SBI 封装** | `sbi::call()` (`arch/riscv64/sbi.cpp`) | `arch/riscv/kernel/sbi.c` (`sbi_ecall`) | 寄存器约定（`a0-a7`）与 `Ret` 返回结构完全遵循 RISC-V SBI v0.2+ 规范。 |
| **串口与日志** | `drivers::uart` + `lib::kprintf` | `8250_early.c` + `kernel/printk/printk.c` | 同为零堆分配格式化 + 锁串行化；Linux `printk` 额外配备无锁环形缓冲与异步刷盘线程。 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验

```bash
# 1. 切换到第 0 课标签，体验从裸机启动到干净关机（注：lesson-00 目标名为 test，lesson-01 起引入 test-p0）
git checkout lesson-00
make clean && make build && make test

# 2. 查看内核 ELF 的 4 个段布局（确认 .text 起始于 0x80200000 且 4 KiB 对齐）
make readelf
llvm-objdump -d build/kernel.elf | head -n 40
```

### GDB 观察点

在一个终端执行 `make debug`（QEMU 会在第一条指令前暂停等待调试器），另一个终端启动 GDB：

```gdb
target remote :1234
b _start
b kmain
c
# 1) 停在 _start：亲眼看看 OpenSBI 递过来的硬件参数
info registers pc a0 a1 sp sstatus
x/4wx $a1                 # 检查 DTB 头部：应看到 0xfeed0dd0（大端魔数 0xd00dfeed）

# 2) 继续运行到 kmain：验证每核 16 KiB 栈指针 sp 已就位且 fp == 0
c
info registers a0 a1 a2 sp fp
p/x __bss_start
p/x __init_array_start
```

### 思考题

1. 在 `entry.S` 里，为什么必须**先用汇编把 `.bss` 清零并设好 `sp`，再调用 `kmain()`**？如果偷懒放到 `kmain()` 开头再清零 `.bss`，可能会踩中什么坑？
2. 观察 `kmain.cpp` 开头的三步：`uart::init()` → `run_global_constructors()` → `init_percpu()`。如果某个 C++ 全局对象的构造函数里不小心调用了 `arch::current_cpu()`，会发生什么现象？调整哪两行顺序可以避免？
3. 为什么 NS16550A 串口芯片发送字符 `\n`（换行）时，`uart::putc()` 要自动在前面多发一个 `\r`（回车）？试着从老式打字机/串口终端光标移动的原理来解释。
