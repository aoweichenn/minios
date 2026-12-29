# 从启动入口读懂一次工程重构

先打开 [kmain.cpp](../kernel/src/init/kmain.cpp)，找到 `init::start_runtime(hartid, boot_stack_top)`。函数返回后，调用者可以输出日志、访问已构造的全局对象，也可以通过 `tp` 找到当前核。只看调用处就能说出这三项保证，是这次拆分的目的。

## 从寄存器到 C++ 对象

| 观察位置 | 进入时已知什么 | 离开时能依赖什么 |
|---|---|---|
| [entry.S](../kernel/src/arch/riscv64/boot/entry.S) | 固件传入 hart 编号和设备树地址 | 栈已经可用，BSS 已清零，可以调用 C++ 入口 |
| [boot.hpp](../kernel/include/init/boot.hpp) 与 [boot.cpp](../kernel/src/init/boot.cpp) | 启动核只调用一次 | 串口可用，构造函数执行完毕，当前核绑定完成 |
| [percpu.cpp](../kernel/src/arch/riscv64/percpu.cpp) | 提供合法且唯一的索引 | `tp` 指向该核的静态记录，数组在文件内可见 |

留意顺序。当前实现先遍历 `.init_array`，再调用 `arch::init_percpu`。因此全局构造函数不能提前调用 `current_cpu()`。若一个构造函数需要读取当前核信息，把这一步放入绑定后的显式初始化阶段。这个例子用到了 [C++ Core Guidelines F.2](https://isocpp.github.io/CppCoreGuidelines/CppCoreGuidelines.html#Rf-logical) 的单一逻辑操作原则。每拆出一个函数，都应能说清它完成的动作和前置条件。

### C++20 的第一个实验

```cpp
constinit PerCpu g_percpus[MINIOS_ARCH_SMP_CPU_LIMIT]{};
```

`constinit` 要求静态初始化。即使以后有人给 `PerCpu` 添加构造函数，编译器也会检查这个要求。启动后仍能写入 `hartid`。对照 [boot.cpp](../kernel/src/init/boot.cpp) 的 `GlobalCtorProbe`，它需要在运行时读时钟，所以需要实际执行构造函数。C++ 初始化规则、链接脚本保留构造函数表、汇编清零 BSS 共同决定对象能否正确使用。

运行 `make -j4 build`，其中 `-j4` 允许最多四个构建任务并发。用 `llvm-nm -C build/kernel.elf` 查看符号，`-C` 把 C++ 符号解码为可读名称。运行 `make test-all`，观察串口中的构造函数和 `PerCpu` 两项检查。编译器可能内联函数，符号表不保证保留每个源代码函数。

内核使用 `-std=c++20` 启用语言特性，`-ffreestanding` 选择独立运行环境，`-nostdinc++` 停止搜索默认 C++ 标准库头文件，`-nostdlib` 禁用编译器驱动的默认启动文件和库。链接步骤由项目显式调用链接器。项目保留编译器提供的基础 C 头和架构原语。用 `llvm-nm -u build/kernel.elf` 查看未定义符号，用 `llvm-readelf -d build/kernel.elf` 检查动态依赖。两者都无法单独证明源码从未使用标准库，仍需一起检查编译和链接命令。

## 陷入路径和测试路径

在 [kmain.cpp](../kernel/src/init/kmain.cpp) 找到 PLIC、`arch::trap::init()`、`arch::timer::init()`。这是建立硬件状态的路径。[interrupts.cpp](../kernel/src/tests/interrupts.cpp) 再检查向量、执行 `ebreak`、等待时钟中断并打印调用栈。时钟测试会临时打开中断，检查结束时关闭中断。测试开始前记录旧的 `stvec`，才能比较安装前后的值。

对照以下命令。默认构建包含课程启动探针。第二次构建在 `build/no-boot-tests/` 单独生成对象文件，防止沿用另一套编译选项。

```sh
make test-all
make -j4 build BOOT_TESTS=0
llvm-nm -C build/no-boot-tests/kernel.elf
make run BOOT_TESTS=0 MEM=128M
```

`MEM=128M` 把 QEMU 内存设为 128 MiB。`BOOT_TESTS=0` 只移除 `kernel/src/tests/` 及其启动调用，保留硬件初始化和构造函数探针。运行 `make test-boot` 可独立验收 128 MiB 下的启动和关机。第二个镜像不应出现 `tests::check_` 函数。只在默认模式下运行要求完整串口输出的 `test-all`。

再看 [IrqGuard](../kernel/include/arch/csr.hpp)。局部对象的析构时机决定中断何时恢复。写成临时对象会在本条语句结束时立刻析构。`[[nodiscard("…")]]` 让编译器在误丢弃时给出带原因的诊断。中断保护只作用于当前 hart。
