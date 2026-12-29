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

`MEM=128M` 把 QEMU 内存设为 128 MiB。`BOOT_TESTS=0` 移除 `kernel/src/tests/` 中的课程探针及其启动调用，保留硬件初始化和构造函数探针。用 `make test-boot` 在临时磁盘和 128 MiB 内存上单独验收这条启动路径。第二个镜像不应出现 `tests::check_` 函数。只在默认模式下运行要求完整串口输出的 `test-all`。

再看 [IrqGuard](../kernel/include/arch/csr.hpp)。局部对象的析构时机决定中断何时恢复。写成临时对象会在本条语句结束时立刻析构。`[[nodiscard("…")]]` 让编译器在误丢弃时给出带原因的诊断。中断保护只作用于当前 hart。

## 第 02 课的主线

```cpp
const auto hardware = discover_hardware(dtb_pa);
mm::init(hardware.memory);
```

两行代码之间是最值得下断点的位置。第一行完成硬件描述的校验，第二行开始改变真实物理内存。中间的 `hardware.memory` 只保存值。切换页表后，即便固件那段地址已经失去映射，Buddy 也无需重新读 DTB。

| 顺序 | 阅读入口 | 这一层负责的决定 |
|---|---|---|
| 1 | [dtb.hpp](../kernel/include/mm/dtb.hpp) 与 [dtb_reader.cpp](../kernel/src/mm/dtb_reader.cpp) | 先检查头、块和剩余长度，再读取大端字段及有界字符串 |
| 2 | [dtb.cpp](../kernel/src/mm/dtb.cpp) | 解释节点路径和属性。失败返回具体错误，丢弃未完成的结果 |
| 3 | [layout.hpp](../kernel/include/mm/layout.hpp) 与 [memory_map.cpp](../kernel/src/mm/memory_map.cpp) | 维护页对齐、升序、互不相交且相邻已合并的半开区间 |
| 4 | [page_plan.cpp](../kernel/src/mm/page_plan.cpp) | 仅计算需要预留哪些页，失败时调用者丢弃计划，输入布局保持不变 |
| 5 | [page_index.cpp](../kernel/src/mm/page_index.cpp) 与 [buddy.cpp](../kernel/src/mm/buddy.cpp) | 在预留位置构造描述符，把可用页交给伙伴分配器 |
| 6 | [mm.cpp](../kernel/src/mm/mm.cpp) 与 [sv39.cpp](../kernel/src/mm/sv39.cpp) | 用已可用的 Buddy 分配页表，切换后检查映射，最后启动对象分配器 |

[分层配置](../.cpp-layers) 将固件解析头单独分层。例如在 `buddy.cpp` 包含 `mm/dtb.hpp` 会被 `make check-layers` 拒绝。将来从另一种启动协议得到相同的 `MemoryLayout`，页分配器可以沿用。这个检查覆盖源码中的直接包含与循环引用，无法证明运行时的调用关系或锁顺序。

### 哪些函数应该进入类

从自己能维护什么约束来判断。`MemoryMap::exclude` 需要同时保证数组与计数一致。它先在临时表中保留区间两侧的页，全部成功后才写回。因此打开一个缺口导致第 33 段时，旧布局仍完整。只读迭代器让使用者可以遍历，但无法绕过校验直接改写计数。

`NodePath::is_region()` 的判断只需要路径深度和分支，适合成员函数。`Tree` 保存本次遍历的工作状态。`parse_nodes` 还要协调令牌读取、字符串块和状态推进，让它作为文件内函数，参数会明确展示所有输入。`Tree` 在实现文件内可见，外部调用者只接触 `parse`。将来如果出现多个入口都能非法改变路径，优先收紧这个状态的写入口。

### 先区分三种数据，再选择长度算法

依据 [Devicetree 二进制格式](https://devicetree-specification.readthedocs.io/en/stable/flattened-format.html)，属性的有效长度不含对齐填充，外部块必须受长度约束。看 `read_property` 如何分开处理有效长度与游标步长。

- 已验证的本地 C 字符串可以调用 `strlen`。检查状态精确等于 `disabled` 时，比较长度包含结尾零字节。`disabled-test`、缺失结束符、结束符后多出字节均不满足该规则。
- 匹配 `memory@` 前缀时只比较前缀内容，后面还要允许地址字符。
- `reg` 是字节序列。先验证地址和长度所占的 cell 数及整组步长，再读取大端值。不能对它调用 `strlen`，也不能用后面的对齐填充补齐截断数据。

固件必须保证启动时传入的地址和整份数据可读。内核传入的是直映窗口剩余长度，它只能阻止越过窗口，无法证明每个地址背后都有物理内存。宿主机测试传入真实缓冲区长度。这里仅解析启动所需的设备树子集。

### 用 24 页解释三个集合

`ram` 保存真实 RAM，包含其中的保留页。`usable` 扣掉固件保留区和 DTB 等启动数据。`PagePlan::available` 再扣掉内核占用和页描述符。页描述符自身必须可寻址，不能再次作为空闲页分配，所以 Sv39 与 Buddy 使用不同的集合。

运行 `make test-dtb`。Python 在 128 MiB 的 QEMU 机器上修改固件描述，构造 8 MiB 空洞和新增 4 MiB 保留区。通过 [测试脚本](../scripts/test_dtb.py) 可以复算下表。

| 观察值 | 连续 RAM | 分段 RAM |
|---|---:|---:|
| 实际描述的 RAM 页数 | 32,768 | 30,720 |
| 页描述符字节数 | 1,572,864 | 1,474,560 |
| 页描述符占用的 4 KiB 页 | 384 | 360 |

每个 `Page` 的大小由 [page_descriptor.hpp](../kernel/include/mm/page_descriptor.hpp) 的断言固定为 48 字节。空洞消失的 2,048 个描述符恰好节省 98,304 字节，即 24 页。保留区仍有 RAM，所以仍有描述符。Buddy 受管页数减少 `2048 + 1024 - 24 = 3048`。内核映像大小会影响绝对页数，测试比较同一镜像两次运行的差值。另一项负例破坏 `reg` 长度，检查内核在进入 Buddy 前打印具体诊断。

这个组织方式借鉴 [Linux 物理内存模型中的 SPARSEMEM](https://docs.kernel.org/mm/memory-model.html#sparsemem) 对稀疏地址空间的处理思路。这里按合并后的 RAM 段分配连续描述符，按地址二分查找一段，再用页偏移定位。每段存储分别向上取整，最多 32 个区间，每段仍需找出一块足够大的连续空间。首个可容纳区间的策略有碎片限制，没有实现 Linux 的 section、热插拔或 vmemmap。当前物理直映窗口是 `[0, 128 GiB)`，链接布局要求内核位于第一段 RAM。

### 把 C++20 用到约束上

| 位置 | 写法 | 编译器替我们检查什么 |
|---|---|---|
| [atomic.hpp](../kernel/include/lib/atomic.hpp) | 变量模板偏特化、折叠表达式、`concept`、`requires` | `Atomic<T>` 只接收允许的类型。标志和指针支持交换，整数额外支持计数与位运算 |
| [memory.cpp](../kernel/src/tests/memory.cpp) | `requires` 表达式与 `static_assert` | 在编译期从调用方验证 `fetch_add` 是否可用 |
| [kmain.cpp](../kernel/src/init/kmain.cpp) | 指定成员初始化 | 读者能区分地址和长度。成员名与声明顺序由编译器检查，数值语义仍需测试 |
| [slub.cpp](../kernel/src/mm/slub.cpp) | `consteval` 与 `static_assert` | 尺寸表必须递增，能放下链指针，步长满足对齐且不超过一页 |
| [spinlock.hpp](../kernel/include/sync/spinlock.hpp) | 带原因的 `[[nodiscard]]` 与禁止复制的 RAII 守卫 | 误丢弃守卫会收到诊断，同一把锁不会因复制守卫而析构两次 |

`consteval` 要求调用在编译期求值，`constexpr` 函数也允许在运行期调用，`constinit` 约束静态对象的初始化时机。RAII 和变量模板早于 C++20。跟踪 `KmemCache::alloc` 的花括号，注意缓存锁在向 Buddy 申请整页前已经释放。RAII 保证离开作用域时解锁，作用域本身是否合适仍需要人设计。

### 如何验证自己的理解

1. `make check-contracts` 运行 [五组编译正反例](../scripts/check_cpp_contracts.py)。`-fsyntax-only` 让编译器检查语义而不生成目标文件，`-Werror` 将警告升级为错误。试着解释为什么 `Atomic<bool>::store` 能用，`fetch_add` 不在它的可用接口中。
2. `make test-host` 由 Python 驱动宿主机测试。[区间与规划用例](../scripts/test_page_plan.py) 用固定种子生成 400 次增删，以独立页集合逐步比对。两个相距 124 GiB 的 1 GiB 段只做地址计算，验证两块 12 MiB 的描述符分别装入两个 16 MiB 区间。这个用例不需要申请 128 GiB 内存。
3. `make test-dtb` 验证 QEMU 下固件输入和真实页表的协作。`make test-p2` 检查页分配回收、权限和对象分配。`make test-all` 还会回归本课包含的早期阶段。隔离逻辑测试和目标机集成验证的思路可对照 [Linux KUnit 用法](https://docs.kernel.org/dev-tools/kunit/usage.html)。
4. `make check-constants` 检查命名，`make check-format tidy` 检查排版与静态诊断。最后回到调用点，确认每一次失败后哪些状态仍然有效。工具无法替你做这一步。

## 继续追踪回收路径

读 [reclaim.cpp](../kernel/src/tests/reclaim.cpp) 的 `check_inherited_mappings` 和 `check_file_split`。先分别执行权限变更、触发缺页、查询物理地址，再判断写时复制是否成立。这样断点可以准确停在任意一个改变状态的操作上。失败的跨空洞权限变更必须保持左右两段原来的权限。用 `make test-reclaim` 单独运行回收压力场景。
