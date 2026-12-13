# 第 14 课　为什么编辑器选中了交互分支，内核却自动关机

> 配套教材第 14 章前半。使用 `lesson-14` 的构建规则，再对照 `lesson-15` 增加独立用户程序后的变化。完成后应能从同一份源码分别取得编辑器命令、实际构建命令和机器执行结果。

## 1. 先确认检查的是哪一次编译

在本版教材仓库根目录执行下列命令。依赖和各组实验的改动见[实验说明](../labs/exec/README.md)。脚本在临时副本展开两个标签，保留现有分支、磁盘和工作区。

```bash
python3 scripts/book_exec.py baseline
python3 scripts/book_exec.py database
python3 scripts/book_exec.py rebuild
```

第一组原样启动两课的四核测试。普通内核完成 Phase 9 自测后关机。打开 `kernel/init/kmain.cpp` 的末尾，找到 `MINIOS_INTERACTIVE_SHELL`。第 14 课交互分支运行内核 Shell，第 15 课换为用户态 Shell。预处理时就决定了哪一支会进入本次对象文件。

## 2. 从头文件追到完整命令

一份源文件及其展开后的包含内容构成一个翻译单元。对 `#include <fs/vfs.hpp>`，把名字依次接到 Makefile 提供的 12 个内核包含目录，实际找到 `kernel/fs/include/fs/vfs.hpp`。用户编译行另外使用 `-Iuser`。即使编辑器能跳到同名文件，也要核对本次解析使用的搜索顺序。

| 参数或文件 | 先检查什么 |
| --- | --- |
| `--target=riscv64-unknown-none-elf` | 用目标机的类型布局和指令，不能从编辑器所在机器推断 |
| `-march=rv64gc -mabi=lp64d` | 目标支持哪些指令，调用者和被调用者遵循什么约定 |
| `-mcmodel=medany` | 查看最终反汇编，寻找以 PC 为基准取得符号地址的指令 |
| `-ffreestanding` | 独立运行环境下由谁提供程序入口和运行时辅助函数 |
| `-nostdinc++` 与 `-nostdlib` | 分开追踪标准 C++ 头搜索路径与默认链接输入。本工程还直接调用 LLD |
| `.clangd` | 指定编译数据库位置，去掉仅在后端判断的栈帧警告，调整包含诊断 |
| `.clang-format` | 采用 LLVM 基础样式，缩进和制表宽度为 4。格式设置不会改变查找头文件的目录 |

内核还关闭异常和 RTTI，保留帧指针并要求报告大栈帧。单个函数的警告阈值为 2048 字节，任务的内核栈为 16 KiB。判断嵌套调用是否放得下，还要合计同时活跃的栈帧、陷入保存区和可能的中断开销。

## 3. 比对数据库和 Make 计划

`make compdb` 把 Makefile 变量交给 `scripts/gen_compdb.py`。脚本用 `shlex.split` 拆分参数，去掉 `-MMD -MP` 并补上交互宏。数据库的每项分别给出目录、源文件和参数数组。打开头文件时，clangd 可能需要借用相关源文件的命令。详见 [clangd 的命令选择规则](https://clangd.llvm.org/design/compile-commands)。

`database` 在没有构建产物的副本中取得 `make -n build` 输出，拼接续行，以源文件路径配对，按原始顺序检查编译参数。输出路径单独比较。

| 标签 | 内核 C++ | 用户 C++ | 比普通构建多交互宏 | 输出名有差异 |
| --- | ---: | ---: | ---: | ---: |
| `lesson-14` | 37 | 1 | 37 | 0 |
| `lesson-15` | 37 | 4 | 37 | 1 |

第 15 课为 `phase5_test.cpp` 生成的数据库输出名是 `user_phase5_test.o`，而规则写到 `user_phase5.o`。这不妨碍语法检查，却会影响按输出名查找对象。37 条内核命令都带有额外定义，本标签内核实际用这个宏控制分支的是 `kmain.cpp`。

在新导出的标签目录里，可以单独确认 clangd 使用的是哪一条命令。若在教材当前工作区执行，生成的就是当前版本的数据库。

```bash
make compdb
clangd --check=kernel/init/kmain.cpp --compile-commands-dir="$PWD"
```

查找 `Compile command from CDB` 和最终错误数。随书脚本分别对两课的 `kmain.cpp` 和第 15 课的 `hello.cpp` 做了这项检查，三次均为零错误。若在 VS Code 中看到两套互相矛盾的诊断，先确认诊断来源和工具链路径。Git 标签中有根目录的两份 Clang 配置，不保证携带个人编辑器设置。

## 4. 为什么改了变量没有重新编译

`rebuild` 在新副本先完成普通构建，保存 `build/kernel/init/kmain.o` 的完整字节。接着只改变命令行变量，再强制重建一次。

```text
changing only INTERACTIVE: same kmain.o
forcing rebuild: shutdown banner gone
make shell: temporary disk missing before guest launch
```

源码和依赖文件记录的头文件都没有变。改变命令行变量会影响下一次执行的编译命令，但这个标签的规则没有把配置内容作为单独的依赖。第二轮使用 `make -B build INTERACTIVE=1` 后，原先表示自测结束的字符串才从对象中消失。

**保护已有镜像。** 第 15 课 `shell` 规则先确保 `build/disk.img` 存在，再调用清理整个构建目录的 `clean`。重新建好程序不会自动恢复这块盘。第三行来自临时标记文件和启动点的存在性检查。手动操作请在教材根目录运行 `python3 scripts/book_exec.py live`，输入 `exit` 退出。实验数据随临时目录一起清理。

## 5. 沿着两次链接找字符串

第 15 课把用户源文件链接成独立 ELF，再经 `user_embed.S` 的 `.incbin` 把文件原样嵌入内核。运行 `python3 scripts/book_exec.py segments`。在本次构建的 `hello` 中，第一对取址指令如下。

```text
40000020: 00001517  auipc a0, 0x1
40000024: 3ad50513  addi  a0, a0, 0x3ad
```

第一步以自身 PC 加 4096，第二步再加 `0x3ad`，得到 `0x400013cd`。只读段的虚拟起点为 `0x40001000`，文件起点是 `0x2000`，所以应读文件 `0x23cd`。开头七字节 `1b 5b 31 3b 33 36 6d` 是颜色控制，之后才是 `[hello`。若本机数字不同，请以本次 ELF 程序头和反汇编为准。

**练习。** 修改一份临时副本中的 `hello.cpp`，预期哪几个目标会重建？先画依赖，再核对 Make 输出。用户目标及 ELF、包含它的汇编对象、内核 ELF 和导出的二进制都要更新。另一个用户程序 `ush.cpp` 无需重编。另读 [Linux 6.6 的编译数据库生成脚本](https://github.com/torvalds/linux/blob/v6.6/scripts/clang-tools/gen_compile_commands.py#L20)，比较从构建记录提取命令与本课手动拼接用户参数各需维护哪些输入。

## 6. 在一次性目录里验证依赖

下面的练习只向一次性副本追加注释。先从本版教材根目录启动一个子 Shell。退出子 Shell 后，原来的工作目录和变量保持不变。若要保留检查材料，请记下输出的临时目录。

```bash
(
    set -e
    work=$(mktemp -d)
    echo "$work"
    git archive -o "$work/source.tar" lesson-15
    cd "$work"
    tar -xf source.tar
    make -j4 build > first.log
    sleep 1
    printf '\n// dependency exercise\n' >> user/hello.cpp
    make -n build > plan.log
    grep -E 'hello.cpp|user_embed.S|user_ush.o|objcopy' plan.log
    make -j4 build > second.log
    make -n build
)
```

先比较 `plan.log` 与 `second.log`。前者只列计划，后者来自实际构建。链接内核时，命令里出现另一个目标的名字，不等于重新编译了那份源文件。找出带 `-c` 和 `.cpp` 的命令，检查编译了几个 C++ 文件。最后一次计划应不再列出新的编译命令。

再做一个预测。若在相同副本中改动 `user/syscall_user.hpp` 的时间戳，四个用户程序都依赖这个公共头，会同时触发重建。用户规则显式列出了这个依赖。内核一侧则还会读 `-MMD` 生成的 `.d` 文件。两条依赖来源需要分别检查。

**验收记录。** 留下一条得到文件路径的包含命令、一条 clangd 实际加载的参数、一条触发重编的依赖，以及一次切换配置后的机器行为。若编辑器和内核表现冲突，这四项足以先区分搜索目录、条件编译、旧产物和启动了错误映像几类原因。
