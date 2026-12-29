# 第 14 课 · 让编辑器看到和编译器相同的目标平台

从一个假报错定位构建环境。桌面编译器和 RV64 内核可能使用不同的头文件、目标架构、宏和语言模式。

## 按这个顺序读

1. [`Makefile`](../Makefile)　对比 `CXXFLAGS` 与 `USER_CXXFLAGS`，找出 `compdb` 和 `check-ide` 的依赖顺序。
2. [`scripts/gen_compdb.py`](../scripts/gen_compdb.py)　跟随 `compile_arguments`、`build_entries` 和 `publish`。
3. [`scripts/check_ide.py`](../scripts/check_ide.py)　查看它实际从 JSON 读出并核对的项目。
4. [`scripts/test_compdb.py`](../scripts/test_compdb.py)　观察空格路径、重复输入和发布中断时的旧文件。
5. [`scripts/check_flow.py`](../scripts/check_flow.py)　区分语法外形和函数真实副作用。

## 手工检查一个翻译单元

翻译单元是经过预处理后交给编译器的一份源文件。打开生成的 `compile_commands.json`，分别找内核和用户程序。`--target=riscv64-unknown-none-elf` 选择目标，`-std=c++20` 选择语言版本，`-ffreestanding` 指明独立运行环境，`-nostdinc++` 禁用默认 C++ 标准库头路径。`-I` 添加指定头目录，`-c` 编译单个源文件。用户程序不能借用内核私有头目录。

假设目录名为 `kernel api`。直接按空格拆分 `-I"kernel api"` 会变成两个参数，解析带引号的参数后应只得到一个。另一个反例是同时传入相对路径和指向同一文件的绝对路径。规范化以后应拒绝重复项，避免编辑器随机选取配置。

## 把工具本身也当作软件测试

写数据库时先生成同目录的临时文件，成功后再替换。单元测试故意传入无法序列化的对象，要求旧 JSON 可读，目录里没有残留的临时文件。`check-ide` 会复核源文件集合和关键参数，无法保证所有编辑器插件都按预期工作。`check-flow` 可以报告清单内的短路写操作，任意函数的业务副作用还要靠代码审查判断。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_compdb.py' -v
make -j4 check-ide
make check-flow check-format tidy
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。`check-ide` 先生成数据库，检查输出应包含匹配的翻译单元数量。`check-format` 检查格式，`tidy` 按仓库启用的规则分析代码。它们不会替代运行时验收。

## 合上代码再想一遍

如果代码能编译，但编辑器找不到头文件，先看哪三项？先看数据库中是否有该源文件，再检查工作目录和头文件搜索路径。最后核对编辑器实际加载的是哪一份数据库。

---

在仓库根目录执行 `git diff --stat course/lesson-13..course/lesson-14` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
