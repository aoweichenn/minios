# 第 12 课 · 从一行串口输入到一次完整写入

沿着输入、解析、命令选择、执行和回显走一遍。串口驱动只处理字节，命令的参数约定应该能脱离硬件单独测试。

## 按这个顺序读

1. [`kernel/src/drivers/uart.cpp`](../kernel/src/drivers/uart.cpp)　找到接收中断和读取字符的入口。区分设备送来的字节与编辑完成的命令行。
2. [`shared/src/command.cpp`](../shared/src/command.cpp)　从 `Reader` 出发，看分号怎样分开命令，命令参数怎样引用输入缓冲区。
3. [`shared/include/abi/builtins.hpp`](../shared/include/abi/builtins.hpp)　读 `Builtin` 和 `Registry`，找到命令名、最少参数、帮助和动作的关系。
4. [`shared/include/abi/options.hpp`](../shared/include/abi/options.hpp)　比较 `head_options` 对完整选项和缺失参数的处理。
5. [`shared/include/abi/shell_io.hpp`](../shared/include/abi/shell_io.hpp)　分别检查 `join_arguments`、`write_all` 和 `copy_stream` 的返回值。
6. [`kernel/src/shell/shell.cpp`](../kernel/src/shell/shell.cpp)　从 `exec_single` 回到具体动作，看看哪些工作依赖内核。

## 手算一条四字节输出

输入 `echo a b`，要求把结果组织成 `a b` 并追加换行。两个字母、一个空格、一个换行是 4 个有效字节。若还要作为 C 字符串传给后续代码，容量至少为 5。测试让 4 字节的数组失败、5 字节的数组成功，并检查返回长度仍为 4。写给文件时使用有效长度，不能把末尾零也写进去。

下一步验证短写。假设要写入 5 字节，底层每次最多接受两个。正确的偏移依次为 0、2、4，剩余量依次为 5、3、1。返回 0 说明没有进展，不能一直重试。读到 EOF 后还要检查同步操作，失败不能报告复制完成。

## 让编译器检查两端的接线

`Registry<Actions>` 以模板参数绑定实际处理函数。元数据只登记一次，名称、补全和帮助就能使用同一份表。表里的空动作有明确的“结束会话”语义。查找失败是另一种结果。第 15 课让用户态也实现动作接口，共享参数规则的同时保留权限边界。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_shell_contracts.py' -v
make -j4 test-shell
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。主机用例还会解析 `head -n 7 file` 和参数缺失的 `head -n`。QEMU 跑写入、读取、长路径与错误输入。可在交互模式逐条输入，观察哪一步第一次改变了文件。

## 合上代码再想一遍

为什么不能把 `Reader` 产生的参数指针留到下次读行？它们借用当前缓冲区。下一轮行编辑会复用存储，异步任务若要保留参数就需要独立副本。

---

在仓库根目录执行 `git diff --stat course/lesson-11..course/lesson-12` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
