# 第 00 课 · 从固件交接到第一行可验证的输出

先分清三件事。固件给出参数，汇编建立能调用 C++ 的环境，C++ 解释数据并选择输出设备。

## 按这个顺序读

1. [`kernel/src/arch/riscv64/boot/entry.S`](../kernel/src/arch/riscv64/boot/entry.S)　从 `_start` 跟踪 `a0`、`a1`，找到清零区间和设置 `sp` 的指令。
2. [`kernel/src/init/kmain.cpp`](../kernel/src/init/kmain.cpp)　依次读 `start_runtime`、`inspect_dtb` 和关机调用。
3. [`kernel/include/init/dtb_probe.hpp`](../kernel/include/init/dtb_probe.hpp)　只借用固定前缀，自写 `memcpy` 把字节复制到对齐的局部数组。
4. [`kernel/src/lib/format.cpp`](../kernel/src/lib/format.cpp)　看 `parse_field` 怎样改动游标，`write_field` 怎样处理宽度。
5. [`kernel/src/lib/kprintf.cpp`](../kernel/src/lib/kprintf.cpp)　看接收端怎样把字符送给 UART 串口。

## 用两个数字贯穿启动过程

hart 是硬件线程。假设编号为 1，栈区起点为 B。每个 hart 预留 16384 字节，第二段的范围是 `[B+16384, B+32768)`。栈向低地址增长，所以初始 `sp = B+32768`。把编号直接乘容量会把这个 hart 的栈顶放到前一段。先检查编号再求地址，才不会给无效编号分配越界的栈。

固件给的是设备树地址。开头的四字节 `d0 0d fe ed` 按大端表示数值 `0xd00dfeed`。目标机按小端读取本地副本后还要换序。固定前缀可读是启动时对固件的假设，检查魔数不能证明所有节点都合法。第 02 课再读整棵树。

## 用输出错误反推接口

用 `lib::kprintf("[%5d]", -42)` 在纸上跑一遍。除十取余先得到 2 再得到 4，倒着填数组就有了 `42`。符号占一位，剩两格。空格放在符号前得到 `[  -42]`，换成 `%05d` 则得到 `[-0042]`。因此数字转换只负责数值，写字段时才决定符号和填充次序。位数由长度传递，数组里没有结尾零，不能用 `strlen`。`%s` 接受已终止的文本，才适合 `strlen`。

`Sink` 借用一个回调和上下文，主机测试把每个字节写进数组，内核把它发往 UART。二者使用同一份转换代码。单字段宽度上限 4096，防止异常格式串让串口不停输出。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_format.py' -v
python3 -m unittest discover -s scripts -p 'test_dtb_prefix.py' -v
make -j4 test-p0
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。先看主机的符号、最小负数、残缺格式和非对齐数据用例。再看 QEMU 的 DTB 验收。想逐指令观察时运行 `make debug`，QEMU 用 `-S` 暂停 CPU，默认 GDB 端口为 1234。在支持 RV64 的 GDB 中加载 `build/kernel.elf`，依次输入 `target remote :1234`、`break kmain`、`continue`、`info registers a0 a1 sp`。

## 合上代码再想一遍

如果缓冲区只有 3 字节，能存下两个字符和结尾零吗？能。换成 3 个原始字节则无需结尾零。先确认调用约定，再计算容量。

---

在仓库根目录操作。所有命令都针对本课的参考源码。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
