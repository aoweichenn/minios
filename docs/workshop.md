# 第 03 课 · 把稀疏 CPU 集合拆成可发送的 IPI

第 02 课得到 CPU 信息，本课把编号转换成固件能识别的目标。重点是区分编号上界、在线数量、选中数量和已响应数量。

## 按这个顺序读

1. [`kernel/include/arch/cpu_set.hpp`](../kernel/include/arch/cpu_set.hpp)　看编号如何定位到一个机器字和其中的一位。
2. [`kernel/include/arch/detail/hart_groups.hpp`](../kernel/include/arch/detail/hart_groups.hpp)　在 `visit_hart_groups` 里分别找到过滤、组装掩码、调用发送器的位置。
3. [`kernel/src/arch/riscv64/smp.cpp`](../kernel/src/arch/riscv64/smp.cpp)　把 `send_groups` 的两个回调代回去，看广播与跨核刷新共用的部分。
4. [`scripts/test_hart_groups.py`](../scripts/test_hart_groups.py)　主机用数组记录回调参数，无须启动其他核。

## 计算一次跨越两个边界的广播

IPI 是一个硬件线程通知另一个硬件线程的中断。假设编号上界是 130，在线集合为 `{0,1,63,64,129}`，当前核为 1。按 64 位一组演算。每组的 bit 0 对应本组的起始编号。

| 组起点 | 排除自己后剩余的编号 | 掩码 |
| --- | --- | --- |
| 0 | 0、63 | `0x8000000000000001` |
| 64 | 64 | `0x1` |
| 128 | 129 | `0x2` |

回调执行 3 次，选中目标 4 个。最后一组只有两位合法。若写成 `1ULL << 64`，移位量等于类型位数，C++ 行为未定义。把位号限制在组内就不需要这种运算。

`requires` 让编译器检查两种回调能否按约定调用。主机注入“记录参数”，目标机注入实际发送操作。这个约束不能证明在线状态稳定，也不能保证对端已经刷新地址转换缓存。使用远程刷新时仍要看具体固件调用的返回约定。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_hart_groups.py' -v
make -j4 test-smp SMP=8
make -j4 test-smp-wide
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。`SMP=8` 覆盖此次启动的核数。`test-smp-wide` 使用单独的宽配置目录，创建 65 个 hart 以跨过第一个机器字。后者对主机资源要求较高。

## 合上代码再想一遍

如果在线的只有编号 0 和 129，按在线数量循环两次会漏掉谁？129。还要记住本课假设逻辑编号等于 hartid，换平台时先核实这个映射。

---

在仓库根目录执行 `git diff --stat course/lesson-02..course/lesson-03` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
