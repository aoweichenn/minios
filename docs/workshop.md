# 第 11 课 · 什么时候可以把两个文件区间合并成一个 extent

把文件的逻辑块号和磁盘的物理块号分列。只有两边都连续，一条起点加长度的记录才能保持原先的映射。

## 按这个顺序读

1. [`kernel/include/fs/detail/minifs_layout.hpp`](../kernel/include/fs/detail/minifs_layout.hpp)　对照磁盘上的 `MiniExtent` 和 `ExtentHeader`。
2. [`kernel/include/fs/detail/extents.hpp`](../kernel/include/fs/detail/extents.hpp)　先看 `extent_array_lookup`，再看 `insert_extent` 的前向与后向合并。
3. [`kernel/src/fs/minifs.cpp`](../kernel/src/fs/minifs.cpp)　跟踪 `extent_insert_wal_locked` 从内联记录到叶块的变化。
4. [`scripts/test_minifs.py`](../scripts/test_minifs.py)　用两个槽位测试边界，避免依赖一块真正填满的磁盘。

## 逐行画出数组

插入 `10 → 90` 后有一条长度为 1 的记录。插入 `11 → 91`，两个维度都相邻，长度增至 2。再插入 `9 → 89`，起点向前移动，长度变成 3。此时 `entries=1`、`merges=2`。查找逻辑块 11 得到 `89+(11-9)=91`，查找 8 返回本实现的缺失标记 0。

现在把最后一个槽位给 `UINT32_MAX → 600`。计算右端点时如果在 32 位里加一，端点会绕回 0。先核对起点，再比较差值与长度，或者在更宽的类型里计算。继续插入无法合并的 `14 → 333` 应返回失败，计数与现有记录都要保持不变。

## 为什么参数是数组引用

`MiniExtent (&runs)[Capacity]` 保留了实际数组容量，模板可以在编译期限制其范围。磁盘里读出的有效条数仍是运行时输入，超过容量必须拒绝。这个设计把存储布局检查、数组算法和带日志的磁盘修改分开。MiniFS v3 借用了 ext4 的若干思想，磁盘格式由本项目定义。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_minifs.py' -v
make -j4 test-p6
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。主机先检查布局和最大逻辑块号，再看串口的 `minifs v3` 相关检查。定位故障时先分清是数组查找错误、节点拆分错误，还是重启后持久化错误。

## 合上代码再想一遍

把第二项改成 `11 → 95` 还能合并吗？不能。合并后按固定偏移会读到块 91，破坏原映射。

---

在仓库根目录执行 `git diff --stat course/lesson-10..course/lesson-11` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
