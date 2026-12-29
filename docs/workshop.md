# 第 16 课 · 让一个交换槽从预订安全地走到释放

内存回收同时涉及页面内容、存储位置和引用计数。先把一个槽位的合法状态画全，再跟踪真正的内存压力。

## 按这个顺序读

1. [`kernel/include/mm/detail/rle.hpp`](../kernel/include/mm/detail/rle.hpp)　用字节数组推演压缩与解压，暂时忽略页表。
2. [`kernel/src/mm/vmscan.cpp`](../kernel/src/mm/vmscan.cpp)　找 `SlotState`、`swap_write`、`swap_read` 和 `swap_free_slot` 的转换。
3. [`kernel/src/tests/reclaim.cpp`](../kernel/src/tests/reclaim.cpp)　观察未写先读、重复写和最后一个引用释放后的读操作。
4. [`user/src/phase5_test.cpp`](../user/src/phase5_test.cpp)　找到 `check_reclaim`、`consume_pages` 和 `verify_earlier_pages`，区分父子进程的责任。

## 先看 4096 个字节

游程编码用一字节次数配一字节数据。单次最多 255 个相同字节。每隔 256 字节换一个值，一页共有 16 组，每组拆成 255 和 1 两段，合计 `16 × 2 × 2 = 64` 字节。输出区少一个字节也必须报告失败。解压时检查记录成对、次数非零、输出不越界、最终长度恰好匹配。最后一对后面跟着半条记录仍要拒绝。

## 再看槽位

| 原状态 | 操作 | 预期 |
| --- | --- | --- |
| 空闲 | 分配槽 | 已预订，有引用，内容尚不可读 |
| 已预订 | 第一次成功写入 | 持有压缩数据或原始页框 |
| 已有内容 | 对同一槽再次写入 | 拒绝，原引用仍有效 |
| 已有内容且有两份引用 | 释放一次 | 另一方仍能读回 |
| 仅余最后一份引用 | 再释放一次 | 回收对应存储，回到空闲 |

用枚举区分互斥状态后，回收函数可以根据状态决定释放哪种资源。这个实现的后备空间也有容量限制。把不可压缩的页放进另一个内存页框不会凭空创造可用内存。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_rle.py' -v
make -j4 check-user-probes
make test-reclaim
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。`check-user-probes` 用 `-fsyntax-only` 编译可选场景，不链接也不运行。`test-reclaim` 在 128 MiB 客户机里让子进程尝试逐页写入 160 MiB，周期性检查旧页。验证直接回收、后台回收和内存不足时父进程能收回子进程并继续执行。

## 合上代码再想一遍

为什么不直接在父进程里写满内存？父进程是结果观察者。保留它才能检查子进程的终止原因、等待回收以及后续写时复制是否正常。

---

在仓库根目录执行 `git diff --stat course/lesson-15..course/lesson-16` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
