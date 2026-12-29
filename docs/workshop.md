# 第 04 课 · 调度器怎样在符合条件的任务中选出下一个

把“谁可以运行”“选谁”和“怎样切换上下文”分开。前两个问题可以用固定输入在主机上验证。

## 按这个顺序读

1. [`kernel/include/sched/detail/fair_queue.hpp`](../kernel/include/sched/detail/fair_queue.hpp)　读 `virtual_delta` 的整数计算和队列锁约定。
2. [`kernel/src/sched/fair_queue.cpp`](../kernel/src/sched/fair_queue.cpp)　从 `enqueue` 到 `pick_next`，最后读 `detach`。
3. [`kernel/src/sched/sched.cpp`](../kernel/src/sched/sched.cpp)　查找实际加锁的位置，再跟随任务切换。
4. [`scripts/test_fair.py`](../scripts/test_fair.py)　把三个任务的虚拟时间画到同一条轴线上。

## 先判资格，再比虚拟截止时间

虚拟运行时间记录按权重折算后的 CPU 使用量。测试中的 slow、fast 都从 100 开始。两个 tick 的时间片折算成 `2 × 1024 × 基准权重 / 当前权重`。slow 用基准权重，增量为 2048，截止时间是 2148。fast 的权重翻倍，增量为 1024，截止时间是 1124。

本课简化规则给出的资格上界为最小运行时间加一个基准时间片，即 2148。第三个任务 future 的运行时间为 4000。即使把它的截止时间人为改成 0，也要先跳过它。最终选择 fast。这个反例可以区分“最早截止”和“在符合资格的集合里最早截止”。

## 队列没有拥有任务

`FairQueue` 借用任务内嵌的 `rq_link`。取走任务只摘掉链表节点并减少计数。工作窃取与本地选择都走 `detach`，否则负载可能越报越大。远端读取 `load_hint` 只为选择尝试对象，真正摘取要重新持锁检查。这个教学实现选择任务的成本与队列长度成正比。第 18 课会换资格计算规则。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_fair.py' -v
make -j4 test-p4
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。主机用例还会让任务重新入队，检查零权重回退、同截止时间的顺序和无符号上界。多核调度的实际执行次序会变，不要把某一种打印顺序当成断言。

## 合上代码再想一遍

若当前值为 `UINT64_MAX - 1`，再加 2048，直接相加会绕回一个很小的数。代码先算剩余空间并饱和到上界。没有候选时也不能对空指针调用 `detach`。

---

在仓库根目录执行 `git diff --stat course/lesson-03..course/lesson-04` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
