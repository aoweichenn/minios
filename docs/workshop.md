# 第 18 课 · 把配额判定、资源记账和演示线程分开

先分别检查内存与 CPU 计数的语义，再跟踪父线程拥有的对象在子线程退出前为什么必须一直有效。

## 按这个顺序读

1. [`kernel/include/proc/container.hpp`](../kernel/include/proc/container.hpp)　区分 PID 视图、挂载视图和资源组。
2. [`kernel/src/proc/container.cpp`](../kernel/src/proc/container.cpp)　比较 `try_charge_memory`、`uncharge_memory`、`account_cpu`。
3. [`kernel/src/proc/container_demo.cpp`](../kernel/src/proc/container_demo.cpp)　沿 `run_container_demo`、`container_init_entry`、`wait_pid` 看谁拥有资源。
4. [`kernel/src/tests/containers.cpp`](../kernel/src/tests/containers.cpp)　找回绕反例和组数量复原的断言。
5. [`kernel/src/sched/fair_queue.cpp`](../kernel/src/sched/fair_queue.cpp)　对比第 04 课资格上界与本课的加权计算。

## 拒绝和饱和各解决什么问题

设容量为 `UINT64_MAX`，当前已经记账 1 页，再申请 `UINT64_MAX` 页。先相加会绕回零。先确认当前值没有超过上限，再比较申请量与 `limit-current`，才能拒绝请求并保留原值 1。两个判断的先后顺序也重要，先做减法可能发生下溢。

CPU 记账反映已经发生的消耗。剩余可表示范围不足时把计数饱和到最大值，再按配额判断节流。它不能像尚未批准的内存申请那样直接丢弃。队列的加权资格、锁的优先级继承和资源组的配额分别回答不同问题，测试也分开输出。

## 跟踪一次借用

父线程创建三个拥有者，把引用放进栈上的 `ContainerArg`。子线程利用这些引用建立当前视图，完成探测后发布结果并退出。父线程要等 `wait_pid` 返回才能让参数和三个拥有者离开作用域。提前返回会让子线程握着失效的栈地址。最后应只剩根组。

演示程序按课程代码主动检查路径和配额。这些机制展示资源管理思路，不足以作为运行不可信程序的隔离环境。

## 动手验证

```sh
make -j4 test-all
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`test-all` 包含本分支累积的检查。后面几课共用 Phase 9，要核对本课的专属输出。观察 `C1 EEVDF`、`C2 MCS` 和 `C3 Container`。锁的 tick 数会受调度和模拟器负载影响，单次读数不能支持固定倍数的性能结论。

## 合上代码再想一遍

上限为 16 页、已用 8 页，再申请 8 页应成功。下一页要拒绝。若内存上限设为 0，本实现按无人工上限处理，仍须防止整数回绕。

---

在仓库根目录执行 `git diff --stat course/lesson-17..course/lesson-18` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
