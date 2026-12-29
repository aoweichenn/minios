# 第 09 课 · 完成队列满时，异步请求能否继续执行

把提交、执行和收割看作三个独立步骤。执行前要先确认有地方存放结果，调用者才有机会了解请求的最终状态。

## 按这个顺序读

1. [`kernel/include/io/io_uring.hpp`](../kernel/include/io/io_uring.hpp)　定位 `submit_sqe` 和 `peek_cqe`，写下各自修改哪一端的索引。
2. [`kernel/src/io/io_uring.cpp`](../kernel/src/io/io_uring.cpp)　在 `uring_enter` 中定位完成队列容量检查。
3. [`kernel/src/tests/io.cpp`](../kernel/src/tests/io.cpp)　跟着 `test_ring_limits` 计算填满与恢复时的计数。
4. [`kernel/src/bpf/minibpf.cpp`](../kernel/src/bpf/minibpf.cpp)　对比 `verify` 和 `exec` 的职责。
5. [`scripts/test_shell.py`](../scripts/test_shell.py)　看串口输入、回显、命令结果和正常关机分别怎样检查。

## 用一个额外请求测试背压

SQ 存放提交项，CQ 存放完成项。请求深度 32767 向上取整成 32768，CQ 容量为 65536。提交两批并执行，但暂时不取结果。CQ 填满后再提交一项，SQ 仍有空间，所以提交可以成功。此时 `uring_enter` 应返回 0。如果它先执行写操作再发现无法记录结果，调用方就不知道重试是否会重复写入。

按原顺序核对 `user_data` 并取走完成项后，再次进入应恰好执行积压的一项。检查“能恢复”可以排除一直拒绝工作的假实现。

## 另外两种入口检查

Mini-eBPF 先验证程序，再执行受支持的指令。对应测试拒绝回跳和读取未初始化寄存器。这个教学验证器只覆盖本课指令子集。Shell 则要处理参数不全的 `mkdir` 和 `rm`。先检查路径存在再调用文件系统，避免把修改动作放进复合判断。

## 动手验证

```sh
make -j4 test-p9
make test-shell
make test-shell BOOT_TESTS=0
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`BOOT_TESTS=0` 关闭内核启动探针，仍要能进入交互模式。脚本写入 `uart-ok` 再独立读取，删除后确认读取失败。输入回显中也有这串文字，所以要单独匹配输出行。

## 合上代码再想一遍

SQ 还有空间就一定能执行吗？不一定。CQ 也必须能保存这次执行的结果。第 19 课还会加入注册缓冲区的生命周期限制。

---

在仓库根目录执行 `git diff --stat course/lesson-08..course/lesson-09` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
