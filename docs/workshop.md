# 第 08 课 · 用同一根管道区分电平触发和边沿触发

把“管道里有数据”和“本次等待返回一个事件”画成两列。事件队列保存的是订阅的就绪通知，字节仍在管道中。

## 按这个顺序读

1. [`kernel/src/fs/pipe.cpp`](../kernel/src/fs/pipe.cpp)　看读写端如何报告可读性并通知等待者。
2. [`kernel/src/fs/epoll.cpp`](../kernel/src/fs/epoll.cpp)　从 `add_interest` 追到 `ep_poll_callback`，再看 `queue_locked`、`remove_interest` 和 `put_item`。
3. [`kernel/src/tests/events.cpp`](../kernel/src/tests/events.cpp)　搜索 `pipe partial read`，跟着测试逐行演算。

## 预测每次零超时等待

`epoll_wait(ep, out, 4, 0)` 最多返回 4 个事件，最后的 0 表示立即检查。表格复现本课管道的通知规则。

| 操作 | 未读字节 | 等待返回数 | 原因 |
| --- | ---: | ---: | --- |
| 空管道注册 LT | 0 | 0 | 当前不可读 |
| 写入十字节 | 10 | 1 | 收到写入通知 |
| 读走四字节 | 6 | 1 | 水平触发会再次检查可读性 |
| 修改为 ET | 6 | 1 | 修改订阅时检查初始就绪 |
| 再读两字节 | 4 | 0 | 这次没有新的写端通知 |
| 写入 AB | 6 | 1 | 本实现的写入再次唤醒订阅 |

## 为什么订阅需要三种状态

只用一个 `ready` 布尔量，无法区分尚未入队和已经删除。前者收到通知可以入队，后者应拒绝回调。排队状态还能阻止重复挂链。关闭时分别核对兴趣集合、就绪队列和被监听文件上的回调，最后一个引用归还以后才可以释放对象。这是一条和数据是否读完无关的生命周期。

## 动手验证

```sh
make -j4 test-p8
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。观察 `Pipe + epoll Level-Triggered & Edge-Triggered`。再对照同文件中的多客户端 TCP 和 `sendfile` 场景。若只有 ET 用例失败，先查重新入队的条件，再查管道字节数。

## 合上代码再想一遍

ET 返回 0 能证明管道为空吗？不能。表中还剩四字节。实际应用常配合非阻塞读，持续读取到暂时无数据为止。

---

在仓库根目录执行 `git diff --stat course/lesson-07..course/lesson-08` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
