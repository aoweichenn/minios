# 第 06 课 · 一次创建文件必须怎样结束事务

把目录项、inode 和预写日志放在同一条时间线上。成功路径要可重放，失败路径要能让下一笔事务继续。

## 按这个顺序读

1. [`kernel/include/fs/detail/minifs_layout.hpp`](../kernel/include/fs/detail/minifs_layout.hpp)　确认块、磁盘 inode 和目录项分别占多少字节。
2. [`kernel/src/fs/minifs.cpp`](../kernel/src/fs/minifs.cpp)　跟踪 `mini_create_common`、`insert_child_locked` 与 `read_meta_blk`。
3. [`kernel/include/fs/journal.hpp`](../kernel/include/fs/journal.hpp)　先读 `Transaction` 的作用域和提交约定。
4. [`kernel/src/fs/journal.cpp`](../kernel/src/fs/journal.cpp)　比较 `log_write`、`abort_tx`、`commit_tx`、`replay` 的修改顺序。
5. [`kernel/src/tests/filesystems.cpp`](../kernel/src/tests/filesystems.cpp)　定位 `stale staged block` 和 `partial WAL committed` 两个断言。

## 把同一块改两次

磁盘块 4096 字节，一个 inode 128 字节，因此一个块能容纳 32 个 inode。设父目录和新文件的记录恰好同块。创建先改子项得到版本 B，再给父目录增加块指针。如果第二次仍从磁盘读原始版本 A，写回就会覆盖 B 中的子项。`read_meta_blk` 先找本事务暂存版本，再回退到磁盘。重复写同一个块号会更新原槽位。

名称来自已终止的内核字符串。用 `strlen` 检查能否放进磁盘字段，拷贝时长度加一是为了包括终止符。名字过长会被拒绝，避免两个不同的名字变成同一个前缀。

## 为什么不能把检查和提交写进同一条短路表达式

`begin_tx` 成功后持有日志锁。若没有空目录项就直接返回，遗漏的解锁会阻塞下一次创建。`Transaction` 记录本次是否获得锁。未调用 `commit` 就离开作用域时，析构函数取消暂存并归还锁。提交一旦开始，锁的责任移交给 `commit_tx`。

预写日志先持久化日志内容和提交记录，再写回目标块。提交记录生效后若写回中断，重启时要回放。不能把“调用返回失败”一律解释成“磁盘从未改变”。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_minifs.py' -v
make -j4 test-p6
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。先检查每块 32 个 inode 和 64 个目录项。QEMU 中同块先写旧值再写新值，读回暂存区应见新值，离开未提交作用域后目标块仍是旧值。随后测试容量不足和重启回放。

## 合上代码再想一遍

日志最多容纳 8 个不同块。写同一块 9 次只占一个槽位。换成 9 个不同块，第 9 次必须失败，前 8 块也不能作为完整事务提交。

---

在仓库根目录执行 `git diff --stat course/lesson-05..course/lesson-06` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
