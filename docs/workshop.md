# 第 20 课 · 用同一份 RV64 程序验证 Linux 接口约定

源码长得相似不能证明接口兼容。把输入程序固定下来，比较两端的标准输出、退出状态以及程序主动检查的系统调用结果。

## 按这个顺序读

1. [`linux-lab/smoke.S`](../linux-lab/smoke.S)　找到最小程序写字符串和退出的两次系统调用。
2. [`linux-lab/hello.cpp`](../linux-lab/hello.cpp)　看静态 musl 程序如何检查描述符限制的旧值与新值。
3. [`kernel/src/proc/linux_abi.cpp`](../kernel/src/proc/linux_abi.cpp)　从 `dispatch` 追到 `update_limit`，把寄存器、用户指针和内核对象分开。
4. [`kernel/src/fs/fd_table.cpp`](../kernel/src/fs/fd_table.cpp)　确认描述符的软限制、扩容与已有描述符的关系。
5. [`scripts/test_linux.py`](../scripts/test_linux.py)　检查两边使用什么 ELF、如何捕获标准输出并比较退出状态。

## 把一次 prlimit64 分成五步

1. `pid=0` 表示当前任务。本课只接受受支持的进程和 `RLIMIT_NOFILE` 资源。
2. 取得文件描述符表，记录旧软限制和硬上限。软限制约束新分配的编号范围。
3. 若输入地址非零，先把用户结构复制到内核局部变量，再拒绝不支持的硬限制变化与越界软限制。
4. 若提供输出地址，把旧值写回。此处写回失败走错误路径，不应把改动藏在一个包含复制操作的短路条件里。
5. 有更新请求才应用新软限制。测试接着重新查询，要求软限制为 2048，硬上限保持不变。

该顺序体现本课子集的失败约定。不同实现遇到无效指针、并发更新或其他资源类型时可能有不同语义，需要分别增加对照样例。

## 先预测结果再启动

| 程序 | 关键输出 | 退出值 |
| --- | --- | ---: |
| 裸系统调用 | `raw-rv64` | 37 |
| 静态 musl | `static-musl` | 0 |
| BusyBox echo、cat | `busybox-echo`、`busybox-cat` | 0 |
| musl 线程组退出 | `exit-group` | 23 |
| musl 管道和错误处理 | `pipe-ok`、`faults-ok` | 0 |
| musl 两种传输规模、双写者 | `short-ok`、`bulk-ok`、`records-ok` | 0 |
| BusyBox 三段管道和文件重定向 | `2` | 0 |
| BusyBox ls、sh | `input`、`busybox-shell` | 0 |

第一个程序特意返回非零值，用于识别测试器把所有正常退出都当成零的错误。其余用例覆盖了库启动、系统调用封装、文件操作和[跨进程管道](pipeline-results.md)。这些样例不能推出动态链接、信号和任意 Linux 程序都已支持。

## 动手验证

```sh
make -j4 test-lab
make test-linux
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`test-lab` 离线核对调试断点。`test-linux` 另需准备 Linux 内核、musl 和 BusyBox，首次运行按[实验环境说明](linux-abi.md)准备缓存。标准 `test-all` 不会自动下载依赖，也不会自动运行 Linux 双机对照。

## 合上代码再想一遍

如果只比较输出会漏掉什么？程序可能在打印后异常退出。反过来只看退出值也发现不了写错文件或输出被截断。两项相同之后，还要看程序内部实际做了哪些断言。

---

在仓库根目录执行 `git diff --stat course/lesson-19..course/lesson-20` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
