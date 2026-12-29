# 第 07 课 · TCP 收到的字节应该交给谁

网络报文可能一次只交付应用数据的一部分。先弄清队列接受了几个字节，再检查处理过程中谁还持有 socket 引用。

## 按这个顺序读

1. [`kernel/include/net/detail/transport.hpp`](../kernel/include/net/detail/transport.hpp)　把报文字段转换为头部长度。
2. [`kernel/include/net/detail/receive.hpp`](../kernel/include/net/detail/receive.hpp)　读 `ReceiveRing` 的容量约束、读写返回值和回绕规则。
3. [`kernel/src/net/tcp_socket.cpp`](../kernel/src/net/tcp_socket.cpp)　从 `tcp_input` 跟到连接状态分发，对照 `sock_recv` 和 `sock_put`。
4. [`scripts/test_receive.py`](../scripts/test_receive.py)　用一个能手算完的五字节环验证真实实现。

## 从头部长度到应用缓冲区

TCP 的数据偏移字段占对应字节的高四位，单位是 4 字节。`0x50` 表示 5 个单位，即 20 字节。`0xff` 的高四位是 15，即 60 字节。这个值只说明对端声称的长度，访问正文前还需要检查实际收到的字节数。

一个容量为 5 的接收环收到 `0 1 2 3 4 5`。首次只能接受前五个，继续写返回 0。读走三个后，`head=3`、`size=2`，下一次写入位置为 `(3+2)%5=0`。补交最后一个字节 5，再读会按顺序得到 `3 4 5`。未接受的字节不能算成已交付。环里本来就允许出现数值 0，不能当作字符串读。

## 数据寿命和对象寿命分别核对

`requires` 把容量为零和超出计数字段表示范围的实例挡在编译期。它不会替调用者加锁。查表得到 socket 后需要持有有效引用才能离开保护查找的临界区。`sock_put` 把减引用与判断是否最后一个引用分开写，提前返回时就能看清到底有没有归还引用。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_receive.py' -v
make -j4 test-p7
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。小环连续回绕 20 次。随后在 QEMU 中验证网卡和协议路径，主机上的纯队列用例无法替代真实中断与连接建立。

## 合上代码再想一遍

如果同时保存 head、size 和 tail，要多维护什么？每次读写后都得保证 `tail == (head+size)%容量`。只保存前两个值即可推导第三个。

---

在仓库根目录执行 `git diff --stat course/lesson-06..course/lesson-07` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
