# 第 13 课 · 从 2047 字节响应头追到丢失的正文

通信双方按字节流交付数据。一次接收可能只含半行头部，也可能同时带上部分正文。每一批字节都要有明确去向。

## 按这个顺序读

1. [`kernel/include/net/detail/http_wire.hpp`](../kernel/include/net/detail/http_wire.hpp)　先看 `ResponseHead`、`BodyPlan` 和 `BodyReader` 的输入与返回值。
2. [`kernel/src/net/http_wire.cpp`](../kernel/src/net/http_wire.cpp)　定位 `consume` 报告消费长度的地方，再看 `decode` 和 `finish`。
3. [`kernel/src/net/http.cpp`](../kernel/src/net/http.cpp)　从 `receive_response` 找到第一次打开文件、第一次写正文和最后同步的顺序。
4. [`kernel/src/net/http_server.cpp`](../kernel/src/net/http_server.cpp)　沿 `start_httpd` 看怎样先监听，再转交工作线程。
5. [`scripts/test_http.py`](../scripts/test_http.py)　Python 在本机生成精确长度的响应，QEMU 内核同时充当客户端和回环服务端。

## 重现一次数据丢失

假设头部共 2047 字节，含末尾的 `\r\n\r\n`，正文为 12 字节 `check-body12`。总计 2059 字节。旧实现曾打印收到 2059 字节却只保存 0 字节。一旦只把能放进头部数组的前缀拷走，又把整批输入当作已消费，剩余正文就会丢失。

换个分包方式验证。第一批交来 2046 个头部字节，第二批是最后一个换行和 12 字节正文。第二批只消费了 1 个头部字节。`stream_body` 要先处理这一批剩下的 12 字节，才可以继续向 socket 取数据。不能依赖某一次分包才能成功。主机测试会改变分割点。

| 输入 | 对文件的预期 |
| --- | --- |
| 2048 字节头部，普通或分块正文 | 保存解码后的 12 字节，分块长度行不属于正文 |
| 2049 字节头部，或长度与分块规则冲突 | 拒绝，原文件仍是 `previous` |
| 声明 12 字节，仅收到 4 字节就断开 | 报告正文不完整，不能打印保存成功。此时可能已写入部分数据 |

## 验证时也要考虑并发

`httpd` 只绑定回环地址。启动者先创建并监听 socket，再把工作区和连接交给服务线程。调用线程打印就绪后才返回 Shell。让出一次 CPU 无法保证另一个线程已运行完初始化，异步打印还可能切开提示符。重复启动同一端口不会建立第二个监听者。

本课支持明文 HTTP 子集。TLS、任意 HTTP 扩展和下载到临时文件后的原子替换都超出当前实现。练习请使用临时文件。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_http_wire.py' -v
make -j4 test-http
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。`test-http` 先检查 Shell。客户机通过 QEMU 用户网络的 `10.0.2.2` 访问主机临时服务，再通过 `127.0.0.1:8088` 检查内核自己的 GET、HEAD 和重复启动。两条路径都不需要公网。

## 合上代码再想一遍

只收到响应头能报告成功吗？先看请求与正文约定。HEAD 不要求正文，长度为零的响应也可以完成。声明非零长度的普通 GET 必须收足指定字节。

---

在仓库根目录执行 `git diff --stat course/lesson-12..course/lesson-13` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
