# 第 13 章实验 · 从 UART 到 HTTP

在本版仓库根目录运行 [book_terminal.py](../../../scripts/book_terminal.py)。需要 Git 本地标签 `lesson-12` 和 `lesson-13`、Python 3.9+、Make、项目的 RISC-V LLVM 工具链和带用户网络支持的 QEMU。实测环境为 macOS、Homebrew Clang 23.1.7、QEMU 11.1.4。每台客户机配置 128 MiB 内存。通过 [book_machine.py](../../../scripts/book_machine.py) 提取各课临时源码，不切换工作区。磁盘与抓包只存在于本次临时目录。

```bash
python3 scripts/book_terminal.py editor
python3 scripts/book_terminal.py napi
python3 scripts/book_terminal.py tcp
python3 scripts/book_terminal.py application
```

省略参数依次运行下面十组。单独指定 `assembly` 查看第 13 课原版工作线程的反汇编。

| 参数 | 标签与处理器 | 观察范围 |
| --- | --- | --- |
| `baseline` | 两个标签，四核 | 原版 `make test-p9`，脚本检查自测结束和第 13 课的恢复记录 |
| `uart` | 12，单核 | [uart.hpp](uart.hpp) 在读取 RBR 后计数。先轮询一字节，再经中断写满 1,024 槽、取出、回绕，最后区分 255 和空队列 |
| `editor` | 12，四核 | 原版交互构建，私有 4 MiB 盘。由主机核对 ANSI 回显、草稿、历史、路径补全、重定向和长度边界 |
| `watch` | 两个标签，单核 | [watch.hpp](watch.hpp) 让 33 个独立 epoll 实例观察同一根管道，比较回调数量和删除后的消费 |
| `napi` | 13，单核 | [napi.hpp](napi.hpp) 不创建工作线程，手动指定原版轮询函数的预算，主机解析全部 138 帧 |
| `worker` | 13，单核 | [worker.hpp](worker.hpp) 与脚本在实际工作线程最后检查之后、定时睡眠之前等一个本地 ARP 应答 |
| `tcp` | 13，单核 | [tcp.hpp](tcp.hpp) 经回环握手，检查重叠重组、FIN、快速重传、定时器、九条连接和引用归还 |
| `reserve` | 13，单核 | 同样的 TCP 探针。先判断批次余量再更新队头状态，核对第九个接收者的交付时间 |
| `application` | 13，单核 | [application.hpp](application.hpp) 在回环 UDP 53 和 TCP 80 上提供确定的测试服务，核对两次请求、缓存和文件内容 |
| `complete` | 13，单核 | 与上一组输入相同，只替换完成判断。提前关闭时返回假，原有八字节部分文件仍然存在 |

## 这些记录怎样读

- `uart` 的硬件中断次数不是字节数。程序等待全部字节越过 RBR，才检查软件环丢弃量。`editor` 使用单独的标准输入输出串口，保留控制字符。它按换行后带颜色的提示符等待执行结束。
- `watch` 先登记所有观察者，再写，查询结束才消费数据。它只验证回调分支。`lesson-12` 第一轮预期为 32，`lesson-13` 为 33，两版删除第一项后都为 32。
- `napi` 与 `worker` 的报文只到 QEMU 用户网络的虚拟网关，启用 `restrict=on`。前者看驱动完成队列，后者保留时钟和原工作线程。脚本用 [book_net.py](../../../scripts/book_net.py) 的 PCAP 读取器核验 ARP 操作码和两端地址。
- `tcp` 和 `reserve` 在调度器初始化之后屏蔽定时器中断，只替换超时扫描中当前时刻的来源。输出 `t` 为显式传入的相对节拍，不能换算为实测墙钟延迟。第九项在 `t=60` 和 `t=21` 分别收到数据。原版真实时钟验证入口是 `baseline`。
- `application`、`complete` 不接网卡，临时源码里的两个解析地址都换为回环。解析器复用测试用的是 `http_get` 定义处可见的 `ChunkDecoder`，对固定的 32 字节分块编码正文检查 561 种三段切分。服务端四次发送不限定客户端实际读取次数。`n=13` 和 `n=8` 均为重新打开 tmpfs 文件后的读数。
- `assembly` 用 `llvm-nm` 定位标志，用 `llvm-objdump` 看实际指令。编译器变化可能改变符号后缀、地址、寄存器与指令布局。请按自己的输出重算 PC 相对地址。

配套讲义见[第 12 课](../../lessons/lesson-12.md)与[第 13 课](../../lessons/lesson-13.md)。
