# 05. 网络协议栈、`epoll`、`io_uring` 与 eBPF 对照：`minios` vs Linux 6.x

## 核心机制一对一映射

| 机制 | `minios` 实现位置 | Linux 6.x 对应源码 | 关键原理与差异 |
| :--- | :--- | :--- | :--- |
| **`sk_buff` 与 NAPI 驱动** | `kernel/include/net/skbuff.hpp`、`kernel/src/drivers/virtio_net.cpp`、`kernel/src/net/net.cpp` | `include/linux/skbuff.h`, `net/core/dev.c` (`napi_poll`) | 零拷贝头尾推入/剥离 (`push`/`pull`)；VirtIO-Net 64 描述符 PLIC 中断唤醒 `net-napi` 后台线程批量轮询收包。 |
| **可靠 TCP + 拥塞控制 + DNS/HTTP** | `kernel/src/net/tcp_socket.cpp`、`kernel/src/net/dns.cpp`、`kernel/src/net/dns_wire.cpp`、`kernel/src/net/http.cpp` | `net/ipv4/tcp_input.c`, `net/ipv4/tcp_output.c`, `net/ipv4/tcp_cong.c` | 完整三次握手/四次挥手、模数序列号、RTO 指数退避重传、乱序重组、快速重传与 Reno 拥塞窗口控制、`sock_get`/`sock_put` 引用计数防 UAF，课程 `curl` 支持明文 HTTP/1.x，`http_wire.cpp` 处理分片和长度，`http_server.cpp` 只监听回环地址。未实现 TLS，拒绝 HTTPS。 |
| **`epoll` (LT & ET) + `sendfile()`** | `kernel/src/fs/epoll.cpp`、`kernel/src/fs/pipe.cpp` | `fs/eventpoll.c`, `fs/splice.c` | `WaitQueueHead` 回调驱动（在锁内执行回调消除 `EPOLL_CTL_DEL` 竞态，对标 `__wake_up_common`）；`sendfile()` 直接将 Page Cache 物理页零拷贝写入 TCP Socket。 |
| **`io_uring` (Fixed Buffers / IO_LINK / SQPOLL)** | `kernel/src/io/io_uring.cpp` | `io_uring/io_uring.c`, `io_uring/sqpoll.c`, `io_uring/rsrc.c` | 多个提交者和收割者通过短临界区操作 SQ/CQ，同一批次内支持 `IOSQE_IO_LINK` 链式执行与失败级联取消 (`ECANCELED`)、`IORING_SETUP_SQPOLL` 零系统调用内核轮询线程、`IORING_REGISTER_BUFFERS` 预注册固定缓冲区。 |
| **Mini-eBPF Verifier + 动态 Tracepoint** | `kernel/src/bpf/minibpf.cpp` | `kernel/bpf/verifier.c`, `kernel/bpf/core.c`, `kernel/trace/bpf_trace.c` | 静态安全验证器禁止后向跳转（DAG 必停机）、禁止未初始化寄存器读取；支持动态挂载到内核 `VfsRead` 等 Tracepoint，零重编译实时统计内核延迟直方图。 |

## 教材实验 · 网络、事件、异步 I/O 与动态跟踪

下文的课程源码路径对应教材使用的原版标签。

先确定调用者和运行版本。第 07 至 09 课的最小内核、后续标签的完整内核和真实 Linux 具有不同的调用边界。对照时应比较同一阶段的数据和资源归属。

| 问题 | 课程内核入口 | Linux 对照入口 | 可以做的最小检查 |
| --- | --- | --- | --- |
| 包头移动时是否复制载荷 | `kernel/net/include/net/skbuff.hpp`、`kernel/drivers/virtio_net.cpp` | `include/linux/skbuff.h`、`net/core/dev.c` | 在同一接收路径分别记录指针移动、驱动搬运与套接字复制 |
| TCP 如何推进发送 | `kernel/net/tcp_socket.cpp` | `net/ipv4/tcp_input.c`、`tcp_output.c`、`tcp_cong.c` | 同时记录确认号、未确认区间和实际发出的序号。窗口变量变化不保证发送循环据此限流 |
| 就绪和读完是否等价 | `kernel/fs/epoll.cpp`、`kernel/fs/pipe.cpp` | `fs/eventpoll.c` | 一次只消费部分数据，再等一次，比较 LT 与 ET |
| 文件发送经过几次复制 | `kernel/fs/epoll.cpp`、`kernel/net/tcp_socket.cpp` | `fs/splice.c` | 分开核对页缓存、用户中转、协议缓冲与驱动。省掉用户中转仍可能有内核复制 |
| 固定读的目标由谁决定 | `kernel/io/io_uring.cpp` | `io_uring/io_uring.c`、`io_uring/rsrc.c`、`io_uring/rw.c` | 比较表项、请求内地址、文件位置与返回长度 |
| 跟踪程序什么时候运行 | `kernel/bpf/minibpf.cpp`、`kernel/fs/vfs.cpp` | `kernel/bpf/verifier.c`、`include/linux/tracepoint.h` | 先找真实调用点，再区分槽命中、程序执行和桶增量 |

### 一次普通读的三个时刻

在第 19 课，提交者先发布 SQE，执行者再取走描述符，读回调返回后触发 VFS 事件，最后还要取得完成槽并发布 CQE。`polling` 让执行者停在空管道，`backlog` 让文件已经读完而 CQ 满。对照[第 19 课](../lessons/lesson-19.md)与[同名探针](../labs/observability/)。

课程中的环由内核 C++ 程序调用，固定表记录借用的地址和长度。第 18 章另用 [RV64 用户程序](../labs/observability/linux_fixed.c)走 Linux 实际系统调用。对照上游 v6.6 的[登记与固定](https://github.com/torvalds/linux/blob/v6.6/io_uring/rsrc.c#L980)以及[固定区间导入](https://github.com/torvalds/linux/blob/v6.6/io_uring/rsrc.c#L1170)，解释为什么先登记整页仍能从页内偏移 3 开始。再读[第 19 章](../labs/fork/)，比较子进程创建时仍登记和已经注销的差别。

### 事件的生产者与消费者

`events` 在真实文件读之后增加两次人工调用。它检验已安装程序能否响应不同编号，也暴露出定义事件与接入实际路径的差异。`coverage` 的六个输入中只有四次经过事件点。`admitted` 在活动检查之后插入一次卸下，随后仍能看到已进入的路径增加计数。阅读 Linux 的[跟踪点同步接口](https://github.com/torvalds/linux/blob/v6.6/include/linux/tracepoint.h#L76)时，分别标出停止新调用和等旧调用离开的动作。

学习验证器时，先看课程实现如何处理前向跳转和寄存器初始化，再读 Linux [Map 查询示例](https://github.com/torvalds/linux/blob/v6.6/kernel/bpf/verifier.c#L126)，比较指针来源、可空性和不同路径的状态。不要把一次课程验证通过理解成完整 Linux 程序的安全证明。

其他实验见[网络](../labs/net/)、[事件和传输](../labs/events/)、[环和解释器](../labs/async/)。
