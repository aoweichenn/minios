# 05. 网络协议栈、`epoll`、`io_uring` 与 eBPF 对照：`minios` vs Linux 6.x

## 核心机制一对一映射

| 机制 | `minios` 实现位置 | Linux 6.x 对应源码 | 关键原理与差异 |
| :--- | :--- | :--- | :--- |
| **`sk_buff` 与 NAPI 驱动** | `kernel/include/net/skbuff.hpp`、`kernel/src/drivers/virtio_net.cpp`、`kernel/src/net/net.cpp` | `include/linux/skbuff.h`, `net/core/dev.c` (`napi_poll`) | 零拷贝头尾推入/剥离 (`push`/`pull`)；VirtIO-Net 64 描述符 PLIC 中断唤醒 `net-napi` 后台线程批量轮询收包。 |
| **可靠 TCP + 拥塞控制 + DNS/HTTP** | `kernel/src/net/tcp_socket.cpp`、`kernel/src/net/dns.cpp`、`kernel/src/net/dns_wire.cpp`、`kernel/src/net/http.cpp` | `net/ipv4/tcp_input.c`, `net/ipv4/tcp_output.c`, `net/ipv4/tcp_cong.c` | 完整三次握手/四次挥手、模数序列号、RTO 指数退避重传、乱序重组、快速重传与 Reno 拥塞窗口控制、`sock_get`/`sock_put` 引用计数防 UAF，课程 `curl` 支持明文 HTTP/1.x，`http_wire.cpp` 处理分片和长度，`http_server.cpp` 只监听回环地址。未实现 TLS，拒绝 HTTPS。 |
| **`epoll` (LT & ET) + `sendfile()`** | `kernel/src/fs/epoll.cpp`、`kernel/src/fs/pipe.cpp` | `fs/eventpoll.c`, `fs/splice.c` | `WaitQueueHead` 回调驱动（在锁内执行回调消除 `EPOLL_CTL_DEL` 竞态，对标 `__wake_up_common`）；`sendfile()` 直接将 Page Cache 物理页零拷贝写入 TCP Socket。 |
| **`io_uring` (Fixed Buffers / IO_LINK / SQPOLL)** | `kernel/src/io/io_uring.cpp` | `io_uring/io_uring.c`, `io_uring/sqpoll.c`, `io_uring/rsrc.c` | 缓存行隔离的无锁 SPSC SQ/CQ 环、支持 `IOSQE_IO_LINK` 链式执行与失败级联取消 (`ECANCELED`)、`IORING_SETUP_SQPOLL` 零系统调用内核轮询线程、`IORING_REGISTER_BUFFERS` 预注册固定缓冲区。 |
| **Mini-eBPF Verifier + 动态 Tracepoint** | `kernel/src/bpf/minibpf.cpp` | `kernel/bpf/verifier.c`, `kernel/bpf/core.c`, `kernel/trace/bpf_trace.c` | 静态安全验证器禁止后向跳转（DAG 必停机）、禁止未初始化寄存器读取；支持动态挂载到内核 `VfsRead` 等 Tracepoint，零重编译实时统计内核延迟直方图。 |
