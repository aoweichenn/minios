# Phase 7 深度解析：网络协议栈（VirtIO-Net + `SkBuff` + ARP/IPv4/ICMP/UDP/TCP + VFS Socket）

> **Git 标签**：`phase-7` | **验收命令**：`make test-p7`（带 QEMU SLIRP 真实网卡，实测 ARP 解析与 Ping 通网关 `10.0.2.2` + TCP 三次握手/双向 Echo/四次挥手！）

---

## 一、零拷贝缓冲区 `SkBuff` 与分层封装流向

对标 Linux `include/linux/skbuff.h`，[skbuff.hpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/net/include/net/skbuff.hpp) 在 1800 字节缓冲区头部预留 `128 B` Headroom：

```text
发送方向 (零拷贝向下压入头部):
  Socket payload -> skb->put(payload)
  TCP / UDP      -> skb->push(sizeof(TcpHdr))   // 仅向前挪 data 指针 O(1)!
  IPv4           -> skb->push(sizeof(Ipv4Hdr))
  Ethernet       -> skb->push(sizeof(EthHdr))
  VirtIO-Net TX  -> DMA 发出

接收方向 (零拷贝向上剥离头部):
  VirtIO-Net RX -> eth_input -> skb->pull(Eth) -> ipv4_input -> skb->pull(IPv4) -> tcp_input / udp_input
```

---

## 二、协议栈核心机制与 Linux 源码对照

| 模块 | 文件 | 核心实现 | Linux 源码对照 |
| :--- | :--- | :--- | :--- |
| **极简 VirtIO-Net** | [virtio_net.cpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/drivers/virtio_net.cpp) | RX(Q0) + TX(Q1) 双 Virtqueue，自动兼容 v1 (10B) / v2 (12B) `VirtioNetHdr` | `drivers/net/virtio_net.c` |
| **ARP / IPv4 / ICMP** | [net.cpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/net/net.cpp) | ARP 缓存与广播解析、RFC 1071 校验和、`lo (127.0.0.1)` 与 `eth0 (10.0.2.15)` 路由、真实 ICMP Echo Ping | `net/ipv4/arp.c`, `ip_input.c`, `icmp.c` |
| **核心 TCP + 拥塞控制** | [tcp_socket.cpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/net/tcp_socket.cpp) | 完整状态机（`LISTEN`/`SYN_SENT`/`SYN_RCVD`/`ESTABLISHED`/`FIN_WAIT`/`CLOSE_WAIT`/`TIME_WAIT`）、三次握手、滑动接收缓冲、Reno 慢启动/拥塞避免 `cwnd`、四次挥手 | `net/ipv4/tcp_input.c`, `tcp_output.c`, `tcp_cong.c` |
| **VFS BSD Socket** | [tcp_socket.cpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/net/tcp_socket.cpp) | 把每个 `Socket` 封装成 `fs::File*`，通过 `FileOps::read/write/poll/close` 无缝接入 VFS，直接赋能 Phase 8 的 `epoll` 和 Phase 9 的 `io_uring`！ | `net/socket.c` |
