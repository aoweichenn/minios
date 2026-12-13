# 第 07 课：网络协议栈与 BSD Socket（VirtIO-Net / `SkBuff` / ARP / IPv4 / ICMP / UDP / TCP）

> - **Git 标签**：`lesson-07`（基准对比：`git diff lesson-06..lesson-07`）
> - **核心文件**：`kernel/drivers/virtio_net.cpp`、`kernel/net/include/net/{skbuff,net}.hpp`、`kernel/net/{net,tcp_socket}.cpp`、`scripts/test_phase7.sh`
> - **对标 Linux 6.x 源码**：`drivers/net/virtio_net.c`、`include/linux/skbuff.h`、`net/ipv4/{arp,ip_input,ip_output,icmp,udp,tcp_input,tcp_output,tcp_cong}.c`、`net/socket.c`
> - **本课验收命令**：`make test-p7`（挂载 QEMU `-netdev user` SLIRP 真实虚拟网卡，实测 ARP 解析 + Ping 通网关 `10.0.2.2` + UDP 零拷贝 + TCP 三次握手/双向 Echo/四次挥手）

---

## 1. 为什么需要这一层？（问题与架构）

网络协议栈是分层封装的教科书典范：应用层只关心字节流（TCP）或数据报（UDP），而网卡 DMA 只收发原始以太网帧。如果在 L4 → L3 → L2 每一层都 `malloc` 新缓冲区并 `memcpy` 载荷，单包就会产生 3~4 次内存拷贝，吞吐量断崖下跌。

Linux 的核心武器是**零拷贝双向可扩展缓冲区 `sk_buff`**（`minios` 中为 `net::SkBuff`），以及将 BSD Socket 直接桥接为 **VFS `fs::File*`**：

```mermaid
flowchart LR
    APP["BSD Socket API / VFS FileOps (read/write/poll/close)"] --> L4["L4: TCP 状态机 / UDP 队列 (tcp_socket.cpp)"]
    L4 -->|"TX: skb->push(Tcp/UdpHdr)"| L3["L3: IPv4 路由 + 校验和 (net.cpp)"]
    L3 -->|"dst==127.x.x.x 零拷贝环回"| L3
    L3 -->|"TX: ARP 查 MAC + skb->push(EthHdr)"| DRV["VirtIO-Net TX Q1 (virtio_net.cpp)"]
    DRV2["VirtIO-Net RX Q0 + net-rx 线程"] -->|"RX: eth_input -> skb->pull(EthHdr)"| L3R["ipv4_input -> skb->pull(ihl)"]
    L3R -->|"ARP / ICMP / UDP / TCP"| L4
```

架构上还有一项决定性的前瞻设计：`sock_create()` 返回的不是自定义句柄，而是标准 `fs::File*`（`InodeType::Socket`，挂接 `g_sock_fops`）。这让 Socket 天然支持 `fs::read`/`write`/`close`，并直接成为第 08 课 `epoll` 与第 09 课 `io_uring` 的统一监控对象。

---

## 2. 核心数据结构与协议/线缆布局

### 2.1 零拷贝 `SkBuff`（`kernel/net/include/net/skbuff.hpp`）

```text
|<--- headroom (初始 128 B) --->|<------ len() 有效协议载荷 ------>|<--- tailroom --->|
storage[0]                     data                               tail               storage[1800]
       <-- push(n): data -= n   |  pull(n): data += n -->   put(n): tail += n -->
```

- **`SkBuff::CAPACITY = 1800`**（容纳标准 1518B 以太网帧及头部余量），**`HEADROOM = 128`**。
- **发送路径（自顶向下）**：应用数据经 `put_bytes()` 拷入 `tail`；TCP/UDP、IPv4、Ethernet 各层仅调用 `skb->push(sizeof(Hdr))`，以 $O(1)$ 指针减法在头部前压入协议头，全程零数据搬移。
- **接收路径（自底向上）**：`eth_input()` → `ipv4_input()` → `tcp_input()`/`udp_input()` 逐层调用 `skb->pull(hdr_len)` 剥离头部，最后按 IPv4 `total_len` 修剪以太网最小帧填充字节（`skb->tail = skb->data + total_len`）。

### 2.2 硬件背景：字节序（大小端）与线缆协议头

**零基础理解大小端（Endianness）**：一个 16 位数字 `0x0800` 在内存里占 2 个字节，但不同硬件排放顺序相反——x86 与 RISC-V CPU 把低位字节放前面（**小端序 Little-Endian**：`00 08`），而互联网标准协议规定把高位字节放前面（**大端序 Big-Endian / 网络字节序**：`08 00`）。因此发包前必须用 `htons`/`htonl` 翻转字节序，收包后再用 `ntohs`/`ntohl` 翻回来；结构体加 `__attribute__((packed))` 是为了禁止编译器在字段间插入对齐填充字节，保证内存布局与网线上的比特流严丝合缝。校验和统一由 RFC 1071 一补码求和函数 `inet_checksum()` 计算：
- **`EthHdr` (14 B)**：`dst[6]`, `src[6]`, `ethertype`（`ETH_P_IPV4 = 0x0800`, `ETH_P_ARP = 0x0806`）。
- **`ArpPkt` (28 B)**：`htype(1)`, `ptype(0x0800)`, `hlen(6)`, `plen(4)`, `oper`(1=Request, 2=Reply), `sha/spa/tha/tpa`。
- **`Ipv4Hdr` (20 B)**：`ver_ihl(0x45)`, `total_len`, `id`, `frag_off(0x4000 DF)`, `ttl(64)`, `proto`（`1=ICMP`, `6=TCP`, `17=UDP`）, `checksum`, `src_ip`, `dst_ip`。
- **`TcpHdr` (20 B)**：`src_port`, `dst_port`, `seq`, `ack`, `data_off(5 << 4)`, `flags`（`TCP_FIN=0x01`, `TCP_SYN=0x02`, `TCP_RST=0x04`, `TCP_PSH=0x08`, `TCP_ACK=0x10`）, `window`, `checksum`（需拼接 12B IPv4 伪首部计算）, `urgent`。

### 2.3 VirtIO-Net 网卡双队列、轮询 vs 中断与 Socket 状态机

- **VirtIO-Net（`kernel/drivers/virtio_net.cpp`）**：和第 06 课的 VirtIO-Blk 一样通过 MMIO + DMA 环形队列工作，但网卡收发是异步双向的，因此匹配 `VIRTIO_DEV_NET = 1` 并从 `REG_CONFIG_MAC (0x100)` 读出 6 字节 MAC 地址后，会同时建两条 `QSIZE = 8` 的 Virtqueue：**RX(Queue 0，收包)** 与 **TX(Queue 1，发包)**。驱动预先往 RX 队列塞满 8 张空白 2048B 内存页，网线一有帧到达，网卡 DMA 直接填进空白页并推进 `Used` 环。
- **轮询（Polling）与硬件中断（Interrupt / NAPI）的区别**：网卡收包后有两种通知内核的方式——**轮询**是内核定时去翻信箱（简单但空转耗电，本课 `net-rx` 线程每 10ms 查一次，单次上限 `budget = 16` 帧）；**中断**是网卡一收包就拉响门铃打断 CPU，但高流量下每秒百万次中断会把 CPU 炸瘫。真实 Linux 用折中的 **NAPI**（第一个包按门铃唤醒，随后关门铃一口气批量收完），我们将在第 13 课升级落地！
- **`Socket`（`kernel/net/tcp_socket.cpp`）**：内置 10 态 `TcpState`（`Closed` → `Listen` / `SynSent` → `SynRcvd` → `Established` → `FinWait1`/`FinWait2`/`CloseWait`/`LastAck`/`TimeWait`）、`snd_nxt`/`snd_una`/`rcv_nxt`、Reno 拥塞窗口 `cwnd = 1460` / `ssthresh = 16384`、8 KiB 环形接收缓冲 `rx_ring[SOCK_RX_CAP]`、`accept_queue[MAX_BACKLOG=16]` 以及供阻塞和 `epoll` 共用的 **`sched::WaitQueueHead poll_wq`**。

---

## 3. 关键代码逐段精读

### 3.1 VirtIO-Net 网卡收发与 ARP 广播“找邻居”（`virtio_net.cpp` / `net.cpp`）

**零基础理解一次真实 Ping 网关发生了什么**：你的内核只有网关的 IP 地址 `10.0.2.2`，但以太网交换机/QEMU 虚拟路由器只认 6 字节物理硬件地址（MAC）。于是发包前会自动触发一段“广播喊人”流程：
1. `ipv4_send(dst_ip, proto, skb)` 先把 20B IPv4 头压入 `skb`（`skb->push(sizeof(Ipv4Hdr))`），若目标为 `127.x.x.x` 或本机 `10.0.2.15`，**不走网卡、不做以太网封装，直接把同一个 `SkBuff*` 交给 `ipv4_input(skb)`**，实现全协议栈零拷贝环回。
2. 若走物理网卡：非同网段目标统一把下一跳 `next_hop` 指向默认网关 `IP_GATEWAY (10.0.2.2)`。查询 16 项 `g_arp_table`；未命中时最多重试 5 轮发送目标 MAC 为 `FF:FF:FF:FF:FF:FF` 的广播 **`arp_send_request(next_hop)`**，期间穿插 `poll_rx()` 与 `sleep_ticks(1)` 等待对端回包。
3. 网卡侧 `virtio_net::send_frame()` 在用户帧前拼上 `g_hdr_len`（v1 为 10B、v2 为 12B）全零 `VirtioNetHdr`，填入 TX 队列（Queue 1）描述符、写内存屏障 `fence_iorw_iorw()` 并敲响 `REG_QUEUE_NOTIFY = 1` 门铃；网关回复的 ARP 帧经 RX 队列（Queue 0）被 `poll_rx()` 捞出，`arp_input()` 将网关 MAC 写入 `g_arp_table`，随后的 ICMP Echo Request 即可顺利封装 14B `EthHdr` 发出并收到 Echo Reply！

### 3.2 TCP 四元组精确分发与状态机推进（`kernel/net/tcp_socket.cpp`）

```text
客户端 (SynSent)                服务端 (Listen -> SynRcvd)
   |-- SYN (seq=1000) ------------->|  1. 匹配 listener，新建 child Socket，发 SYN+ACK
   |<-- SYN+ACK (seq=5000, ack=1001)|  2. 客户端进 Established，回 ACK
   |-- ACK (ack=5001) ------------->|  3. child 进 Established，sock_accept() 返回
   |<== PSH+ACK 双向字节流 Echo ===>|  4. 写入 8 KiB rx_ring，按 Reno 策略增长 cwnd
   |-- FIN+ACK / ACK -------------->|  5. 四次挥手：Established -> FinWait1/CloseWait -> Closed
```

```cpp
// 1. 优先精确匹配四元组 (local.port, peer.port, peer.ip)，其次回退到 LISTEN 监听套接字
if (!exact && listener && (flags & TCP_SYN) && !(flags & TCP_ACK)) {
    auto* child = new Socket();
    child->tcp_state = TcpState::SynRcvd;
    child->rcv_nxt = seq + 1;
    child->snd_nxt = 5000;
    register_socket(child);
    tcp_send_segment(src_ip, dport, sport, child->snd_nxt++, child->rcv_nxt,
                     TCP_SYN | TCP_ACK, static_cast<u16>(SOCK_RX_CAP));
    // 推入 listener->accept_queue 并唤醒等待 accept / epoll 的线程
    listener->poll_wq.wake_all(fs::POLLIN);
}
```

已建立连接收到分段时，在 `exact->lock` 保护下完成四件事：
1. **三次握手收尾**：`SynSent` 收到 `SYN|ACK` → 置 `Established` 并回 `ACK`；`SynRcvd` 收到 `ACK` → 置 `Established`。
2. **Reno 拥塞窗口演进**：收到推进 `snd_una` 的新 `ACK` 时，慢启动阶段（`cwnd < ssthresh`）每 ACK 增 1 MSS（1460B），拥塞避免阶段线性增长。
3. **流式数据入队与唤醒**：载荷写入 `rx_ring`，推进 `rcv_nxt`，解锁后发 `ACK` 并调用 `exact->poll_wq.wake_all(wake_events)`——**特意在解锁后执行发送和唤醒，避免与环回路径或 `epoll` 回调产生锁重入死锁**。
4. **四次挥手**：收到 `TCP_FIN` 递增 `rcv_nxt`（FIN 消耗 1 序号），`Established` 转 `CloseWait`（`FinWait1/2` 转 `TimeWait`）并广播 `POLLIN | POLLHUP`；本端 `sock_fops_close()` 发出 `TCP_FIN | TCP_ACK`。

### 3.3 UDP 零拷贝数据报队列与 Socket 桥接 VFS `FileOps`

与 TCP 按字节流拼进环形缓冲不同，**UDP 保留消息边界**——`udp_input()` 仅用 `skb->pull(sizeof(UdpHdr))` 剥掉 8 字节 UDP 头、记下 `skb->src_ip`/`src_port`，然后**直接把整个 `SkBuff` 节点挂进目标 `Socket::udp_rx_queue` 链表**并调用 `target->poll_wq.wake_all(fs::POLLIN)`，直到 `sock_recvfrom()` 弹出交付后才释放 `SkBuff`，整条收包链路零中间拷贝。

`sock_fops_poll(File *f, WaitQueueHead **out_wq)` 把底层 `s->poll_wq` 暴露给调用者，并根据套接字类型实时计算就绪掩码：UDP 看 `!udp_rx_queue.empty()`，TCP LISTEN 套接字看 `accept_count > 0`，TCP 流套接字看 `rx_count > 0 || peer_closed`（`POLLIN`）、`Established`（`POLLOUT`）与 `peer_closed`（`POLLHUP`）。应用侧只需像读写普通文件一样调用 `fs::read`/`fs::write`/`fs::close`，完全屏蔽了下方四层协议的复杂性。

> **小知识（为什么网络校验和用“反码求和” `inet_checksum`？）**：RFC 1071 校验和把数据按 16 位累加并把最高位进位“回卷”加到最低位，最后按位取反。它的妙处在于**与机器大小端无关**且只需极少 CPU 指令；收端把包含校验和在内的整个首部再算一遍，结果必为 `0`（全 1 取反）即表示传输未损坏。

---

## 4. 工程踩坑与设计权衡

1. **全局开启 `-Wframe-larger-than=2048` 彻底根治内核栈溢出**：每个内核线程的调用栈只有短短 **16 KiB**，而网络协议栈函数嵌套极深（`net_rx_thread` → `poll_rx` → `eth_input` → `ipv4_input` → `tcp_input` → `tcp_send_segment` → `ipv4_send` → `virtio_net::send_frame`，动辄七八层）。只要其中任意两三个函数在局部变量里开了 4 KiB 数组，16 KiB 内核栈就会当场写穿并踩坏相邻内核对象！因此本课在 `Makefile` 的 `CXXFLAGS` 中加入编译器硬约束 **`-Wframe-larger-than=2048`**（单个函数栈帧超过 2 KiB 即告警），一举揪出并重构了 `minifs.cpp`（改用锁保护静态 `g_dir_buf`/`g_zero_blk`/`g_indirect_buf`）、`overlayfs.cpp`（`ovl_readdir` 改用堆分配）与 `vfs.cpp`（WAL 测试缓冲改堆分配）中的大栈帧。
2. **VirtIO-Net v1 vs v2 头部长度陷阱（10 B vs 12 B）**：VirtIO-Net Legacy (v1) 帧前导头 `VirtioNetHdr` 为 **10 字节**（无 `num_buffers` 字段），而 Modern (v2) 为 **12 字节**。驱动必须在探测到 `g_version` 后动态设置 `g_hdr_len = (g_version == 1) ? 10 : 12`，收发两端统一剥离/前置 `g_hdr_len` 字节，否则以太网 MAC 会整体错位 2 字节导致全网丢包！
3. **Loopback 同步递归下的锁顺序**：本地 `127.0.0.1` 发包时，`sock_send()` → `tcp_send_segment()` → `ipv4_send()` 会同步递归进入对端的 `tcp_input()`，对方立即回发 `ACK` 又同步回到本端的 `tcp_input()`！如果在持有 `s->lock` 时调用 `tcp_send_segment()`，本端 `ACK` 回来再抢 `s->lock` 会立刻自死锁。因此所有 `tcp_send_segment()` 调用均严格放在释放 `s->lock` 之后。
4. **轮询线程 `net-rx` 与真实 NAPI 的权衡**：本课先用轻量 `net-rx` 线程按 `budget = 16` 每 tick 轮询 RX 队列，确保协议栈逻辑简洁可测；第 13 课会将其升级为 64 描述符 + PLIC 外部中断触发的 NAPI 收包架构并补全 RTO/乱序重组。

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 模块与符号 | 真实 Linux 6.x 对应源码与符号 | 核心一致性与教学简化 |
| :--- | :--- | :--- |
| `net::SkBuff` (`push`/`pull`/`put`) | `include/linux/skbuff.h` (`skb_push`, `skb_pull`, `skb_put`) | 完全一致的 headroom 零拷贝头尾指针操纵模型；暂不含非线性分片 `skb_shared_info` |
| `drivers::virtio_net` (RX Q0 / TX Q1) | `drivers/net/virtio_net.c` (`virtnet_poll`, `start_xmit`) | 完整兼容 VirtIO v1/v2 `virtio_net_hdr` 10B/12B 差异与双 Virtqueue |
| `arp_input` / `arp_send_request` / `ipv4_send` | `net/ipv4/arp.c`、`net/ipv4/ip_output.c` (`ip_queue_xmit`) | 还原 ARP 缓存解析、子网/默认网关路由与 Loopback 环回 |
| `tcp_input` / `tcp_send_segment` / `cwnd` | `net/ipv4/{tcp_input,tcp_output,tcp_cong}.c` | 完整 10 态 TCP 状态机、伪首部校验和与 Reno `cwnd` 增长；乱序重组与 RTO 将在后续课程深化 |
| `g_sock_fops` + `sock_create()` | `net/socket.c` (`sock_alloc_file`, `socket_file_ops`) | 与 Linux 一样把 `socket` 封装成匿名 VFS `File*`，统一 `read`/`write`/`poll` |

---

## 6. 动手实验、GDB 观察点与思考题

```bash
# 1. 检出本课并查看相对第 6 课的增量（重点观察 Makefile 的 -Wframe-larger-than=2048 与协议栈代码）
git checkout lesson-07
git diff --stat lesson-06..lesson-07

# 2. 启动带 QEMU SLIRP 用户态网络的自动化验收测试
make clean && make build && make test-p7

# 3. 用 GDB 跟踪一次真实 ICMP Ping 或 TCP 三次握手
make debug
# 另一终端（注意测试带网卡可手动在 QEMU 命令后追加 -gdb tcp::1234 -S）：
riscv64-unknown-elf-gdb build/kernel.elf -ex "target remote :1234" \
  -ex "b net::ipv4_send" \
  -ex "b net::tcp_input" \
  -ex "b net::sock_fops_poll" \
  -ex "c"
```

**思考题**：
1. 为什么 TCP 校验和必须把 IPv4 首部中的 `src_ip`、`dst_ip`、`proto` 和 `tcp_len` 拼成“伪首部（Pseudo Header）”一起参与计算，而不能只校验 TCP 报文本身？
2. 在 `tcp_input()` 中，客户端向本地 `127.0.0.1:port` 发起 `sock_connect()` 时，观察调用栈为什么能在一个线程内就完成 `SYN -> SYN+ACK -> ACK` 三次握手？如果是跨网络访问外部主机，为什么不能在 `ipv4_send` 里假设立刻收到回复？
3. 为什么 `net::SkBuff::alloc(0)` 在收包路径（`poll_rx()`）预留 0 字节 headroom，而发包路径（`SkBuff::alloc()`）默认预留 128 字节 headroom？如果发包经过 VXLAN/GRE 隧道二次封装，128 字节是否足够？
