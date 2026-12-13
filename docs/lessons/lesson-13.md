# Lesson 13：互联网级可靠网络栈（PLIC NAPI、TCP RTO/乱序重组/快重传/Reno、UDP DNS、HTTP/1.1 `curl` 与并发 UAF 防护）

> - **Git 标签**：`lesson-13`（增量对比：`git diff lesson-12..lesson-13`）
> - **核心文件**：`kernel/drivers/virtio_net.cpp`、`kernel/net/net.cpp`、`kernel/net/tcp_socket.cpp`、`kernel/net/dns_http.cpp`、`kernel/fs/epoll.cpp`、`kernel/sched/sched.cpp`
> - **对标 Linux 6.x 源码**：`net/core/dev.c`、`drivers/net/virtio_net.c`、`net/ipv4/tcp_input.c`、`net/ipv4/tcp_timer.c`、`net/ipv4/tcp_cong.c`、`fs/eventpoll.c`、`kernel/sched/wait.c`
> - **本课验收命令**：`make clean && make build && make test-p7 && make test-p8`

---

## 1. 为什么需要这一层？（问题与架构）

### 零基础先修：网卡收包、中断风暴、NAPI 与多核 UAF 毒化
对纯应用开发者来说，调用 `curl http://example.com` 看似只有一行代码，但在操作系统内核和硬件之间其实在同时上演三场硬仗：
1. **网卡怎么把数据交给内存？（DMA 环形传送带）**：`VirtIO-Net` 虚拟网卡和 CPU 之间不需要 CPU 一个字节一个字节去搬数据，而是在内存里摆了一条有 **64 个车位（每个车位 2 KiB，共 128 KiB）** 的环形传送带（`VirtqDesc` / `Avail` / `Used` Ring）。网卡收到以太网帧后直接通过 DMA（直接内存访问）塞进空闲车位，再拉响 PLIC 门铃（QEMU `virt` 上 VirtIO-MMIO 对应 **PLIC IRQ 1..8**）。
2. **什么是「中断风暴」？为什么现代 Linux 发明了 NAPI？**：下载一个网页可能瞬间涌来几十个甚至上万个数据包。如果**每来 1 个包就按 1 次 PLIC 门铃**，CPU 会把 100% 精力全耗在反复进出中断上，业务代码寸步难行（称为「接收活锁」）。Linux 的经典解法叫 **NAPI（New API）**：平时开着门铃；**第 1 个包按响门铃时立刻把门铃静音（`AVAIL_F_NO_INTERRUPT`）**，唤醒后台专职收包线程 `net-napi` 一口气以轮询模式批量收走最多 **64 个包（`NAPI_BUDGET`）**；等传送带搬空了再重新打开门铃！高负载零风暴、低负载低延迟两全其美。
3. **为什么 4 核并发下会出现「幽灵崩溃」与 `0x6B` 毒化？**：在 4 核 SMP 上，两颗核心真正地在同一纳秒并行执行。如果核心 B 释放（`delete`）了一个对象，而核心 A 还握着旧指针继续读写，这就是内核最臭名昭著的 **UAF（Use-After-Free，释放后使用）**。`minios` 的内存分配器 SLUB 在 `kfree()` 时会故意把释放的内存全部涂满 **`0x6B`**（毒化字节）——只要有隐藏 UAF，程序会立刻解引用 `0x6B6B6B6B6B6B6B6B` 暴露现形，而不是悄悄篡改别的数据！

```mermaid
flowchart LR
    NIC["VirtIO-Net 网卡 (64x2KiB DMA 接收环)"] -->|"第1个包拉响 PLIC IRQ 1..8"| IRQ["virtio_net::on_irq() (静音门铃 AVAIL_F_NO_INTERRUPT)"]
    IRQ -->|"napi_irq_callback()"| NAPI["后台线程 net-napi (批量Budget=64 + 50ms tcp_timer_tick)"]
    NAPI -->|"eth_input -> ipv4_input"| L4{"四层协议分发"}
    L4 -->|"ICMP"| ICMP["ping / Echo Reply"]
    L4 -->|"UDP"| UDP["udp_input -> DNS 10.0.2.3:53"]
    L4 -->|"TCP"| TCP["tcp_input (校验和 + OOO乱序重组 + 快重传 + Reno)"]
    TCP -->|"sock_get / sock_put 引用计数"| SOCK["Socket (32KiB 接收环 + poll_wq)"]
    SOCK -->|"__wake_up_common (持 wq.lock 回调)"| EP["epoll (ep_poll_callback) / curl / httpd"]
```

---

## 2. 核心数据结构与协议/ABI 设计

### 2.1 VirtIO-Net PLIC NAPI 参数（`kernel/drivers/virtio_net.cpp`）
- **环形队列升级**：`QSIZE = 64`、`RX_BUF_SIZE = 2048`（由 Buddy 分配 `order = 5` 共 32 页 = 128 KiB 连续物理内存，轻松应对网页突发下行流量）。
- **PLIC IRQ 映射**：MMIO 基址 `0x10001000 .. 0x10008000` 一一对应 `g_plic_irq = (base - 0x10001000) / 0x1000 + 1`（IRQ 1..8）。
- **中断抑制位**：`AVAIL_F_NO_INTERRUPT = 1U` 写入 `g_rxq.avail->flags` 即可告知硬件「暂时别按门铃」。

### 2.2 可靠 TCP 状态机与核心队列（`kernel/net/tcp_socket.cpp`）

| 常量 / 结构体 | 定义与取值 | 职责 |
| :--- | :--- | :--- |
| `TCP_MSS` / `SOCK_RX_CAP` | `1460` B / `32768` B | 标准 MSS（SYN 包附带 4 B MSS 选项 `Kind=2, Len=4`）与 32 KiB 接收流环 |
| `INITIAL_RTO_TICKS` / `MAX_RTO_TICKS` | `20` (200 ms) / `300` (3 s) | 重传超时初值与指数退避上限；`MAX_TCP_RETRIES = 6` 超限中止连接 |
| `seq_lt` / `seq_le` / `seq_gt` | `static_cast<i32>(a - b) < 0` | RFC 793 32 位模数序列号比较，正确处理 4 GiB 序列号回绕 |
| `TcpRetransSeg` | `seq`, `seq_len`, `flags`, `sent_tick`, `retries`, `payload` | 挂在 `Socket::retrans_queue`，保存所有尚未被对方 ACK 的在途段 |
| `TcpOooSeg` | `seq`, `len`, `data`（上限 `MAX_OOO_SEGS = 16`） | 按序挂在 `Socket::ooo_queue`，暂存「跳号先到」的乱序数据段 |
| `Socket` 关键保护字段 | `cwnd = 2*MSS`, `ssthresh = 32768`, `dup_ack_cnt`, `refcnt{1}` | Reno 拥塞控制参数 + 原子引用计数 `sock_get`/`sock_put` |
| `NetStats` | `rx_irqs`, `napi_polls`, `tcp_rto_retrans`, `tcp_fast_retrans`, `tcp_ooo_reassembled`, `tcp_bad_checksum` | 通过 `ifconfig` 与 `netstat` 实时监控协议栈健康度 |

### 2.3 应用层协议结构（`kernel/net/dns_http.cpp`）
- **RFC 1035 UDP DNS**：12 字节 `DnsHdr`（`flags = 0x0100` 递归查询），16 槽 `g_dns_cache[]`；优先查询 QEMU SLIRP 内置转发器 `10.0.2.3:53`，超时自动回退公网 `8.8.8.8:53`，支持 `0xC0` 域名指针压缩跳过（`dns_skip_name()`）。
- **流式 HTTP/1.1 `ChunkDecoder`**：五态机（`SizeLine → Data → DataCr → DataLf → Done`）实时解码真实网站普遍使用的 `Transfer-Encoding: chunked` 分块响应，以及内置多路由 `httpd`（`/`、`/meminfo`、`/df`）。

---

## 3. 关键代码逐段精读

### 3.1 NAPI 无丢包重开中断闭环（`net_napi_thread`）

`net-napi` 线程每轮排空最多 `NAPI_BUDGET = 64` 帧，每 5 ticks（50 ms）顺便驱动一次 `tcp_timer_tick()`。在收完包准备重新打开网卡门铃时，必须执行**无竞态二次检查**（完全对标 Linux `napi_complete_done()`）：

```cpp
drivers::virtio_net::set_rx_irq_enabled(true);
if (drivers::virtio_net::has_pending_rx() ||
    g_napi_scheduled.load(lib::MemoryOrder::Acquire)) {
    drivers::virtio_net::set_rx_irq_enabled(false);
    continue; // 若在开中断前的一瞬间又落入新包，立刻切回轮询绝不漏收！
}
```

### 3.2 TCP 累计 ACK、快重传、乱序重组与延迟 FIN（`tcp_input`）

1. **校验和与引用计数保护**：先调用 `l4_checksum()` 检验伪首部 TCP 校验和，坏包丢弃并递增 `g_tcp_bad_csum`；再在 `g_sock_table_lock` 内匹配四元组或 `LISTEN` 套接字，并**在解锁前**调用 `sock_get()` 锁住生命期。
2. **Reno 拥塞控制与快重传**：收到推进 `snd_una` 的累计 ACK 时，剔除 `retrans_queue` 中所有已确认段，重置 `rto_ticks` 与 `dup_ack_cnt`，按慢启动（`cwnd += MSS`）或拥塞避免（`cwnd += MSS*MSS/cwnd`）增长窗口。连续收到 3 次纯重复 ACK（`ack == snd_una && skb->len() == 0`）时触发**快速重传**：`ssthresh = max(cwnd/2, 2*MSS)`、`cwnd = ssthresh + 3*MSS`，将队头段拷贝出锁外立刻重发。
3. **乱序重组与延迟 FIN**：若 `seq > rcv_nxt`，调用 `insert_ooo_segment_locked()` 按序号缓存并立即回发 Dup ACK 催促对端；等缺口段补齐推进 `rcv_nxt` 后，`drain_ooo_queue_locked()` 自动把后续已连续的乱序段按序灌入 `rx_ring`。若 `FIN` 比前面某些数据包先到，仅记下 `fin_rcvd = true; fin_seq = seq + payload_len;`，直到 `rcv_nxt == fin_seq` 才交付 EOF，绝不提前截断数据！

### 3.3 RTO 指数退避重传（`tcp_timer_tick`）与 `WaitQueueHead` 锁内回调改造

每 50 ms 扫描全局 Socket 表：若队头段超时（`now - head->sent_tick >= s->rto_ticks`），执行退避 `rto_ticks = min(rto_ticks * 2, MAX_RTO_TICKS)` 并重置 `cwnd = TCP_MSS`。为防止持锁发包引发自回环重入死锁，所有待重传段先拷进局部 `PendingRetrans batch[8]`，**彻底释放表锁与 Socket 锁后**再统一调用 `tcp_send_segment()`。

而在 `kernel/sched/sched.cpp` 中，为了彻底消灭并发 `epoll` 回调 UAF，`WaitQueueHead::wake_all()` 改为在 `wq.lock` 临界区内直接触发回调（普通休眠线程依然收集到局部数组、放锁后再 `wake_up_task` 避免嵌套调度锁）：

```cpp
{
    sync::IrqLockGuard g(lock);
    for (lib::ListHead *cur = waiters.next; cur != &waiters; ) {
        lib::ListHead *next = cur->next;
        WaitEntry *entry = lib::container_of(cur, &WaitEntry::link);
        if (entry->callback != nullptr) {
            // 对齐 Linux __wake_up_common：在 wq.lock 内同步执行回调，
            // 阻止另一核心并发 remove() + delete EpItem！
            entry->callback(entry, events);
        } else {
            cur->unlink();
            if (ntasks < MAX_BATCH && entry->task != nullptr)
                tasks[ntasks++] = entry->task;
        }
        cur = next;
    }
}
```

### 3.4 零标准库 UDP DNS 与流式 HTTP/1.1 `curl`（`kernel/net/dns_http.cpp`）

`dns_resolve()` 先查 16 槽缓存 `g_dns_cache[]`，未命中则按 RFC 1035 把 `"example.com"` 编码为长度前缀标签 `[7]example[3]com[0]` + `QTYPE=A (1)` + `QCLASS=IN (1)` 发往 `10.0.2.3:53`（超时自动回退 `8.8.8.8:53`）。`http_get()` 建立 TCP 连接发送 `Connection: close` 请求后，在响应流中定位 `\r\n\r\n` 切分头部与正文，若检测到 `Transfer-Encoding: chunked`（大小写不敏感匹配 `contains_ci`），自动切入 `ChunkDecoder` 边收边解码并支持 `-o <file>` 直接落盘至 `minifs`！

---

## 4. 工程踩坑与设计权衡

本课在 4 核 SMP 下跑 `make test-p7 && make test-p8` 时，SLUB 分配器的 **`POISON_FREE = 0x6B`** 毒化机制实打实抓出了两处教科书级并发 UAF：

### 踩坑 1：Socket 关闭 vs `tcp_input()` / `tcp_timer_tick()` 并发 UAF
- **现象**：4 核并发压测偶发在 `tcp_input()` 唤醒等待队列时解引用 `0x6B6B6B6B6B6B6B6B` 崩溃。
- **根因**：核心 A 上 `net-napi` 查表拿到 `Socket *exact` 并释放 `g_sock_table_lock` 后，核心 B 上业务线程刚好 `sock_fops_close()` 摘表并直接 `delete s`！核心 A 下一行代码就踩进已释放内存。
- **根治**：引入 Linux 风格的原子引用计数 `Socket::refcnt{1}`（`sock_get()` / `sock_put()`）。所有收包与定时器路径必须在**持有 `g_sock_table_lock` 期间**调用 `sock_get()`，用完再 `sock_put()`；关闭路径摘表后只做 `sock_put()`，由最后归零者安全析构。

### 踩坑 2：`EPOLL_CTL_DEL` vs `WaitQueueHead::wake_all()` 并发 UAF
- **现象**：6 客户端并发 `epoll` 测试偶发在 `ep_poll_callback()` 读取 `item->ep` 时踩中 `0x6B` 毒化内存。
- **根因**：旧版 `WaitQueueHead::wake_all()` 先把 `WaitEntry *cbs[]` 拷到局部数组、**释放 `wq.lock` 后**再逐个调用回调。就在放锁后的几百纳秒窗口里，另一颗核心上的 `epoll-srv` 收到 EOF 执行 `EPOLL_CTL_DEL` → `attached_wq->remove()` → `delete found`！随后 `wake_all()` 回调了已被销毁的 `EpItem`！
- **根治**：严格复刻 Linux `kernel/sched/wait.c` 的 **`__wake_up_common`** 设计：
  1. `WaitQueueHead::wake_all()` 与 `wake_one()` 在**持有 `wq.lock` 期间直接同步执行 `entry->callback()`**，与 `WaitQueueHead::remove()`（同抢 `wq.lock`）形成绝对互斥——只要回调在跑，`remove()` 必被挡在门外，`EpItem` 绝不会被提前 `delete`！
  2. 为防止死锁（`wake_all` 锁序是 `wq.lock → ep->lock`），`EpItem` 新增 `bool removed = false`：`EPOLL_CTL_DEL` 与 `ep_close()` 在 `ep->lock` 内先标 `removed = true` 并摘链，**释放 `ep->lock` 后**再调 `attached_wq->remove()` 与 `delete`，彻底杜绝 AB-BA 死锁！

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 符号 / 机制 | Linux 6.x 对应源码与符号 | 核心异同 |
| :--- | :--- | :--- |
| `virtio_net::on_irq()` + `net_napi_thread` | `drivers/net/virtio_net.c` (`virtnet_poll`)、`net/core/dev.c` (`__napi_poll`, `napi_complete_done`) | 同样采用「中断静音 → 预算制轮询 → 开中断二次检查」闭环；Linux 跑在 `NET_RX_SOFTIRQ` |
| `tcp_input()` + `insert_ooo_segment_locked()` | `net/ipv4/tcp_input.c` (`tcp_v4_rcv`, `tcp_data_queue_ofo`) | Linux 用红黑树存乱序段并支持 SACK，`minios` 用有序链表（16 段）清晰呈现核心语义 |
| `tcp_timer_tick()` + Reno `cwnd`/`ssthresh` | `net/ipv4/tcp_timer.c` (`tcp_retransmit_timer`)、`net/ipv4/tcp_cong.c` (`tcp_reno_cong_avoid`) | Linux 默认 CUBIC + Jacobson SRTT 估算 RTO，`minios` 用固定初值 200 ms + 指数退避 + 经典 Reno |
| `sock_get()` / `sock_put()` | `include/net/sock.h` (`sock_hold`, `sock_put`) | 完全一致的原子引用计数防并发释放模型 |
| `WaitQueueHead::wake_all()` + `EpItem::removed` | `kernel/sched/wait.c` (`__wake_up_common`)、`fs/eventpoll.c` (`ep_poll_callback`, `ep_remove`) | 同样坚守「`wq.lock` 内回调」+「`ep->lock` 绝不嵌套 `wq.lock`」两大铁律 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验
```bash
git checkout lesson-13
git diff --stat lesson-12..lesson-13
make clean && make build && make test-p7 && make test-p8
```
观察 `test-p7` 的故障注入测试：`g_drop_next_tx_data = 1` 故意丢包触发 RTO 重传恢复 `"DROPPED-RTO-OK!!"`，再刻意先发 `"WORLD"`（`seq+5`）后发 `"HELLO"`（`seq`）触发乱序重组，服务端完整收到 26 字节。进入 `make shell` 还能真联网：
```text
root@minios:/# ping gw 2
root@minios:/# dns example.com
root@minios:/# curl -I http://example.com
root@minios:/# httpd 8088
root@minios:/# curl http://127.0.0.1:8088/df
root@minios:/# ifconfig
```

### GDB 观察点
```gdb
b net::tcp_timer_tick
b net::(anonymous namespace)::drain_ooo_queue_locked
b fs::(anonymous namespace)::ep_poll_callback
c
# 命中 tcp_timer_tick 时观察指数退避与拥塞窗口重置：
p s->rto_ticks
p s->cwnd
p s->ssthresh
```

### 思考题
1. 既然 `ep_poll_callback()` 在持有 `wq.lock` 时会去抢 `ep->lock`，如果 `EPOLL_CTL_DEL` 没有先释放 `ep->lock` 就直接调用 `found->attached_wq->remove()`，请画出两颗 CPU 核心之间如何一步步走入 AB-BA 死锁。
2. 如果删掉 `net_napi_thread` 中「重开中断后再检查一次 `has_pending_rx()`」的几行代码，在什么时间交错下网卡会「永久睡死」再也不收包？
3. 当前 `sock_send()` 尚未限制在途未确认字节数（`snd_nxt - snd_una <= min(cwnd, peer_win)`）。如果要把 Reno 拥塞控制真正接入发送限流，当窗口满时发送线程应该睡在哪个等待队列上？又该由 `tcp_input()` 的哪一处代码唤醒？
