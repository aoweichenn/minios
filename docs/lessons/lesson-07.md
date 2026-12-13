# 第 07 课：追踪一份网关回显和一条 TCP 连接

> 对应教材第 9 章和 `lesson-07`。建议先做两次短读，再沿驱动、协议和调度器走一遍。实验中的读写者都是内核线程，手里持有 `File*`。它们没有经过用户态系统调用。

## 1. 从应用接口进入

在本版仓库根目录运行。需要本地 Git 标签、Python 3.9+、项目编译工具链和 QEMU。脚本用 `git archive` 把每组实验放在独立临时目录。`handoff` 和包含它的整组运行还需 `lesson-13`。读者无需在当前工作区切换分支。

```bash
python3 scripts/book_net.py datagram
python3 scripts/book_net.py stream
python3 scripts/book_net.py single
python3 scripts/book_net.py baseline
```

前两行只运行指定实验。`single` 连跑十二组单核实验。`baseline` 执行四核原版 `make test-p7`。省略参数会先运行单核实验，最后执行四核原版。遇到原版在 UDP 成功后超时，按第 7 节独立采样。

### 两次发送的边界还在吗

依次发 ABCDE 和 XYZ，等全部到达，再分别用容量 3 和 7 的数组读取。预测第二次读会返回几个字节，接着对照输出。

| 观测 | 数据报 | 字节流 |
| --- | --- | --- |
| 第一次读取 | ABC，余下 DE 随节点释放 | ABC，环内还有 5 字节 |
| 第二次读取 | XYZ | DEXYZ |
| 读取返回 0 的实例 | 合法的空数据报，下一条仍可收到 Z | 先读走 END，再次读取才得到 EOF |
| 可读条件 | 链表非空 | 环内有内容或对端已关闭 |

到 `kernel/net/tcp_socket.cpp` 查三处。`sock_create` 把一张操作表和对象指针交给匿名文件，`sock_fops_read` 通过 `sock_recv` 分发读取，`sock_recvfrom` 先取出整项，再决定交付多长。UDP 发送需使用带目标地址的 `sock_sendto`。

### 在纸上跟踪四次查询

`poll` 取样时，用位 1 表示可读，位 4 表示可写，位 16 表示挂断。输入两个数据报以后，每次只取一项。按从左到右的顺序手算，再与 `[udp]` 的 `events` 对照。

| 采样时刻 | 队首 | 还剩几项 | 预计掩码 |
| --- | --- | --- | --- |
| 刚绑定 | 空 | 0 | 4 |
| 两条都发完 | ABCDE | 2 | 5 |
| 读完 ABC | XYZ | 1 | 5 |
| 再读一次 | 空 | 0 | 4 |

最后换成 TCP。先送 END，再让发送者关闭，接收者读走三个字节，再读一次。为什么两次采样都是 17？对端关闭使读操作能够立即完成，缓冲里还有内容时先返回内容，读空后返回零。仅凭挂断位跳过读取会漏掉最后的 END。

## 2. 抓包能看见哪些测试

```mermaid
flowchart TD
    A[构造 IPv4 头并分配 ID] --> B{目的地址属于本机吗}
    B -->|是| C[同步调用 ipv4_input]
    B -->|否| D[查下一跳并解析 MAC]
    D --> E[TX 队列 1]
    E --> F[QEMU 虚拟网关]
    F --> G[RX 队列 0]
    G --> H[去掉以太网头]
    H --> C
    C --> I[按协议号分发]
```

```bash
python3 scripts/book_net.py wire
python3 scripts/book_net.py buffers
```

`wire` 给单核虚拟机配置受限用户态网络，固定客户机 MAC，在网络后端记录临时 PCAP。先 ping 回环地址和本机的 `10.0.2.15`，再向内置网关 `10.0.2.2` 发九次回显请求。文件里共有 20 帧，一问一答的 ARP 和九对 ICMP。前两次本机请求和应答消耗了四个 IP 标识，第一份发往网关的请求 ID 已经是 5。

### 从完成长度还原数据范围

本次读到 VirtIO MMIO 版本 1。驱动给每份收发数据预留 10 字节设备头。在 `kernel/drivers/virtio_net.cpp` 中找 `g_hdr_len`，若实际检测为版本 2，按本课实现改用 12 字节。不要在网络后端抓到的帧前再跳过设备头。

| 观测层 | 本次数字 | 核对方法 |
| --- | --- | --- |
| TX 描述符 | 68 | 设备头 10 加发出的帧 58 |
| RX 完成项 | 70 | 减设备头 10，留下 60 |
| 以太网载荷 | 46 | 减帧头 14 |
| IPv4 有效区间 | 44 | 按总长度剪去尾部 2 字节 |
| ICMP | 24 | 减 IP 头 20，内含 8 字节 ICMP 头和 16 字节正文 |

在 `net.cpp` 找 `poll_rx`。每次最多尝试 16 次，空轮询提前结束。队列只有八个接收缓冲，依次观察第八次和第九次完成的 `slot`。槽位回到 0 时，累计消费计数继续到 9。完成项里的描述符 ID 才决定从哪块内存复制数据。

### 头部操作省掉了哪些拷贝

`buffers` 从 `storage+128` 写入 HELLO。`tail` 停在 133，依次向前借 20、20、14 字节，`data` 从 128 变成 108、88、74。内容一直在原处。接收端的 `SkBuff::alloc(0)` 要装下已含各层头部的帧，不需要同样的预留。驱动接收、TCP 写入接收环和应用取走内容仍有拷贝。

把 `kernel/net/include/net/skbuff.hpp` 中的 `inet_checksum` 和脚本里的 `checksum` 并排读。它们都按高字节在前的顺序拼词，奇数尾字节补在高八位，进位反复折回低 16 位，最后取反。HELLO 的结果为 `1c6e`。脚本在两侧分别计算 0 到 1,672 字节各前缀校验和并比较汇总值。宿主另对抓到的 IP 和 ICMP 逐包复核。不能据此推断客户机接收路径已验证全部校验和。

## 3. 握手、监听队列与最后的 ACK

```bash
python3 scripts/book_net.py trace
python3 scripts/book_net.py pending
python3 scripts/book_net.py linger
```

这三组关闭网卡并屏蔽本核定时器中断。`trace` 沿用原回显测试。`ipv4_send` 在本机分支直接调用 `ipv4_input`，握手深度依次是 1、2、3。若在持有本端对象锁时发段，同步应答可能沿原调用栈再次请求同一把锁。读 `tcp_input` 时把持锁记录应答参数及解锁后发包两段圈出来。

| 时刻 | 客户端 | 服务端 |
| --- | --- | --- |
| 初始序号 | 1000 | 5000 |
| SYN 各占一个序号 | 1001 | 5001 |
| 各写 29 字节 | 1030 | 5030 |
| 两个 FIN 都获确认时应推进到 | 1031 | 5031 |

`pending` 暂存第三段 ACK。监听队列已有一个子连接，`poll` 返回 1，但子连接仍为 SynRcvd。`sock_accept` 先等监听队列非空，取出后还要等子连接建立。恢复交付后再建立第二条连接，传入的 backlog 为 1，实测仍排进两项。检查 `sock_listen` 是否使用参数，再去找入队时比较的编译期上限。

`trace` 中关闭阶段只有三段。主动端发 FIN，收到确认后便注销。服务端稍后发回 FIN 时，查找不到主动端。原版 PASS 验证了回显和线程退出，没检查最后一份确认。`linger` 在实验副本中让主动端多活到服务线程结束，并补上两处状态转换。可见第四段 `seq=1031 ack=5031`。这次实验依赖同步回环，也没有实现超时回收。

## 4. 只把输入增加一个字节

```bash
python3 scripts/book_net.py window
python3 scripts/book_net.py credit
python3 scripts/book_net.py flight
```

抓住三个位置。`snd_nxt` 指向将要发送的位置，`snd_una` 指向最早还未确认的位置，`rcv_nxt` 指向对端期待的下一个字节。先忽略序号回绕。

| 写入请求 | 返回长度 | 发送下一号 | 已确认到 | 对端环内字节 |
| --- | --- | --- | --- | --- |
| 原版 8,192 | 8,192 | 9193 | 9193 | 8,192 |
| 原版 8,193 | 8,193 | 9194 | 9193 | 8,192 |
| 对照版 8,193 | 8,192 | 9193 | 9193 | 8,192 |

原版即使把环读空，下一段仍从 9194 开始。对端还在等 9193，后来的字节无法填上缺口。`credit` 在分配序号前以对端接收窗口和本端拥塞窗口中较小者为上限，扣除在途量。读者取走一个字节后，接收端重新通告一个字节的空间，发送者从上次返回位置补写。实验逐字节检查结果，还把初始位置移到 `fffffffc`，写八个字节，检验三个序号是否共同走到 4。

`flight` 单独改变确认交付时机。接收环有足够空间，先不让发送方看到新 ACK。原版连续交付 4,200 字节，虽然 `cwnd` 仍是 1,460。加限制后第一段发 1,400，第二段发 60 就停下。放行两份确认后再发剩余 2,740。两次都核对全部内容。实验没有模拟丢包和重传。

## 5. 等待条件成立以后

```bash
python3 scripts/book_net.py readers
```

让两个线程读同一数据报套接字。先看 `[wait]` 的前两行。第一份消息到达后，等待项从 2 降到 0，可运行读者从 0 升到 2，已经返回的人数仍为 0。一人取走消息后，另一人重新等待。`wake_all` 没有把消息分给指定的线程。

再看 `[contest]`。甲检查非空，解锁，在真正取走节点前主动让出 CPU。乙趁此取走 A。原版甲返回 0，后来送入的 B 留在队列里。对照版只在没有取到节点时重新等待，甲最终拿到 B。两版都额外验证合法的零长度消息能够返回 0。不要用内容长度推断是否成功取得节点。

## 6. 用调试器核对调用栈

可选实验需要支持 RISC-V 的 GDB。若只使用上面的脚本，跳过本节。在临时副本里用单核启动，调试端口仅绑定本机。这里刻意不接入网卡，检查本机回环的嵌套调用。

```bash
d=$(mktemp -d)
git archive lesson-07 | tar -x -C "$d"
cd "$d"
pwd
make -j4 build
qemu-system-riscv64 -machine virt -bios default -nographic -smp 1 \
  -m 128M -nic none -kernel build/kernel.elf -gdb tcp:127.0.0.1:1234 -S
```

另一终端进入刚打印的目录，运行 `riscv64-unknown-elf-gdb build/kernel.elf` 或使用支持目标架构的 `gdb-multiarch`。连续三次停在 `tcp_input` 后比较栈深。编译器内联或尾调用可能减少栈帧，可用 `trace` 的显式计数交叉检查。

```gdb
target remote 127.0.0.1:1234
break net::tcp_input
continue
bt
continue
bt
continue
bt
detach
quit
```

## 7. 四核超时，先看哪三个位置

```bash
python3 scripts/book_net_snapshot.py --boots 12 --seconds 20
python3 scripts/book_net.py handoff
python3 scripts/book_net_snapshot.py --handoff --boots 12 --seconds 20
```

首条命令独立启动原版四核客机。若达到观察时间仍未结束，脚本经本地 QMP 暂停虚拟机，读取各核寄存器和临时的 128 MiB 客户机内存。需要 `llvm-nm`、`llvm-dwarfdump`、`llvm-addr2line` 和 `llvm-objdump`。脚本用同一次构建的 ELF 解读状态，结束后删除临时副本。若没有抓到长时间运行的样本，脚本会明确报告。

| 现场 | 客户端 | 服务端 | 最后可见串口记录 |
| --- | --- | --- | --- |
| 第一份 | 已缓存 29 字节，读尚未返回 | 等待 EOF | UDP 通过 |
| 第二份 | 已注销，在等服务线程退出 | 已见 FIN，处于 CloseWait | UDP 通过 |

两份现场都找到两个核在 `context_switch` 前互等。在这次构建中，循环加载 `s1+0x140`，对应候选任务的 `on_cpu`。把各核的 `s1` 与另一核的 `current_task` 比较，再沿实时帧指针回溯。占用 CPU 的任务要用实时寄存器，`Task::ctx` 可能只保留上一次切出的记录。寄存器分配及偏移随构建变化。

`handoff` 单独迫使唤醒落在登记后、切栈前。原版任务仍占着 CPU，运行队列链接却已挂上。对照版引入 `lesson-13` 的任务状态交接逻辑，并保留原版等待队列回调。此时唤醒只改变任务状态，完成等待时任务恢复为 Running，未提前入队。原版也曾连续 20 轮正常结束，不能用少量成功启动证明问题已消失。

### 继续读源码

- 在 [Linux 6.6 的网络缓冲区定义](https://github.com/torvalds/linux/blob/v6.6/include/linux/skbuff.h) 中找 `skb_push`、`skb_pull` 和 `skb_put`，再查非线性数据的处理。
- 对照 [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html) 的序号与关闭规则。用两种颜色标记实验真正走过的状态边和仍缺少的处理。
- 读 [Linux 6.6 的拥塞控制代码](https://github.com/torvalds/linux/blob/v6.6/net/ipv4/tcp_cong.c) 时，分别记录何时允许增长、增长多少、哪些路径实际决定可发送量。
