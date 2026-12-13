# 第 08 课：高并发事件驱动 I/O（`pipe` / 回调式 `epoll` LT & ET / 零拷贝 `sendfile`）

> - **Git 标签**：`lesson-08`（基准对比：`git diff lesson-07..lesson-08`）
> - **核心文件**：`kernel/fs/include/fs/{pipe,epoll}.hpp`、`kernel/fs/{pipe,epoll}.cpp`、`kernel/sched/sched.cpp`（`WaitQueueHead` 回调机制）、`scripts/test_phase8.sh`
> - **对标 Linux 6.x 源码**：`fs/pipe.c`、`fs/eventpoll.c`（`ep_poll_callback`, `ep_send_events`, `do_epoll_ctl`）、`fs/splice.c`（`do_sendfile`）
> - **本课验收命令**：`make test-p8`（4 核 SMP 下验证 Pipe LT vs ET 语义、单 `epoll` 线程并发服务 6 个 TCP 客户端、Page Cache → TCP 零拷贝 `sendfile()` 6144 B 校验）

---

## 1. 为什么需要这一层？（问题与架构）

传统多路复用 `select`/`poll` 在面对成千上万条并发连接（经典 **C10K 问题**）时存在两个根本性瓶颈：
1. 每次调用都要把全部 $N$ 个 fd 集合重新传入内核，并线性 $O(N)$ 逐个调用 `fops->poll()` 扫描；
2. 即使只有 1 条连接收到数据，内核也要唤醒并重新遍历其余 9,999 条休眠连接。

Linux `epoll` 的革命性突破在于**把“主动轮询”反转成“中断/协议栈驱动的事件回调”**：只在 `epoll_ctl(EPOLL_CTL_ADD)` 时向目标文件的等待队列注册一次回调函数 `ep_poll_callback`；此后每次数据到达，底层直接在 $O(1)$ 时间内把对应的 `EpItem` 推入 `ready_list`，`epoll_wait()` 只需 $O(\text{ready})$ 弹出就绪项！

```mermaid
sequenceDiagram
    participant App as "用户/服务线程"
    participant EP as "EventPoll (epoll.cpp)"
    participant WQ as "目标文件 WaitQueueHead (Pipe/Socket)"
    participant Net as "写入端 / TCP tcp_input"

    App->>EP: "epoll_ctl(EPOLL_CTL_ADD, target, EPOLLIN|EPOLLET)"
    EP->>WQ: "target->fops->poll(target, &target_wq)"
    EP->>WQ: "target_wq->add(&item->wait_entry [cb=ep_poll_callback])"
    App->>EP: "epoll_wait(ep, out_events, max, timeout)"
    Note over App,EP: "ready_list 为空 -> 在 ep->wq 上睡眠"
    Net->>WQ: "数据到达 -> poll_wq.wake_all(POLLIN)"
    WQ->>EP: "O(1) 回调 ep_poll_callback(entry, POLLIN)"
    EP->>EP: "将 EpItem 推入 ep->ready_list"
    EP-->>App: "ep->wq.wake_all(POLLIN) 唤醒"
    App->>EP: "O(ready) 弹出并复查 live revents，LT 回队 / ET 不回队"
```

与此同时，当高并发服务器（如 Nginx、Kafka）把磁盘静态文件发往网络套接字时，传统 `read()` + `write()` 需要经过 4 趟搬运和两次特权级切换：“硬盘 → 内核 Page Cache → 拷贝到用户态内存 → 再拷贝回内核 Socket 缓冲 → 网卡”，明明数据根本不需要修改却在用户态兜了一大圈！本课同步落地 **`fs::sendfile()`**，直接在内核里把 **Page Cache 物理页指针**交给 **TCP `SkBuff`**，跳过用户态和临时缓冲，实现存储、内存、网络三大子系统的大合龙！

---

## 2. 核心数据结构与事件模型

### 2.1 匿名管道 `PipeBuf`（`kernel/fs/pipe.cpp`）

```cpp
struct PipeBuf {
    sync::IrqSpinLock lock;
    u8 *data = nullptr; // 1 个 Buddy 4 KiB 环形缓冲页 (PAGE_SIZE)
    usize head = 0, tail = 0, count = 0;
    u32 readers = 1, writers = 1;
    sched::WaitQueueHead poll_wq;
};
```

`create_pipe(out_read, out_write)` 分配 1 页 `PipeBuf` 和两个 `PipeEnd{pb, is_write}`，分别封装为标准 VFS 匿名文件（`InodeType::Pipe`, `&g_pipe_fops`）。写端关闭（`writers == 0`）广播 `POLLIN | POLLHUP` 通知读端 EOF；读端关闭（`readers == 0`）广播 `POLLERR` 触发写端 Broken Pipe。

### 2.2 `EventPoll` 与 `EpItem`（`kernel/fs/epoll.cpp`）

- **事件位掩码（`epoll.hpp`）**：与 Linux `uapi/linux/eventpoll.h` 对齐：`EPOLLIN = POLLIN (0x001)`、`EPOLLOUT = POLLOUT (0x004)`、`EPOLLERR = POLLERR (0x008)`、`EPOLLHUP = POLLHUP (0x010)`、`EPOLLET = 1U << 31`。
- **`EpItem`**（对标 Linux `struct epitem`）：保存 `ep`、`target`、`interest`（剥离 `EPOLLET` 后的关注位）、`edge_triggered`、`user_data`、`in_ready_list`、`removed`、`attached_wq`、`sched::WaitEntry wait_entry`（其 `callback = ep_poll_callback`, `priv = item`），以及侵入式链表节点 `item_link` 与 `ready_link`。
- **`EventPoll`**（对标 Linux `struct eventpoll`）：本身也被封装为匿名 VFS `File*`（`InodeType::Epoll`, `&g_epoll_fops`），内置 `sync::IrqSpinLock lock`、全部监控项链表 `items`、**就绪队列 `ready_list`** 与自身等待队列 `sched::WaitQueueHead wq`。

### 2.3 支持自定义回调的 `WaitQueueHead`（`kernel/sched/sched.cpp`）

这是 `epoll` 得以解耦的核心基座：`sched::WaitEntry` 除常规睡眠线程指针 `Task *task` 外，还包含钩子 `void (*callback)(WaitEntry *entry, u32 events)`。当 `WaitQueueHead::wake_all(events)` 被触发时：
- 普通睡眠者（`callback == nullptr`）：从链表摘除并调用 `wake_up_task(task)`；
- 持久回调项（`callback != nullptr`，即 `epoll`）：**保留在等待队列中不摘除**，直接调用 `entry->callback(entry, events)`！

---

## 3. 关键代码逐段精读

### 3.1 `epoll_ctl(EPOLL_CTL_ADD)` 的首次探测与回调挂接

`epoll_ctl` 添加监控文件时，必须同时完成两件事：**注册回调**与**检查当前是否已经就绪**。调用 `target_file->fops->poll(target_file, &target_wq)` 一石二鸟：既拿回目标的等待队列指针 `target_wq` 并把 `item->wait_entry` 挂上去，又取得当前瞬时就绪掩码 `revents`。若 `(revents & (interest | EPOLLERR | EPOLLHUP)) != 0`，立即把 `item` 塞进 `ep->ready_list`，确保“先有数据到达、后调用 `epoll_ctl(ADD)`”不会丢事件。

### 3.2 `ep_poll_callback()` 回调热路径（`kernel/fs/epoll.cpp`）

```cpp
void ep_poll_callback(sched::WaitEntry *entry, u32 revents) {
    auto *item = static_cast<EpItem *>(entry->priv);
    if (!item || !item->ep) return;
    if (revents != 0 && (revents & (item->interest | EPOLLERR | EPOLLHUP)) == 0)
        return; // 过滤无关事件，但始终放行 ERR/HUP

    EventPoll *ep = item->ep;
    bool notify = false;
    {
        sync::IrqLockGuard g(ep->lock);
        if (!item->removed && !item->in_ready_list) {
            item->in_ready_list = true;
            ep->ready_list.push_back(&item->ready_link);
            notify = true;
        }
    }
    if (notify) ep->wq.wake_all(POLLIN);
}
```

### 3.3 `epoll_wait()` 中 LT 与 ET 的 6 行本质分水岭

```cpp
for (usize i = 0; i < ncand; ++i) {
    EpItem *item = candidates[i];
    u32 revents = item->target->fops->poll(item->target, nullptr);
    u32 matched = revents & (item->interest | EPOLLERR | EPOLLHUP);
    if (matched != 0) {
        out_events[reported++] = {matched, item->user_data};
        // LT vs ET 核心差异（对标 Linux ep_send_events）：
        if (!item->edge_triggered) {
            sync::IrqLockGuard g(ep->lock);
            if (!item->in_ready_list) {
                item->in_ready_list = true;
                ep->ready_list.push_back(&item->ready_link);
            }
        }
    }
}
```

- **LT（水平触发，默认）**：就像**“只要信箱里还有未读信件就一直响的闹钟”**——只要当前 `revents` 仍满足关注条件，汇报完**立刻把 `item` 重新插回 `ready_list`**；因此用户若只读走 10 字节中的 4 字节，下次 `epoll_wait()` 依然立刻返回 `EPOLLIN`（直到读空、`matched == 0` 才停止回队）。
- **ET（边缘触发，`EPOLLET`）**：就像**“只在邮递员塞进新信那一瞬间响一次的门铃”**——汇报完**绝不插回 `ready_list`**，哪怕缓冲区里还剩 6 字节未读，也必须等到对端再次写入、触发新的 `ep_poll_callback()` 边沿跳变才会再次通知。这要求 ET 使用者收到通知后必须一口气循环读空缓冲区，换来极少的无效唤醒。

### 3.4 零拷贝 `sendfile()`（`kernel/fs/epoll.cpp`）

```cpp
CachedPage *cp = page_cache::get_page(in_file->inode, page_idx, false);
const u8 *page_ptr = reinterpret_cast<const u8 *>(cp->data_pa) + page_off;
isize w = out_sock->fops->write(out_sock, page_ptr, chunk);
page_cache::release_page(cp);
```

`sendfile()` 按 4 KiB 页边界切片，直接从 VFS Page Cache 拿到物理页地址 `cp->data_pa`，**不分配任何临时中转缓冲区，也不经用户态内存**，直接交给 `out_sock->fops->write()` 装填进 `SkBuff` 经 TCP 发出。`run_phase8_selftests()` 构造跨越 2 个物理页的 6144 B 文件，逐字节校验对端收到的全部字节。

---

## 4. 工程踩坑与设计权衡

1. **为什么 `epoll_wait()` 弹出 `ready_list` 后还要再次调用 `target->fops->poll()`？**：因为从回调入队到 `epoll_wait()` 被调度执行之间，数据可能已被其他线程读走，或者 `EPOLL_CTL_MOD` 修改了关注掩码。二次实时探测（re-poll）既能过滤虚假唤醒，又能把最新的完整事件位（例如新到达的 `POLLHUP`）一并汇报给调用方。
2. **多连接并发下的锁层级与死锁规避**：锁的嵌套方向严格单向：`target->poll_wq.lock`（回调外或锁内）→ `ep->lock`；绝不允许在持有 `ep->lock` 时调用 `target->fops->poll()` 去拿 `target` 的锁（注意 `epoll_wait()` 先在 `ep->lock` 下把就绪项批量搬进局部数组 `candidates[32]`，**释放 `ep->lock` 后**再逐个调用 `target->fops->poll()`）。
3. **关于 `EPOLL_CTL_DEL` 与并发 `wake_all()` 的 UAF 隐患（前瞻）**：在 `lesson-08` 中，`WaitQueueHead::wake_all()` 先解锁收集 `cbs[]` 再执行回调，若另一核恰好在此时执行 `EPOLL_CTL_DEL` 并 `delete found`，极小概率会产生回调 UAF。本课先用 `item->removed` 标记兜底，并在第 13 课将其彻底升级为 Linux 风格的 `__wake_up_common`（在持有 `wq.lock` 内直接调用回调，保证 `remove()` 返回后绝不再有任何核访问该 `EpItem`）。
4. **`epoll_wait()` 中 `candidates[32]` 批量弹出的栈空间控制**：32 个指针仅占 256 B，完全符合 `-Wframe-larger-than=2048` 规范；同时单次事件循环若超过 32 个就绪项，未弹出的项保留在 `ready_list` 中供下一次 `epoll_wait()` 立即取走，不会丢失。

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 模块与符号 | 真实 Linux 6.x 对应源码与符号 | 核心一致性与教学简化 |
| :--- | :--- | :--- |
| `EventPoll` / `EpItem` (`epoll.cpp`) | `struct eventpoll` / `struct epitem` (`fs/eventpoll.c`) | 监控集合 + 独立就绪链表 `rdllist` + 自带等待队列的双层结构完全一致（Linux 用红黑树存 `items`，本课用双向链表） |
| `ep_poll_callback()` | `fs/eventpoll.c` (`ep_poll_callback`) | 挂入目标等待队列的 $O(1)$ 回调，过滤事件掩码并唤醒 `ep->wq` |
| `epoll_wait()` LT 重插回 `ready_list` | `fs/eventpoll.c` (`ep_send_events`) | LT 模式下汇报后若非 `EPOLLET` 即重新入队，与 Linux 逐行同构 |
| `PipeBuf` + `g_pipe_fops` (`pipe.cpp`) | `fs/pipe.c` (`pipe_inode_info`, `pipe_read`, `pipe_write`) | 环形页缓冲 + 读写端计数 + EOF/EPIPE 唤醒语义一致（Linux 支持多页 `pipe_buffer` 环） |
| `fs::sendfile()` (`epoll.cpp`) | `fs/splice.c` (`do_sendfile`, `splice_direct_to_actor`) | 均直接复用 Page Cache 物理页免用户态拷贝；Linux 进一步支持网卡 SG-DMA 零拷贝 |

---

## 6. 动手实验、GDB 观察点与思考题

```bash
# 1. 检出本课并查看相对第 7 课的完整增量
git checkout lesson-08
git diff --stat lesson-07..lesson-08

# 2. 运行 4 核 Pipe LT/ET + 6 并发 TCP Echo + sendfile 验收测试
make clean && make build && make test-p8

# 3. 用 GDB 对比 LT 与 ET 下 ready_list 的变化
make debug
# 另一终端：
riscv64-unknown-elf-gdb build/kernel.elf -ex "target remote :1234" \
  -ex "b fs::ep_poll_callback" \
  -ex "b fs::epoll_wait" \
  -ex "b fs::sendfile" \
  -ex "c"
```

**思考题**：
1. 在 `epoll_ctl(EPOLL_CTL_ADD)` 中，如果把 `target_file->fops->poll()` 查就绪状态放在 `target_wq->add()` 之前，在多核并发写入下可能发生什么“事件丢失”竞态？
2. 假设一个 `epoll` 监听的 TCP 连接使用 `EPOLLET` 模式，对端一次性发来 8 KiB 数据，应用线程只调用了一次 `read(fd, buf, 4096)` 就回去继续 `epoll_wait()`，接下来会发生什么？为什么生产级 ET 服务器必须配合非阻塞 I/O？
3. 本课中 `EventPoll` 本身也是一个 `fs::File*`，那么把一个 `epoll` 实例（`ep1`）通过 `epoll_ctl(ADD)` 加入另一个 `epoll` 实例（`ep2`）即“嵌套 epoll”需要补齐哪一个 `FileOps` 回调？如何防止 `ep1 -> ep2 -> ep1` 死循环？
