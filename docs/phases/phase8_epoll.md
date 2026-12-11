# Phase 8 深度解析：高并发事件驱动 I/O（`pipe` + `epoll` LT/ET + `sendfile` 零拷贝）

> **Git 标签**：`phase-8` | **验收命令**：`make test-p8`

---

## 一、为什么 `epoll` 能解决 C10K 问题？（对照 `fs/eventpoll.c`）

传统 `select`/`poll` 每次调用都要把全部 $N$ 个 fd 从用户态拷进内核并 $O(N)$ 遍历；[epoll.cpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/fs/epoll.cpp) 完整还原了 Linux `epoll` 的事件回调架构：

```text
  epoll_ctl(ADD, target_file)
         │
         ▼ 调用 target->fops->poll(target, &target_wq)
  将 ep_poll_callback 挂进 target 的 WaitQueueHead (Pipe / TCP Socket)
         │
  当数据到达 Pipe 或 TCP 收到 PSH+ACK / SYN 时：
  target_wq.wake_all(POLLIN)
         │
         ▼ O(1) 回调 ep_poll_callback()!
  把对应 EpItem 推入 ep->ready_list 并唤醒 ep->wq
         │
         ▼ epoll_wait() 只需 O(ready) 弹出 ready_list!
```

### LT（水平触发）与 ET（边缘触发 `EPOLLET`）的 3 行核心差异
在 `epoll_wait()` 汇报完一个就绪的 `EpItem` 后：
- **LT 模式**：如果 `revents != 0`，**立刻把 `EpItem` 重新插回 `ready_list`**，所以下一次 `epoll_wait` 只要缓冲区里还有未读数据就会再次通知；
- **ET 模式 (`EPOLLET`)**：**绝不插回 `ready_list`**，必须等下一次硬件/对端触发新的 `ep_poll_callback` 边沿事件才会再次就绪！

---

## 二、零拷贝 `sendfile()` 打通“存储 × 内存 × 网络”

[epoll.cpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/fs/epoll.cpp) 中的 `fs::sendfile(out_sock, in_file, &off, count)` 直接通过 `page_cache::get_page(in_file->inode, page_idx)` 拿到 VFS Page Cache 的 4 KiB 物理页指针，零拷贝直接喂给 `out_sock->fops->write()` 装入 `SkBuff` 发出——完全跳过用户态缓冲与多余内核拷贝（正是 Nginx / Kafka 高吞吐的内核秘诀）。

- **Linux 对照**：`fs/eventpoll.c` (`ep_poll_callback`, `ep_send_events`)、`fs/pipe.c`、`fs/splice.c`。
