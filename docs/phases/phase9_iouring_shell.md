# Phase 9 深度解析：零拷贝异步 `io_uring`、迷你 eBPF 安全虚拟机与交互式 Shell

> **Git 标签**：`phase-9` | **验收命令**：`make test-p9` & `make test-all` | **交互体验**：`make shell`

---

## 一、`io_uring` 共享无锁双环架构 ([io_uring.cpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/io/io_uring.cpp))

现代 Linux 最高吞吐的 I/O 接口 `io_uring` 彻底打破了“一次 I/O 一次系统调用”的传统范式：

```text
  Producer (提交端)                          Consumer (内核执行端 / iou-sqpoll)
  ────────────────                          ─────────────────────────────────
  sqes[sq_tail & MASK] = req
  sq_tail.store(tail+1, Release)  ──────▶   tail = sq_tail.load(Acquire)
                                            execute_sqe(sqes[sq_head & MASK])
                                            cqes[cq_tail & MASK] = result
  tail = cq_tail.load(Acquire)    ◀──────   cq_tail.store(tail+1, Release)
  res = cqes[cq_head & MASK]
```

三大核心特性全部落地并验证：
1. **无锁 SPSC 原子索引**：`sq_head`/`sq_tail`/`cq_head`/`cq_tail` 均按 64 字节缓存行独立对齐 (`alignas(64)`)，严格使用 `Acquire`/`Release` 内存序通信，零自旋锁！
2. **链式请求 (`IOSQE_IO_LINK`)**：单次提交 `NOP -> WRITE -> READ` 串行依赖链；若前置请求失败（`< 0`），内核自动取消后续链路并返回 `ECANCELED (-125)`。
3. **`IORING_SETUP_SQPOLL` 零系统调用模式**：启动后台内核线程 `iou-sqpoll` 持续轮询 SQ 环，提交端向 SQ 环写入后**连 `uring_enter()` 都不需要调用**即可直接从 CQ 环收割完成结果！
- **Linux 对照**：`io_uring/io_uring.c`、`io_uring/sqpoll.c`、`io_uring/rw.c`。

---

## 二、迷你 eBPF 虚拟机与静态安全验证器 ([minibpf.cpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/bpf/minibpf.cpp))

为什么 Linux 敢允许用户态把字节码注入内核热路径执行，却不怕把内核搞死机？秘密就在 **Static Verifier**：
- `bpf::verify()` 在代码运行前做静态遍历：强制禁止向后跳转（确保控制流是 **DAG 有向无环图，必然停机**）、检查所有寄存器的读前初始化状态、限制指令数上限与跳转越界、校验显式 `EXIT`。
- 通过验证后，`bpf::exec()` 安全执行字节码并将统计数据写入无锁原子 **BPF Map**（如延迟直方图分桶）。
- **Linux 对照**：`kernel/bpf/verifier.c`、`kernel/bpf/core.c`。

---

## 三、交互式 Shell 体验 ([shell.cpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/shell/shell.cpp))

运行 `make shell` 启动完整的 **4 核 + VirtIO-Blk 持久化磁盘 + VirtIO-Net SLIRP 网络 + 交互式串口 Shell**，你可以亲自敲入：
- `mounts` / `ls /` / `ls /proc` / `ls /mnt` / `ls /overlay`
- `cat /proc/meminfo` / `cat /proc/stat` / `free` / `ps`
- `write /mnt/hello.txt my-first-os` → `poweroff` → 再次 `make shell` → `cat /mnt/hello.txt`（亲眼见证跨重启磁盘持久化！）
- `ping gw`（实测向 QEMU SLIRP 网关 `10.0.2.2` 发 ARP + ICMP Ping！）
- `bpf`（查看 eBPF Map 直方图统计）
