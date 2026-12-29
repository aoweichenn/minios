# Phase 9 深度解析：零拷贝异步 `io_uring`、迷你 eBPF 安全虚拟机与交互式 Shell

> 本节按 `main` 讲解。用 `make test-p9` 或 `make test-all` 验收，用 `make shell` 进入交互环境。

---

## 一、`io_uring` 的提交队列和完成队列

主线接口见 [io_uring.hpp](../../kernel/include/io/io_uring.hpp)，操作顺序见 [io_uring.cpp](../../kernel/src/io/io_uring.cpp)。提交队列 SQ 存放待办请求，完成队列 CQ 存放结果。多个任务都可以提交和收割。每个环一次只允许一个执行者处理请求。

1. `submit_batch` 持有环锁，先检查容量、链尾和每个请求，再连续放入整批。任一检查失败都不推进队尾。
2. `claim` 在锁内领取请求并登记执行者。执行者释放环锁后做 I/O，其他任务仍可提交、取消或收割。开启 SQPOLL 后由后台线程主动领取。
3. `complete` 发布结果并推进 SQ 队头。`peek_cqe` 每次取走一个结果。CQ 满时暂停领取，已经确定的链内取消状态会保留到继续执行时。

以 `NOP → WRITE → READ` 为例。将三个请求放到一次 `submit_batch` 中，前两项设置 `MINIOS_IO_URING_LINK_MASK`，末项清除此位。如果 WRITE 失败，READ 会收到 `-125`，后续独立请求仍可正常完成。单独提交带 LINK 的请求或提交末项仍带 LINK 的批次都会失败。这样另一个生产者不会意外接到前一条链上。

可在 [test_link_boundary](../../kernel/src/tests/io.cpp) 中查看队列满时的执行顺序。使用 `make test-p9` 启动内核自测。

---

## 二、迷你 eBPF 虚拟机与静态安全验证器 ([minibpf.cpp](../../kernel/src/bpf/minibpf.cpp))

为什么 Linux 敢允许用户态把字节码注入内核热路径执行，却不怕把内核搞死机？秘密就在 **Static Verifier**：
- `bpf::verify()` 在代码运行前做静态遍历：强制禁止向后跳转（确保控制流是 **DAG 有向无环图，必然停机**）、检查所有寄存器的读前初始化状态、限制指令数上限与跳转越界、校验显式 `EXIT`。
- 通过验证后，`bpf::exec()` 安全执行字节码并将统计数据写入无锁原子 **BPF Map**（如延迟直方图分桶）。
- **Linux 对照**：`kernel/bpf/verifier.c`、`kernel/bpf/core.c`。

---

## 三、交互式 Shell 体验 ([shell.cpp](../../kernel/src/shell/shell.cpp))

运行 `make shell` 启动完整的 **4 核 + VirtIO-Blk 持久化磁盘 + VirtIO-Net SLIRP 网络 + 交互式串口 Shell**，你可以亲自敲入：
- `mounts` / `ls /` / `ls /proc` / `ls /mnt` / `ls /overlay`
- `cat /proc/meminfo` / `cat /proc/stat` / `free` / `ps`
- `write /mnt/hello.txt my-first-os` → `poweroff` → 再次 `make shell` → `cat /mnt/hello.txt`（亲眼见证跨重启磁盘持久化！）
- `ping gw`（实测向 QEMU SLIRP 网关 `10.0.2.2` 发 ARP + ICMP Ping！）
- `bpf`（查看 eBPF Map 直方图统计）
