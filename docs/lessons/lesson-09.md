# 第 09 课：现代异步 I/O（`io_uring`）、Mini-eBPF 安全虚拟机与交互式 Shell

> - **Git 标签**：`lesson-09`（基准对比：`git diff lesson-08..lesson-09`）
> - **核心文件**：`kernel/io/include/io/io_uring.hpp`、`kernel/io/io_uring.cpp`、`kernel/bpf/include/bpf/minibpf.hpp`、`kernel/bpf/minibpf.cpp`、`kernel/shell/shell.cpp`、`kernel/mm/slub.cpp`、`scripts/test_phase9.sh`
> - **对标 Linux 6.x 源码**：`io_uring/{io_uring,sqpoll,rw}.c`、`include/uapi/linux/io_uring.h`、`kernel/bpf/{verifier,core}.c`
> - **本课验收命令**：`make test-p9` 与 `make test-all`（全系统 Phase 0..9 回归）；交互式体验：`make shell`

---

## 1. 为什么需要这一层？（问题与架构）

**先从零基础视角看硬件开销**：在传统 Linux 里，普通程序（用户态）不能直接操作磁盘和网卡，每次读/写文件都要发起一次 **系统调用（Syscall）**——就像办事必须“过一次安检门”：CPU 需要保存几十个寄存器、从低权限切到高权限内核态、执行几行逻辑、再切换回用户态。即使第 08 课有了 `epoll`，每次知道“可读”后依然要挨个 `read()`/`write()`，在百万 IOPS 的 NVMe 固态硬盘面前，**“过安检门”的切换耗时甚至比读盘本身还长**！

现代 Linux 5.1+ 给出的终极答案是 **`io_uring`**：在提交方与内核之间放两张**共享内存里的环形传送带**——一张提交队列 **SQ（Submission Queue）**、一张完成队列 **CQ（Completion Queue）**。提交方可以一口气往传送带上摆几十个任务，只按一次门铃（`uring_enter`）；在开启 **`SQPOLL`** 模式后，内核甚至专门派一个值班员（`iou-sqpoll` 线程）盯着传送带，提交方放完任务直接走人，**实现真正的零系统调用异步 I/O**！

第二个现代内核标志性能力是 **eBPF**：如果运维想实时统计内核延迟直方图，重新编译重启内核太危险，直接让外部代码进内核又怕写出死循环或野指针把系统搞崩。Linux 的解法是在内核内置一个**极简沙箱虚拟机（VM）**和一把**严格的上岗前静态安检仪（Static Verifier）**——先在数学上证明这段字节码“绝无死循环、绝不读未初始化寄存器、绝不越界”，再放进内核高速执行。

```mermaid
flowchart LR
    subgraph U["提交端 (用户/调用方)"]
        P1["submit_sqe(): 写 sqes[tail & MASK]"]
        P2["peek_cqe(): 读 cqes[head & MASK]"]
    end
    subgraph R["共享无锁内存环 (IoUring, 64B 缓存行隔离)"]
        SQ["SQ 环形队列 (32 槽) | sq_tail -> sq_head"]
        CQ["CQ 环形队列 (32 槽) | cq_head <- cq_tail"]
    end
    subgraph K["内核执行端 (uring_enter 或 iou-sqpoll 线程)"]
        W["process_sq(): 按序执行 + IOSQE_IO_LINK 依赖链"]
        VFS["VFS / Page Cache / Pipe / Socket"]
    end
    P1 -->|"Release 写索引"| SQ
    SQ -->|"Acquire 读索引"| W
    W --> VFS
    W -->|"Release 写结果"| CQ
    CQ -->|"Acquire 读结果"| P2
```

最后，本课用 170 行交互式串口 **Shell** 把第 00~09 课所有子系统串联成一个可敲命令、可写持久化文件、可 `ping` 网关、可看 `ps`/`free`/`bpf` 的完整操作系统！

---

## 2. 核心数据结构与字节码指令集

### 2.1 硬件背景：什么是“缓存行（Cache Line）”与“伪共享”？

现代多核 CPU 并不是按“1 个字节”从内存取数据，而是每次以 **64 字节（`CACHE_LINE_SIZE = 64`）** 为一块放进自己核心的私有高速缓存（L1 Cache）。如果两个不同核心频繁修改的变量（比如生产者的 `sq_tail` 和消费者的 `sq_head`）挨在同一个 64 字节里，两颗核心就会像抢同一支笔一样反复把这 64 字节踢来踢去，性能暴跌数倍——这就是**伪共享（False Sharing）**。

因此 `IoUring`（`kernel/io/include/io/io_uring.hpp`）强制把 4 个原子游标各自按 64 字节隔开：

```cpp
struct IoUring {
    alignas(CACHE_LINE_SIZE) lib::Atomic<u32> sq_head{0}; // 内核推进
    alignas(CACHE_LINE_SIZE) lib::Atomic<u32> sq_tail{0}; // 提交端推进
    alignas(CACHE_LINE_SIZE) lib::Atomic<u32> cq_head{0}; // 提交端推进
    alignas(CACHE_LINE_SIZE) lib::Atomic<u32> cq_tail{0}; // 内核推进
    Sqe sqes[RING_ENTRIES]{}; // RING_ENTRIES = 32, RING_MASK = 31
    Cqe cqes[RING_ENTRIES]{};
    bool sqpoll_enabled = false;
    lib::Atomic<bool> sqpoll_stop{false};
    u32 sqpoll_pid = 0;
};
```

- **请求描述符 `Sqe`**：`opcode`（`IORING_OP_NOP=0`、`READ=1`、`WRITE=2`、`FSYNC=3`）、`flags`（`IOSQE_IO_LINK = 1 << 0`）、`file`、`buf`、`len`、`offset`（`~0ULL` 表示沿用文件当前偏移，适用于管道）、`user_data`（原样透传回 `Cqe`，用于异步关联上下文）。
- **完成描述符 `Cqe`**：`user_data`、执行结果 `i64 res`（成功为字节数或 0，失败为负数如 `ECANCELED = -125`）、`flags`。

### 2.2 Mini-eBPF 虚拟寄存器与指令集（`kernel/bpf/include/bpf/minibpf.hpp`）

Mini-eBPF 虚拟 CPU 不依赖任何真实硬件指令，仅提供 **8 个 64 位虚拟寄存器 `R0..R7`**（约定：`R1` 传入上下文参数 `ctx_arg`，`R0` 作为返回值）和一张 64 桶的全局原子数组 **`g_bpf_map[64]`**（用于跨核无锁统计）。每条指令 `bpf::Insn{op, dst, src, off, imm}` 支持算术移位（`MOV_IMM`/`MOV_REG`/`ADD_*`/`SUB_REG`/`RSH_IMM`/`AND_IMM`）、Map 计数（`MAP_INC`）、**仅允许向前的跳转**（`JGT_IMM`/`JMP`）与显式退出（`EXIT = 0xFF`），单程序上限 `MAX_INSNS = 64`。

---

## 3. 关键代码逐段精读

### 3.1 无锁 SPSC 队列的内存可见性（`kernel/io/io_uring.cpp`）

**零基础理解 Acquire / Release**：多核 CPU 为了提速会自动乱序执行指令——如果核 A 先写完 `sqes[idx]` 再更新 `sq_tail`，核 B 在硬件上可能“先看到新 `sq_tail`，却读到旧 `sqes[idx]`”。不用重锁怎么保证顺序？只需一对轻量级的 **Release / Acquire 内存序**，它会自动翻译成 CPU 内存屏障指令：

```cpp
bool IoUring::submit_sqe(const Sqe& sqe) {
    u32 tail = sq_tail.load(lib::MemoryOrder::Relaxed);
    u32 head = sq_head.load(lib::MemoryOrder::Acquire);
    if (tail - head >= RING_ENTRIES) return false; // 利用无符号减法自动处理回绕
    sqes[tail & RING_MASK] = sqe;                  // 1. 先把请求完整填进槽位
    sq_tail.store(tail + 1, lib::MemoryOrder::Release); // 2. Release 发布：保证第 1 步先对所有核可见
    return true;
}
```

消费端 `process_sq()` 先 `sq_tail.load(Acquire)` 看到新游标，就能 100% 确保读到完整的 `sqes[head & RING_MASK]`，全程**零自旋锁**！

### 3.2 `IOSQE_IO_LINK` 链式依赖与失败级联取消

```cpp
i64 res = cancel_chain ? ECANCELED : execute_sqe(sqe);
push_cqe(ring, sqe.user_data, res);
if (sqe.flags & IOSQE_IO_LINK) {
    if (res < 0) cancel_chain = true; // 前驱失败：后续链节全部自动取消！
} else {
    cancel_chain = false;             // 链路终点，恢复正常执行
}
```

提交端可以把 `NOP -> WRITE -> READ` 串成一条链一次提交，省去等待中间结果的来回同步；若前置任务（如向空文件指针写入）返回负数，后续带链任务不会误执行，而是立即收获 `Cqe::res == ECANCELED (-125)`。

### 3.3 `IORING_SETUP_SQPOLL` 零系统调用模式

`uring_setup(IORING_SETUP_SQPOLL)` 会启动后台内核线程 **`iou-sqpoll`** 运行 `sqpoll_worker()`：循环调用 `process_sq(ring)`，有活就干、没活就 `sched::yield()` 让出 CPU。因此测试 2 里向管道提交 `WRITE -> READ` 链时**一次 `uring_enter()` 都没有调用**，提交完直接轮询 `ring->cq_ready() >= 2` 收割完成结果！

### 3.4 Mini-eBPF 静态验证器（`kernel/bpf/minibpf.cpp`）

为什么 `bpf::verify()` 能从数学上保证内核绝对安全？它逐指令扫描程序并维护 `bool reg_init[8]`（初始仅 `reg_init[1] = true`）：
1. **必停机保证（DAG 有向无环图）**：遇到 `JMP` 或 `JGT_IMM` 时强制检查 `in.off > 0`（**严禁向后跳转**）且目标不越界（`pc + 1 + in.off < len`）。指令数有限且只能向前走，绝不可能死循环！
2. **禁止信息泄露与未定义行为**：任何读取 `src`/`dst` 或 `EXIT` 返回 `R0` 前，对应的 `reg_init[]` 必须已置 `true`；寄存器编号必须 `< NUM_REGS (8)`。
3. **验证通过后执行**：`run_phase9_bpf_tests()` 先验证验证器能拦截死循环（`off = -1`）和读未初始化 `R5`，再加载一段 5 条指令的延迟分桶程序（`bucket = (R1 >> 4) & 3; bpf_map[bucket]++`），零锁输出直方图结果。

### 3.5 交互式串口 Shell（`kernel/shell/shell.cpp`）

`run_interactive()` 从串口 `drivers::uart::getc()` 逐字符读入命令行（无字符时 `sleep_ticks(1)` 避免烧满 CPU，支持退格 `\b`/`127` 回显擦除），按空白分词后由 `exec_line()` 分发给 `ls`、`cat`、`write`（带 `fsync`）、`mkdir`、`rm`、`ps`、`free`（直接读 `/proc/meminfo`）、`mounts`（读 `/proc/mounts`）、`ping [lo|gw]`、`bpf` 以及 `poweroff`（经 OpenSBI SRST 优雅关机）。

---

## 4. 工程踩坑与设计权衡

1. **C++20 `alignas(64)` 引发的隐藏链接大坑（`kernel/mm/slub.cpp`）**：本课给 `IoUring` 成员加了 `alignas(64)`，导致整个 `struct IoUring` 的对齐要求超过默认 `16` 字节（over-aligned type）。在 C++17/20 下，`new IoUring()` 会隐式改调带对齐参数的 **`operator new(usize, std::align_val_t)`** 与对应 `operator delete`！裸机内核没有标准库，如果不补全这组重载，编译链接会直接报 undefined symbol。我们在 `slub.cpp` 中新增 `std::align_val_t` 重载并按 `max(size, align)` 向上取 2 的幂级 SLUB 桶，保证自然 64 字节对齐。
2. **无符号 32 位游标回绕的优雅处理**：`sq_tail` 和 `sq_head` 是不断递增的 `u32`，并不在赋值时取模，而只在索引数组时用 `tail & RING_MASK`（利用 32 是 2 的幂）。这样 `tail - head` 即使在 `u32` 溢出回绕时仍严格等于当前未消费项数，同时能自然区分“队列空（`tail == head`）”和“队列满（`tail - head == 32`）”。
3. **本课 `SQPOLL` 轮询与能耗权衡**：真实 Linux 的 `iou-sqpoll` 在空闲超过 `sq_thread_idle` 毫秒后会设置 `IORING_SQ_NEED_WAKEUP` 标志并进入深度睡眠，避免空转耗电；本课为了聚焦零系统调用主干，空闲时仅调用 `sched::yield()`。
4. **为什么串口 Shell 现在要 `sleep_ticks(1)` 轮询输入？**：当前 UART 驱动还采用轮询读硬件状态寄存器的方式，若快速粘贴大段文本可能丢字——我们会在第 12 课升级为 PLIC 外部中断驱动 + 1024 B 环形缓冲彻底解决。

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 模块与符号 | 真实 Linux 6.x 对应源码与符号 | 核心一致性与教学简化 |
| :--- | :--- | :--- |
| `io::IoUring` (`sq_head`/`sq_tail`/`cq_head`/`cq_tail`) | `include/linux/io_uring_types.h` (`struct io_ring_ctx`, `struct io_rings`) | 同样使用缓存行隔离的无锁 SPSC 共享内存环与 `smp_store_release`/`smp_load_acquire` |
| `process_sq()` + `IOSQE_IO_LINK` + `ECANCELED` | `io_uring/io_uring.c` (`io_submit_sqes`, `io_fail_links`) | 完整复刻串行依赖链与前驱失败级联返回 `-ECANCELED` 语义 |
| `sqpoll_worker()` (`iou-sqpoll`) | `io_uring/sqpoll.c` (`io_sq_thread`) | 独立后台内核线程持续收割 SQ，实现用户零系统调用提交 |
| `bpf::verify()` (`reg_init[]` + 前向跳转检查) | `kernel/bpf/verifier.c` (`check_cfg`, `do_check`) | 核心哲学一致（静态控制流 DAG + 寄存器状态追踪）；Linux 额外支持寄存器值域追踪与有界循环 |
| `bpf::exec()` + `g_bpf_map[]` | `kernel/bpf/core.c` (`___bpf_prog_run`)、`kernel/bpf/arraymap.c` | 字节码解释执行 + 原子数组 Map（Linux 在 RISC-V 上还可经 `arch/riscv/net/bpf_jit_comp64.c` JIT 编译为原生机器码） |

---

## 6. 动手实验、GDB 观察点与思考题

```bash
# 1. 检出本课并查看相对第 8 课的完整增量
git checkout lesson-09
git diff --stat lesson-08..lesson-09

# 2. 运行第 9 课专项测试 & 全系统 Phase 0..9 回归测试
make clean && make build && make test-p9
make test-all

# 3. 亲自启动完整 4 核交互式操作系统体验 Shell！
make shell
# 在 minios> 提示符下依次尝试：
#   help / mounts / free / ps
#   write /mnt/hello.txt my-first-os
#   ping gw
#   bpf
#   poweroff   （再次 make shell 后运行 cat /mnt/hello.txt 验证持久化！）

# 4. GDB 观察 io_uring 无锁提交与 Mini-eBPF 验证器拦截
make debug
riscv64-unknown-elf-gdb build/kernel.elf -ex "target remote :1234" \
  -ex "b io::process_sq" \
  -ex "b bpf::verify" \
  -ex "c"
```

**思考题**：
1. 如果把 `IoUring::submit_sqe()` 中的 `sq_tail.store(tail + 1, Release)` 错写成 `Relaxed`，在 x86 电脑上可能跑一万次都不出错，但在多核 RISC-V 硬件上为什么会偶发读到半残的 `Sqe`？
2. `bpf::verify()` 目前按 `pc = 0 .. len - 1` 单趟线性检查 `reg_init[]`。假设一段程序写着 `if (R1 > 10) goto +1; R2 = 1; R0 = R2; EXIT;`——当跳转条件成立跳过 `R2 = 1` 时，`R2` 实际未初始化，但单趟线性扫描却误放行了！想一想真实 Linux `verifier.c` 是如何通过 **路径分支探索（DFS/状态栈）** 解决这个漏洞的？
3. 在 `io_uring` 里，若有两个用户线程同时向**同一个** `IoUring` 实例调用 `submit_sqe()`，为什么当前的无锁 SPSC 代码会出错？真实应用（如数据库多线程模型）通常如何在 `io_uring` 上扩展到多核？
