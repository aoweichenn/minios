# Lesson 19 · 专题 D 深化：`io_uring` 固定缓冲区与 Mini-eBPF 动态内核 Tracepoint

> - **Git 标签**：`lesson-19`
> - **核心文件**：`kernel/io/io_uring.cpp`、`kernel/io/include/io/io_uring.hpp`、`kernel/bpf/minibpf.cpp`、`kernel/bpf/include/bpf/minibpf.hpp`、`kernel/fs/vfs.cpp`、`kernel/shell/shell.cpp`
> - **对标 Linux 6.x 源码**：`io_uring/rsrc.c`、`io_uring/rw.c`、`io_uring/sqpoll.c`、`kernel/bpf/verifier.c`、`kernel/bpf/core.c`、`kernel/trace/bpf_trace.c`
> - **本课验收命令**：`make test-p9`（观察 `[topic-d] D2 io_uring IORING_REGISTER_BUFFERS` 与 `[topic-d] D3 Dynamic eBPF Tracepoint` 通过）；`make shell` 后执行 `bpf`

---

## 1. 为什么需要这一层？（从零看懂系统调用开销、页固定与动态内核探针）

同样先不预设任何底层背景，把这一课背后的三个硬件/内核直觉讲透：

1. **为什么传统 `read()/write()` 系统调用很贵？** 为了防止普通程序搞崩系统，CPU 把运行权限分成了低权限的 **U-Mode（用户态）** 和高权限的 **S-Mode（内核态）**。普通程序想读硬盘，必须执行一条特殊指令（RISC-V 里叫 `ecall`）“敲门”进入内核：CPU 要瞬间把几十个寄存器的现场存到内核栈、切换权限、跑完内核代码再恢复现场回来——每次 I/O 敲一次门，百万级 IOPS 下光敲门就把 CPU 吃干抹净！**`io_uring`** 的破局思路是：**在用户和内核之间摆两条共享环形传送带——提交环 SQ 和完成环 CQ**，用户一次往传送带摆几十张工单，甚至启动内核后台轮询线程 **`SQPOLL`** 自动盯传送带收工单，做到**零系统调用异步 I/O**。
2. **什么是“页固定（Pinning）”？为什么需要 `IORING_REGISTER_BUFFERS`（固定缓冲区）？** 异步 I/O 期间，硬盘 DMA 正在往你的用户缓冲区里搬数据，如果这时操作系统后台把那页内存换出到 Swap（回想 Lesson 16！），硬盘就会把数据写进已经被别人领走的物理内存，瞬间毁掉系统！因此普通异步请求每次都要临时把缓冲区物理页“钉死在内存里（Pin）”，做完 I/O 再“拔钉子（Unpin）”，每次都要查页表、加引用计数。**固定缓冲区**让程序提前调用 `uring_register_buffers()` 把几块常用缓冲一次性登记并钉好，以后每张工单（SQE）只需填一个短编号 **`buf_index`**，彻底省掉每请求重复查表与钉页！
3. **为什么需要 Mini-eBPF 动态 Tracepoint？** 想象一条正在满负荷运转的高速工厂流水线（生产环境的 Linux 内核），你突然想知道“为什么 `vfs::read()` 变慢了？”。你不可能停机改代码、重编译内核再重启！**eBPF** 相当于在流水线关键工位（**Tracepoint 埋点**，比如 `fs::read` 出口）预留一个**热插拔检测插槽**：平时不插探针时几乎零开销；想排查问题时，动态送入一小段沙盒字节码，先由内核里的**静态安检员（Verifier）**做数学证明（绝无死循环、绝不越界读未初始化内存），通过后瞬间挂载生效，把每次耗时实时统计进 **BPF Map**，查完随时热卸载！

```mermaid
sequenceDiagram
    participant App as "调用方 / Shell"
    participant Ring as "IoUring (固定缓冲表 + SQ/CQ 传送带)"
    participant VFS as "fs::read() 内核热路径"
    participant BPF as "Mini-eBPF VM + Verifier + Map"

    App->>Ring: uring_register_buffers([wfixed, rfixed]) 一次性登记
    App->>Ring: submit_sqe(WRITE_FIXED idx=0 | IO_LINK) + submit_sqe(READ_FIXED idx=1)
    Ring->>VFS: execute_sqe() O(1) 查 fixed_bufs[buf_index]
    VFS->>BPF: trace_event(TracePoint::VfsRead, dt_cycles)
    BPF->>BPF: active.load(Acquire) -> exec(insns, dt) -> g_bpf_map[bucket]++
    VFS-->>Ring: push_cqe() (Release)
    App->>BPF: map_get(key) / Shell 'bpf' 柱状图查看
```

---

## 2. 核心数据结构与算法设计

### 2.1 `io_uring` 固定缓冲表与无锁 SPSC 环（`kernel/io/include/io/io_uring.hpp`）

`IoUring` 把 `sq_head`、`sq_tail`、`cq_head`、`cq_tail` 全部按 64 字节（`CACHE_LINE_SIZE`）独立对齐，杜绝提交端与 `SQPOLL` 内核线程之间的缓存行伪共享：

```cpp
constexpr u8 IORING_OP_READ_FIXED  = 4;
constexpr u8 IORING_OP_WRITE_FIXED = 5;
constexpr usize MAX_FIXED_BUFFERS  = 8;

struct FixedBuffer {
    void *base = nullptr;
    usize len = 0;
};

struct Sqe {
    u8 opcode; u8 flags;          // IOSQE_IO_LINK 支持串行链式执行
    fs::File *file; void *buf;    // *_FIXED 操作时无需传 buf 指针
    usize len; u64 offset;
    u64 user_data;
    u16 buf_index = 0;            // O(1) 直接索引 ring->fixed_bufs[buf_index]
};
```

- **链式依赖与级联取消**：`process_sq()` 维护 `bool cancel_chain`——若带有 `IOSQE_IO_LINK` 的前驱请求失败（返回值 `< 0`），链上后续 SQE 自动短路返回 `ECANCELED (-125)`，避免后一步在错误前提下继续写坏文件。

### 2.2 Mini-eBPF 虚拟指令集与动态 Tracepoint（`kernel/bpf/include/bpf/minibpf.hpp`）

- **极简精巧的沙盒环境**：8 个 64 位虚拟寄存器（`R0` 存放返回值，`R1` 接收内核传入的上下文参数 `ctx_arg` 如本次读操作耗时）、程序长度上限 `MAX_INSNS = 64`、全局原子数组 `g_bpf_map[64]`（所有下标统一 `& (MAP_SIZE - 1)` 硬件级防越界）。
- **指令集 `Op`**：`MOV_IMM/MOV_REG`、`ADD_IMM/ADD_REG/SUB_REG/RSH_IMM/AND_IMM`、`MAP_INC`（原子递增 `g_bpf_map[R[dst] & 63]`）、仅允许向后跳的 `JGT_IMM`/`JMP` 与 `EXIT`。
- **动态埋点表**：枚举 `TracePoint::{VfsRead, SchedSwitch, NetRx}`，每个埋点对应一个 `AttachedProg{ Atomic<bool> active; usize len; Insn insns[64]; Atomic<u64> hits; }`。

---

## 3. 关键代码逐段精读

### 3.1 `uring_register_buffers()` 与 `IORING_OP_*_FIXED`（`kernel/io/io_uring.cpp`）

```cpp
bool uring_register_buffers(IoUring *ring, const FixedBuffer *bufs, usize count) {
    if (!ring || !bufs || count == 0 || count > MAX_FIXED_BUFFERS) return false;
    for (usize i = 0; i < count; ++i) {
        if (!bufs[i].base || bufs[i].len == 0) return false;
        ring->fixed_bufs[i] = bufs[i];
    }
    ring->num_fixed_bufs = count;
    return true;
}
```

执行 `IORING_OP_READ_FIXED / WRITE_FIXED` 时，内核只需校验 `sqe.buf_index < ring->num_fixed_bufs`，取出 `FixedBuffer &fb`，将操作长度安全夹紧为 `min(sqe.len, fb.len)` 后直接读写 `fb.base`。配合 `IOSQE_IO_LINK`，一次 `uring_enter(ring, 2)` 就能把“从固定缓冲 0 写文件 → 读回固定缓冲 1 校验”连续跑完。

### 3.2 静态安全验证器 `bpf::verify()`（`kernel/bpf/minibpf.cpp`）

```cpp
bool reg_init[NUM_REGS]{};
reg_init[1] = true; // 入口时仅 R1 (ctx_arg) 已初始化，其余寄存器全未初始化

for (usize pc = 0; pc < len; ++pc) {
    const Insn &in = prog[pc];
    if (in.op == Op::EXIT) {
        if (!reg_init[0]) return {false, "EXIT reads uninitialized R0"};
        continue;
    }
    if (in.dst >= NUM_REGS || in.src >= NUM_REGS)
        return {false, "register index out of range"};
    ...
    case Op::JGT_IMM:
    case Op::JMP:
        if (in.off <= 0)
            return {false, "backward jump/loop forbidden (must be DAG)"};
        if (pc + 1 + static_cast<usize>(in.off) >= len)
            return {false, "jump target out of bounds"};
        break;
}
```

验证器在加载期就把所有危险代码拦在门外：禁止任何向回跳（`in.off <= 0`）、禁止跳出程序末尾、禁止读取未赋值寄存器（防止把内核栈残留机密数据泄露给用户）、强制最后一条指令是 `EXIT` 且 `R0` 已初始化。

### 3.3 动态 Tracepoint 的热插拔与低开销触发（`minibpf.cpp` & `vfs.cpp`）

```cpp
// kernel/fs/vfs.cpp: fs::read() 出口埋点
isize read(File *file, void *buf, usize len) {
    if (!file || !file->fops || !file->fops->read) return -1;
    u64 t0 = arch::read_time();
    isize r = file->fops->read(file, buf, len);
    bpf::trace_event(bpf::TracePoint::VfsRead, arch::read_time() - t0);
    return r;
}

// kernel/bpf/minibpf.cpp: 先关开关 -> 拷字节码 -> Release 开开关
bool attach_tracepoint(TracePoint tp, const Insn *prog, usize len) {
    if (!verify(prog, len).ok) return false;
    slot.active.store(false, MemoryOrder::Release);
    memcpy(slot.insns, prog, len * sizeof(Insn));
    slot.len = len;
    slot.hits.store(0, MemoryOrder::Relaxed);
    slot.active.store(true, MemoryOrder::Release);
    return true;
}
void trace_event(TracePoint tp, u64 ctx_value) {
    AttachedProg &slot = g_tracepoints[static_cast<usize>(tp)];
    if (!slot.active.load(MemoryOrder::Acquire)) return; // 未挂探针时仅 1 次原子读即返回
    slot.hits.fetch_add(1, MemoryOrder::Relaxed);
    exec(slot.insns, slot.len, ctx_value);
}
```

---

## 4. 工程踩坑与设计权衡

1. **固定缓冲区的安全长度夹紧**：如果 `execute_sqe()` 盲目信任 `sqe.len` 而不取 `min(sqe.len, fb.len)`，有 Bug 的提交方只要把 `sqe.len` 填大，就能借预注册缓冲触发越界读写。在注册期固化 `(base, len)`、执行期强制截断，兼顾零重复查表与绝对内存安全。
2. **DAG 前向跳转不变量 = 数学级必停机保证**：因为验证器严格要求每次跳转 `off > 0` 且不越界，指令执行流是一个**有向无环图（DAG）**，`pc` 每一步都严格前进，任何通过验证的程序最坏也**绝不会执行超过 64 条指令**，从数学上杜绝“一段用户观测脚本把整个操作系统死循环卡死”的灾难。
3. **动态挂载的原子开关与 RVWMO 内存序**：`attach_tracepoint()` 严格遵循“先 `active = false` → 拷贝字节码和长度 → `Release` 写 `active = true`”，对应 `trace_event()` 开头用 `Acquire` 读 `active`，确保在弱内存序的多核 RISC-V 上，只要某核看到探针开启，它读到的字节码必然是完整写入的。而在生产级高频热替换中，还需再加一层 **RCU 宽限期（`synchronize_rcu()`）**，确保旧探针正在其他核上执行完后才覆写槽位。
4. **单遍扫描验证器的教学边界**：当前 `verify()` 按直线扫描跟踪 `reg_init[]`。如果有人写条件跳转绕过某条赋值指令再读取该寄存器，直线扫描会误放行；真实 Linux `verifier.c` 采用 **DFS 多分支路径探索 + 状态剪枝**，彻底做到路径敏感。

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 符号 / 文件 | Linux 6.x 对应文件与符号 | 设计共性与教学简化 |
| :--- | :--- | :--- |
| `uring_register_buffers` (`io_uring.cpp`) | `io_uring/rsrc.c` (`io_sqe_buffers_register`) | 同为预登记固定缓冲消除逐请求开销；Linux 会用 `pin_user_pages()` 长期钉死物理页并受 `RLIMIT_MEMLOCK` 限额约束 |
| `IORING_OP_READ/WRITE_FIXED` | `io_uring/rw.c` (`io_import_fixed`, `io_read`/`io_write`) | 同用 `sqe.buf_index` $O(1)$ 索引已固定缓冲区 |
| `sqpoll_worker` (`IORING_SETUP_SQPOLL`) | `io_uring/sqpoll.c` (`io_sq_thread`) | 同为内核线程轮询共享 SQ 环实现零系统调用 I/O；Linux 还支持空闲自动休眠并在需要时由用户态唤醒 |
| `bpf::verify` (`minibpf.cpp`) | `kernel/bpf/verifier.c` (`bpf_check`, `do_check`) | 同为加载期静态安全验证；Linux 还支持有界循环、指针类型/值域（`tnum`）追踪与 BTF 调试信息 |
| `bpf::exec` (`minibpf.cpp`) | `kernel/bpf/core.c` (`___bpf_prog_run`) + `arch/riscv/net/bpf_jit_comp64.c` | `minios` 用解释器逐条执行；Linux 在 RISC-V 上默认通过 JIT 把 eBPF 字节码编译为原生机器码 |
| `attach_tracepoint` / `trace_event` | `kernel/trace/bpf_trace.c` + `include/linux/tracepoint.h` | 同为静态埋点 + 动态挂载；Linux 利用 `static_key` 运行时把机器指令直接热改成空指令 `nop`，未挂载时真正 0 开销 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验
1. 运行 Phase 9 全系统回归，验证固定缓冲区与动态 Tracepoint：
   ```bash
   make test-p9
   # 预期日志：
   # [topic-d] D2 io_uring IORING_REGISTER_BUFFERS (Fixed Buffers): PASS
   # [topic-d] D3 Dynamic eBPF Tracepoint (vfs_read hits=2, map[10]=2): PASS
   ```
2. 进入交互式 Shell 查看实时 eBPF 直方图：
   ```bash
   make shell
   minios> bpf
   # 打印 g_bpf_map[0..3] 的实时计数与 ASCII 柱状图
   ```

### GDB 单步观察点
```gdb
b io::uring_register_buffers
b io::uring_enter
b bpf::verify
b bpf::trace_event
# 在 bpf::verify 连续命中 3 次时，观察 bad_loop / bad_uninit 被拒绝以及 hist_prog 通过的全过程
```

### 思考题
1. 为什么 `io_uring` 的提交环 SQ 和完成环 CQ 只需要 **SPSC（单生产单消费）** 内存序，而不需要像 Lesson 18 的 `MpmcRing` 那样做 CAS 循环？如果有 4 个用户线程想同时用 `io_uring`，工业界更推荐“共享一个环加锁”还是“每线程独占一个 `IoUring` 实例”？
2. 为什么 eBPF 的静态验证器不能简单地靠“运行时数指令条数，超过 1000 条就强行中止”来代替静态 DAG 验证？（提示：思考内核态正在持自旋锁或处于中断上下文时，强行中止对延迟和确定性的影响。）
3. 在 `vfs.cpp` 中，即使没挂任何 eBPF 探针，`fs::read()` 依然会执行一次 `arch::read_time()` 和一次 `active.load(Acquire)`。了解 Linux 的 **`static_branch_unlikely()`（代码热补丁 `nop` ↔ `jal`）** 后，说说它如何做到未启用时连分支预测器都不打扰？
