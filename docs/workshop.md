# 第 01 课 · 沿一次断点陷入找回下一条指令

用同一个 `sp` 追踪两类信息。陷入帧保存某一瞬间的寄存器，函数帧记录一次普通调用。

## 按这个顺序读

1. [`kernel/include/arch/trap_layout.hpp`](../kernel/include/arch/trap_layout.hpp)　汇编与 C++ 共享的偏移量，单位是字节。
2. [`kernel/include/arch/trap.hpp`](../kernel/include/arch/trap.hpp)　对照 `TrapFrame` 的大小与字段偏移断言。
3. [`kernel/src/arch/riscv64/trap/trap_entry.S`](../kernel/src/arch/riscv64/trap/trap_entry.S)　定位分配帧、传递帧地址、写回 `sepc` 与 `sret`。
4. [`kernel/src/arch/riscv64/trap/trap.cpp`](../kernel/src/arch/riscv64/trap/trap.cpp)　在 `trap_dispatch` 区分中断和同步异常。
5. [`kernel/include/arch/trap_instruction.hpp`](../kernel/include/arch/trap_instruction.hpp)　只对本课两种断点指令计算长度。

## 画出异常发生前后的栈

假设进入陷入前 `sp = 0x9000`。32 个寄存器槽每个 8 字节，另外四个控制寄存器槽占 32 字节，一共 288 字节，即 `0x120`。入口减完后 `sp = 0x8ee0`。`sepc` 槽位偏移 264，即 `0x108`，保存地址为 `0x8fe8`。`trap_dispatch` 收到这块内存的指针，修改字段就会影响汇编恢复现场时读到的值。

回溯器沿 `s0/fp` 查普通函数的前一帧和返回地址。遵守帧指针约定时，`fp` 表示当前函数入口的栈位置。省略帧指针或手写汇编都可能打断这条链。陷入帧内的 `sepc` 记录被打断的位置，和普通调用保存的 `ra` 职责不同。

## 到底由谁决定返回位置

假设 `sepc = 0x1000`。低半字为 `0x9002` 时末两位是二进制 `10`，压缩断点占 2 字节，返回 `0x1002`。换成 `0x0073`，末两位是 `11`，普通断点占 4 字节，返回 `0x1004`。只读首个半字能避免在页尾读取下一页。该判断只用于已确认的断点。

定时中断可以出现在任意两条指令间，无需跳过被打断的指令。时钟处理程序安排下一次计时，外部中断走 PLIC 的领取和完成流程。`sret` 恢复特权状态和中断使能并从 `sepc` 继续。挂起状态取决于对应来源，别指望 `sret` 统一清除 `sip`。

## 动手验证

```sh
make -j4 test-p1
make test-boot
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。前者验证含探针的陷入路径，后者检查关掉启动自测的镜像。调试时在 `trap_dispatch` 停下，先用 `p/x tf->scause` 确认原因，再比较处理前后的 `p/x tf->sepc`。

## 合上代码再想一遍

误把压缩断点当作四字节会发生什么？返回地址会多前进两字节，可能跳过下一条指令，也可能落到一条四字节指令的中间。

---

在仓库根目录执行 `git diff --stat course/lesson-00..course/lesson-01` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
