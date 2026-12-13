# Lesson 12：中断驱动串口与现代 Linux 终端交互体验（PLIC `IRQ_UART0` 1024 B 环形缓冲 + ANSI/VT100 行编辑）

> - **Git 标签**：`lesson-12`（增量对比：`git diff lesson-11..lesson-12`）
> - **核心文件**：`kernel/drivers/uart.cpp`、`kernel/drivers/include/drivers/uart.hpp`、`kernel/arch/riscv64/trap/trap.cpp`、`kernel/lib/kprintf.cpp`、`kernel/shell/shell.cpp`
> - **对标 Linux 6.x 源码**：`drivers/tty/serial/8250/8250_port.c`、`drivers/tty/n_tty.c`、`drivers/irqchip/irq-sifive-plic.c`、`GNU Readline`
> - **本课验收命令**：`make clean && make build && make test-p9` 与交互体验 `make shell`

---

## 1. 为什么需要这一层？（问题与架构）

### 零基础先修：串口、16 字节硬件 FIFO、中断与 PLIC 到底是什么？
如果你从未接触过硬件，只需要用**「家门口的信箱 + 门铃」**来理解计算机如何接收键盘输入：
- **UART（串口芯片，这里是经典的 `NS16550A`）**：你在终端窗口里敲的每一个按键，都会以字节流形式通过虚拟串口线送进这块硬件芯片。内核读写芯片不需要特殊指令，而是通过 **MMIO（内存映射 I/O）**——直接读写一段特殊物理地址（`0x10000000` 起），CPU 总线会自动把读写路由到 UART 芯片的内部寄存器上，而不是普通内存条。
- **为什么一粘贴长命令就丢字？（16 字节硬件 FIFO 溢出）**：UART 芯片内部自带一个迷你硬件收件箱（RX FIFO），容量**只有 16 字节**！在早期的**轮询模式**下，Shell 线程每休眠 10 ms（1 个时钟滴答）才去瞄一眼信箱。人手慢速打字每 100 ms 才按 1 下，信箱绝对装得下；但当你用 `Cmd+V` 一次性粘贴 60 字节的命令时，60 个字节在几微秒内倾泻而入——前 16 字节塞满硬件信箱，**第 17~60 字节直接溢出丢弃**！
- **中断（Interrupt）与 PLIC（中断控制器）如何根治？**：不要让 CPU 傻傻地每隔 10 ms 跑去查信箱，而是给 UART 接上一根**门铃线（IRQ 10）**！所有外部硬件（串口 IRQ 10、虚拟网卡 IRQ 1..8 等）的门铃线都先汇入一个叫 **PLIC（Platform-Level Interrupt Controller，平台级中断控制器）** 的硬件调度台。只要有字节进信箱，UART 拉响门铃 → PLIC 判断优先级后直接拍 CPU 肩膀 → CPU 硬件**立刻暂停手头代码**跳转进内核中断入口 `trap_dispatch` → 内核问 PLIC「谁按了门铃？」（`plic::claim`）→ 瞬间把 16 字节硬件信箱全部倒进内存里 **1024 字节大仓库（`g_rx_ring`）** → 告诉 PLIC「处理完了」（`plic::complete`）再无缝恢复原程序！

有了「零丢字」的硬件中断底座，本课再在 `kernel/shell/shell.cpp` 打造完整的 **ANSI/VT100 终端协议引擎**，让裸机内核拥有与 bash/zsh 几乎一致的光标移动、行编辑、历史回溯、命令与 VFS 路径双向 Tab 补全以及 `>`/`>>` 重定向体验：

```mermaid
sequenceDiagram
    participant Host as "宿主机终端 (一键粘贴 60B)"
    participant UART as "NS16550A 串口芯片 (16B 硬件FIFO)"
    participant PLIC as "PLIC 中断控制器 (IRQ_UART0=10)"
    participant Trap as "CPU 陷入 trap_dispatch (IRQ_S_EXT)"
    participant Ring as "内存环形缓冲 g_rx_ring[1024]"
    participant Shell as "shell::run_interactive()"

    Host->>UART: 微秒级突发灌入字节流
    UART->>PLIC: 硬件拉高 IRQ 10 (IER_RX_ENABLE=0x01)
    PLIC->>Trap: 通知 CPU 暂停当前任务并进入外部中断
    Trap->>PLIC: plic::claim(hartid) -> 返回中断号 10
    Trap->>Ring: uart::on_irq() -> drain_hw_fifo_locked() 排空FIFO
    Trap->>PLIC: plic::complete(hartid, 10) -> 清除中断悬挂
    Shell->>Ring: uart::getc() 从大缓冲从容消费 + ANSI/Tab 解析
```

---

## 2. 核心数据结构与协议/ABI 设计

### 2.1 NS16550A 硬件寄存器与软件接收环（`kernel/drivers/uart.cpp`）

QEMU `virt` 平台上 UART0 基址为 `BASE_ADDR = 0x10000000ULL`，每次读写都通过 `volatile u8 *` 禁止编译器优化掉硬件访问：

| 寄存器 / 常量 | 偏移 / 值 | 硬件含义 |
| :--- | :---: | :--- |
| `REG_RBR` / `REG_THR` | `0x00` | 读该地址取收到的 1 字节（RBR）；写该地址发出 1 字节（THR） |
| `REG_IER` / `IER_RX_ENABLE` | `0x01` / `0x01` | 中断使能寄存器，写入 `0x01` 开启「收到字节就按门铃」 |
| `REG_FCR` | `0x02` | 写入 `FCR_FIFO_ENABLE (0x01) \| FCR_FIFO_CLEAR (0x06)` 启用并清空 16 B 硬件 FIFO |
| `REG_LCR` | `0x03` | `LCR_BAUD_LATCH (0x80)` 配置波特率分频；`LCR_EIGHT_BITS (0x03)` 设为 8N1 帧格式 |
| `REG_LSR` | `0x05` | 线路状态：`LSR_RX_READY (0x01)`=信箱有货；`LSR_TX_IDLE (0x20)`=发送口空闲 |
| `RX_RING_CAP` | `1024` | 内存环形缓冲区容量（`g_rx_head` 读指针、`g_rx_tail` 写指针、`g_rx_count` 长度） |
| `plic::IRQ_UART0` | `10` | QEMU `virt` 硬件连线规定的 UART0 中断号 |

### 2.2 ANSI / VT100 终端控制序列（`kernel/shell/shell.cpp`）

终端窗口本质上只能收发字节流。为了控制光标、清屏和上色，行业通用一套 **ANSI/VT100 转义协议**：凡是以不可见字符 `ESC`（十六进制 `0x1B`，C 字符串写作 `\033`）开头的特殊序列，终端软件都不会把它当普通文字打印，而是当作绘图指令执行：

| 类别 | 字节 / 序列 | 作用 |
| :--- | :--- | :--- |
| **行重绘与清屏** | `\r\033[K` / `\033[2J\033[H` | 回到行首并擦除至行尾（`redraw_line()`）；清全屏并光标归位（`clear` / `Ctrl-L`） |
| **相对光标定位** | `\033[<N>D` / `\033[<N>C` | 将光标向左/向右移动 `N` 格，实现在命令行中间插入/删除字符后的精准定位 |
| **Emacs 快捷键** | `0x01`/`0x05`、`0x02`/`0x06`、`0x15`/`0x0B`/`0x17` | `Ctrl-A`/`E` 行首尾、`Ctrl-B`/`F` 左右、`Ctrl-U`/`K`/`W` 删至行首/尾/前词 |
| **控制与历史** | `0x10`/`0x0E`、`0x03`、`0x04`、`0x0C` | `Ctrl-P`/`N` 上下历史、`Ctrl-C` 取消当前行、`Ctrl-D` 空行提示/前删、`Ctrl-L` 清屏 |
| **方向键与功能键** | `ESC [ A/B/C/D/H/F`、`ESC [ 1~/3~/4~` | 方向键 ↑↓→←、Home、End 与 Delete 键（兼容 `ESC O` 变体） |
| **彩色高亮** | `\033[1;32m` / `\033[1;34m` / `\033[1;31m` | 绿/蓝提示符、目录蓝字加 `/`、报错亮红 |

---

## 3. 关键代码逐段精读

### 3.1 PLIC 中断接线与双保险排空（`uart::enable_rx_irq` & `uart::on_irq`）

开机最早期（`uart::init()`）刻意将 `REG_IER = 0x00` 关闭中断，因为那时内核还没把中断处理入口登记到 CPU。直到进入交互 Shell 前，才调用 `drivers::uart::enable_rx_irq()` 按严格顺序接通整条中断链路：

```cpp
void enable_rx_irq() {
    u64 hartid = arch::current_cpu().hartid;
    plic::init_global();                      // 1. 给 IRQ_UART0(10) 设置优先级 = 1
    plic::init_hart(hartid);                  // 2. 设置当前核心 PLIC 接收阈值 = 0（允许 >0 的中断）
    plic::enable_irq(hartid, plic::IRQ_UART0);// 3. 在 PLIC 中打开本核对 IRQ 10 的使能位
    arch::write_sie(arch::read_sie() | arch::SIE_SEIE); // 4. 打开 CPU 的外部中断总开关 (SEIE)

    sync::IrqLockGuard g(g_rx_lock);
    drain_hw_fifo_locked();                   // 5. 先清空开机期间可能遗留的 FIFO 字节
    reg(REG_IER) = IER_RX_ENABLE;             // 6. 最后才打开 UART 芯片的门铃开关！
}
```

此后一旦有字节抵达，CPU 自动陷入 `trap_dispatch()` 的 `IRQ_S_EXT` 分支：`plic::claim()` 读出 `10` → 调用 `drivers::uart::on_irq()` 在 `g_rx_lock` 保护下循环读 `REG_RBR` 搬进 `g_rx_ring[1024]` → `plic::complete(hartid, 10)` 确认完成。消费者 `uart::getc()` 也会顺手调用一次 `drain_hw_fifo_locked()`，从而无缝兼容不开中断的自动化测试场景。

### 3.2 防撕裂的多字节逃逸序列解析（`read_byte_timeout`）与行重绘（`redraw_line`）

按下方向键 ↑ 时，终端实际发来的是连续 3 个字节 `0x1B`、`[`、`A`。如果在读到 `0x1B` 后立刻非阻塞 `getc()` 返回 `-1` 就放弃，微秒级的传输间隙会把序列撕裂，导致 `[A` 漏印在屏幕上。`shell.cpp` 用 `read_byte_timeout(20000)` 在收到 `0x1B` 后短时自旋等待后续字节（期间执行 `arch::cpu_relax()` 提示 CPU 节能），既能分辨单独按下的 `ESC`，又绝不撕裂方向键和 `Delete`（`ESC [ 3 ~`）。

当用户在命令行**中间**插入或删除字符时，串口终端并不会自动帮你把后面的字向右挤——Shell 必须用 `redraw_line()` 发送 ANSI 序列整体重绘当前行，再把光标精准倒回 `g_cursor`：

```cpp
void redraw_line() {
    drivers::uart::puts("\r\033[K"); // '\r' 回到第 0 列，'\033[K' 擦除到行尾
    print_prompt();                  // 重新打印彩色 root@minios:<cwd>#
    for (usize i = 0; i < g_len; ++i)
        drivers::uart::putc(g_line[i]);
    if (g_cursor < g_len)
        kprintf("\033[%luD", g_len - g_cursor); // 光标左移回编辑点
}
```

### 3.3 命令与 VFS 路径双向 Tab 补全（`handle_tab_complete`）

按下 `\t` 时，从光标 `g_cursor` 逆向切出当前单词并判断是否处于「命令位置」（行首或 `;` 后且不含 `/`）：
1. **命令补全**：前缀扫描内置命令表 `g_cmds[]`（含 35+ 命令元数据与帮助说明）；
2. **VFS 实时路径补全**：拆分父目录 `dir_part` 与文件名前缀 `base_part`，经 `resolve_path()` 规范化 `.` / `..` / 多余 `//`，调用 `fs::readdir()` 实时扫描挂载的文件系统（含 `/mnt` ext4 盘与 `/proc`）；
3. **三态补全**：0 匹配发送响铃 `\a`；唯一匹配直接补全并按目录/文件自动追加 `/` 或空格；多匹配先填充 `common_prefix_len()` 最长公共前缀，无法延长时每行 5 列彩色打印候选列表并调用 `redraw_line()` 还原输入行。

### 3.4 复合命令行切分与重定向（`exec_line` / `parse_single_cmd`）

`exec_line()` 按不在单/双引号内的 `;` 拆出子命令（如 `cd /mnt; echo "hello;world" > a.txt; cat a.txt`）；`parse_single_cmd()` 原地剥离引号、解析 `>`（`O_TRUNC` 覆盖写）与 `>>`（`O_APPEND` 追加写）重定向目标，把文件操作与所有 Shell 命令正交解耦。

---

## 4. 工程踩坑与设计权衡

1. **NS16550A 16 B FIFO 粘贴丢字实战**：升级前只要粘贴超过 16 字节命令就必定丢中间字符；接入 PLIC `IRQ_UART0` + 1024 B 环形缓冲后，哪怕主线程正在 `sleep_ticks(1)` 休眠，硬件中断依然微秒级响应搬运，**一键粘贴上百字节零丢字**。
2. **为什么 `g_rx_lock` 必须是 `IrqSpinLock` 而不能用普通自旋锁？（单核中断自死锁）**：设想 Shell 线程调用 `uart::getc()` 刚拿了普通自旋锁，还没释放，正好同一颗 CPU 收到了 `IRQ_UART0` 中断！CPU 暂停 `getc()` 跳进 `uart::on_irq()`，而 `on_irq()` 又试图去拿**同一把锁**——但锁正被自己暂停的 `getc()` 攥着，永远不会释放，整颗 CPU 瞬间死锁！`IrqSpinLock` 在加锁前先关闭当前 CPU 的中断响应，解锁后再恢复，从根源消灭中断自死锁。
3. **`cp` / `mv` 同文件自覆盖防护**：`cmd_cp(src, dst)` 需要以 `O_TRUNC`（清空旧内容）打开目标文件。如果用户误敲 `cp a.txt ./a.txt` 或 `mv /mnt/a.txt a.txt`，在读取前就把唯一一份文件清空成 0 字节（`mv` 随后还删掉原文件），酿成数据全毁！修复方案是对 `src`/`dst` 先做 `resolve_path()` 绝对路径归一化，再判断 `strcmp(src, dst) == 0` 立即拒绝执行。
4. **32 条历史环去重与草稿快照**：连续敲同一条命令（如反复 `df`）通过对比上一条自动去重（类比 bash `HISTCONTROL=ignoredups`）；首次按 ↑ 浏览历史时把敲了一半的命令行快照进 `g_saved_draft`，按 ↓ 回到最底端时完整还原，不丢输入。

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 符号 / 机制 | Linux 6.x 对应源码与符号 | 核心异同 |
| :--- | :--- | :--- |
| `drivers::uart::on_irq()` / `drain_hw_fifo_locked()` | `drivers/tty/serial/8250/8250_port.c` (`serial8250_rx_chars`) | 同样在 `LSR_DR` 循环内排空 16550 FIFO 写入内存缓冲；Linux 通过工作队列异步交付行规程 |
| `drivers::plic::claim()` / `complete()` | `drivers/irqchip/irq-sifive-plic.c` (`plic_handle_irq`, `plic_irq_eoi`) | PLIC 寄存器偏移与 S-Mode context 编号公式 `2 * hartid + 1` 完全一致 |
| `g_rx_ring[1024]` + `g_rx_lock` | `drivers/tty/tty_buffer.c` (`tty_insert_flip_char`) | Linux 采用动态多页 `tty_buffer` 链表，高吞吐下自动扩容；`minios` 用 1 KiB 静态环清晰易读 |
| `shell.cpp` 行编辑 / 补全 / 重定向 | `drivers/tty/n_tty.c` + 用户态 `GNU Readline` / `bash` | 真实 Linux 把复杂行编辑放在用户态；本课先在内核验证完整协议，Lesson 15 将彻底迁入 U-Mode `/bin/ush` |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验
```bash
git checkout lesson-12
git diff --stat lesson-11..lesson-12
make shell
```
进入 `root@minios:/#` 后亲自验证四项能力：
1. **长命令粘贴**：整段复制粘贴 `mkdir /mnt/demo; echo "interrupt-driven uart ring buffer works!" > /mnt/demo/note.txt; cat /mnt/demo/note.txt`，确认 100% 完整无丢字。
2. **Tab 补全与行编辑**：敲 `ca` 按 Tab → `cat `；敲 `/mnt/d` 按 Tab → `/mnt/demo/`；试试 `←`/`→`、`Ctrl-A`/`E`、`Ctrl-W` 与 ↑/↓。
3. **同文件保护**：执行 `cp /mnt/demo/note.txt /mnt/demo/./note.txt`，确认拦截报错且原文件完好。

### GDB 观察点
```gdb
b drivers::uart::on_irq
b shell::(anonymous namespace)::handle_tab_complete
c
# 在 QEMU 终端按任意键命中 on_irq 后查看软件环形缓冲状态：
p drivers::uart::(anonymous namespace)::g_rx_count
p drivers::uart::(anonymous namespace)::g_rx_tail
```

### 思考题
1. 当前 `shell::run_interactive()` 没按键时每 10 ms 调用 `sched::sleep_ticks(1)` 轮询 `uart::getc()`。如果要做到「没人敲键盘时 CPU 彻底沉睡、零定时唤醒」，应该如何给 `uart.cpp` 加上 `sched::WaitQueueHead` 并在 `on_irq()` 中唤醒？
2. `uart::enable_rx_irq()` 为什么一定要把 `reg(REG_IER) = IER_RX_ENABLE;` 放在 `plic::enable_irq()` 和 `drain_hw_fifo_locked()` 之后？如果提前打开了 `IER`，可能会出现什么现象？
3. 在 4 核 SMP（`-smp 4`）下，`enable_rx_irq()` 只给运行 Shell 的那一颗核心开启了 PLIC `IRQ_UART0`。如果调度器把 Shell 线程调度到了另一颗核心上，敲键盘还能触发中断并把字节放进 `g_rx_ring` 吗？请结合「生产者在任意核的中断里写、消费者在任意核读」分析。
