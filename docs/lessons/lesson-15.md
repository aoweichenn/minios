# Lesson 15：真正硬件隔离的用户态 Shell（独立 U-Mode ELF64 `/bin/ush`、完整 POSIX 系统调用 ABI、`fork`+`execve` 与 `/bin/crash` SIGSEGV 隔离）

> - **Git 标签**：`lesson-15`（增量对比：`git diff lesson-14..lesson-15`）
> - **核心文件**：`user/syscall_user.hpp`、`user/ush.cpp`、`user/hello.cpp`、`user/crash.cpp`、`user/user.ld`、`kernel/proc/syscall.cpp`、`kernel/proc/include/proc/syscall.hpp`、`kernel/proc/user_embed.S`、`kernel/fs/vfs.cpp`、`kernel/sched/sched.cpp`、`kernel/arch/riscv64/trap/trap.cpp`
> - **对标 Linux 6.x 源码**：`fs/exec.c`、`kernel/fork.c`、`fs/file.c`、`arch/riscv/kernel/traps.c`、`arch/riscv/mm/fault.c`
> - **本课验收命令**：`make clean && make build && make test-p9` 与交互体验 `make shell`

---

## 1. 为什么需要这一层？（问题与架构）

### 零基础先修：CPU 硬件特权级、ELF64、`ecall` / `sret` 与硬件崩溃隔离到底怎么工作？
在前几课中，我们的 Shell 虽然功能齐全，但它一直跑在 **内核态（S-Mode）**——和操作系统内核共用一张内存地图、共享最高读写权限。如果 Shell 里哪怕有一行代码不小心访问了空指针 `nullptr`，整个操作系统就会瞬间蓝屏死机（`KPANIC`）！

现代操作系统之所以「一个 App 闪退、整个电脑却纹丝不动」，靠的不是软件约定，而是 **CPU 芯片在硅片电路里写死的硬件特权级隔离**。用一栋公寓楼就能彻底讲清本课涉及的全部 RISC-V 底层概念：
- **CPU 特权级（M-Mode / S-Mode / U-Mode）**：
  - **M-Mode（机器态，OpenSBI 固件）**：大楼底层的配电房；
  - **S-Mode（监管态，操作系统内核）**：大楼物业，手持万能钥匙，能读写所有物理内存和硬件设备；
  - **U-Mode（用户态，普通程序）**：住户，被锁在自己独立的公寓（虚拟地址空间 `0x40000000 .. 0x80000000`）里，既看不见物业房间（内核内存），也没权碰任何硬件开关！
- **ELF64（Executable and Linkable Format）**：Linux/RISC-V 世界的可执行程序文件格式（类似 Windows 的 `.exe`），文件头里写清楚「把程序机器码（`.text`）装载到虚拟地址 `0x40000000` 且只读可执行、把数据段放好、从 `_start` 开始跑」。
- **`ecall` 与 `sret`（进出物业服务窗口的唯一双指令）**：
  - U-Mode 程序想读文件、打印文字或启动新程序时，只能把「业务编号」放进寄存器 `a7`、把参数放进 `a0..a3`，再执行一条特殊 CPU 指令 **`ecall`（Environment Call，系统调用）**。CPU 硬件立刻自动切换成 S-Mode，把返回位置存入 `sepc`，把「来访者原本处于 U-Mode」记在状态寄存器标志位 **`sstatus.SPP = 0`**，然后跳进内核统一安检门 `trap_dispatch`。
  - 内核办完事把结果写进 `a0`，执行 **`sret`（Supervisor Return）**——CPU 硬件看到 `sstatus.SPP == 0`，自动把特权级降回 U-Mode，精准跳回 `sepc` 继续跑用户代码！
- **`satp` 与 `sstatus.SUM`（页表地图与防误触安全栓）**：
  - **`satp`**：告诉 CPU 内存翻译硬件（MMU）当前住户用哪张「虚拟地址→物理地址」页表地图。`execve` 切换 `satp` 就像瞬间把住户的整套公寓换成新程序。
  - **`sstatus.SUM`（Supervisor User Memory）**：硬件防误触安全栓，默认关闭（`0`），防止物业（S-Mode 内核）自己写错代码不小心读写了住户内存；内核只有在 `copy_from_user`/`copy_to_user` 里短暂打开它，拷完立刻关掉！
- **硬件页错误隔离（`SIGSEGV / -11`）**：当用户程序 `/bin/crash` 故意往空地址 `0x0` 写数据时，MMU 查页表发现 `0x0` 根本没分配，CPU 硬件当场拦下写入并敲响异常警报（`EXC_STORE_PAGE_FAULT`）跳回内核；内核一看 `sstatus.SPP == 0`（惹祸的是用户态住户而非内核），就只把这一户强制注销（退出码 `-11`），宿主 `/bin/ush` 和内核毫发无伤！

本课将 3 个完全独立编译的 U-Mode ELF64 可执行文件打包进 VFS `/bin/`：**`/bin/ush`**（真正 U-Mode 交互 Shell）、**`/bin/hello`**（打印 `pid` 与 `argc/argv`）和 **`/bin/crash`**（空指针写入实证硬件隔离）：

```mermaid
sequenceDiagram
    participant USH as "/bin/ush (U-Mode, SPP=0)"
    participant Trap as "CPU 陷入 trap_dispatch (S-Mode)"
    participant Sys as "proc::syscall::dispatch()"
    participant Child as "/bin/crash (子进程 U-Mode)"

    USH->>Trap: ecall (a7=SYS_FORK=6)
    Trap->>Sys: sched::fork_current_task() + FdTable::clone()
    Sys-->>USH: sret(SPP=0) 返回 child_pid
    Sys-->>Child: sret(SPP=0) 返回 0 (共享COW页表)
    Child->>Trap: ecall (a7=SYS_EXECVE=20, "/bin/crash", argv, argc)
    Trap->>Sys: do_execve(): elf::load -> 切换 satp -> 压栈 argv -> sret(SPP=0)
    Child->>Trap: *0x0 = 0xDEADBEEF... -> 硬件拦截 EXC_STORE_PAGE_FAULT
    Trap->>Trap: 检查 sstatus.SPP==0 (来自U-Mode) -> sched::exit_current(-11)
    USH->>Trap: ecall (a7=SYS_WAIT=7, child_pid)
    Trap-->>USH: 返回 -11 (SIGSEGV), 自动回收子进程 FdTable 与页表
```

---

## 2. 核心数据结构与协议/ABI 设计

### 2.1 RISC-V U-Mode 系统调用 ABI（`kernel/proc/include/proc/syscall.hpp` & `user/syscall_user.hpp`）

约定：**`a7` 传系统调用号，`a0..a3` 传参数，返回值经 `a0` 带回**；`trap_dispatch` 在处理 `EXC_ECALL_U` 期间打开中断（允许阻塞等待串口/子进程时时钟与网卡照常工作），`dispatch()` 先将 `tf->sepc += 4` 越过 4 字节 `ecall` 指令。

| 号码 | 名称 | 参数（`a0..a3`） | 语义与返回 |
| :---: | :--- | :--- | :--- |
| `1` / `2` | `SYS_WRITE` / `SYS_READ` | `fd, ubuf, len` | `fd=0` 阻塞读 UART 环，`fd=1/2` 输出串口，`fd>=3` 走每进程 `FdTable` |
| `3` / `4` / `5` | `SYS_EXIT` / `SYS_YIELD` / `SYS_GETPID` | `code` / - / - | 结束进程 / 让出 CPU / 返回当前进程 `pid` |
| `6` / `7` / `20` | `SYS_FORK` / `SYS_WAIT` / `SYS_EXECVE` | - / `pid` / `path, argv, argc` | COW 复制进程与 `FdTable` / 回收子进程退出码 / 从 VFS 装载新 ELF64 |
| `8` / `9` / `10` | `SYS_MMAP` / `SYS_MUNMAP` / `SYS_SLEEP` | `hint, len, prot` / `va, len` / `ticks` | 匿名虚拟内存按需映射 / 解除映射 / 定时休眠 |
| `11` | `SYS_GETC_NB` | - | 非阻塞读取 UART 环（供 `ush` 方向键逃逸序列超时解析） |
| `12`..`15` | `SYS_OPEN` / `CLOSE` / `FSYNC` / `SEEK` | `path, flags` / `fd` / `fd` / `fd, off, whence` | 分配 `fd >= 3`（0/1/2 留给标准流）/ 关闭 / 落盘 / 移动读写偏移 |
| `16`..`19` | `SYS_STAT` / `MKDIR` / `UNLINK` / `READDIR` | `path, &UserStat` / `path` / `path` / `path, buf, max` | 查询文件属性、建目录、删文件、枚举目录项 |
| `21` | `SYS_SYSINFO` | `op, a1, a2, a3` | 统一系统观测接口（`0=PS`, `1=DF`, `2=IFCONFIG`, `3=ARP`, `4=NETSTAT`, `5=PING`, `6=DNS`, `7=HTTP_GET`, `8=HTTPD`, `9=BPF_GET`, `10=UPTIME`, `11=POWEROFF`, `12=REBOOT`, `13=CONTAINER`） |

> 后续 Lesson 16 会在此基础上追加 `22..25`（`SYS_MPROTECT` / `BRK` / `MMAP_FILE` / `MMAP_HUGE`）。

### 2.2 ABI 共享结构体、每进程 `FdTable` 与用户 ELF 布局

- **跨界数据结构**：`UserStat`、`UserDirEnt`、`UserUptime`、`UserMiniFsStats` 在内核头与 `user/syscall_user.hpp` 逐字节对齐；文件打开标志严格对齐 Linux 八进制值：`O_RDONLY=0x000`、`O_WRONLY=0x001`、`O_RDWR=0x002`、`O_CREAT=0x040`、`O_TRUNC=0x200`、`O_APPEND=0x400`。
- **每进程文件描述符表 `FdTable`（`MAX_FDS = 64`）**：`alloc_fd_from(f, 3)` 保护 0/1/2；`fork_current_task()` 通过 `parent->fd_table->clone()` 克隆并给每个 `fs::File*` 递增引用计数；`wait_pid()` 回收子进程时调 `close_all()` 彻底防句柄泄漏。
- **独立链接与内核内嵌**：`user/user.ld` 将用户程序固定链接在 `0x40000000`、`[[gnu::section(".text.entry")]]` 把 `_start` 钉在代码段首部；`USER_STACK_SIZE` 扩至 **128 KiB**（`USER_STACK_TOP = 0x7FFFF000`）；`kernel/proc/user_embed.S` 用汇编 `.incbin` 将 4 个独立 ELF64 嵌入内核 `.rodata`，开机后由 `install_user_binaries()` 写入 VFS `/bin/`（同时将 `tmpfs` 单文件上限 `TMPFS_MAX_PAGES` 从 32 页扩到 64 页 = 256 KiB）。

---

## 3. 关键代码逐段精读

### 3.1 安全跨界内存拷贝（`UserAccessGuard` + `copy_from_user` / `copy_to_user`）

凡是用户进程通过系统调用传进来的指针，内核都绝不盲目信任——先用 `user_range_valid()` 验证区间完全落在 `[0x40000000, 0x80000000)` 且无整数溢出（防止恶意程序传内核地址 `0x80200000` 偷窥内核机密），再用 RAII 守卫 `UserAccessGuard` 短暂打开 `sstatus.SUM` 完成拷贝并自动关闭：

```cpp
class UserAccessGuard {
  public:
    UserAccessGuard() { asm volatile("csrs sstatus, %0" : : "r"(arch::SSTATUS_SUM) : "memory"); }
    ~UserAccessGuard() { asm volatile("csrc sstatus, %0" : : "r"(arch::SSTATUS_SUM) : "memory"); }
};
```

### 3.2 原地换壳的 `do_execve()`

`SYS_EXECVE` 先把旧进程里的路径 `kpath` 与参数数组 `kargs[16][128]` 拷进内核堆，再在 `do_execve()` 中完成六步事务式替换：
1. 从 VFS 打开并完整读取目标 ELF64 文件；
2. 创建全新 `new_mm = mm::mm_create()` 并调用 `elf::load()` 解析装载（若文件损坏，直接失败返回，原进程毫发无损）；
3. 原子替换 `cur->mm = new_mm`，把新页表根地址写入 `satp` 并执行 `sfence.vma` 刷新 CPU 地址翻译缓存（TLB），随后销毁 `old_mm`；
4. 用文件名更新 `cur->name`（`ps` 里立即可见 `hello` / `crash`）；
5. 按 **16 字节对齐** 把参数字符串和以 `NULL` 结尾的 `argv[]` 指针数组压入新用户栈顶；
6. 清空 `TrapFrame`，写入 `sp`、`a0 = argc`、`a1 = argv_va`、`sepc = loaded.entry_pc` 与 `sstatus = arch::SSTATUS_SPIE`（`SPP = 0` 保证落回 U-Mode），并**直接 `return;`** 跳过末尾的 `tf->regs[10] = ret`，让 `sret` 一跃跳进新程序的 `_start(argc, argv)`！

### 3.3 U-Mode Shell 外部程序启动与 PID 1 守护重生

`user/ush.cpp` 中的 `try_exec_external()` 收到非内置命令后，自动搜索 `/bin/<cmd>` 并用标准 POSIX **`fork() → 子进程 execve() → 父进程 wait(pid)`** 启动独立 ELF64。若子进程因段错误返回 `-11`，`ush` 立即提示 `Process pid=... terminated by SIGSEGV (-11) — kernel & shell unaffected!`。

内核侧 `launch_user_shell()` 则扮演类似 Linux PID 1 `init` 的角色：死循环守护 `/bin/ush`——只有 `ush` 正常 `exit(0)`（用户输入 `exit`/`poweroff`）才会干净关机；若 `ush` 自身意外崩溃，内核会自动重新加载并拉起一个新的 `/bin/ush`！

---

## 4. 工程踩坑与设计权衡

1. **`-O2` 优化在裸机用户 ELF 里偷偷生成 `memset` / `memcpy` 调用**：
   - 即使 `USER_CXXFLAGS` 写了 `-ffreestanding -nostdlib -fno-builtin`，Clang 在 `-O2` 优化级别下仍会把 `UserStat st{};` 零初始化自动优化成调用外部函数 `memset`，导致无标准库的用户程序链接报 `undefined symbol: memset`！
   - 根治办法是在 `user/syscall_user.hpp` 顶部提供 `extern "C" [[gnu::weak, gnu::used]] void *memset(...)` 与 `memcpy(...)`：`gnu::used` 防止编译器因表面无显式调用而把它删掉，`gnu::weak` 避免多个文件包含时符号冲突。
2. **`O_CREAT` / `O_TRUNC` 标志位跨界对齐**：
   - 内核与用户程序分开编译、没有共享头文件。统一严格使用 Linux 标准八进制值（`O_CREAT = 0x040`、`O_TRUNC = 0x200`、`O_APPEND = 0x400`），彻底杜绝「用户传 `O_TRUNC`、内核认错位」导致的重定向静默失效。
3. **`sstatus.SPP = 0` 硬件特权级精准裁决 `/bin/crash`**：
   - `/bin/crash` 往 `0x0` 写 `0xDEADBEEFCAFEBABE` 触发 `EXC_STORE_PAGE_FAULT` 后，`trap_dispatch()` 先试着调 `mm::do_page_fault()`（因 `0x0` 不在任何合法 VMA 内返回 `false`），紧接着读取硬件记录的 `bool from_user = (tf->sstatus & SSTATUS_SPP) == 0;`：来自 U-Mode 则只判处该进程 `sched::exit_current(-11)`；来自 S-Mode 才 `KPANIC` 停机，划清用户态与内核态的生死红线！
4. **用户态 `PrintBuf` 聚合系统调用**：
   - 每次 `ecall` 都要保存/恢复全部 31 个 CPU 寄存器并切换特权级，若 `uprintf` 逐字符发 `write(1, &c, 1)` 会产生海量陷入开销。`PrintBuf` 在用户态栈上攒满 512 字节或格式化结束时一次性 `write(1, buf, pos)`，把几十次 `ecall` 合并为 1 次！

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 符号 / 机制 | Linux 6.x 对应源码与符号 | 核心异同 |
| :--- | :--- | :--- |
| `do_execve()` + `elf::load()` | `fs/exec.c` (`do_execveat_common`, `bprm_execve`)、`fs/binfmt_elf.c` (`load_elf_binary`) | 均遵守「先建新 `mm_struct` 验证装载，成功后再切换 `satp` 销毁旧空间」的原子替换原则 |
| `UserAccessGuard` + `copy_from_user()` | `arch/riscv/include/asm/uaccess.h` (`__enable_user_access`, `__copy_user`) | 同样精确开关 `sstatus.SUM`；Linux 额外用异常修复表（`__ex_table`）防止用户传合法区间内的未映射野指针搞崩内核 |
| `FdTable` (`alloc_fd_from`, `clone`, `close_all`) | `fs/file.c` (`alloc_fd`, `dup_fd`, `close_files`) | 完全一致的 `fork` 引用计数共享 + 退出统一清理模型 |
| `trap_dispatch()` `from_user` → `exit_current(-11)` | `arch/riscv/mm/fault.c` (`do_page_fault` → `force_sig_fault(SIGSEGV, ...)`) | Linux 投递完整 POSIX 信号并支持自定义 `sigaction` 与 core dump，`minios` 直接以 `-11` 终结进程 |
| `launch_user_shell()` 守护重生 | `init/main.c` (`kernel_init` → `/sbin/init`) + `systemd`/`getty` | 同样由内核加载首个用户态 ELF 并在异常退出时自动拉起 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验
```bash
git checkout lesson-15
git diff --stat lesson-14..lesson-15
make clean && make build && make test-p9
```
1. 自动化测试中观察 `[init] Installed U-Mode ELF64 binaries into /bin: ush (... B), hello (... B), crash (... B)` 与 `[phase9] U-Mode /bin/hello + /bin/crash SIGSEGV hardware isolation: PASS`。
2. 启动 `make shell` 进入真正 U-Mode `/bin/ush`，亲自验证硬件隔离：
```text
root@minios:/# ls -l /bin
root@minios:/# ps
root@minios:/# hello minios riscv64 umode
root@minios:/# crash
root@minios:/# uname -a
```
亲眼见证 `crash` 触发 `[sigsegv] pid=... fault at va=0x0000000000000000 ... (Store Page Fault)` 后立刻被硬件处决并返回 `root@minios:/#`，Shell 与内核稳如泰山！

### GDB 观察点
```gdb
b proc::syscall::(anonymous namespace)::do_execve
b trap_dispatch
c
# 当 /bin/crash 踩中 0x0 触发 Store Page Fault 时检查 CPU 硬件状态：
p/x tf->scause
p/x tf->stval
p/x tf->sepc
p/x (tf->sstatus & (1ULL << 8))
```
验证 `scause == 15`（Store Page Fault）、`stval == 0x0`、`sstatus.SPP (bit 8) == 0`（硬件铁证：故障来自 U-Mode）。

### 思考题
1. 在 `copy_from_user()` 中，内核先检查地址落在 `[0x40000000, 0x80000000)` 再打开 `sstatus.SUM` 执行 `memcpy`。如果恶意用户进程故意调用 `write(1, 0x45000000, 16)`——地址虽在合法区间内，但该页**从未映射任何物理内存**——此时会发生什么？真实 Linux 内核如何用异常表（`__ex_table`）优雅返回 `-EFAULT` 而不让内核 `KPANIC`？
2. `do_execve()` 成功时立刻 `return;`，刻意跳过了 `dispatch()` 末尾的 `tf->regs[10] = static_cast<u64>(ret);`。如果不慎删掉这个提前 `return`，新程序 `_start(argc, argv)` 收到的 `argc` 会变成什么值？
3. 目前 `/bin/ush` 的 `>` 重定向只对内置 `echo` 生效。如果想支持外部程序重定向（如 `hello world > /tmp/out.txt`），该如何利用 `FdTable::dup2()` 和新增 `SYS_DUP2`，在 `fork()` 之后、`execve()` 之前把子进程的 `fd = 1` 偷梁换柱成目标文件？
