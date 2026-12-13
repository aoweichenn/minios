# 第 20 课　用两张页表解释一次用户写入

对应教材第 18 章后半部分和第 19 章。课程内核取 `lesson-20`，随书 Linux 样本来自 Debian RV64 `6.12.117+deb13-riscv64`。上游 v6.6 和 v6.12 提供版本固定的源码对照。将手工整理的调用路径和运行采集的回溯分栏记录。

## 1. 先选一种能动手的环境

| 本机已有条件 | 先执行什么 | 能核验什么 |
| --- | --- | --- |
| 只有 Python 3 | `python3 scripts/book_fork_audit.py` | 从原始页号重算十对区间和四组错误对照 |
| 项目工具链、Git 标签和 QEMU | `python3 scripts/book_touch.py --walk` | 课程内核用户程序、缺页、物理字与重试 |
| 再有本地 RV64 Linux Image | `python3 scripts/book_touch.py --linux "$IMAGE" --walk` | 按各自 ELF 的符号比较两个客体 |
| 同版带符号内核和 GDB | [独立调试说明](../../linux-lab/README.md) | 给指定进程的两次匿名写安装条件断点 |

脚本在本版仓库根目录运行。没有镜像可用时，先读[两页样本](../labs/observability/samples/paired.txt)和[先读样本](../labs/observability/samples/read39.txt)。需要实际运行 Linux 时，参照[镜像准备与校验](../labs/observability/README.md)。自动实验单独构造内存根文件系统，不需要在客体安装发行版。

## 2. 一份汇编程序，三条存储

[用户程序](../labs/observability/touch.S)申请两页匿名内存。两个版本都把映射起点 A 放在 `s0`，下一页 B 放在 `s1`。miniOS 使用调用号 8。Linux RV64 使用 222，参数包含私有匿名标志和文件描述符 -1。

```asm
first:
    sd t1, 0(s0)
repeat:
    sd t2, 0(s0)
second:
    sd t1, 0(s1)
check_data:
    ld t3, 0(s0)
```

`t1` 保存 17，`t2` 保存 34。执行断点在指令执行之前停下。下表填写每个停点当时应读到的物理字。空映射和已经映射的零要分开记。

| 停点 | A | B | 需要解释的事实 |
| --- | --- | --- | --- |
| first | 缺项 | 缺项 | 分配了虚拟区间，数据页尚未建立 |
| repeat | 17 | 缺项 | 第一条存储已经真正写入 |
| second | 34 | 缺项 | 第二次写没有再分配 A |
| check_data | 34 | 17 | B 写入后没有覆盖 A |

若第一条缺页只建表、随后错误地跳过第一条存储，最后的 34 仍会掩盖错误。一定保留第二个停点。脚本用 `-d int` 读取异常原因、用户 PC 与数据 VA，按本次 ELF 的符号过滤。miniOS 随后还有用于课程回归的 COW 写入，若按 A 的地址笼统计数，会把它们混进来。

## 3. 手算一次三级页表

从 `paired.txt` 第一组取 `satp=0x800000000009fe44` 和 `A=0x50000000`。模式 8 选择 Sv39。根物理页号在最低 44 位。每页 512 个八字节表项，每层需要九位索引。

```python
va = 0x50000000
satp = 0x800000000009fe44
root = (satp & ((1 << 44)-1)) << 12
vpn = [(va >> (12+9*i)) & 511 for i in range(3)]
print(vpn, hex(root + 8*vpn[2]))
```

从高到低依次为 1、128、0。第一槽 `0x9fe44008` 读得 `0x20228001`，有效且没有 R/W/X。取表项页号时先右移十位，取 44 位再左移十二位，得到 `0x808a0000`。第二槽位于 `0x808a0400`，写前为零。此时还没有可读的 L0 表。

继续到 repeat。第二槽变成 `0x20225801`，给出 L0 表 `0x80896000`。索引零读到 `0x2022ecd7`，数据页为 `0x808bb000`。读取其第一个八字节得到 17。B 的末级槽只差八个字节，写入后的数据页却在 `0x808a2000`。不要假设相邻虚拟页一定对应相邻物理页。

Linux 默认运行的样本选择 Sv57。先看模式再决定有几层。用下面两组命令让两个客体都运行 Sv39，随后只改程序是否预读。

```sh
python3 scripts/book_touch.py --linux "$IMAGE" --walk --sv39
python3 scripts/book_touch.py --linux "$IMAGE" --walk --sv39 --read-first
```

## 4. 两个零来自几张物理页

直接写的三次目标缺页数在两边都是 1、0、1。加上两次预读，出现以下差异。

| 用户操作 | 课程内核缺页数 | Linux 缺页数 |
| --- | --- | --- |
| 读 A | 1 | 1 |
| 读 B | 1 | 1 |
| 写 A | 0 | 1 |
| 再写 A | 0 | 0 |
| 写 B | 0 | 1 |

在 `first` 停住。课程内核在 `kernel/mm/vma.cpp` 的普通匿名分支按 VMA 权限建立可写页。A 与 B 物理页号不同，首字都为零。Linux 样本中两个地址都指向只读的 `0x81fcc000`。第一次写 A 后，A 指向可写新页，B 继续指向原零页。写 B 后两页都私有可写。

Linux 读后叶项的低十位为 `0x153`，第八位按 RISC-V Linux 定义表示特殊项。课程内核把同一软件位用于 `PTE_COW`。解释软件位必须查对应内核。页表 D 位同样不足以证明是谁写了数据，miniOS 的 `map_page` 会预设它。

## 5. 给一次写异常找到正在服务的进程

miniOS 进入 `trap_dispatch` 后，按当前任务的地址空间、`stval`、`scause` 进入 `mm::do_page_fault`。保存的 `sepc` 指向将要重试的用户指令。若处理成功，原地返回。`ecall` 则会推进保存的 PC。

Linux v6.6 的 [RISC-V 异常处理](https://github.com/torvalds/linux/blob/v6.6/arch/riscv/kernel/traps.c#L315)调用[架构缺页函数](https://github.com/torvalds/linux/blob/v6.6/arch/riscv/mm/fault.c#L209)，再进入通用层。尝试锁定 VMA 和退回地址空间读锁有不同的调用点。普通匿名缺项沿 `handle_pte_fault`、`do_pte_missing` 进入 [do_anonymous_page](https://github.com/torvalds/linux/blob/v6.6/mm/memory.c#L3832)。已存在只读叶项时要另查写保护路径。

| 现场 | GDB 操作 | 核对目标 |
| --- | --- | --- |
| 函数入口 | `info registers pc a0 tp` | 当前内核指令、首参数、内核任务指针 |
| 保存帧 | `p/x regs->epc` | 用户指令地址 |
| 访问 | `p/x regs->badaddr` | 是否属于本次程序的目标页 |
| 原因 | `p/x regs->cause` | 写页故障为 15 |
| 调用者 | `bt` | 检查是哪条路径把这次工作交给通用层 |

另一个线程可能在分配期间装好映射。取得页表锁以后必须复核槽位。若状态变化，要处理多余候选页。通用层的重试结果还涉及锁的释放责任。用户指令重试、内核重新查 VMA、放弃多余物理页各有自己的条件。

## 6. 再加一次创建子进程

```sh
python3 scripts/book_fork.py
python3 scripts/book_fork.py --linux "$IMAGE"
```

[双页实验](../labs/fork/fork.S)把 17 和 85 放在 A 的开头，把 34 放在 B。子进程或者只读，或者将 A 的第一项改为 51。它还要核对 85 和 34。父进程等子进程成功退出，确认自己的 17 未变，再改成 68。

子进程暂停时，调试脚本从当前根和先前保存的父根分别查 A、B。此时父进程仍活着。父进程等到子进程退出后，再也不沿已回收的子根读取。

课程内核的子写版本中，第一次写保护读到引用数 2，复制整页。父写时只剩 1，直接恢复权限。两个目标存储故障只对应一次复制。原版输出中的 `cow=1` 只统计父进程。子只读时没有这次复制，父输出仍相同。

## 7. 文件还没开始读，登记已经改变了什么

[十次运行记录](../labs/fork/pairs.txt)中的 Linux 组把建立环、登记和注销拆开。下表只统计子目标写和父等待完成后的写。

| 创建时状态 | 子目标写之前的 A | 子写异常 | 父写异常 |
| --- | --- | --- | --- |
| 无环 | 共享只读 | 1 | 1 |
| 只建环 | 共享只读 | 1 | 1 |
| 登记后已注销 | 共享只读 | 1 | 1 |
| 仍登记 A | 两张不同可写页 | 0 | 0 |

四组的 B 均保持共享。对照上游 v6.12 的[匿名映射复制](https://github.com/torvalds/linux/blob/v6.12/mm/memory.c#L976)和[可能固定的页](https://github.com/torvalds/linux/blob/v6.12/include/linux/mm.h#L1825)。当某个使用者仍持有原页引用时，仅收紧用户页表的写权限不足以覆盖其他写入路径。子进程可以在创建时得到副本，父进程继续使用原页。

## 8. 把登记范围缩到一两个字节

```sh
python3 scripts/book_fork_span.py --linux "$IMAGE" --range 4095 2
python3 scripts/book_fork_span.py --linux "$IMAGE"
python3 scripts/book_fork_audit.py
```

八页程序先填入 4096 个不同的八字节整数，子进程第一条分支目标指令处核对页表，随后逐一检查数据。相对起点 4095，长度 1 只覆盖第一页，长度 2 已经跨页。保留登记时增加的物理数据容量分别为 4096 和 8192 字节。提前注销时两者都保持共享。

**结课题**　有八张常驻页，创建时第 2、3、4 页已分离，备份尚在时父进程依次写第 1、3、3、6 页。假定只有一个只读子进程，各页独立且期间没有其他映射变化。额外页集合为两组下标的并集，共五页，容量 20 KiB。页表、内核栈和环对象需要另外计费。请画出每次写之后仍在共享的页，并给出一个能推翻你估算的实验条件。

完整命令、样本边界与错误诊断见[综合实验说明](../labs/fork/README.md)。
