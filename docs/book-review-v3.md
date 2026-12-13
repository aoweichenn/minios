# 《深入理解 minios 现代操作系统内核》第二轮审稿意见

审阅版本为 `book-v3`（`9625e3b`），对照 `book-v2`（`47a3052`）。页码指新版教材页脚。重点复查应用开发者能否读懂，以及能否按书中步骤独立复现实验。

**新版已经适合有编程经验、没有硬件背景的读者开始学习。下一轮最值得做的事，是把教材中的预测、实测结果和源码版本逐一核对。** 建议保留第 7 章的实验写法，再把第 6 章意外出现的 1∶1 结果写成一道有解释、有证据的调度题。

## 一、上轮建议中，哪些改动真正降低了门槛

| 位置 | 新版改动 | 对初学者的价值 |
|---|---|---|
| 第 1、3 章 | 用具体地址画出普通函数的栈帧，再让时钟中断发生在这个函数中间 | 读者能区分地址、地址里的字节和寄存器里的值，还能分清硬件与汇编各负责保存什么 |
| 第 4、5 章 | 手算 `0x50001008`，从 0 到 7 号页推导伙伴关系，逐步演示读者仍持有旧指针时写者提前释放对象的后果 | 公式和同步规则都有了可以亲手演算的例子 |
| 第 6、17 章 | 同一组任务分别按窗口法与加权平均法计算 | 复算后，早期阈值为 3048，选 B。后期按整数除法得 1666，选 A。建议保留这组跨章对照 |
| 第 7 章，第 42 至 43 页 | 先预测下标变化，再追踪写指令、缺页和返回重试 | 这段可以作为其他实验的写作范例，尤其是要求解释原断言为什么会失败 |
| 第 17 章 | 明确容器演示主动调用配额记账函数 | 能区分“记账函数会拒绝超额申请”和“普通任务已经受到强制限制” |

**第 7 章复测通过。** 在独立的 `lesson-05` 副本运行 `make test-p5`，原始输出为 `faults=2`。把三处 `buf[512]` 改为 `buf[511]`，复现了 `kernel/proc/syscall.cpp:186` 的断言失败。仅在实验副本中将预期改为 `parent_demand == 1` 后，输出变为 `faults=1`，测试通过。两次父进程的 `cow` 都是 1。这一结果也能帮助读者区分按需缺页和写时复制。

## 二、第 6 章第 37 页，建议把单核权重实验改成一道反例题

### 先确认启动了几颗核

在 `lesson-04` 下实际运行两条命令，得到以下结果。

| 命令 | 启动日志 | 用途 |
|---|---|---|
| `make test-p4 SMP=1` | `4 CPUs, 100 Hz` | 脚本 `scripts/test_phase4.sh` 写死了 `-smp 4`，还检查四核启动日志 |
| `make run SMP=1` | `1 CPUs, 100 Hz` | 使用 Makefile 传入的核数，适合本节的单核实验 |

### 两个一直有活干的线程，权重差四倍，为什么平分 CPU？

按书中建议，在临时副本里添加两个不主动让出 CPU 的计算线程，让测试主线程睡眠。两个线程的权重分别为 2048 和 512，使用相同的默认时间片，观察 200 个时钟节拍。**连续三次运行，两个线程的 `runtime_ticks` 都分别为 100 和 100。** 这个结果适用于上述版本和负载，不能外推到其他调度器。

请读者画出第一次切换前后的就绪队列。在 `lesson-04` 的 `kernel/sched/sched.cpp` 中，`schedule_irqoff()` 先调用 `pick_next_eevdf_locked()`。旧任务 A 此时仍在使用自己的栈，要到切换后的 `finish_task_switch()` 才重新入队。因此，当 A 用完时间片时，队列里只有 B。轮到 B 用完时间片时，候选者又只有 A。两者每次都拿到 2 个节拍，权重改变了虚拟时间的增速，却没有改变这次实验的选人结果。

**建议替换原题。** “预计两条线程各运行多少个节拍？如果实测为 100 和 100，请在调度器选取下一任务前记录候选任务的编号。引入第三个持续可运行的线程后，权重从哪一步开始有机会影响选择？” 这样能把调度公式、切栈安全和可观测行为串起来。

### 可复现的最小改动

在仓库根目录执行 `git worktree add --detach ../minios-review-04 lesson-04`，进入新目录。用下面的代码替换 `kernel/sched/sched.cpp` 中单独一行 `void run_selftests() {`，保留其后的原函数体及右花括号。仅在这个副本用 `make run SMP=1` 运行，查看 `[review]` 行。该实验没有更改选人算法。

```cpp
static u64 stop_at;
static void spin_until_deadline(void*) {
    while (arch::timer::ticks() < stop_at) {
        arch::cpu_relax();
    }
    exit_current(0);
}

void run_selftests() {
    Task *a, *b;
    {
        arch::IrqGuard guard;
        a = kthread_create("heavy", spin_until_deadline, nullptr, 2048);
        b = kthread_create("light", spin_until_deadline, nullptr, 512);
        stop_at = arch::timer::ticks() + 200;
        sleep_ticks(201);
    }
    kprintf("[review] weight 2048: %lu ticks, weight 512: %lu ticks\n",
            a->runtime_ticks, b->runtime_ticks);
    wait_pid(a->pid);
    wait_pid(b->pid);
    // 下接原函数体，从 g_cpu_seen_mask.store(...) 开始。
```

## 三、建议在下一次发布前修正的其余问题

### 第 8、9 章，第 47、52 页，磁盘等待方式与源码不符

书中说 `lesson-13` 改为磁盘中断唤醒等待任务。核对 `lesson-13` 的 `kernel/drivers/virtio_blk.cpp` 第 186 至 188 行和 `book-v3` 同文件第 190 至 192 行，两版都在循环检查 `g_used->idx` 并执行 `arch::cpu_relax()`。后续确认中断状态的代码不能证明任务进入过睡眠。

建议改为“当前块设备驱动轮询 Used 环。试比较它和套接字接收路径，哪一条能让出 CPU？若要改为中断唤醒，等待条件应在何时再次检查？” 同时修正章号，`lesson-13` 属于第 13 章。

### 第 18 章，第 101 至 103 页，补齐可执行步骤与版本证据

1. **补齐根文件系统准备步骤。** 清单 18.3 把可执行文件写进 `initramfs_root/bin/`，随后只复制了 `Image` 和 `vmlinux`。还需要说明如何取得带 `/init` 的 BusyBox 根目录、重新打包并复制 `initramfs.cpio.gz`，以及何时从 Linux 源码目录切换到 minios 仓库。验收标准是读者能在虚拟机里执行 `/bin/anon_fault`。
2. **按固定版本标注调用路径。** 在 Linux [v6.6 的 traps.c](https://github.com/torvalds/linux/blob/v6.6/arch/riscv/kernel/traps.c#L316-L322) 中，`do_page_fault()` 调用 `handle_page_fault()`。后者位于 [fault.c](https://github.com/torvalds/linux/blob/v6.6/arch/riscv/mm/fault.c#L210-L321)，慢路径调用 `lock_mm_and_find_vma()`。表 18.3 将两层合在一起，清单 18.4 也漏了中间一层。另请对照 [memory.c 的匿名缺页路径](https://github.com/torvalds/linux/blob/v6.6/mm/memory.c#L3833-L3925)，这里安装页表项的源码调用是 `set_pte_at()`。如按其他 6.6.y 版本编写，请给出实际使用的版本号和提交。
3. **让读者知道断点命中了谁。** 仅检查 `scause == 15` 也会捕捉其他进程的写缺页。建议示范如何核对触发进程与故障地址，标出第一次和第二次写入。按源码整理的调用链可标为示意，实测回溯另附编译配置、断点位置和原始输出。源码里的每一层未必都能在优化后的调试回溯里独立出现。

### 前言、图示与配套讲义

- 前言第 i 页表格的第 13、17 章漏了第二个 `make`。分别改成 `make test-p7 && make test-p8` 和 `make test-p3 && make test-p4`。
- 第 6 章图 6.2 中的 `ret_from_trap` 在 `lesson-04` 尚不是独立标签。该版本从 `call trap_dispatch` 返回后直接恢复现场，写回 `sstatus` 与 `sepc`。建议把“完整恢复 32+4”改成“从陷入帧恢复执行所需的寄存器”，并注明图中 B 也是此前被中断的任务。第 34 至 37 页的 `state_lock` 到 `lesson-10` 才引入。
- 教材和第 00 课 Markdown 已修正 `make test`，120 页配套 PDF 仍写着 `make test-p0`。第 01、04、05 课 Markdown 仍分别提前使用用户态分支、加权平均和定向刷新。建议同步修订后再导出讲义。

**核验范围**　本轮实际运行了上述第 6、7 章的 minios 实验，其余意见来自教材、脚本及指定版本源码对照。未构建或启动 Linux 6.6 客体，未实测其 GDB 回溯。原书、内核及课程标签均未改动。
