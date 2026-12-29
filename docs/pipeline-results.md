# 第一轮验收 · BusyBox 管道和虚拟内存区域

[演进规划](roadmap-next.md) · [Linux 对照程序](linux-abi.md) · [旧版 VMA 实验](vma-insertion-order.md)

## 一条命令经过了哪些地方

```sh
exec 2>/tmp/err
/bin/cat /tmp/colors | /bin/grep red | /bin/wc -l > /tmp/count &&
    test ! -s /tmp/err && /bin/cat /tmp/count
```

`make -s -j6 test-linux MEM=128M` 在两个系统中运行等价的单行脚本。输入是 `red\nblue\nred\n`，共 13 字节。第一根管道传入全部 13 字节，第二根管道传入两行 `red\n`，共 8 字节。`wc -l` 写入的文件经最后一次 `cat` 读回，实际输出为 `2\n`，错误文件为空，退出码为 0。MiniOS 的 1、4、8 核都与 RV64 Linux 一致。

这里的程序来自 [Alpine 缓存](linux-abi.md)，两个内核使用同一份静态可执行文件。MiniOS 测试镜像在 `/bin` 安装一次 BusyBox 并创建硬链接。常规镜像仍使用课程 Shell，不会默认打包外部程序。

1. 从 [dispatch](../kernel/src/proc/linux_abi.cpp) 开始。0、1、2 已经是文件表中的有效编号。以写端替换 1 后，下一次 `write(1, ...)` 会取得新对象。这个编号不再保证指向控制台。
2. 在 [FdTable](../kernel/src/fs/fd_table.cpp) 中看 `install_pair`、`clone`、`dup2` 和 `close_on_exec`。打开文件的偏移随对象共享。执行新程序时是否关闭则属于单个编号。复制两个管道编号给用户失败时，表里一个端点都不会留下。
3. 在 [exec.cpp](../kernel/src/proc/exec.cpp) 中看候选地址空间。先读完文件、装载 ELF、填好参数、环境及辅助向量，再切换页表和关闭带标志的编号。测试先执行不存在的文件，检查原编号仍然有效，再执行静态 musl 程序，核对环境和保留的编号。
4. 在 [Linux I/O](../kernel/src/proc/linux_io.cpp) 和 [pipe.cpp](../kernel/src/fs/pipe.cpp) 中看数据流。小写入跨向量收集到同一页，每线程首次写时申请 4 KiB，执行新程序或退出时归还。读端直接借用环形缓冲区的连续前缀，用户地址失效时保留原字节。跨环尾的一次读可以短返回。
5. 在 [exit_current 和 wait_child](../kernel/src/sched/sched.cpp) 中看结束顺序。线程组最后一个成员离开时释放共享文件表，及时唤醒等待 EOF 的读者。父进程可先读到 EOF 再等待子进程。等待任一子进程时会跳过仍在运行的孩子，摘除一个已停机且全部工作线程都退出的孩子。

### 为什么是这几组数字

- 两个写者独立发送 48 条带编号记录，交替调用 `write` 和 `writev`。读端每次最多取 997 字节，跨读取边界重组。512、513 和 4,096 字节三组要求不交错。4,097 字节组允许交错，仍核对每个写者的顺序、内容和总字节数。
- 最后一组写入 4,097 × 48 × 2 = 393,312 字节。写入暂存页能放 4,096 字节，因此最后一组的后端提交数是 192。8 MiB 用 2,048 次整页提交。两根 64 KiB 管道同时存在，光是环形数据区就需要 128 KiB。
- [内核测试](../kernel/src/tests/io.cpp) 等待读任务真正阻塞，再关闭并复用原编号、撤销目标映射，最后写入 `z`。原请求返回 `EFAULT`，保留的原读端仍能读出 `z`。另一组测试注入端点、页和描述符表分配失败，核对引用、计费、错误码和旧编号。
- [用户测试](../linux-lab/pipe.cpp) 还覆盖只剩一个空位、管道写满与恢复、读端提前关闭、无效用户地址、复制后共享偏移及重复回收。提前关闭测试屏蔽了 SIGPIPE，只对照 `EPIPE`。

## 管道的代价

以下为 `375cf30` 在 QEMU virt、4 核、128 MiB 的一次预热和随后 8 次正式启动结果。用 `make -s -j6 test-linux MEM=128M` 构建后，重复执行下列命令，使用内存盘。`[abi-perf]` 各行的 `bytes`、`transfer`、`writes`、`reads`、`blocked`、`wakeups` 和 `peak` 取传输量最大的一根管道。`all_writes`、`allocations`、`pages` 分别统计整个用例的写提交次数、写入暂存页分配次数和在用暂存页峰值。计数和采样仅在 Linux 实验镜像启用。

```bash
timeout 26 qemu-system-riscv64 -machine virt -bios default -nographic -smp 4 -m 128M -kernel build/linux/kernel.elf
```

`-smp 4` 模拟四个 CPU，`-m 128M` 设置来宾内存，`-nographic` 把串口放到终端。`timeout 26` 将单次卡住的模拟器限制在 26 秒。时间取来宾 10 MHz 计数，除以 10,000 得毫秒。表内各列分别取中位数。

| 用例 | 最大管道传输时间 | 整个用例 | 最大管道写提交次数 | 未就绪 | 唤醒 | 全部暂存页峰值 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 KiB | 0.0686 ms | 5.452 ms | 1 | 1 | 1 | 1 |
| 8 MiB | 71.3984 ms | 74.854 ms | 2048 | 32.5 | 30.5 | 1 |
| 双写者 | 8.0218 ms | 23.087 ms | 192 | 26 | 42 | 2 |
| BusyBox 命令 | 2.2626 ms | 41.102 ms | 1 | 0 | 0 | 1 |

8 MiB 的有效传输速率约 112 MiB/s，包含生产和校验字节的开销。8 次原始计数依次为 672702、715956、712012、1258441、665554、1224343、673602、814187。最慢两次为 125.84 ms 和 122.43 ms，分别记录了 608 和 630 次唤醒。样本还不足以判断调度、主机负载和管道争用各占多少。下一轮可固定生产者和消费者所在的核，测满管道到写者重新运行的时间。

整条命令从创建第一个地址空间计至回收 Shell 并打印退出码，包括串口输出。两个管道可并行工作，不能从总耗时减去第一根管道的时间来估算装载耗时。未就绪次数统计首次检查没有满足条件的等待。唤醒次数统计从睡眠变为就绪的任务数，同一次等待可能被多次唤醒。两者都不同于实际上下文切换次数。没有为 QEMU 耗时设固定通过阈值。

### 为什么放弃分段写入

 在读端仍使用暂存页的两份实验副本中，把写端逐字节入环改为按环尾分两段 `memcpy`。两个镜像交替运行，分别预热一次、正式运行 8 次。单核 8 MiB 中位耗时从 134.73 ms 降至 103.74 ms，四核从 66.74 ms 增至 81.35 ms，四核未就绪次数中位数从 33 增至 292.5。最终保留原写循环，读端去掉整页暂存。写端分段复制与等待次数的关联值得继续测量，当前数据还不能证明因果。

## VMA 按地址顺序插入

在同一组地址上，把旧内核 `866e131` 与采用最终插入算法的 `f09258b` 对照。两边使用相同的旧计时循环。表中是 4 核、128 MiB 下整批插入的中位耗时。每组预热一次、正式 8 次，奇偶轮对换顺序。

| 区域数 | 升序，旧 | 升序，新 | 降序，旧 | 降序，新 |
| ---: | ---: | ---: | ---: | ---: |
| 64 | 0.290 ms | 0.290 ms | 0.281 ms | 0.301 ms |
| 1,024 | 1.907 ms | 0.428 ms | 0.421 ms | 0.412 ms |
| 16,384 | 668.013 ms | 6.832 ms | 6.649 ms | 6.692 ms |

最大规模升序插入约快 97.8 倍。降序中位耗时增加 0.043 ms，两个版本的样本范围有重叠。64 个区域的降序耗时增加约 0.020 ms。收益集中在较大规模升序插入，不能推广为整个内核或所有输入都有同样的提升。

| 16,384 个区域，插入原始刻度 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 升序，旧 | 6731174 | 6647042 | 5196480 | 6822530 | 6713215 | 5237147 | 5137152 | 6914572 |
| 升序，新 | 67154 | 67685 | 65604 | 73020 | 74163 | 68953 | 71698 | 65808 |
| 降序，旧 | 67830 | 66406 | 66074 | 67535 | 66575 | 66226 | 66818 | 65971 |
| 降序，新 | 67692 | 65967 | 66419 | 67307 | 66107 | 67486 | 68739 | 66529 |

[源码](../kernel/src/mm/vma.cpp)里，`first_gap` 从低地址寻找第一个空洞。`insertion_position` 处理显式地址，先查表头，再查表尾。假设连续升序插入四个不相邻区域，定位计数是 0、2、2、2。换成 16,384 个区域，计数从旧版推算的 134,209,536 次降至实测 32,766 次。降序只需查表头，计数 16,383 次。`visits` 只统计定位步骤，不含内存分配、索引构建、旋转或合并。

乱序插入暴露了另一个问题。只做表尾优化时，固定置换需要约 6,700 万次定位访问。插入后立即查询的 1,024 个区域还会触发 1,024 次建树。现在只在查询或中间插入需要时才建树。已建立的 AVL 索引沿搜索路径更新高度并旋转，节点仍由链表持有。高度字段放入已有对齐空隙。固定置换定位计数为 238,941 次，交替实验只建树一次。

失效边界仍然重要。删除、拆分或合并掉右邻居会弃用旧树，下次按需重建。频繁交替删除和查找可能反复付出线性成本。自动选址与大段解除映射也仍会扫描链表。

### 怎样复跑同一套插入计时

`make -s -j6 test-vma MEM=128M` 日常检查区域地址、跨度、权限、空洞、AVL 高度、顺序输入的定位次数、索引重建次数，以及解除映射后的状态。计时以外另测显式重叠失败、自动填洞和左右合并。

为了对比新旧实现，下面把两版都接到旧版相同的计时循环。四个独立导出只在临时目录内改动。新版关掉插入计数，避免把观测开销算到新版头上。奇偶轮交换运行顺序，丢弃第 0 轮。需要本地 Git 历史和 Linux 上的 Bash。先在仓库根目录运行，结果在打印出的临时目录中。

```bash
set -euo pipefail
root=$(mktemp -d)
echo "$root"
for version in old final
do
    rev=866e131
    if [ "$version" = final ]
    then
        rev=f09258b
    fi
    for order in up down
    do
        tree="$root/$version$order"
        mkdir "$tree"
        git archive "$rev" | tar -x -C "$tree"
        git show 866e131:kernel/src/tests/process.cpp > "$tree/kernel/src/tests/process.cpp"
        git show 866e131:scripts/test_phase5.py > "$tree/scripts/test_phase5.py"
        if [ "$version" = final ]
        then
            sed -i '/^#ifdef MINIOS_MM_VMA_BENCH_ENABLED/,/^#endif/d' \
                "$tree/kernel/src/mm/vma.cpp" "$tree/kernel/include/mm/vma.hpp"
        fi
        if [ "$order" = up ]
        then
            sed -i 's/base + (i - 1) \* MINIOS_MM_VMA_STRIDE_BYTES/base + (count - i) * MINIOS_MM_VMA_STRIDE_BYTES/' \
                "$tree/kernel/src/tests/process.cpp"
        fi
        (cd "$tree" && make -s -j6 test-vma MEM=128M) > "$tree-build.log" 2>&1
    done
done
for round in $(seq 0 8)
do
    cases="oldup finalup olddown finaldown"
    if ((round % 2))
    then
        cases="finaldown olddown finalup oldup"
    fi
    for caseid in $cases
    do
        log="$root/$caseid-$round.log"
        timeout 30 qemu-system-riscv64 -machine virt -bios default -nographic \
            -smp 4 -m 128M -kernel "$root/$caseid/build/vma/kernel.elf" >"$log" 2>&1
        grep -q 'self-checks PASSED' "$log"
        grep '^\[vma-bench\]' "$log"
    done
done
```

## 验收命令

从 `git archive 375cf30` 导出干净源码再执行功能测试。测试机已经准备好 Alpine 缓存。`-s` 隐藏编译命令回显，`-j6` 最多同时运行六个构建任务，`MEM` 指定来宾内存。

| 命令 | 实际结果 |
| --- | --- |
| `make -s -j6 check-format check-constants check-flow check-layers check-contracts check-headers` | 通过。分层 195 个文件，100 个头文件可单独包含 |
| `make -s tidy` | 91 个编译单元通过，无新增诊断 |
| `make -s -j6 test-all MEM=128M` | 71 个宿主测试、123 项串口检查通过，另含 DTB、Shell、GDB 和 HTTP |
| `make -s -j6 test-all MEM=4G` | 同样通过，包含真实重启、日志重放和磁盘内容检查 |
| `make -s -j6 test-linux test-pressure test-reclaim test-boot` | 1、4、8 核各 13 个 Linux 对照用例通过。内存压力、回收、无课程探针启动通过 |
| `make -s -j6 test-linux MEM=128M` | 1、4、8 核各 13 个用例通过 |
| `make -s -j6 test-vma MEM=128M` | 15 项串口检查通过，包括 10 组 VMA 负载 |
| `make -s -j6 test-smp SMP=8` | 8 核上线 |
| `make -s -j6 test-smp-wide` | 65 核上线，跨位图字 IPI 通过。此项仅覆盖上线和核间中断 |
| `make -s -j6 test-stress STRESS_ROUNDS=5 MEM=128M` | 1、4、8 核各启动 5 次，共 15 次通过 |

**适用范围。** 这轮覆盖前台、绝对路径和静态 ELF。父进程负责等待全部子进程。多线程进程的 fork 与 exec、后台孤儿托管、作业控制、完整信号投递、动态链接及用户态套接字仍需后续实现。性能实验记录的是调度状态转换和写入暂存页，不包含所有内核分配。QEMU 结果不能外推到真机。
