# 第 19 章综合实验　固定缓冲区与写时复制

在含本版教材的仓库根目录运行。客体配置和 Debian RV64 镜像摘要见[第 18 章实验说明](../observability/README.md)。自动停点通过临时目录中的 Unix 套接字控制本次 QEMU 客体。运行 1 核、512 MiB、Sv39、4 KiB 基页，Linux 关闭透明大页。无需 root、宿主共享目录或 Linux 开发环境。

## 只读记录也能复算

```sh
python3 scripts/book_fork_audit.py
```

仅用 Python 标准库。读 [span.txt](span.txt) 的十对样本，从最后一个实际覆盖的字节求首尾页，再逐一对照两个数组。默认运行还在内存中构造四份不一致的记录，分别检查页号与摘要冲突、跨下标别名、错误写权限、错误长度。预期末尾为 `rejected 4 inconsistent records` 和 `10 pairs OK`。离线复核不能重建没有保存的原始 PTE 或代替客体重新读取数据。

## 两张页和两份页表

```sh
python3 scripts/book_fork.py --child write
python3 scripts/book_fork.py
python3 scripts/book_fork.py --linux "$IMAGE"
python3 scripts/book_fork.py --linux "$IMAGE" --mode held --child read
```

[程序](fork.S)先向 A 写 17 和 85，向下一页 B 写 34。两个子版本分别将 A 首字写成 51 或仅载入。子进程检查另外两个字，成功以 55 退出。父进程等待并核对自己的 17，再写入 68。两个版本都保留 `child_write` 标签。读版本在标签处是一条载入。

`book_fork.py` 使用 `lesson-20` 的临时副本，将此 ELF 放到第五阶段，插入实际引用数和复制目标的打印，在该阶段后关机。提供 `--linux` 后追加对应的 Linux 运行。默认两轮 miniOS 加八轮 Linux，只选择一个 Linux 模式时仍先运行 miniOS。Linux 的 `/init` 由脚本单独打包。

[十次运行记录](pairs.txt)中的每个停点打印用户 PC、映射起点、satp、两个物理页首及完整叶项、三个数据字。在 `child_write` 和 `child_done` 另从父根读取两页。等待完成后不再读取先前的子根。客体串口在脱离调试后统一打印。

| 模式 | Linux 创建子进程前的动作 | 子目标操作前的 A | B |
| --- | --- | --- | --- |
| `plain` | 无环 | 共享只读 | 共享只读 |
| `ring` | 仅建立环 | 共享只读 | 共享只读 |
| `released` | 登记一页，创建子进程前注销 | 共享只读 | 共享只读 |
| `held` | 登记一页，父写后注销 | 已分离，两边可写 | 共享只读 |

这些运行没有提交读写请求。请把数据页分离、用户写异常和程序回读结果分成三列。一次异常可能只恢复权限，提前分离也无需目标用户写故障。miniOS 目标代码只比较普通 COW，不将课程的固定表当作 Linux 的页固定实现。

## 把两个字节放到页边界

```sh
python3 scripts/book_fork_span.py --linux "$IMAGE" --range 4095 2
log=$(mktemp)
python3 scripts/book_fork_span.py --linux "$IMAGE" > "$log" &&
python3 scripts/book_fork_audit.py "$log"
```

[八页程序](span.S)依次填入整数 1 至 4096。在子进程目标分支的第一条指令执行前取父、子页表，随后子进程逐字验证。`--range` 接受十进制起点和正长度，区间不能超过 32768 字节。省略后运行十个区间，每个各跑保留登记与提前注销两个版本。

按位从低到高对应第零到第七页。`cover` 由字节区间相交计算，`diff` 从同时读取的物理地址计算，`child_w` 和 `parent_w` 分别来自两张表的写位。样本中保留时四者相等，提前注销后三个观测值全为零。物理页号会变，不用逐行比绝对地址。

若断言失败，保留镜像摘要、版本、串口和当前掩码。检查是否支持 io_uring、登记调用是否成功、基页大小和地址翻译模式是否匹配。发行版内核与[上游 v6.12 对照路径](https://github.com/torvalds/linux/blob/v6.12/mm/memory.c#L976)可能有差异。单核停机实验没有测量创建耗时、多核竞争或设备传输性能。
