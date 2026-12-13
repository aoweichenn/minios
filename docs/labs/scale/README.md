# 第 12 章实验 · 内存、设备与磁盘恢复

从本版仓库根目录运行。使用 Python 3.9+、Git 中的 `lesson-10` 与 `lesson-11`、Make、项目的 RISC-V LLVM 工具链、`qemu-system-riscv64`。本组记录来自 macOS、Homebrew Clang 23.1.7 和 QEMU 11.1.4。脚本复用 [book_machine.py](../../../scripts/book_machine.py) 的临时解包和 [book_labs.py](../../../scripts/book_labs.py) 的进程检查。无需切换分支或在本地执行清理目标。

```bash
python3 scripts/book_scale.py baseline
python3 scripts/book_scale.py extent
python3 scripts/book_scale.py checkpoint
python3 scripts/book_scale.py ordered
```

所有镜像在临时目录中新建，进程退出后由主机按小端字节格式解析，实验结束自动清理。没有接受外部磁盘路径的选项。**版本切换会影响数据**。第 11 课的默认挂载允许格式化旧盘，`version` 只把单独复制的临时 v2 文件交给 v3 内核。

## 选实验

仅运行上面四条命令就能完成小盘与恢复对照。省略参数按表中顺序运行前十二组，包括 8 GiB 客户机和 64 GiB 稀疏磁盘。先确认宿主机能承受相应负载，文件系统支持稀疏文件。表中容量均为虚拟机配置或镜像逻辑容量。

| 参数 | 标签 | 资源或探针 | 主要核对项 |
| --- | --- | --- | --- |
| `baseline` | 10、11 | 各四核，128 MiB，4 MiB 盘 | 原版 `make test-p6` 各启动两次。解出 v3 的 19 字节标记 |
| `memory` | 10 | 单核，128 MiB 和 8 GiB，[ram.hpp](ram.hpp) | 独立算各阶空闲块，遍历 Sv39，3,136 组拷贝和填充 |
| `pci` | 10 | 单核，小机与 8 GiB 大机，[pci.hpp](pci.hpp)、[high.hpp](high.hpp) | MMIO 与 PCI 设备号 1、5、6。大盘末端读写，高于 4 GiB 的队列和缓冲 |
| `wake` | 10 | 单核，[wake.hpp](wake.hpp) | 三个切换位置，任务状态、入队认领和链结分开采样 |
| `format_io` | 11 | 单核，4 MiB 至 64 GiB 六种盘，[empty.hpp](empty.hpp) | 按写入次序核对，第二次只挂载时没有写 |
| `groups` | 11 | 单核，[groups.hpp](groups.hpp) | 组 1 的位图、inode 表前缀、65 个子项和槽位复用 |
| `version` | 10、11 | 4 MiB，v2 源和副本逐字节区分 | v2 源未改动，副本重新格式化为 v3，根目录为空 |
| `merge` | 11 | 单核，[merge.hpp](merge.hpp) | 前驱、后继、补洞和长度上限 |
| `extent` | 11 | 单核，两张 4 MiB 盘，[extent.hpp](extent.hpp) | 256 段与 636 段，拒绝第 637 次同步。分别重启检查全部页和 EOF |
| `checkpoint` | 11 | 单核，12 张 4 MiB 盘，[checkpoint.hpp](checkpoint.hpp) | 保留标签的写入顺序，逐次拒绝 |
| `ordered` | 11 | 同上 | 仅在新增映射分支把数据写移到日志提交前，重复 12 轮 |
| `large` | 11 | 八核，8 GiB，64 GiB PCI 盘 | 原版两次启动。主机查位图、GDT、目录、inode、标记和 512 组剩余块总数 |
| `bundle` | 10 | 单独运行，macOS，需 `plutil`、`uuidgen` | 构建 UTM 包，检查配置、内核与镜像长度，不操作 UTM 界面 |

## 读日志时先分清采样位置

- `memory` 的预留页和 `pci` 的 DMA 地址受链接布局影响。脚本检查对齐、区域、映射和实际字节。`large` 的启动 hart 与宿主实际分配空间允许变化。
- `wake` 固定在一个 hart 的切换路径上。`on_rq` 已置位而链结未建立是两段临界区之间的现场。八核原版作为单独的集成测试。
- `extent` 的最后一次 `write` 进入缓存，`fsync` 必须失败。读完尚存的内存计数与盘上 inode 后立即关机，避免再触发一次同步。
- `try` 在驱动拒绝前输出。`cut=n` 表示从第 n 次起全部拒绝，12 是完整对照。`ok` 为同步返回，`raw` 为重启前块 52 的字节，`size`、`value` 为重启后文件长度与样本。长度为零时样本只是占位。实验没有模拟乱序、撕裂或宿主断电。
- [主机解析器](../../../scripts/book_scale.py) 的 `Image` 只解释本组生成的 minifs v3。不会挂载镜像，也不适用于任意 ext4 文件系统。

配套讲义见[第 10 课](../../lessons/lesson-10.md)和[第 11 课](../../lessons/lesson-11.md)。
