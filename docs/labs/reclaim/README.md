# 第 15 章实验　缺页、回收与重新映射

在教材仓库根目录运行。使用 Python 3.9+、Git、本地 `lesson-16` 标签、项目的 RISC-V 构建工具、LLVM 的 `llvm-objdump`、QEMU 及 OpenSBI。脚本依赖同目录下的 `book_labs.py`、`book_machine.py` 和 `book_terminal.py`，可用 `--help` 查看参数。参见[第 16 课](../../lessons/lesson-16.md)。

```bash
python3 scripts/book_reclaim.py baseline
python3 scripts/book_reclaim.py access
python3 scripts/book_reclaim.py share
python3 scripts/book_reclaim.py
```

无参数运行下表全部 23 组。脚本从标签逐组导出临时副本，结束后清理，工作树内核与已有磁盘不参与。保留观测记录可在命令后加 `> reclaim.log 2>&1`，同时检查退出码。每组的 `[vm] finished` 表示来宾已运行到末尾，主机脚本还要继续核对断言。

| 参数 | 验收重点 |
| --- | --- |
| `baseline` | 原样 `make -j4 test-all`，检查 0 到 9 阶段和 B1 到 B3 |
| `history` | 四核 `test-p9`，逐次对账八次掩码刷新与累计省去的目标数 |
| `access` | 用户态写、读陷入各一次，按 PC 取反汇编，换入后逐字节校验 |
| `share` | 共享一页、一个槽、两次换入，中间克隆再销毁第三个地址空间 |
| `runs` | 七种游程宽度，逐字节比对，再查 128 个槽的边界 |
| `capacity` | 32 个原始缓冲用尽时观察队尾阻塞 |
| `budget` | 五张页、四轮回收，检查 A 位和交换项位图 |
| `targets` | 四核运行，人为指定零至三个远端目标 |
| `files` | 文件页号、区域切割、私有读后写和首次写 |
| `cache` | 缓存借用、淘汰与页框引用，重取后比对物理地址 |
| `order` | 二十张脏缓存页和一张匿名页，连续请求回收八页 |
| `heap` | 按字节增长、触碰、缩小、拒绝越界与清空 |
| `huge` | 核对 512 个物理地址和引用，移除第 291 页后检查两侧 |
| `fallback` | 缺页前改权限，同一申请内先得到三个 L0 叶项再得到 L1 叶项 |
| `cow` | 父子写入分别触发复制和原地恢复写权限 |
| `quarantine` | 正常交回 65 个对象，隔离审计、清空与 259 次检查 |
| `score` | 用独立任务对象核对换出前后评分、调整值和免选条件 |
| `busy` | 单核持有第二个地址空间锁，固定扫描跳过与重试顺序 |
| `proc` | 三次读全 vmstat，核对直方图、压缩量、活动页和换入换出 |
| `blocks` | 区分归还页数和可再分配的九阶单位 |
| `rotate` | 在副本中改变保存失败后的队列处理，与 `capacity` 对读 |
| `water` | 来宾内借页至低水位下一页，再归还并核对总量 |
| `delivery` | 专用用户程序自选、标记，等待方查验返回边界处退出值 |

## 如何读探针

- `baseline` 保留原测试。`history` 只加跟踪。`targets` 的 CPU 编号和 `history` 的累计数随实际调度变化。
- `access` 与 `delivery` 使用单核、独立测试 ELF 和副本专用的系统调用 80。`access.cpp` 在用户态逐字节读写，`access.hpp` 在内核里控制每个停点。`delivery` 只让实验自己的测试任务退出，没有制造内存耗尽。
- 其他小实验直接在临时内核调用测试函数。`common.hpp` 提供页表层级检查、物理地址翻译和结束检查，`fresh(n)` 会主动调用缺页处理器。涉及文件的四组使用临时空白盘。`rotate` 复用 `capacity.hpp` 的负载，只在临时源码里改动扫描策略。
- 主机脚本的 `CASES` 保存预期片段。遇到不匹配，先单跑失败参数，对照该组同名文件检查停点。特别注意十六进制地址和标志、十进制计数、累计值与差值。不要用一次 QEMU 的绝对空闲量或 CPU 编号替代相对关系。
