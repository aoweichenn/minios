# 第 10 课：突破容量上限与实机部署（8 GiB+ RAM / 64 GiB+ VirtIO-PCI 1.0 / SMP 加固 / UTM 打包）

> - **Git 标签**：`lesson-10`（基准对比：`git diff lesson-09..lesson-10`）
> - **核心文件**：`kernel/mm/include/mm/sv39.hpp`、`kernel/mm/{sv39,buddy,mm}.cpp`、`kernel/lib/string.cpp`、`kernel/drivers/virtio_blk.cpp`、`kernel/fs/minifs.cpp`、`kernel/sched/{include/sched/task.hpp,sched.cpp}`、`kernel/arch/riscv64/smp.cpp`、`scripts/make_utm.sh`
> - **对标 Linux 6.x 源码**：`arch/riscv/mm/init.c`（1 GiB PUD 大页）、`mm/mm_init.c`（`memblock_free_pages` 批量释放）、`drivers/virtio/virtio_pci_modern.c`、`kernel/sched/core.c`（`p->pi_lock` / `try_to_wake_up` / `finish_task_switch`）
> - **本课验收命令**：`make utm && make test-all`（生成支持 8 核 / 8 GiB RAM / 64 GiB 磁盘的 `build/minios.utm` 并全量回归）

---

## 1. 为什么需要这一层？（问题与架构）

前 9 课一直在“128 MiB 内存 + 4 MiB 磁盘 + 4 核 QEMU 命令行”的温室环境里运行。一旦把 `minios` 打包放进 macOS 上真实的图形化虚拟机 **UTM 5.0.9**，并拉满生产级配置（**8 核 CPU、8 GiB 内存、64 GiB 虚拟磁盘**），四座隐藏已久的“硬件与并发大山”立刻全部砸了下来：

1. **开机卡死在内存初始化**：8 GiB 内存共有 **2,097,152 个 4 KiB 物理页**。逐字节清零 `Page[]` 数组、逐页插入 Buddy 合并、用 2 MiB 页映射 8 GiB 会产生海量开销；且原有动态测试虚拟地址 `0xC0000000`（3 GiB 处）竟然直接撞进了 8 GiB 物理内存恒等映射区！
2. **UTM 找不到磁盘**：QEMU 命令行默认用的是简单总线 **VirtIO-MMIO**，但 UTM 在 RISC-V 虚拟机中把 VirtIO 磁盘插在了真实的 **PCIe 总线（`virtio-blk-pci`）** 上！并且旧版 `minifs` 只有 1 个块位图块（最多管理 $32768 \times 4\text{ KiB} = 128\text{ MiB}$），面对 64 GiB 磁盘直接束手无策。
3. **PCI 物理地址与用户态虚拟地址的惊天冲突**：QEMU `virt` 主板把 PCIe 设备的硬件寄存器窗口安排在物理地址 **`0x4000_0000`（1 GiB 处）**，如果按老办法“虚拟地址 = 物理地址”恒等映射，它刚好占据 Sv39 根页表第 1 项（`1 GiB .. 2 GiB`）——而用户态 ELF64 程序的虚拟地址空间也落在这里，内核和用户进程瞬间互相踩踏！
4. **8 核高并发下的 SMP 唤醒竞态**：4 核时极难复现的“核 A 正在把任务切出 CPU，核 B 同时唤醒同一个任务”竞态在 8 核下频发，导致同一任务被重复插入就绪队列（Double Enqueue）破坏链表！

```mermaid
flowchart TD
    BOOT["8 核 / 8 GiB RAM / 64 GiB 磁盘 启动"] --> MM["内存加速: 64-bit memset + 1 GiB Gigapage + 4 MiB 批量入 Buddy"]
    BOOT --> PCI["存储总线升级: VirtIO-MMIO -> 探测 PCIe ECAM (0x2030000000) -> 分配 BAR (0x2040000000)"]
    PCI --> FS["minifs v2: 多块位图 (512 块管 64 GiB) + 二级间接块 (单文件 4 GiB)"]
    BOOT --> SMP["SMP 调度加固: Task::state_lock + on_rq (杜绝双入队与丢唤醒)"]
    MM & FS & SMP --> UTM["scripts/make_utm.sh -> build/minios.utm (UTM 5.0.9 一键启动)"]
```

---

## 2. 核心硬件原理、地址布局与数据结构

### 2.1 零基础理解 Sv39 页表与 1 GiB Gigapage（`kernel/mm/sv39.hpp`）

CPU 把内存划分成页来查表翻译地址（虚拟地址 VA → 物理地址 PA）。RISC-V Sv39 使用**三级页表（L2 → L1 → L0）**：
- 走到最底层 L0 才停：每条表项管 **4 KiB**（8 GiB 需 200 万条表项）；
- 走到中间层 L1 就停：每条表项管 **2 MiB（Megapage）**（8 GiB 需 4096 条表项 + 8 页中间页表）；
- **直接停在顶层 L2**：根页表 512 项中的 1 项直接标上读/写权限（成为叶子项），**1 条表项瞬间映射整整 1 GiB（`GIGAPAGE_SIZE = 1ULL << 30`）**！8 GiB 内存只需写 8 个数字，连 TLB（地址翻译缓存）命中率都暴涨。

### 2.2 零基础理解 PCIe ECAM、BAR 与高内核虚拟地址隔离

在真实的电脑主板上，插在 PCIe 插槽里的网卡、显卡、硬盘不像串口那样有固定死地址，操作系统启动时要走两步“认亲”流程：
1. **通过 ECAM 扫总线查户口**：芯片组把 PCIe 0 号总线上 32 个槽位的“身份证配置空间”映射到物理地址 `PCI_ECAM_PA = 0x3000_0000`（每个设备占 `1 << 15 = 32 KiB`）。读取偏移 `0x00`/`0x02` 得到厂商 ID `0x1AF4`（Red Hat / VirtIO）和设备 ID `0x1001`/`0x1042`（VirtIO-Blk）。
2. **给设备分配 BAR 窗口**：设备需要一块内存地址作为自己的控制面板，称为 **BAR（Base Address Register，位于配置空间 `0x10..0x24`）**。往 BAR 全写 `0xFFFFFFFF` 再读回，硬件会把低位自动清零来告诉你“我要多大空间”；内核随后在主板预留的 PCI 物理窗口 `PCI_MMIO_PA = 0x4000_0000` 里切出一块对齐地址写回 BAR，再置位命令寄存器 `0x04` 的 bit 1（开启内存访问）和 bit 2（开启 DMA 总线主控）。

**关键隔离设计**：为了绝不污染用户态地址空间（低 2 GiB，L2 索引 0~1），`sv39.hpp` 把这两段 PCI 物理窗口分别重映射到 **128 GiB 以上的高内核虚拟地址**：

| 硬件区域 | 真实物理地址 (PA) | 高内核虚拟地址 (VA) | 映射大小与原因 |
| :--- | :--- | :--- | :--- |
| PCIe 配置空间 (ECAM) | `0x00_3000_0000` | `0x20_3000_0000` (128.75 GiB) | 16 MiB（8×2 MiB 大页），远离 RAM 与 U-Mode |
| PCIe 设备寄存器 (BAR MMIO) | `0x00_4000_0000` | `0x20_4000_0000` (129 GiB) | 16 MiB，避开与 U-Mode L2 index 1 的冲突！ |
| `mm.cpp` 动态映射测试区 | 动态分配页 | `0x30_0000_0000` (192 GiB) | 替代旧 `0xC0000000`，即使 64 GiB RAM 也不撞车 |

```text
Sv39 虚拟地址空间布局（每个 L2 根页表项覆盖 1 GiB）：
  L2[0]   0x00_0000_0000 .. 0x00_3FFF_FFFF : 内核低端 MMIO (UART/PLIC/VirtIO-MMIO) + 用户态低地址段
  L2[1]   0x00_4000_0000 .. 0x00_7FFF_FFFF : [必须留空给 U-Mode！] 若恒等映射 PCI_MMIO_PA 就直接撞车！
  L2[2..] 0x00_8000_0000 .. 0x02_7FFF_FFFF : 8 GiB 物理 RAM (1 GiB Gigapage 恒等映射)
  L2[128] 0x20_3000_0000 .. 0x20_30FF_FFFF : PCIe ECAM 高内核重映射窗口 (PA 0x3000_0000)
  L2[129] 0x20_4000_0000 .. 0x20_40FF_FFFF : PCIe BAR  高内核重映射窗口 (PA 0x4000_0000)
  L2[192] 0x30_0000_0000                   : mm.cpp 动态页表自检窗口 (远离 64 GiB RAM)
```

### 2.3 `minifs` v2 磁盘布局与 `Task::state_lock`

- **`minifs` v2（`kernel/fs/minifs.cpp`）**：把块位图移到 Inode Table 之后并改为动态多块（每块管 $32768 \times 4\text{ KiB} = 128\text{ MiB}$，64 GiB 磁盘仅占 512 个块 = 2 MiB 位图），按 `u64` 每次跳 64 位扫描配合 `g_bmap_hint_blk` 游标实现均摊 $O(1)$ 块分配；`DiskInode` 新增 `u32 double_indirect` 二级间接块指针（$1024 \times 1024 \times 4\text{ KiB} = 4\text{ GiB}$ 单文件上限）。
- **`Task` 调度状态锁（`kernel/sched/include/sched/task.hpp`）**：新增叶子锁 `sync::IrqSpinLock state_lock` 与布尔标记 `bool on_rq`，统一保护 `state`、`on_cpu`、`on_rq` 三个字段的原子一致性。

---

## 3. 关键代码逐段精读

### 3.1 8 GiB 内存秒级启动三板斧（`string.cpp` / `buddy.cpp` / `sv39.cpp`）

1. **64 位字宽批量清零（`kernel/lib/string.cpp`）**：将 `memset`/`memcpy` 从逐字节循环升级为先 8 字节对齐、再按 `u64`（每次 8 字节）批量写入，清零 8 GiB 对应的 `struct Page[]` 数组提速 8 倍。
2. **Buddy 最大阶批量注入（`kernel/mm/buddy.cpp`）**：旧版启动循环逐个 4 KiB 页调用 `free_block_coalesce_locked()`，8 GiB 需执行 200 万次链表拆合；新版 `add_free_range()` 贪心计算当前 `pfn` 对齐的最大阶（最高 Order 10 = **4 MiB 一大块**），直接 `add_free_block_locked(pfn, order)`，**8 GiB 内存从 200 万次骤降到约 2,048 次操作，毫秒级完成**！
3. **1 GiB Gigapage 自动降级映射（`kernel/mm/sv39.cpp`）**：`map_identity_range()` 优先判断是否 1 GiB 对齐且剩余 `>= 1 GiB`，若是直接写根页表项 `map_gigapage()`，否则退化到 2 MiB Megapage 或 4 KiB 页。

### 3.2 Modern VirtIO-PCI 1.0 能力链解析（`kernel/drivers/virtio_blk.cpp`）

`probe_virtio_pci()` 分配好 BAR 后，沿着 PCI 配置空间 `0x34` 处的链表遍历所有 `cap_id == 0x09`（VirtIO 厂商自定义 Capability），提取 4 个核心视图并折算成高内核虚拟地址：
- `cfg_type == 1`：`VirtioPciCommonCfg* g_pci_common`（设备状态、特性协商、队列地址）；
- `cfg_type == 2`：`g_pci_notify_base` 与步长 `g_pci_notify_mult`（提交请求后敲门铃地址为 `base + queue_notify_off * mult`）；
- `cfg_type == 3`：`g_pci_isr`（读一次自动清除中断标志）；
- `cfg_type == 4`：`g_pci_dev_cfg`（读取 64 位磁盘总扇区数 `sectors`，算出 64 GiB = 16,777,216 个 4 KiB 块）。

特性协商必须把 `VIRTIO_F_VERSION_1`（第 32 位，即 `driver_feature_select = 1; driver_feature = 1`）告知硬件，再置 `STATUS_FEATURES_OK` 并回读确认，才算真正激活 Modern 1.0 协议。

### 3.3 根治 SMP 双入队竞态的 `state_lock` 状态机（`kernel/sched/sched.cpp`）

```cpp
void wake_up_task(Task* task) {
    bool should_enqueue = false;
    {
        sync::IrqLockGuard sg(task->state_lock);
        if (task->state != TaskState::Sleeping) return;
        task->state = TaskState::Runnable;
        // 核心不变量：若任务还在某颗 CPU 上尚未切走 (on_cpu == true)，绝不在此入队！
        // 交由原核的 schedule_sleep() 中止睡眠，或由 finish_task_switch() 精确入队一次！
        if (!task->on_cpu.load(lib::MemoryOrder::Acquire) && !task->on_rq) {
            task->on_rq = true;
            should_enqueue = true;
        }
    }
    if (should_enqueue) { /* 放入目标核 RunQueue 并发送 SBI IPI 核间中断 */ }
}
```

而在另一侧 `finish_task_switch()` 中，同样在持有 `prev->state_lock` 下把 `prev->on_cpu` 设为 `false`，再检查 `prev->state == Runnable && !prev->on_rq`：
- **情况 A（唤醒来得早，任务还没切出）**：核 1 持 `state_lock` 把 `state` 改为 `Runnable`，看到 `on_cpu == true` 便**不入队**直接退出；随后核 0 在 `finish_task_switch()` 里持 `state_lock` 把 `on_cpu` 置 `false`，发现 `state == Runnable && !on_rq`，由核 0 精确入队一次！
- **情况 B（唤醒来得晚，任务已完全切出）**：核 0 已把 `on_cpu` 置 `false` 且看到 `Sleeping` 未入队；核 1 随后持 `state_lock` 看到 `!on_cpu && !on_rq`，由核 1 置 `on_rq = true` 精确入队一次并发 IPI 唤醒！

**`on_cpu` 与 `state` 的判断被同一把 `state_lock` 原子串行化**，彻底封死了“两个核同时决定入队（Double Enqueue 踩坏链表）”和“两个核互相谦让导致永久丢唤醒（Lost Wakeup）”这两种经典多核幽灵 Bug！

---

## 4. 工程踩坑与设计权衡

1. **为什么 PA `0x4000_0000` 恒等映射会立刻炸毁用户态程序？**：Sv39 根页表（L2）每项管 1 GiB。用户态 ELF64 进程克隆内核根页表高半区时，原本期望低 2 GiB（`0x0 .. 0x7FFF_FFFF`）留给用户代码/堆/栈。如果把 `PCI_MMIO_PA = 0x4000_0000` 恒等映射在 `VA 0x4000_0000`（L2 第 1 项），用户地址空间与内核 PCI 硬件窗口立刻正面碰撞！将其重映射到 `0x20_4000_0000`（L2 第 129 项）一劳永逸消除冲突。
2. **8 核软件仿真（QEMU TCG）下的自旋锁活锁缩放（`kernel/arch/riscv64/smp.cpp`）**：UTM 在 Apple Silicon Mac 上通过 QEMU TCG 软件翻译跑 8 核 RISC-V 时，8 个虚拟核竞争同一把 `TicketSpinLock` 10,000 次会因宿主机线程切换造成严重“持锁者被切出、其余 7 核空转死等（Lock Holder Preemption）”，导致开机自检暴慢。本课在 `ncpus > 4` 时将测试迭代自动缩放为 `1,000` 次，既验证锁正确性又让 8 核秒级进 Shell。
3. **UTM 5.0.9 打包细节（`scripts/make_utm.sh`）**：64 GiB 磁盘若用 `dd` 真实写入会在 Mac 上吃掉 64 GiB 硬盘！脚本改用 `python3` 的 `truncate(64 * 1024**3)` 创建**稀疏文件（Sparse File）**，虚拟容量 64 GiB、宿主机实占几乎 **0 MB**；`config.plist` 中用 `plutil -lint` 强校验 XML，并配置 `ImageType=LinuxKernel`、`Interface=VirtIO`、`Network=virtio-net-device`、`Serial=Ptty` 与 `-bios default`。
4. **为什么 `minifs` v2 的格式化还不够快？**：64 GiB 磁盘共有 512 块位图，格式化时要逐块清零；虽然 512 块只需几百毫秒，但若未来扩到百万级 Inode 呢？第 11 课将直接对标 ext4 的 **Block Groups + `BG_*_UNINIT` 懒初始化**进一步突破！

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 模块与符号 | 真实 Linux 6.x 对应源码与符号 | 核心一致性与教学简化 |
| :--- | :--- | :--- |
| `sv39::map_gigapage()` (`1 GiB` L2 叶子 PTE) | `arch/riscv/mm/init.c` (`create_pgd_mapping`, `PUD_SIZE`) | 完全一致的 RISC-V Sv39 1 GiB 大页直接映射策略 |
| `buddy::init()` `add_free_range()` 最大阶批量释放 | `mm/mm_init.c` (`__free_pages_memory`, `MAX_PAGE_ORDER`) | 均按对齐的最大阶（4 MiB）直接挂入空闲链表，避免 $O(N)$ 单页合并 |
| `virtio_blk::probe_virtio_pci()` + `VirtioPciCommonCfg` | `drivers/virtio/virtio_pci_modern.c` (`virtio_pci_modern_probe`) | 完整复刻 PCIe ECAM 枚举、BAR 探测、VirtIO 1.0 Capability 链表解析与 `VIRTIO_F_VERSION_1` 协商 |
| `Task::state_lock` + `on_rq` + `wake_up_task()` / `finish_task_switch()` | `kernel/sched/core.c` (`task_struct::pi_lock`, `try_to_wake_up`, `ttwu_do_activate`, `finish_task_switch`) | 精确还原 Linux 用每任务叶子锁 `pi_lock` 串行化 `on_cpu`/`on_rq`/状态转换的核心设计 |
| `minifs` v2 `double_indirect` + 多块位图 | `fs/ext2/inode.c` (`ext2_block_to_path`), `fs/ext2/balloc.c` | 经典 ext2 多级间接块与 64 位步进位图扫描 |

---

## 6. 动手实验、GDB 观察点与思考题

```bash
# 1. 检出本课并查看相对第 9 课的工程演进全貌
git checkout lesson-10
git diff --stat lesson-09..lesson-10

# 2. 一键编译并打包 8 核 / 8 GiB / 64 GiB 的 UTM 虚拟机包，同时跑全量回归测试
make utm && make test-all

# 3. 也可以直接用 QEMU 命令行测试 8 GiB RAM + 64 GiB 稀疏盘 + PCIe VirtIO-Blk 启动！
python3 -c "open('build/disk64g.img', 'wb').truncate(64 * 1024**3)"
qemu-system-riscv64 -machine virt -bios default -nographic -smp 8 -m 8G \
  -drive file=build/disk64g.img,if=none,format=raw,id=hd0 \
  -device virtio-blk-pci,drive=hd0 \
  -netdev user,id=net0 -device virtio-net-device,netdev=net0 \
  -kernel build/kernel.elf

# 4. GDB 观察 1 GiB Gigapage、PCIe BAR 枚举与 state_lock 唤醒路径
make debug
riscv64-unknown-elf-gdb build/kernel.elf -ex "target remote :1234" \
  -ex "b mm::sv39::map_gigapage" \
  -ex "b drivers::virtio_blk::probe_virtio_pci" \
  -ex "b sched::wake_up_task" \
  -ex "c"
```

**思考题**：
1. 在 `probe_virtio_pci()` 中，为什么向 BAR 寄存器写入 `0xFFFFFFFF` 后再读回 `mask`，`size = ~(mask & ~0xFU) + 1U` 就能算出该 PCI 设备需要的内存窗口大小？（提示：低 4 位是只读属性标志位，硬件把不可修改的低位硬连线为 0。）
2. 画出时间轴推演：如果没有 `Task::state_lock`，核 0 执行 `schedule_sleep()` 把 `state` 设为 `Sleeping` 后正在切换栈（尚未将 `on_cpu` 清零），此时核 1 执行 `wake_up_task()` 看到 `Sleeping` 并直接把任务入队到核 1 的 RunQueue——接下来核 1 马上调度它运行会造成什么灾难（两颗 CPU 同时用同一份内核栈）？
3. 本课用 `1 GiB Gigapage` 映射 8 GiB 物理内存时，内核的代码段（`.text`）与只读数据段（`.rodata`）依然保持 4 KiB 粒度独立映射，为什么不能把包含内核 ELF 的第一个 1 GiB 也直接用一张可读可写可执行的 Gigapage 盖过去？
