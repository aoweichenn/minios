# Phase 2 深度解析：现代内存管理（DTB + Buddy + Sv39 + Per-CPU SLUB）

> **Git 分支**：`course/lesson-02` | **验收命令**：`make test-p2`

---

从本课开始，链接脚本用 `AT` 指定物理装载地址，内核在高地址运行。先读 [entry.S](../../kernel/src/arch/riscv64/boot/entry.S) 中的 `enter_high_half`，再看 [address.hpp](../../kernel/include/arch/address.hpp) 的物理地址转换。用 `make test-dtb` 验证内存空洞和固件保留区，详见[内存实验](../limits.md#复现实验)。

## 一、三层内存架构总览

现代 Linux 内存管理不是“一个 `malloc` 打天下”，而是严格分层的三层协同架构：

```text
  C++20 operator new / kmalloc(size)
               │
       ┌───────┴────────┐
  size <= 2048B     size > 2048B
       │                │
       ▼                ▼
 [ Per-CPU SLUB ]   [ Buddy System ]  ◀── 管理可分配的 4 KiB 物理页帧
   8 级对象缓存          Order 0..10 (4KiB..4MiB)
   本核空闲链表          XOR 伙伴合并缓解外部碎片
       │                │
       └───────┬────────┘
               ▼
      [ RISC-V Sv39 MMU ]  ◀── 3 级页表 (L2->L1->L0) + 2 MiB Megapage + 硬件 W^X 保护
```

---

## 二、核心模块与 Linux 源码对照

### 1. 从 DTB 得到物理布局

先读[工程导读](../design.md#第-02-课的主线)，再对照 [kmain.cpp](../../kernel/src/init/kmain.cpp) 和 [dtb.hpp](../../kernel/include/mm/dtb.hpp)。
`discover_hardware` 把物理地址、映射后的指针和可读上界交给解析器。读取器检查块的长度与顺序，解释器处理路径、cell 宽度、`reg` 和固件保留区。失败时由启动层选择如何报告，分配器不会拿到解析到一半的布局。

`MemoryLayout::ram` 是实际 RAM，`usable` 进一步扣除固件和 DTB 的保留页。前者用于规划页描述符，后者用于建立直接映射并计算可分配页。内核自身的各段由链接符号单独映射。

### 2. Buddy System 物理页帧分配器

1. [page_plan.cpp](../../kernel/src/mm/page_plan.cpp) 从候选区间排除内核及其之前的地址，再为每个 RAM 段寻找一块足够大的连续描述符空间。每个 4 KiB 页对应 48 字节的 `Page`，空洞不占描述符。
2. [page_index.cpp](../../kernel/src/mm/page_index.cpp) 在预留区域构造对象，建立物理段到描述符数组的索引。按物理地址查找需要对段做二分，反查利用 `Page::bank` 和段内下标。
3. [buddy.cpp](../../kernel/src/mm/buddy.cpp) 按阶维护 `g_areas` 的空闲链与计数。分配时从足够大的非空阶拆分，右半块逐级归还。释放时用 `pa ^ (page_size << order)` 计算伙伴的物理地址，再查索引。只有同一段中同阶且空闲的伙伴才能合并。
4. `make test-dtb` 检查物理页数、受管页数和描述符开销的变化。`make test-p2` 检查分配与释放后各阶的空闲块计数是否恢复。

Linux 对照可从 `drivers/of/fdt.c`、`mm/memblock.c` 和 `mm/page_alloc.c` 开始。

### 3. RISC-V Sv39 三级页表 (`kernel/src/mm/sv39.cpp`)
- **地址划分**：39 位有效虚拟地址 = `VPN[2] (9bit) | VPN[1] (9bit) | VPN[0] (9bit) | Offset (12bit)`。
- **两项现代工程特性**：
  - **严格 W^X 权限隔离**：`.text` 映射为 `R+X`（不可写），`.rodata` 映射为 `R`（不可写不可执行），`.data/.bss` 映射为 `R+W`（不可执行）。
  - **Sv39 2 MiB 大页 (Megapage)**：满足对齐且剩余空间充足时才能用 Level-1 叶子 PTE 覆盖 512 个基础页，其余部分按 4 KiB 映射。
  - 预留软件位 `MINIOS_MM_PTE_COW_MASK`（RSW bit 8）与 `clone_user_cow()`，直接为 Phase 5 的写时复制 `fork` 铺路。
- **Linux 对照**：`arch/riscv/mm/init.c`、`arch/riscv/include/asm/pgtable.h`。

### 4. Per-CPU SLUB 对象分配器

[slub.cpp](../../kernel/src/mm/slub.cpp) 用 `consteval` 校验从 16 到 2048 字节的 8 个大小类。请求超过最大类时按页申请。超过 Buddy 最大块的请求在取整前直接失败，避免无符号长度回绕。

- `PerCpuSlab` 持有本核活跃页和本地空闲链。快路径用 `arch::IrqGuard` 保护本核状态，统计量单独采用原子更新。
- 远端释放在缓存锁内更新 `page->slab.freelist`。本地链耗尽时，在同一把锁内取回整条链。向 Buddy 申请或归还页前必须退出缓存锁的作用域。
- `kfree` 释放小对象时保留链指针的空间，用 `0x6B` 覆盖后续载荷，方便调试过期引用。

Linux 对照可看 `mm/slub.c` 中的 `kmem_cache_cpu` 与分配、释放路径。

## 第 02 课结束后的独立专题 · 重构与软件工程规范

完成 DTB、Buddy、Sv39 和 Per-CPU SLUB 全部学习与实验后，再进入本专题，安排在第 03 课之前。
保留手写版作为学习记录，使用 `minios` 第 02 课的 DTB 作为对照。先用测试固定行为，再对照重构前后的
函数职责、条件表达式、状态分组、字符串边界与模块分层。将行为修正和结构调整分别验收。
