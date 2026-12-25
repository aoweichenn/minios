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
 [ Per-CPU SLUB ]   [ Buddy System ]  ◀── 管理所有 4 KiB 物理页帧 (struct Page[])
   8 级对象缓存          Order 0..10 (4KiB..4MiB)
   无锁本地 freelist     XOR 伙伴合并消除外部碎片
       │                │
       └───────┬────────┘
               ▼
      [ RISC-V Sv39 MMU ]  ◀── 3 级页表 (L2->L1->L0) + 2 MiB Megapage + 硬件 W^X 保护
```

---

## 二、核心模块与 Linux 源码对照

### 1. DTB 物理内存探测 (`kernel/src/mm/dtb.cpp`)
- **原理**：OpenSBI 启动时把 Flattened Device Tree 物理地址传进 `a1`。我们按大端字节序遍历 `FDT_BEGIN_NODE` / `FDT_PROP` 解析 `/memory@80000000` 的 `reg` 属性（默认 4 GiB，支持多段内存）以及 `/cpus/cpu@*` 发现核数。
- **Linux 对照**：`drivers/of/fdt.c` (`early_init_dt_scan_memory`)、`mm/memblock.c`。

### 2. Buddy System 物理页帧分配器 (`kernel/src/mm/buddy.cpp`)
- **数据结构**：
  - 在内核之后的首个足够大的可用区间中放置 `struct Page[]` 数组（每个 4 KiB 物理页对应一个 `Page` 描述符，含侵入式 `ListHead`、原子 `refcount`、阶数 `order`、标志位和 SLUB 指针）。
  - 维护 `g_free_lists[0..10]` 共 11 条空闲链表，第 $k$ 条链表挂大小为 $2^k \times 4\text{ KiB}$ 的连续物理块。
- **分裂与合并**：
  - 分配 `order` 时，找最小非空阶 `cur >= order`，逐级对半劈开把右半边放回低阶链表；
  - 释放时通过 `buddy_pfn = pfn ^ (1ULL << order)` 在 $O(1)$ 找到伙伴页帧，若伙伴空闲且阶数相等，立即合并并继续向高阶递归，减少外部碎片。
- **Linux 对照**：`mm/page_alloc.c` (`__rmqueue_smallest`, `__free_one_page`)。

### 3. RISC-V Sv39 三级页表 (`kernel/src/mm/sv39.cpp`)
- **地址划分**：39 位有效虚拟地址 = `VPN[2] (9bit) | VPN[1] (9bit) | VPN[0] (9bit) | Offset (12bit)`。
- **两项现代工程特性**：
  - **严格 W^X 权限隔离**：`.text` 映射为 `R+X`（不可写），`.rodata` 映射为 `R`（不可写不可执行），`.data/.bss` 映射为 `R+W`（不可执行）。
  - **Sv39 2 MiB 大页 (Megapage)**：PLIC 与剩余物理 RAM 在 Level-1 直接放叶子 PTE，一个表项覆盖 512 个基础页。
  - 预留软件位 `MINIOS_MM_PTE_COW_MASK`（RSW bit 8）与 `clone_user_cow()`，直接为 Phase 5 的写时复制 `fork` 铺路。
- **Linux 对照**：`arch/riscv/mm/init.c`、`arch/riscv/include/asm/pgtable.h`。

### 4. Per-CPU SLUB 对象分配器 (`kernel/src/mm/slub.cpp`)
- **核心设计（对标 Linux `mm/slub.c`）**：
  - 8 个大小类（`16..2048 B`），每个 `KmemCache` 给每个 CPU 配一个**64 字节缓存行对齐的 `PerCpuSlab`**，避免多核伪共享。
  - **快路径完全无锁**：本核 `alloc`/`free` 本核活跃页时仅关闭本地中断，直接操作 `local.freelist`，零自旋锁、零跨核原子指令！
  - **跨核释放与批量偷取**：远端核释放回该页时加锁挂到 `page->slab_freelist`；本核 `local.freelist` 耗尽时一次偷回整条链表。
  - **KASAN-lite 毒化**：`kfree` 时向 payload 写入 `0x6B` 毒化字节，帮助尽早暴露 UAF Bug。
- **Linux 对照**：`mm/slub.c` (`struct kmem_cache_cpu`, `___slab_alloc`, `__slab_free`)。
