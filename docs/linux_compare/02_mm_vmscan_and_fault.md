# 02. 现代内存管理深水区对照：`minios` vs Linux 6.x

## 从原始记录进入源码

[第 18 章的停点](../labs/observability/samples/)对照两次匿名写和读后写。RISC-V v6.6 从 [do_page_fault](https://github.com/torvalds/linux/blob/v6.6/arch/riscv/kernel/traps.c#L315) 进入 [handle_page_fault](https://github.com/torvalds/linux/blob/v6.6/arch/riscv/mm/fault.c#L209)。先区分缺项与已有只读叶项，再追匿名分配或写保护。

[第 19 章的父子页表](../labs/fork/)对照上游 v6.12 的[共享尝试](https://github.com/torvalds/linux/blob/v6.12/mm/memory.c#L976)。在本次 Debian 6.12.117 客体中，仍登记的页可以在创建子进程时就分离。仅看写故障次数会漏掉这类复制。

## 核心机制一对一映射

| 机制 | `minios` 实现位置 | Linux 6.x 对应源码 | 关键原理与差异 |
| :--- | :--- | :--- | :--- |
| **物理页帧分配 (Buddy)** | `kernel/src/mm/buddy.cpp` | `mm/page_alloc.c` (`__alloc_pages`, `__free_one_page`) | 同样的 Order `0..10` 空闲链表 + `pfn ^ (1 << order)` 伙伴异或合并；支持大块初始化以秒级启动 8 GiB RAM，以及 `split_compound_huge_page()` 拆分 2 MiB 复合页。 |
| **对象缓存 (SLUB)** | `kernel/src/mm/slub.cpp` | `mm/slub.c` (`kmem_cache_cpu`, `slab_alloc_node`) | 每核 `PerCpuSlab` 无锁快路径（关中断直接弹本地 `freelist`）+ 跨核释放回写 `page->slab_freelist` + `0x6B` 释放毒化。 |
| **缺页处理 5 路径** | `kernel/src/mm/page_fault.cpp` (`do_page_fault`) | `mm/memory.c` (`handle_mm_fault`, `do_swap_page`, `do_wp_page`, `do_fault`) | 统一处理：**① Swap-In (`MINIOS_MM_PTE_SWAP_MASK`)、② COW 写时复制（含 2 MiB 大页先拆分再 COW）、③ 文件映射（`MAP_SHARED` 零拷贝共享 Page Cache / `MAP_PRIVATE` COW）、④ 2 MiB HugePage 按需缺页、⑤ 4 KiB 匿名懒分配**。 |
| **反向映射 + 双链表 LRU + zswap** | `kernel/src/mm/vmscan.cpp` | `mm/rmap.c`、`mm/vmscan.c`、`mm/zswap.c` | `rmap` 按物理页反向索引所有 `(MmStruct*, va)`；`shrink_active_list` 清零硬件 `MINIOS_MM_PTE_ACCESSED_MASK` 老化降级；`shrink_inactive_list` 使用 `try_lock_irqsave` 避免 AB-BA 死锁，`try_to_unmap` 写入 Sv39 `MINIOS_MM_PTE_SWAP_MASK` 并通过 RLE `zswap` 压缩换出。 |
| **大页拆分 & `mm_cpumask` TLB Shootdown** | `kernel/src/mm/sv39.cpp` (`split_huge_page`)、`kernel/src/arch/riscv64/smp.cpp` (`tlb_shootdown_mask`) | `mm/huge_memory.c`、`arch/riscv/mm/tlbflush.c` | 局部 `mprotect`/`munmap` 触发 2 MiB Level-1 叶节点原子拆分为 512 个 4 KiB PTE；TLB 失效仅向 `mm->cpu_mask` 中的核心发 `sbi::remote_sfence_vma` IPI。 |
| **OOM Killer** | `kernel/src/mm/vmscan.cpp` (`oom_badness`, `oom_kill_victim`) | `mm/oom_kill.c` (`oom_badness`, `select_bad_process`) | 替代进程按 `rss_pages + swap_pages + oom_score_adj * (total_pages / 1000)` 排序，跳过全局 PID 1、内核线程和受保护进程。任务表锁内选定并标记，Linux 线程组收到 `SIGKILL`，待统一验证。 |
| **内存安全检测 (KASAN)** | `kernel/src/mm/kasan.cpp` | `mm/kasan/common.c`, `mm/kasan/quarantine.c` | 前后 16B Redzone (`0xCC`/`0xBB`) 拦截堆越界写 + 64 槽 FIFO 延迟复用隔离区拦截 UAF + Header Magic 拦截 Double-Free。 |
