# Lesson 16 · 专题 B：现代内存管理深水区（rmap / 双链表 LRU / RLE zswap / 大页拆分 / KASAN）

> - **Git 标签**：`lesson-16`
> - **核心文件**：`kernel/mm/vmscan.cpp`、`kernel/mm/vma.cpp`、`kernel/mm/sv39.cpp`、`kernel/mm/buddy.cpp`、`kernel/mm/kasan.cpp`、`kernel/mm/mm.cpp`、`kernel/fs/page_cache.cpp`、`kernel/fs/procfs.cpp`、`kernel/arch/riscv64/smp.cpp`
> - **对标 Linux 6.x 源码**：`mm/rmap.c`、`mm/vmscan.c`、`mm/zswap.c`、`mm/oom_kill.c`、`mm/memory.c`、`mm/huge_memory.c`、`mm/mprotect.c`、`mm/kasan/quarantine.c`、`arch/riscv/mm/tlbflush.c`
> - **本课验收命令**：`make test-p6` / `make test-p9`（观察 `[deep-mm] B1/B2/B3` 全套自检通过）；`make shell` 后执行 `vmstat` / `cat /proc/vmstat`

---

## 1. 为什么需要这一层？（从零看懂硬件与内存深水区）

在写完物理页分配器（Buddy）、小对象分配器（SLUB）与基础缺页分配之后，操作系统还只是“借钱不还”的初级阶段。要理解现代内存管理，先用大白话搞懂三个**硬件前置概念**：

1. **MMU 与页表项（PTE）**：程序里看到的指针地址叫**虚拟地址（VA）**，内存条上的真实地址叫**物理地址（PA）**。CPU 内部有一个硬件翻译官叫 **MMU（内存管理单元）**，每次读写内存都会把 4 KiB 为一页的虚拟地址查“三级电话簿（RISC-V 叫 **Sv39 三级页表**）”翻成物理地址；电话簿里的每一条记录就是一个 64 位的 **PTE（页表项）**。如果某条 PTE 的有效位 `V=0`，MMU 翻译失败，就会拉响硬件警报（**缺页异常 Page Fault**），把 CPU 交给操作系统去补救。
2. **TLB 与多核 TLB Shootdown（核间同步刷新）**：每次访存都查 3 级页表需要多读 3 次内存，太慢了！所以每个 CPU 核心内部都自带一块极快的硬件小本子——**TLB（快表）**，专门背下最近翻译过的“VA → PA”。但在多核 CPU 上这会带来一个致命隐患：**核心 0 改了页表（比如把某页收回了），核心 1/2/3 内部 TLB 不会自动同步**，它们还会拿着过期的“旧钥匙”去写已经给别人的物理内存！因此修改页表后，必须给其他核发一封硬件加急信——**核间中断 IPI（`sbi::remote_sfence_vma`）**，逼对方立刻执行 `sfence.vma` 清空过期快表，这叫 **TLB Shootdown**。如果用 `mm_cpumask` 记下“这个进程只在哪些核上跑过”，就只需通知相关核心，省掉大量无效打断。
3. **2 MiB 大页 vs 4 KiB 标准页**：TLB 容量非常小（通常几十条）。覆盖 2 MiB 内存若用 4 KiB 标准页，要占 512 条 TLB；如果直接把 Sv39 第 1 级页表项设为终点（**2 MiB 大页 Megapage**），只需 **1 条 TLB** 就能覆盖整整 2 MiB！但代价是：一旦程序只把其中 4 KiB 改成只读（`mprotect`）或只释放其中 4 KiB，就必须把它动态拆回 512 个 4 KiB 页。

有了这些硬件基础，现代内存深水区的三大使命就一目了然：
- **内存快耗尽时如何优雅换出与兜底？** 靠 **反向映射（rmap）** 找到共享同一物理页的所有进程页表，靠 **Active/Inactive 双链表 LRU + 硬件 `PTE_A` 访问位** 区分冷热页，冷页经 **RLE zswap** 压缩换出并写回 **Swap PTE**；实在无页可收时由 **OOM Killer** 精准牺牲最耗内存的进程。
- **文件映射、大页与权限控制**：实现 `MAP_SHARED` 零拷贝直映 Page Cache、`MAP_PRIVATE` 写时复制、2 MiB 大页按需分配与局部拆分、`mprotect`（严格执行 W^X：绝不同时可写又可执行）与 `brk` 堆伸缩。
- **内核堆安全自检与可观测性**：内置 **Mini-KASAN** 拦截越界写/UAF/重复释放，并通过 `/proc/vmstat` 实时透视全局内存脉搏。

```mermaid
flowchart LR
    PF["do_page_fault() 五路径分发"] --> C1["Case 1: Swap-In (PTE_SWAP)"]
    PF --> C2["Case 2: COW (2MiB大页先split)"]
    PF --> C3["Case 3: File mmap (SHARED/PRIVATE)"]
    PF --> C4["Case 4: 2MiB HugePage (order=9)"]
    PF --> C5["Case 5: 4KiB 匿名页 -> rmap_add()"]

    C5 --> ACT["Active LRU (热页双链表)"]
    ACT -->|"shrink_active_list(): PTE_A=1清零续命 / PTE_A=0降级"| INACT["Inactive LRU (待回收链表)"]
    INACT -->|"shrink_inactive_list(): PTE_A=1重新变热 -> 晋升"| ACT
    INACT -->|"冷页 try_to_unmap + RLE zswap 压缩"| SWAP["SwapSlot (<=1KiB SLUB压缩 / 32 Raw帧)"]
    SWAP -->|"页表写入 PTE_SWAP + put_page()"| BUDDY["Buddy 空闲物理页增加"]
    SWAP -.->|"再次访问触发缺页 -> swap_read()"| C1
```

---

## 2. 核心数据结构与算法设计

### 2.1 RISC-V Sv39 PTE 每一位的硬件含义（`kernel/mm/include/mm/sv39.hpp`）

把一个 64 位 PTE 想象成一张“门禁卡”，硬件 MMU 和操作系统各看各的字段：

| 位区间 | 宏名 | 谁来设置 / 含义说明 |
| :--- | :--- | :--- |
| `bit 0` | `PTE_V` | **Valid 有效位**：`1` 表示映射有效；**Swap PTE 刻意把 `PTE_V` 置 `0`**，迫使 CPU 再次访问时自动触发缺页陷入内核 |
| `bit 1..3` | `PTE_R / W / X` | 读 / 写 / 执行权限；若 `R/W/X` 全为 `0`，表示它指向下一级页表，否则是终点“叶子页” |
| `bit 4` | `PTE_U` | **User 用户位**：`1` 表示用户态程序可访问，`0` 表示仅内核可访问（防用户偷看内核） |
| `bit 6` | `PTE_A` | **Accessed 访问位**：CPU 每次读写该页时**由硬件自动置 `1`**！操作系统定期清 `0` 再观察它有没有被硬件重新置 `1`，就能零开销知道“这页最近热不热” |
| `bit 7` | `PTE_D` | **Dirty 脏位**：CPU 往该页写入数据时由硬件自动置 `1` |
| `bit 8` | `PTE_COW` | **RSW（保留给软件的便签位 8）**：硬件完全忽略它，`minios` 用它标记“这是写时复制共享页” |
| `bit 9` | `PTE_SWAP` | **RSW（便签位 9）**：当 `PTE_V == 0 && PTE_SWAP != 0` 时，说明这页已被换出到 Swap 槽位 |
| `bit 53..10` | `PPN` / `slot+1` | 有效页存物理页号；Swap PTE 编码 `(swap_slot + 1ULL) << 10`（+1 避免槽位 0 与全 0 空表项混淆） |

### 2.2 反向映射（rmap）、双链表 LRU 与 RLE zswap（`kernel/mm/vmscan.cpp`）

为什么需要**反向映射**？因为页表是“进程 VA → 物理页 PA”的单向映射；但内存回收手里拿的是一个冷物理页 `pa`，如果不知道哪些进程映射了它，就无法把那些进程的 PTE 改成 Swap PTE。因此我们建立反向索引：
- **`TrackedPage`**：每个被追踪的匿名物理页对应一个节点，挂在 128 桶哈希表 `g_page_hash[128]` 与两条链表之一（`g_active_lru` / `g_inactive_lru`），内部链表 `rmap_list` 挂着所有映射它的 **`RmapEntry{ MmStruct *mm; vaddr_t va; }`**。
- **三级内存水线（Watermarks）**：`wmark_min = clamp(managed_pages / 128, 64, 4096)`，`wmark_low = 2 * wmark_min`，`wmark_high = 4 * wmark_min`；空闲页跌破 `wmark_low` 即触发回收。
- **RLE zswap + 预留 Raw 帧**：共 `MAX_SWAP_SLOTS = 128` 槽位。换出 4096B 页时先做极简游程压缩（连续相同字节编码为 `[次数(1..255), 字节值]`）：若压缩后 `<= ZSWAP_MAX_BYTES (1024 B)`，直接用 `slub::kmalloc(clen)` 存进小对象内存（高重复页如全 `0x5A` 仅占几十字节，省下 98%+ 内存！）；若数据随机无法压缩，则拷入启动时预留的 `RESERVED_RAW_FRAMES = 32` 个 4 KiB 交换帧，保证每次换出都**严格释放 Buddy 空闲页**。

### 2.3 OOM Killer 评分与 Mini-KASAN“围栏+停尸房”布局

- **`oom_badness(task)`**：`idle`、`pid <= 1`、内核线程（`mm == nullptr`）、僵尸进程、或 `oom_score_adj <= -1000` 一律得 `0` 分（绝对免疫）；其余用户进程按 $\text{score} = \max(1,\; \text{rss\_pages} + \text{swap\_pages} + \text{oom\_score\_adj})$ 排序，选中最高分者标 `oom_killed = true`，在其返回用户态前（`trap.cpp`）强制投递 `SIGKILL (-9)`。
- **Mini-KASAN（`kernel/mm/kasan.cpp`）**：把每次堆分配的前后各装 16 字节“围栏哨兵”（Redzone），释放时不马上借给别人，而是全身涂上荧光漆 `0x6B`（毒化）送进 64 槽 FIFO“隔离停尸房”（Quarantine）：一旦旧指针偷偷写入，出隔离区时荧光漆被破坏立刻抓出 **UAF（释放后使用）**！

```text
+-------------------+---------------------+----------------------+--------------------+
| KasanHeader (16B) | Front Redzone (16B) | User Payload (req B) | Rear Redzone (16B) |
| magic/req/total   | 0xCC * 16 (防下溢)   | free后涂 0x6B (抓UAF) | 0xBB * 16 (防上溢)  |
+-------------------+---------------------+----------------------+--------------------+
  magic 状态机: 0x4B415341 ("KASA" 活跃) -> 0x4B415351 ("KASQ" 隔离区) -> 0xDEAD4B41 (已回收)
```

---

## 3. 关键代码逐段精读

### 3.1 二次机会老化与 `try_to_unmap` 换出（`kernel/mm/vmscan.cpp`）

`shrink_active_list()` 从热链表尾部（最久没检查的页）取出页面，顺着 `rmap_list` 查每个进程的 PTE：只要硬件曾把 `PTE_A` 标成 1，说明这页近期还活着——清零 `PTE_A`、按 `mm->cpu_mask` 刷新相关核心 TLB，放回热链表头部再给它一次机会；若 `PTE_A` 已经为 0，说明一整个周期都没人碰过它，降级到 `g_inactive_lru`。

`shrink_inactive_list()` 分三步把冷页真正换出（Pass 1 复查 `PTE_A`，若在冷链表期间又被访问则晋升回热链表 → Pass 2 分配 SwapSlot 并调用 `swap_write()` 压缩保存 → Pass 3 改写所有共享该页的进程页表）：

```cpp
u64 swap_pte = sv39::make_swap_pte(static_cast<u64>(slot));
while (!tp->rmap_list.empty()) {
    RmapEntry *ent = lib::container_of(tp->rmap_list.pop_front(), &RmapEntry::page_link);
    bool irq = false;
    if (ent->mm->lock.try_lock_irqsave(irq)) {
        u64 *pte = sv39::lookup_pte_raw(ent->mm->page_table, ent->va, &level);
        if (pte && level == 0 && (*pte & sv39::PTE_V) && sv39::pte_to_pa(*pte) == pa) {
            if (unmapped > 0) swap_dup_slot(static_cast<u64>(slot)); // 多进程共享该页时递增槽位引用
            *pte = swap_pte;                                         // 安装 Swap PTE (PTE_V=0)
            --ent->mm->rss_pages; ++ent->mm->swap_pages;
            arch::smp::tlb_shootdown_mask(ent->mm->cpu_mask.load(Acquire), ent->va, PAGE_SIZE);
            buddy::put_page(pa);                                     // 物理页引用归零即归还 Buddy
            ++unmapped;
        }
        ent->mm->lock.unlock_irqrestore(irq);
    }
    delete ent;
}
```

### 3.2 `do_page_fault()` 五路径与锁外文件 I/O（`kernel/mm/vma.cpp`）

当 CPU 访问未映射、只读 COW 或已换出的虚拟地址触发缺页异常时，`do_page_fault()` 像分诊台一样按 5 条路径精准处理：
- **Case 1（Swap-In）**：识别 `is_swap_pte(*pte)` → 申请新物理页 → `swap_read()` 解压/还原 4 KiB 原始字节 → 恢复有效 PTE 并重新登记 `rmap_add`。
- **Case 2（COW 写故障）**：若写入命中共享 2 MiB 大页，先调用 `sv39::split_huge_page()` 拆成 4 KiB，再根据 `old_page->refcount > 1` 决定拷贝新页还是直接就地去掉 `PTE_COW` 恢复可写。
- **Case 3（文件映射 `VM_FILE`）**：刻意先提取 `(file_inode, file_pgoff, file_vma_flags)` 并**释放 `mm->lock`**，在锁外调用 `fs::page_cache::get_page()` 读磁盘，拿到缓存页后再加锁安装 PTE：`MAP_SHARED` 直接调用 `buddy::get_page(cp->data_pa)` 零拷贝映射 Page Cache 物理页，改内存立即同步到 `fs::read()`；`MAP_PRIVATE` 读时零拷贝共享并打 `PTE_COW`，写时才拷贝出私有副本。
- **Case 4 & 5（大页 / 4 KiB 懒分配）**：`VM_HUGEPAGE` 申请 order=9（512 页 = 2 MiB）连续物理页写 Level-1 叶子；普通匿名页分配 1 个 4 KiB 零页并挂入 `rmap` 与 Active LRU。

### 3.3 2 MiB 大页拆分与 `mprotect()`（`sv39.cpp` / `vma.cpp` / `buddy.cpp`）

当局部 `mm_mprotect()` 或 `mm_munmap()` 只触及 2 MiB 大页里的一部分（例如前 4 KiB）时，`sv39::split_huge_page()` 分配一张 4 KiB Level-0 子页表，调用 `buddy::split_compound_huge_page(base_pa)` 拆分底层物理页元数据，填入 512 条保留原权限的 4 KiB PTE，最后一步将 Level-1 叶子改写为指向 L0 的非叶指针并 `sfence.vma`。`mm_mprotect()` 同时强制 **W^X 策略**（拒绝 `VM_WRITE | VM_EXEC`）、自动三段分裂 VMA，并在修改权限时保护已有 `PTE_COW` 页不被误加 `PTE_W`。

---

## 4. 工程踩坑与设计权衡

1. **AB-BA 锁顺序死锁（`mm->lock` ↔ `g_vmscan_lock`）**：缺页路径的加锁顺序是 `mm->lock → g_vmscan_lock`（调用 `rmap_add`），而内存回收路径持有 `g_vmscan_lock` 后需要反向去锁各个进程的 `ent->mm->lock`。两个核同时跑这两个路径必然互等死锁！完全对标 Linux `mm/rmap.c` 的解法是：**回收路径只用非阻塞 `try_lock_irqsave(irq)`**，拿不到锁立刻放弃本页、把它转回链表头继续扫下一页，彻底根除死锁。
2. **`page_cache.cpp` 必须从 `free_page` 改为 `put_page`**：引入零拷贝 `MAP_SHARED` 后，同一物理页帧同时被 Page Cache（引用 +1）和用户进程页表（`buddy::get_page`，引用 +1）引用。若缓存淘汰或 `invalidate_inode()` 仍用无视引用计数的 `buddy::free_page()`，会把用户正在读写的物理页强行释放给别人！全量切换为 `buddy::put_page(cp->data_pa)` 后，物理页只在最后一个持有者撤出时才归还 Buddy。
3. **大页拆分时的 512 个尾页引用计数分发（`split_compound_huge_page`）**：2 MiB 大页由 `buddy::alloc_pages(9)` 分配时，只有首页 `head->refcount = N`（`fork` 后为 2），其余 511 个尾页 `refcount = 0`。拆成 512 个 4 KiB PTE 后，释放进程页表时会逐一对每一页调 `put_page()`。`split_compound_huge_page()` 必须在锁内把 512 个 `struct Page` 全部设为 `order = 0`、清 `PAGE_FLAG_HUGE` 并继承 `refcount = refs`，否则释放第 2 个 4 KiB 页就会立刻触发引用计数下溢崩溃。
4. **`shrink_active_list` 扫描上限陷阱**：若 Active 链表只有 2 页而参数 `max_scan = 64`，若不封顶，单次调用会把同一页转 32 圈——第 1 圈清掉 `PTE_A`，第 2 圈马上误以为是冷页直接降级，彻底破坏二次机会算法！截断为 `limit = min(max_scan, g_active_pages)` 后，每轮最多扫链表一圈。
5. **`proc_read` 栈帧超限（`-Wframe-larger-than=2048`）**：新增 `/proc/vmstat` 20+ 项指标后，原栈上 `char tmp[...]` 触发编译器 2048B 单帧上限保护；改为堆分配 `new char[1536]` 并在所有返回路径释放，守住 16 KiB 内核栈安全底线。

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 符号 / 文件 | Linux 6.x 对应文件与符号 | 设计共性与教学简化 |
| :--- | :--- | :--- |
| `mm::vmscan::rmap_add/remove` (`vmscan.cpp`) | `mm/rmap.c` (`page_add_anon_rmap`, `try_to_unmap`) | 同样通过反向映射 + `trylock` 规避与 `mmap_lock` 的 AB-BA 死锁；Linux 用 `anon_vma` 区间树进一步省内存 |
| `shrink_active_list` / `shrink_inactive_list` | `mm/vmscan.c` (`shrink_active_list`, `shrink_inactive_list`) | 相同的双链表老化与硬件 `PTE_A` 二次机会；Linux 6.1+ 还支持多代 MGLRU |
| `rle_compress` / `SwapSlot` (`vmscan.cpp`) | `mm/zswap.c` (`zswap_store`, `zswap_load`) + `mm/swapfile.c` | 同为内存压缩前置缓存 + 原始槽位回退；Linux 支持 LZ4/ZSTD 与 zsmalloc |
| `oom_badness` / `oom_kill_victim` | `mm/oom_kill.c` (`oom_badness`, `oom_kill_process`) | 相同的 `rss + swap + oom_score_adj` 评分与 PID 1 免疫策略 |
| `sv39::split_huge_page` + `split_compound_huge_page` | `mm/huge_memory.c` (`__split_huge_pmd`, `split_huge_page_to_list_to_order`) | 相同的 Level-1 大页拆 512 项 Level-0 页表及复合页 `refcount` 分发 |
| `arch::smp::tlb_shootdown_mask` (`smp.cpp`) | `arch/riscv/mm/tlbflush.c` (`flush_tlb_mm`, `mm_cpumask`) | 均按 `mm->cpu_mask` 仅向运行过该地址空间的核发 `sbi_remote_sfence_vma` |
| `mm::kasan::alloc/free` (`kasan.cpp`) | `mm/kasan/common.c`, `mm/kasan/quarantine.c` | 相同的 Redzone 围栏 + FIFO 隔离区抓 UAF；真实 KASAN 还用 1:8 Shadow Memory 做每次访存实时插桩 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验与实时观测
1. 运行自动化测试观察 `[deep-mm] B1/B2/B3` 全套验证：
   ```bash
   make test-p6   # 或 make test-p9
   # 观察 zswap 4096B -> ~36B 压缩比、HugePage 拆分前后数据完整、saved_ipis 计数及 KASAN 故障注入拦截
   ```
2. 启动交互式 Shell 实时查看 `/proc/vmstat`：
   ```bash
   make shell
   minios> vmstat             # 等价于 cat /proc/vmstat
   # 查看 nr_active_anon / pswpout / pswpin / zswap_compressed / hugepages_2m_split / tlb_shootdowns / kasan_checks
   ```

### GDB 单步观察点
```gdb
b mm::vmscan::shrink_inactive_list
b mm::sv39::split_huge_page
b mm::do_page_fault
# 在 split_huge_page 处打印 *pte1（拆分前 Level-1 大页叶子），再单步执行后查看 l0->entries[0..1]
```

### 思考题
1. 如果一个进程在 4 核 CPU 上一直只跑在核心 0，当它调用 `mprotect()` 把某页改成只读时，`tlb_shootdown_mask()` 为什么可以发 **0 个远程 IPI**？如果它曾经在核心 1 跑过、后来迁移回核心 0，`mm->cpu_mask` 的第 1 位为什么必须保持置位，直到进程销毁或全量刷新？
2. `mm_mprotect()` 更新已映射 PTE 时，为什么必须加上 `if ((*pte & sv39::PTE_COW) != 0) rw_apply &= ~sv39::PTE_W;`？如果删掉这一行，`fork()` 后的子进程调用 `mprotect(addr, 4096, PROT_READ|PROT_WRITE)` 会造成什么越权破坏？
3. 在 `sv39::clone_user_cow()` 中，如果父进程某页已经被换出（是 Swap PTE），为什么不先把它换入内存再拷贝，而是直接调用 `swap_dup_slot(slot)` 共享同一份 Swap PTE？
