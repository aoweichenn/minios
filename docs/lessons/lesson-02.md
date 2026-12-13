# Lesson 02：物理与内核内存管理（DTB / Buddy System / Sv39 页表 / Per-CPU SLUB）

> - **Git 标签**：`lesson-02`
> - **核心文件**：`kernel/mm/dtb.cpp`、`kernel/mm/buddy.cpp`、`kernel/mm/include/mm/buddy.hpp`、`kernel/mm/sv39.cpp`、`kernel/mm/include/mm/sv39.hpp`、`kernel/mm/slub.cpp`、`kernel/mm/mm.cpp`
> - **对标 Linux 6.x 源码**：`drivers/of/fdt.c`、`mm/page_alloc.c`、`arch/riscv/mm/init.c`、`mm/slub.c`
> - **本课验收命令**：`make clean && make build && make test-p2`

---

## 1. 为什么需要这一层？（问题与架构）

平时写 C++ 代码，想要内存就随手 `new Foo()` 或 `malloc(128)`，仿佛内存取之不尽。但在第 1 课结束时的内核里：**既没有 `new`/`malloc`，甚至连机器插了多少内存、有几颗 CPU 核心都不知道，而且 CPU 的内存保护单元（MMU）是关闭的**——任何野指针都能把内核自己的代码 `.text` 当场写烂！

对零硬件基础的软件工程师，先用两个生活比喻彻底打通"物理内存 vs 虚拟内存"：
- **物理内存（Physical Address, PA）vs 虚拟内存（Virtual Address, VA）**：把内存条想象成一栋拥有 32768 个 4 KiB 房间的大酒店（128 MiB RAM）。没有虚拟内存时，程序拿到的就是真实的"几楼几号房"（物理地址），所有程序互相串门。开启硬件翻译官 **MMU（Memory Management Unit）** 后，程序看到的只是前台发放的"虚拟房卡号"（虚拟地址），每次访问内存，MMU 会使用缓存的翻译或查询**页表（Page Table，房间对照表）**翻译出真实物理房号，同时核对房卡权限——只读的 `.rodata` 敢写就报警，数据区 `.data` 敢当代码执行就报警（这就是安全界著名的 **`W^X` 原则：可写与可执行互斥**）！
- **为什么需要两层分配器（Buddy + SLUB）？**
  - **Buddy System（伙伴系统）**像**整套批发房东**：最小按 **1 页（4 KiB）** 起租，还能连续租 2 页、4 页……直到 1024 页（4 MiB），退房时自动把相邻"伙伴"拼回大套间，彻底消灭外部碎片。
  - **SLUB 分配器**像**合租二房东**：内核经常只需要 `new` 一个 32 字节的小节点，总不能每次浪费一整页 4096 字节！SLUB 向 Buddy 批发 1 页 4 KiB，按固定档位（`16B .. 2048B`）切成一个个小格子，并给每颗 CPU 核配一套专属货架（**Per-CPU 缓存**），让本地空闲链操作免去共享缓存锁。

本课由 `mm::init(dtb_pa)` 严格按序搭起这四层底座：

```mermaid
flowchart TD
    A["OpenSBI 传入硬件清单 a1=dtb_pa"] --> B["mm::dtb::parse() 动态发现物理 RAM 范围与 CPU 核数"]
    B --> C["mm::buddy::init() 建 Page[] 账本, 排除内核与 DTB 后托管全部空闲页"]
    C --> D["mm::sv39::init_kernel_mapping() 建 W^X + 大页三级表, 写 satp 开启 MMU"]
    D --> E["mm::slub::init() 建 8 档小对象货架 (16B..2048B) + 每核无锁快路径"]
    E --> F["全面解锁 kmalloc / kzalloc / kfree 与 C++20 operator new / delete"]
```

---

## 2. 核心数据结构与硬件协议

### 2.1 每物理页身份证：`struct Page`（`kernel/mm/include/mm/buddy.hpp`）

内核紧跟在 `__kernel_end` 之后划出一片连续内存存放数组 `Page g_pages[g_total_pages]`——内存条里的每一个 4 KiB 物理页帧（编号叫 **PFN**, Page Frame Number）都在这个数组里有一张专属"身份证"：

```cpp
struct Page {
    lib::ListHead link{};         // 串联进 Buddy 空闲链表 或 SLUB 半满链表
    lib::Atomic<u32> refcount{0}; // 引用计数（第 5 课 COW fork 共享页面就靠它！）
    u8 order = 0;                 // 所属 Buddy 块阶数 (0..10，对应 2^order 页)
    u8 flags = 0;                 // FREE / RESERVED / SLAB / DIRTY / PINNED
    u16 slab_inuse = 0;           // 活对象加活动页的本地空槽
    u16 slab_capacity = 0;        // 该页总容量 (4096 / obj_size)
    u16 reserved_pad = 0;
    void *slab_freelist = nullptr;// 非当前活动页归还的共享空槽链表
    void *slab_cache = nullptr;   // 反向指向所属 KmemCache 档位
};
```

因为数组紧挨着物理内存线性排列，地址与描述符互查只需简单加减移位（$O(1)$）：`pa_to_page(pa) = &g_pages[(pa - g_ram_base) >> 12]`。

### 2.2 RISC-V Sv39 三级页表、`satp` 与 TLB（`kernel/mm/include/mm/sv39.hpp`）

为什么不用一张扁平大数组查虚拟地址？64 位地址空间太大，扁平表会吃光几百 GB 内存！**Sv39（Supervisor 39-bit Virtual Addressing）** 像**三级邮政编码（省 → 市 → 街道 → 门牌号）**，用三层 512 项小表（每张表刚好 512 × 8 B = 4 KiB 一页）按需展开：

```text
39 位虚拟地址 (VA):
  [38:30] VPN[2] (9 位: 0..511 -> 查第 2 级根表 L2，每项管 1 GiB，称 Gigapage)
  [29:21] VPN[1] (9 位: 0..511 -> 查第 1 级中表 L1，每项管 2 MiB，称 Megapage)
  [20:12] VPN[0] (9 位: 0..511 -> 查第 0 级叶表 L0，每项管 4 KiB，标准页)
  [11: 0] Offset (12 位: 0..4095 -> 页内字节偏移，原样拼接)

每条 64 位页表项 (PTE, Page Table Entry):
  [53:10] PPN (44 位物理页号) | [9:8] RSW (软件保留位: 本课用 bit8=PTE_COW)
  [7] D(脏页) | [6] A(已访问) | [5] G(全局) | [4] U(用户态可访) | [3] X | [2] W | [1] R | [0] V(有效)

硬件总开关 CSR `satp` (Supervisor Address Translation and Protection):
  [63:60] MODE = 8 (开启 Sv39; 为 0 则关闭 MMU) | [59:44] ASID | [43:0] 根页表物理页号
```

- **大页**。对基础 Sv39，先排除无效项、W=1 且 R=0 等保留编码。若 R 或 X 置位便找到叶子。在 L1 停止时覆盖 2 MiB，在 L2 停止时覆盖 1 GiB，物理基址必须满足对应对齐。
- **TLB 与翻译同步**。只改内存里的 PTE，处理器仍可能使用缓存的旧翻译。根据叶子层次、ASID 与全局位选择本核 `sfence.vma` 的范围，涉及其他核还要分别同步。

### 2.3 SLUB 双层架构（`kernel/mm/slub.cpp`）

8 档小对象尺寸：`CLASS_SIZES = {16, 32, 64, 128, 256, 512, 1024, 2048}`（超过 2048 B 直接向 Buddy 申请整页）。每档 `KmemCache` 给每颗核配一个 64 字节对齐的 `PerCpuSlab { page, freelist, free_count }` 独占快路径，加上共享 `partial_list_` 调剂池。

---

## 3. 关键代码逐段精读

### 3.1 `dtb.cpp`：读取主板硬件清单

`mm::dtb::parse(dtb_pa)` 校验大端魔数 `0xd00dfeedU` 后，顺序遍历 FDT 二进制 Token 流（`FDT_BEGIN_NODE=1` / `FDT_END_NODE=2` / `FDT_PROP=3` / `FDT_END=9`），所有字符串和属性按 4 字节对齐（`align4()`）：遇到 `/memory*` 节点的 `reg` 属性就用 `bswap64()` 读出 `(ram_base, ram_size)`；遇到 `/cpus/cpu@*` 下 `device_type == "cpu"` 就递增 `info.cpu_count`。

### 3.2 `buddy.cpp`：逐页初始化、分裂与伙伴异或合并

1. **保留和初始化**。第 02 课先将全部描述符标为保留，跳过内核与元数据前缀和设备树覆盖的页，逐页调用 `free_block_coalesce_locked(pfn, 0)`。最高为第 10 阶，即 4 MiB。不要把初始化后的块数当作扫描步数。
2. **分配（`alloc_pages(order, zeroed)`）**：关中断加 `g_lock`，从 `order` 向上找第一个非空空闲链表 `cur`；取出后循环 `--cur`，把高半块 `pfn + (1ULL << cur)` 放回低一阶空闲链表，直到恰好切出目标大小，将 `refcount` 设为 1。
3. **释放合并（`free_block_coalesce_locked()`）**：
   ```cpp
   while (order < BUDDY_MAX_ORDER) {
       u64 buddy_pfn = pfn ^ (1ULL << order); // 绝妙位运算：翻转第 order 位直接算出相邻伙伴页号！
       if (buddy_pfn >= g_total_pages) break;
       Page *buddy = &g_pages[buddy_pfn];
       if (!buddy->is_free() || buddy->order != order) break;
       buddy->link.unlink();
       buddy->flags &= ~PAGE_FLAG_FREE;
       ...
       if (buddy_pfn < pfn) pfn = buddy_pfn;  // 合并后的大块首地址取两者中较小者
       ++order;
   }
   add_free_block_locked(pfn, order);
   ```

### 3.3 `sv39.cpp`：通用 `walk()` 与内核 `W^X` 恒等映射

- `walk(root, va, target_level, alloc)` 从根表 L2 逐级下钻；遇到空项且 `alloc == true` 就从 Buddy 申请一页清零页充当下一级页表。
- `init_kernel_mapping()` 依次映射 3 大块区域并写 `satp` 开启 MMU：
  1. **MMIO 外设**包括 PLIC 的三个 2 MiB 大页和 UART0、VirtIO 使用的 4 KiB 页。
  2. **内核 ELF 段（严格 4 KiB 粒度 `W^X`）**：`.text` 仅 `PTE_R | PTE_X`（禁写）、`.rodata` 仅 `PTE_R`（禁写禁执行）、`.data..__kernel_end` 仅 `PTE_R | PTE_W`（禁执行）；
  3. **剩余物理 RAM** 在长度与对齐条件满足时优先使用 2 MiB 大页。

### 3.4 `slub.cpp`：每核无锁快路径与释放毒化

- **快路径**。本地空闲链非空时，`KmemCache::alloc()` 在关本核中断的范围内弹出槽。链空时在缓存锁下检查共享链及部分空闲页，必要时再向 Buddy 借页。外层 `kmalloc` 成功后仍要对共享计数做原子加法。
- **归还对象**。`kfree` 先查页描述符。普通小对象归还时把链接指针以后的载荷区写成 `0x6B`，便于调试时辨认，不能单靠这个字节值自动检测错误访问。大对象按原分配阶数归还。

---

## 4. 工程踩坑与设计权衡

1. **Buddy 伙伴异或的隐含前提：块地址必须按块大小天然对齐！**
   第 0 阶单页 0 和 1 互为伙伴，2 和 3 互为伙伴。第 1 阶则是双页块 [0,2) 和 [2,4) 互为伙伴。计算时用块首下标异或 `1ULL << order`。
2. **Sv39 L2 Index 1 的战略留白（`0x4000_0000 .. 0x7FFF_FFFF`）**：
   第 02 课复制全部有效根项。在内核根上做完动态映射自测后，索引 1 的中间表仍在，新根也可能指向它。第 05 课才在复制时显式跳过索引 1。配套实验在原自测之前创建独立根，并检查索引 1 起初为空。
3. **写 `satp` 瞬间为什么不会"踩空摔死"？**
   执行 `csrw satp, val` 开启 MMU 后，CPU 取下一条指令就会立刻走页表翻译！如果新页表里没把当前正在执行的代码地址和栈地址映射好，CPU 下一拍就会直接触发取指缺页崩盘。`minios` 采用**恒等映射（`VA == PA`）**，写 `satp` 前后地址无缝衔接，且页表遍历时拿到的物理页地址能直接当指针解引用，极大降低了入门心智负担。
4. **为什么 SLUB 把对象"偷"进本地快路径时要提前增加 `page->slab_inuse`？**
   在 `steal_remote_freelist_locked()` 中，整条链表被某核拿走后就变成该核无锁私有，其他核看不到它本地的每一次分配与释放。提前把这批对象算入 `slab_inuse`，配合 `is_active_anywhere` 检查，就能保证只要某页还挂在任意核心的 `PerCpuSlab` 上，绝不会被误判为空页提前还给 Buddy！
5. **改完页表忘掉 `sfence.vma` 的幽灵 Bug**：
   清除 PTE 后仍可能使用旧翻译。本核需要适用范围的翻译同步。若给其他核共享，回收前还需满足远端同步与其他引用的要求。

---

## 5. 与真实 Linux 6.x 内核源码对照

| 机制 | `minios` 实现 | Linux 6.x 对应源码 | 忠实度与教学简化 |
| :--- | :--- | :--- | :--- |
| **DTB 内存发现** | `mm::dtb::parse()` (`mm/dtb.cpp`) | `drivers/of/fdt.c` (`early_init_dt_scan`) | 协议解析与 `/memory`、`/cpus` 扫描同构；Linux 额外支持多段非连续 `memblock` 内存。 |
| **物理页帧分配** | `mm::buddy` (`mm/buddy.cpp`) | `mm/page_alloc.c` (`__alloc_pages`, `__free_one_page`) | 均涉及伙伴异或合并与 `struct page` 数组；Linux 额外引入 Zone、迁移类型与每核页缓存 `pcp`。 |
| **Sv39 页表管理** | `mm::sv39` (`mm/sv39.cpp`) | `arch/riscv/mm/init.c`, `asm/pgtable.h` | 本课构造 4 KiB 和 2 MiB 叶子，软件地址查询不能替代硬件权限检查；Linux 将内核线性区映射在高半核 `PAGE_OFFSET`。 |
| **小对象缓存** | `mm::slub` (`mm/slub.cpp`) | `mm/slub.c` (`kmem_cache`, `kmem_cache_cpu`) | 比较每核链表、活动页交接与部分空闲页。Linux 还需处理抢占、迁移和多种配置。 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验

```bash
# 1. 切换到第 2 课并查看相对第 1 课的增量代码
git checkout lesson-02
git diff --stat lesson-01..lesson-02

# 2. 运行 Phase 2 验收（测试 DTB 解析、Buddy 0..6 阶零泄漏、Sv39 W^X 与动态映射、SLUB & new/delete）
make clean && make build && make test-p2
```

### GDB 观察点

```gdb
target remote :1234
b mm::sv39::enable_kernel_paging
c
# 1) 开启分页前查看即将写入 satp 的 64 位值（最高 4 位应为 8 = Sv39 模式）
p/x mm::sv39::g_kernel_satp
n
# 执行完 write_satp 后确认硬件 MMU 已激活
info registers satp

# 2) 在动态别名映射测试处停下：亲眼见证虚拟地址 0x40000000 与物理地址 test_pa 指向同一份内存！
b kernel/mm/mm.cpp:97
c
x/gx 0x40000000         # 应看到 0xdeadbeefcafebabe
p/x test_pa
x/gx test_pa              # 经数值等于物理地址的恒等映射读取
```

### 思考题

1. 在 `sv39.cpp` 中，内核给 `.text` 代码段设了 `PTE_R | PTE_X`（不可写），给 `.data`/`.bss` 数据段设了 `PTE_R | PTE_W`（不可执行）。假设有个 Bug 允许攻击者往内核栈数组里写入一段机器码并试图跳转过去执行，硬件 MMU 的 `W^X` 检查会怎样拦截这次攻击？
2. 观察 `mm/mm.cpp` 的自检：我们把一个新物理页映射到了高位虚拟地址 `0x40000000`（1 GiB），而 QEMU 只配置了 128 MiB 物理内存！为什么 CPU 访问 `0x40000000` 不仅不会越界崩溃，还能准确读写到 `test_pa`？请用 Sv39 三级页表的翻译过程画图说明。
3. 如果某次 `buddy::alloc_pages(0)` 时 Order `0..9` 全空、只有 Order 10 有一个 4 MiB 空闲块，系统会连续劈裂 10 次；随后立刻 `free_page()` 又会连续合并 10 次。解释为什么在高频小对象分配场景下，用 SLUB 的 `PerCpuSlab` 承接能大幅提升多核性能？


### 第 4 章配套实验

在本版教材的仓库根目录运行 `python3 scripts/book_memory.py`。实验会在临时目录中分别提取 `lesson-02`，需要 QEMU、项目构建工具及 LLVM。指定下表参数可以单独运行一组。

| 参数 | 先预测，再核对日志 |
| --- | --- |
| `layout` | 从 128 MiB 改到 256 MiB。元数据多占 384 页，初始页表仍为五张。 |
| `blocks` | 每对 2 MiB 伙伴保留一半，检查为什么空闲量大于 4 MiB 时第 10 阶仍失败。 |
| `objects` | 分配 65 个 48 字节对象。最后一件归还后活对象为零，但本核还有一张活动页。 |
| `tables` | 映射 512 页，间距分别取 4 KiB 与 2 MiB。含新根的峰值分别为 515 和 1026 页。 |
| `access` | 在支持硬件更新 A/D 的配置中，经恒等别名写入 43，另一条翻译读到新值，D 仍为零。 |
| `fault` | 同一对象的两次跨页更新都遇到写保护。保留副本时复制两页，提前销毁副本时不复制。 |
| `rollback` | 依次让目标的三次下级表分配失败，再运行一次成功对照。核对源表权限、数据引用及清理后的各阶块数。 |

`fault` 在单核 S 态为两个已知地址补入受限的写缺页处理函数，没有启动用户进程。`rollback` 在未激活的两张根上运行。两者都不证明多核在线切换已经正确同步。
