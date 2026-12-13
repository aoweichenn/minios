# Lesson 11：现代 ext4 存储引擎（`minifs-v3` 块组、懒初始化、Extent Tree 与 Inode 哈希表）

> - **Git 标签**：`lesson-11`（增量对比：`git diff lesson-10..lesson-11`）
> - **核心文件**：`kernel/fs/minifs.cpp`、`kernel/fs/journal.cpp`、`kernel/fs/include/fs/vfs.hpp`、`kernel/fs/vfs.cpp`、`kernel/shell/shell.cpp`
> - **对标 Linux 6.x 源码**：`fs/ext4/extents.c`、`fs/ext4/balloc.c`、`fs/ext4/ialloc.c`、`fs/ext4/super.c`、`fs/inode.c`
> - **本课验收命令**：`make clean && make build && make test-p6`

---

## 1. 为什么需要这一层？（问题与架构）

### 零基础先修：硬盘在操作系统眼里长什么样？
写业务代码时我们习惯了「文件夹」和「文件名」，但在底层硬件眼里，**磁盘里根本没有文件和目录**——磁盘（以及本仓库用到的虚拟硬盘驱动 `VirtIO-Blk`）只是一条巨大的、按固定 **4 KiB（4096 字节）** 切成一格一格的「储物柜数组」：`Block 0, Block 1, Block 2, ...`。驱动只提供两个最原始的能力：「读第 `N` 号块」和「写第 `N` 号块」。**文件系统（Filesystem）的全部使命，就是在这条光秃秃的 4 KiB 块数组上，自己设计数据结构来组织目录、文件、空闲空间和断电恢复。**

在 `lesson-10` 支持 64 GiB+ 大磁盘后，早期教学文件系统（单块位图 + 固定数组 `inode_cache[]` + 逐块指针）会立刻撞上三堵硬墙：
1. **容量墙**：用一个 4 KiB 块当「空闲位图」（Bitmap，1 个 bit 表示 1 个块是否被占用），最多只能表达 $4096 \times 8 = 32768$ 个块（128 MiB），根本管不了 64 GiB 磁盘。
2. **格式化墙**：64 GiB 磁盘按 ext4 经典比例共有 **512 个块组、约 419 万个文件元数据槽位（Inode）**，光 Inode 表就占 **512 MiB（131,072 个块）**。若格式化时傻傻地把 13 万个块全写 0 清空，虚拟机开机就会卡死几十秒！
3. **寻址与内存墙**：逐块记录「文件第 0 页在块 X、第 1 页在块 Y…」对大文件元数据开销巨大；静态缓存数组 `inode_cache[MAX_INODES]` 也会随磁盘变大直接撑爆内存。

`minifs-v3` 直接复刻了现代 Linux **ext4** 的四大支柱：
- **块组（Block Group）**：把整块硬盘按每 **128 MiB（32768 块）** 切成一个独立自治的「小区」，每个小区自带一套位图和 Inode 表，容量可无限横向扩展。
- **懒初始化（Lazy BG Init）**：格式化时只真正初始化 0 号小区，其余 511 个小区只在总账本上打一个「未初始化（`UNINIT`）」标签，**几毫秒就能格式化 64 GiB 磁盘**！
- **区间树（Extent Tree）**：不再逐块记账，而是把连续物理块压缩成一句话——「逻辑第 0 块起，连续 500 块，物理起点在 1024」，相邻写入自动合并，碎片过多时自动升级为 B-Tree。
- **Inode 哈希表（`inode_hashtable`）**：内存只缓存**当前真正打开过的文件**，彻底与磁盘总容量解耦。

```mermaid
flowchart TD
    SB["Block 0: MiniSuperblock (version=3, magic=MINI)"] --> WAL["Blocks 1..32: WAL Journal (128 KiB 断电恢复日志)"]
    WAL --> GDT["Blocks 33..33+gdt_blocks-1: GroupDesc Table (每块64个块组描述符)"]
    GDT --> G0["Group 0 (立即初始化, 存放根目录 root_ino=1)"]
    GDT --> GN["Group 1..N-1 (标记 BG_BLOCK_UNINIT | BG_INODE_UNINIT, 懒清零)"]
    G0 --> GLayout["+0 数据块位图 | +1 Inode位图 | +2..+257 Inode表 | 剩余数据/目录块"]
    GLayout --> DI["DiskInode (128 B): 含 ExtentHeader (0xF30A)"]
    DI --> D0["depth=0: 4条内联 MiniExtent (每条最长覆盖128 MiB)"]
    DI --> D1["depth=1: 4条 MiniExtentIdx -> 4 KiB ExtentBlock (每叶255条)"]
```

---

## 2. 核心数据结构与协议/ABI 设计

所有写入磁盘的 C++ 结构体都像网络协议报文一样，通过 `static_assert` 锁死字节数，防止编译器插入隐形填充破坏磁盘布局（定义于 `kernel/fs/minifs.cpp`）：

| 结构体 | 大小 | 盘上密度 | 关键字段与常量（白话释义） |
| :--- | :---: | :---: | :--- |
| `MiniSuperblock` | 88 B | Block 0 | 整盘总览：`magic = 0x4D494E49 ("MINI")`、`version = 3`、`blocks_per_group = 32768`、`inodes_per_group`、`num_groups`、`gdt_start = 33`、`root_ino = 1` |
| `GroupDesc` | 64 B | 64 / 块 | 块组总账：`block_bitmap_blk`、`inode_bitmap_blk`、`inode_table_blk`、`data_start_blk`、`free_blocks_cnt`、`free_inodes_cnt`、`flags`、`itable_zeroed_blks` |
| `ExtentHeader` | 16 B | 节点首部 | 区间树头：`magic = 0xF30A`（与 Linux `EXT4_EXT_MAGIC` 一字不差）、`entries`、`max_entries`（`4` 或 `255`）、`depth`（`0` 叶子 / `1` 索引） |
| `MiniExtent` | 16 B | 4 内联 / 255 叶子 | 连续区间：`logical_blk`（文件内页号）、`len`（连续块数 `1..32768`）、`phys_blk`（64 位物理块号） |
| `MiniExtentIdx` | 16 B | 4 内联索引 | 树索引项：`logical_blk`（子叶子最小逻辑块号）→ `leaf_blk`（指向 4 KiB 叶子块） |
| `DiskInode` | 128 B | 32 / 块 | 文件身份证：`ino`、`type`、`nlink`、`size`、`ctime_tick`/`mtime_tick` + `ExtentHeader eh` + `union { extents[4]; indices[4]; }` |
| `ExtentBlock` | 4096 B | 1 块 | 外部叶子块：`ExtentHeader` (16 B) + `MiniExtent extents[255]` (4080 B) |
| `DiskDirEntry` | 64 B | 64 / 块 | 目录项（名字→身份证号映射）：`ino` (`u32`)、`type` (`u8`)、`name[59]` |

关键标志位与内存结构：
- **懒初始化标志**：`BG_BLOCK_UNINIT = 1U << 0`（数据块位图尚未清零）、`BG_INODE_UNINIT = 1U << 1`（Inode 位图尚未清零），配合 `itable_zeroed_blks` 记录本组 Inode 表已经清零的前缀块数。
- **内存 Inode 哈希表**：`InodeHashNode *g_inode_ht[256]`，以 `ino & 255` 哈希分桶，支持数百万盘上 Inode 下 `O(1)` 查找。
- **统计结构**：`fs::MiniFsStats`（`kernel/fs/include/fs/vfs.hpp`）供 Shell `df` 命令实时展示 `Groups`、`Inodes`、`ExtMerge` 与 `ExtSplit`。

---

## 3. 关键代码逐段精读

### 3.1 毫秒级格式化与按需懒清零（`format_disk` / `ensure_group_*` / `write_disk_inode_wal_locked`）

`format_disk()` 将最后 1 块留作 WAL 崩溃注入测试区（`usable_total = raw_blocks - 1`），把 Group 0 设为已初始化（`flags = 0`, `itable_zeroed_blks = 1`），其余 `1..num_groups-1` 全部打上 `BG_BLOCK_UNINIT | BG_INODE_UNINIT`。格式化阶段只需写入 Superblock（1 块）+ WAL 头部（1 块）+ Group 0 位图与首个 Inode 表块（3 块）+ GDT（64 GiB 盘仅 `512 / 64 = 8` 块），**全程仅写 ~14 块（< 5 ms）**！

当某天第一次向未初始化的块组 `g` 申请块或 Inode 时，内核在 WAL 事务内透明补清位图并摘掉 `UNINIT` 标签：

```cpp
void ensure_group_block_bitmap_wal_locked(u32 group) {
    if ((g_gdt[group].flags & BG_BLOCK_UNINIT) != 0) {
        journal::log_write(g_gdt[group].block_bitmap_blk, g_zero_blk);
        g_gdt[group].flags &= ~BG_BLOCK_UNINIT;
        flush_group_desc_wal_locked(group);
    }
}
```

Inode 表同理：读取未清零区域时 `read_disk_inode_locked()` 直接内存清零返回（零磁盘 I/O）；写入时 `write_disk_inode_wal_locked()` 把 `[itable_zeroed_blks, tbl_blk_off)` 之间的前导块写入全零并推进 `itable_zeroed_blks`。

### 3.2 WAL 事务内的「读己所写」（`read_meta_blk` + `journal::read_staged`）

WAL（Write-Ahead Logging，与数据库事务日志完全同源）会把一个操作涉及的多次元数据修改（改位图、写 Inode、改目录块）先暂存到日志缓冲区，最后原子提交（`journal::commit_tx()`），防止中途断电把文件系统写坏。但同一事务内可能连续分配两块：第二次读位图若直接去读硬盘，会读到尚未刷盘的旧位图导致重复分配！因此 `lesson-11` 在 `kernel/fs/journal.cpp` 增加 `journal::read_staged()`，由 `read_meta_blk()` 优先命中当前事务暂存副本，保证事务内强一致。

### 3.3 Extent Tree 查找、相邻合并与 `depth 0 -> 1` 树分裂

`extent_array_lookup()` 在有序区间数组上二分查找物理块；`extent_array_insert()` 在插入 `(logical_blk, phys_blk)` 时优先尝试与前/后相邻区间合并：

```cpp
// 顺序写最常见路径：逻辑块号与物理块号都恰好衔接，且未超 32768 块上限 -> O(1) 合并！
if (pos > 0) {
    MiniExtent &prev = exts[pos - 1];
    if (prev.logical_blk + prev.len == logical_blk &&
        prev.phys_blk + prev.len == phys_blk && prev.len < MAX_EXTENT_LEN) {
        ++prev.len;
        ++g_ext_coalesces;
        return true;
    }
}
```

当随机/稀疏写入把 `DiskInode` 内联的 4 条 `MiniExtent` 填满时，`extent_insert_wal_locked()` 自动向块分配器要一块 4 KiB `ExtentBlock` 作为叶子，把 4 条内联区间搬进叶子（容量瞬间暴涨到 `255` 条），将 `di.eh.depth` 从 `0` 升为 `1` 并在根节点改存 `MiniExtentIdx`。若叶子再被填满 255 条，则按 `mid = entries / 2` 对半分裂成左右两叶，把右叶索引插回根部，最大可容纳 $4 \times 255$ 段高度碎片化区间。

### 3.4 局部性聚合与 Orlov 子目录扩散

在 `alloc_block_wal_locked()` 中，扫描位图时按 **64 位整数（`u64`）** 一次跳过 64 个已满块（`if (words[w] == ~0ULL) continue;`）。创建普通文件时优先留在父目录所在块组（`pref_grp = parent_grp`）以最大化连续分配与 Extent 合并；创建子目录时则采用 Linux **Orlov 策略**（`pref_grp = (parent_grp + 1) % num_groups`）把不同目录树打散到不同块组，避免 0 号块组拥挤。

---

## 4. 工程踩坑与设计权衡

1. **64 GiB 磁盘 419 万 Inode 格式化 30 秒卡顿**：最初同步清零所有块组时，向虚拟盘连续写 13 万个零块导致启动直接假死。引入 `BG_BLOCK_UNINIT | BG_INODE_UNINIT` + `itable_zeroed_blks` 水位线后，格式化写入从 13 万+ 块锐减至 **~14 块**，耗时降至 < 5 ms。
2. **2~4 MiB 迷你测试盘的元数据比例自适应**：自动化测试 `make test-p6` 只建 2~4 MiB 小镜像，若死板地每组划 256 块（1 MiB）当 Inode 表会吃光可用空间。`format_disk()` 在磁盘不足一个块组时自动按 `usable_total / 64` 缩放 `itable_blks`（最低 8 块 = 256 Inode），一套代码同时通吃 2 MiB 测试盘与 64 GiB 生产盘。
3. **为什么不直接在函数里定义 `u8 buf[4096]`？（内核栈陷阱）**：普通应用程序每个线程有 8 MiB 栈空间，随手在栈上开几个 4 KiB 数组毫无压力；但操作系统内核每个线程栈只有固定 **16 KiB**，放两三个 4 KiB 缓冲就会直接溢出踩坏相邻内核内存！因此 `minifs.cpp` 把 6 个 4 KiB 临时缓冲（`g_blk_buf`、`g_ext_buf` 等）全部放到静态全局区，由 `g_fs_lock` 串行保护，严格通过 `-Wframe-larger-than=2048` 检查。
4. **目录同样接入 Extent Tree**：早期目录限制只能占 1 块（最多 64 个文件），本课改为统一走 `dir_block_count(di)` + `extent_lookup_locked()`，目录可随文件数自动按需扩展。

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 符号 / 机制 | Linux 6.x 对应源码与符号 | 核心异同 |
| :--- | :--- | :--- |
| `MiniSuperblock` / `GroupDesc` | `fs/ext4/ext4.h` (`ext4_super_block`, `ext4_group_desc`) | 同为 128 MiB/组几何（4 KiB 块）；Linux 额外提供元数据 CRC32C 校验和与 `flex_bg` |
| `BG_BLOCK_UNINIT \| BG_INODE_UNINIT` + `itable_zeroed_blks` | `EXT4_BG_BLOCK_UNINIT \| EXT4_BG_INODE_UNINIT` + `bg_itable_unused` (`fs/ext4/ialloc.c`) | Linux 还有 `ext4lazyinit` 后台线程慢慢清零，`minifs-v3` 在首次写时按需清零 |
| `ExtentHeader (0xF30A)` / `extent_insert_wal_locked()` | `fs/ext4/extents.c` (`ext4_ext_header`, `ext4_ext_insert_extent`, `ext4_ext_split`) | 魔数完全一致；Linux 支持最深 5 层树与 48 位物理块号，`minifs-v3` 为 depth 0/1 与 64 位块号 |
| `alloc_block_wal_locked()` / Orlov 子目录扩散 | `fs/ext4/mballoc.c`、`fs/ext4/ialloc.c` (`find_group_orlov`) | Linux 采用多块 Buddy 预分配与复杂负载均衡，`minifs-v3` 用简洁轮转呈现核心思想 |
| `g_inode_ht[256]` / `load_vfs_inode_locked()` | `fs/inode.c` (`inode_hashtable`, `iget_locked`) | 均按活跃文件数动态缓存；Linux 配合 RCU 与内存回收器（shrinker）自动淘汰冷 Inode |
| `read_meta_blk()` + `journal::read_staged()` | `fs/jbd2/transaction.c`（统一 `buffer_head` 缓存） | 目的完全相同：保证同一日志事务内后续读取能看到未提交的最新元数据 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验
```bash
git checkout lesson-11
git diff --stat lesson-10..lesson-11
make clean && make build && make test-p6
```
观察 `test-p6` 中两个核心验证用例：
- `ext_seq.bin` 顺序写入 6 页 → 自动合并为 1 条 `MiniExtent`（`ExtMerge >= 5`）；
- `ext_frag.bin` 在逻辑页 `0, 2, 4, 6, 8, 10` 稀疏写入 → 撑爆 4 条内联槽位触发 `depth 0 -> 1` 树分裂（`ExtSplit >= 1`），清空全部 Page Cache 后从磁盘精准回读。
进入 `make shell` 执行 `df`，可直观看见 `Groups`、`Inodes`、`ExtMerge` 与 `ExtSplit`。

### GDB 观察点
```gdb
# 终端 1 运行 make debug，终端 2 连接 target remote :1234
b fs::(anonymous namespace)::format_disk
b fs::(anonymous namespace)::extent_insert_wal_locked
c
# 在 ext_frag.bin 触发 depth 0 -> 1 提升时查看 Extent 树头与计数器：
p di.eh
p g_ext_coalesces
p g_ext_tree_splits
```

### 思考题
1. 如果在 `extent_insert_wal_locked()` 执行 `depth 0 -> 1` 提升时，新叶子块 `leaf_blk` 刚写进 WAL 缓冲区，事务还未 `commit_tx()` 机器就突然断电，重启后 `journal::replay()` 如何确保 `DiskInode` 不会指向半初始化的脏块？
2. `minifs-v3` 当前最高支持 `depth = 1`（4 个根索引 × 255 条叶子区间）。试计算在「最坏全碎片（每条 `len = 1`）」与「最佳全连续（每条 `len = 32768`）」两种极端下，单个文件最大分别能存多大？
3. 在 `write_disk_inode_wal_locked()` 中，为什么必须顺手把 `[itable_zeroed_blks, tbl_blk_off)` 区间内的所有前导块也补零，而不能只清零当前 `tbl_blk_off` 这一块？
