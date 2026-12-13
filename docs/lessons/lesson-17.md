# Lesson 17 · 专题 A 深化：CoW 写时复制文件系统（`/cow`）与 `O_DIRECT` / 顺序预读

> - **Git 标签**：`lesson-17`
> - **核心文件**：`kernel/fs/cowfs.cpp`、`kernel/fs/include/fs/cowfs.hpp`、`kernel/fs/vfs.cpp`、`kernel/fs/page_cache.cpp`、`kernel/fs/include/fs/vfs.hpp`
> - **对标 Linux 6.x 源码**：`fs/btrfs/ctree.c`、`fs/btrfs/transaction.c`、`fs/btrfs/reflink.c`、`fs/iomap/direct-io.c`、`mm/readahead.c`
> - **本课验收命令**：`make test-p6`（观察 `[topic-a] A3 CoW FS` 与 `[topic-a] A4 O_DIRECT + Sequential Readahead` 通过）；`make shell` 后执行 `mounts` 与 `ls /cow`

---

## 1. 为什么需要这一层？（从零看懂磁盘、Page Cache、DMA 与 CoW 范式）

如果你以前只写过应用层的 `fopen/fread`，先用三句大白话看懂底层存储的物理真相：

1. **磁盘比内存慢成千上万倍 → 为什么默认有 Page Cache？** CPU 读写内存只要几十纳秒，而读写硬盘/SSD 需要几十微秒甚至几毫秒。所以操作系统在内存里辟出一块大缓冲区叫 **Page Cache（页缓存）**，把读过的文件按 4 KiB 一页缓存在内存里。平时程序调 `read()` / `write()` 其实是跟内存打交道，由内核异步写回硬盘。
2. **什么是 DMA？为什么数据库反而要 `O_DIRECT` 绕过 Page Cache？** 硬盘把数据搬进内存时，不需要 CPU 傻傻地一个字节一个字节复制，而是由硬件控制器自己直接往物理内存里搬——这叫 **DMA（Direct Memory Access，直接内存访问）**。但普通缓冲 I/O 会先 DMA 进内核 Page Cache，再 `memcpy` 进用户程序缓冲（**二次拷贝**）。像 MySQL InnoDB / RocksDB 这类数据库自己在用户态已经维护了专属缓存池，如果再走内核 Page Cache，不仅同一份数据占两份内存，还会把操作系统里其他热点文件全挤出缓存！所以内核提供 **`O_DIRECT`** 标志：**完全绕过 Page Cache，直通底层块读写，零缓存污染**。
3. **顺序预读（Readahead）与写时复制（CoW）**：
   - 当程序顺序扫描大文件（第 0 页 → 第 1 页 → 第 2 页…）时，如果每次只同步读 1 页，CPU 大量时间在傻等硬盘；内核一旦侦测到顺序访问，就会自动把预读窗口按 **`1 → 2 → 4` 页**倍增，提前把后面的页搬进 Page Cache。
   - 传统 ext4 改写文件是**原地覆写（In-Place Update）**：直接改原来的磁盘块。万一写到一半断电，旧数据碎了、新数据没写完，只好靠 WAL 日志写两遍兜底，而且无法瞬间拍整卷快照。**Copy-on-Write（CoW，Btrfs/ZFS/APFS 核心思想）**则像“修书绝不在原页涂改”：**永远把改动写到全新空白块里，沿路径向上复制目录节点，最后只用一步操作把“总书签”从旧目录翻到新目录**！翻书签前断电，旧书 100% 完好；想拍整卷快照？只需把当前总书签钉住不动，耗时 $O(1)$、额外占用 **0 字节**！

```mermaid
flowchart TD
    SB["Dual-Slot Superblock (双槽总书签 g_sb_slots[0] / g_sb_slots[1])"]
    SB -->|"g_active_slot = 0 (gen=2, 被 snap1 钉住)"| R0["CowRoot gen=2 (refcount=2)"]
    SB -->|"g_active_slot = 1 (gen=3, 单步翻转后生效)"| R1["CowRoot gen=3 (refcount=1)"]

    R0 --> FN0["CowFileNode data.bin v1"]
    R1 --> FN1["CowFileNode data.bin v2 (克隆修改)"]
    R1 --> FN2["CowFileNode clone.bin (reflink零拷贝克隆)"]

    FN0 --> B0["Block 0 'AAAA' (ref=1 历史完好)"]
    FN0 --> B1["Block 1 'BBBB' (ref=3 三方共享)"]
    FN1 --> B2["Block 2 'COW_...' (ref=1 唯一新增块)"]
    FN1 --> B1
    FN2 --> B2
    FN2 --> B1
```

---

## 2. 核心数据结构与算法设计

### 2.1 CoW 文件系统不可变三层引用计数模型（`kernel/fs/cowfs.cpp`）

`cowfs` 挂载在 `/cow`，由严格不可变的三层结构组成（配置：`MAX_COW_BLOCKS = 256`、`MAX_FILE_BLOCKS = 16` 即单文件上限 64 KiB、`MAX_FILES_PER_ROOT = 32`、`MAX_SNAPSHOTS = 16`）：

```cpp
struct CowBlock {
    paddr_t pa = 0;        // Buddy 分配的 4 KiB 物理页帧；一旦提交永不原地改写
    u32 refcount = 0;      // 归零时立即 buddy::free_page(pa) 回收
};

struct CowFileNode {
    char name[64]{};
    u64 ino = 0;           // 从 g_next_ino = 5000 递增分配
    u64 size = 0;
    i32 blocks[16]{};      // 物理块池索引（-1 表示稀疏空洞）
    u32 refcount = 1;      // 被活跃根 + 历史快照共同引用
};

struct CowRoot {
    u64 generation = 0;    // 单调递增事务代际号（类似 Btrfs transid / ZFS txg）
    u32 refcount = 1;      // 活跃槽位 + 快照表共同引用
    usize num_files = 0;
    CowFileNode *files[32]{};
};
```

### 2.2 双槽交替超级块原子提交（Dual-Slot Superblock）

全局只保留两个根指针槽位 `g_sb_slots[2]` 和当前活跃槽号 `g_active_slot`（`0` 或 `1`）：
1. 任何变更（建文件、写数据、截断、`reflink`、回滚）都先调用 `clone_root_locked(old_root)` 构造 `generation = g_generation + 1` 的新根（未修改文件只递增 `CowFileNode::refcount`，不复制任何数据）；
2. 对被修改的文件克隆 `CowFileNode`，对被写入的块调用 `alloc_block_locked(init_src)` 分配全新 4 KiB 块、拷入旧数据再打补丁；
3. 调用 `commit_new_root_locked(new_root)`：释放备用槽 `next_slot = 1 - g_active_slot` 的陈旧根，写入新根指针，最后**单步翻转 `g_active_slot = next_slot`**。这正是 Btrfs/ZFS 无需 WAL 也能抗掉电的根本机制。

### 2.3 `O_DIRECT` 与顺序预读窗口状态机（`vfs.hpp` / `vfs.cpp` / `page_cache.cpp`）

- 在 `fs::open()` 标志中定义 `O_DIRECT = 0x4000`。
- 在每个打开文件对象 `struct File` 中维护两项顺序检测状态：
  - `u64 ra_last_page = ~0ULL`：上一次读取命中的页号；
  - `u32 ra_window = 0`：自适应预读窗口，连续命中 `page_idx == ra_last_page + 1` 时按 **`0 → 1 → 2 → 4` 页**指数增长；一旦发生随机跳读立即清零，避免随机 I/O 白白预读浪费带宽。

---

## 3. 关键代码逐段精读

### 3.1 `cow_file_write()` 写时复制事务（`kernel/fs/cowfs.cpp`）

```cpp
CowRoot *new_root = clone_root_locked(old_root);
CowFileNode *new_fn = clone_file_node_locked(old_root->files[idx]);
put_file_node_locked(new_root->files[idx]);
new_root->files[idx] = new_fn;

while (done < len) {
    i32 old_blk = new_fn->blocks[blk_idx];
    const void *init_src = (old_blk >= 0 && g_blocks[old_blk].pa != 0)
                               ? reinterpret_cast<const void *>(g_blocks[old_blk].pa)
                               : nullptr;
    i32 fresh_blk = alloc_block_locked(init_src); // 永不原地修改旧块！
    if (old_blk >= 0) {
        ++g_cow_splits;
        put_block_locked(old_blk); // 若快照/reflink仍在引用则保留，否则随旧根自然释放
    }
    new_fn->blocks[blk_idx] = fresh_blk;
    memcpy(reinterpret_cast<u8 *>(g_blocks[fresh_blk].pa) + blk_off, src + done, chunk);
    ...
}
commit_new_root_locked(new_root);
```

### 3.2 $O(1)$ 快照、`reflink` 克隆与一键回滚

- **瞬时快照 `create_snapshot(name)`**：只需 `++cur->refcount` 并记录 `g_snapshots[i].root = cur`，时间复杂度严格 $O(1)$，额外数据块分配 **0**。
- **零拷贝克隆 `reflink(src, dst)`**：`clone_file_node_locked()` 为目标文件分配新 inode，直接共享全部 `blocks[]` 并逐个递增块引用计数（0 字节数据拷贝），直到任一文件被写入时才对改动的那一块触发 CoW 分裂。
- **一键回滚 `rollback_snapshot(name)`**：调用 `clone_root_locked(g_snapshots[i].root)` 生成新代际副本再原子翻转 `g_active_slot`。刻意克隆根而非直接把快照指针塞进 `g_sb_slots`，既保证 `generation` 严格单调递增，又确保快照本身永远保持只读不可变。

### 3.3 `pc_file_read()` 的 `O_DIRECT` 旁路与自适应预读（`kernel/fs/vfs.cpp`）

```cpp
// 路径 A：O_DIRECT 完全跳过 page_cache::get_page()，直通底层 iops->read_page()
if ((file->flags & O_DIRECT) != 0 && ino->iops && ino->iops->read_page) {
    paddr_t tmp_pa = mm::buddy::alloc_page(/*zeroed=*/true);
    while (done < to_read) {
        ino->iops->read_page(ino, page_idx, reinterpret_cast<void *>(tmp_pa));
        memcpy(dst + done, reinterpret_cast<const u8 *>(tmp_pa) + page_off, chunk);
        ...
    }
    mm::buddy::free_page(tmp_pa);
    return static_cast<isize>(done);
}

// 路径 B：常规缓冲读 -> 命中/加载后按 1->2->4 窗口预取后续页进 Page Cache
if (page_idx != file->ra_last_page) {
    if (file->ra_last_page != ~0ULL && page_idx == file->ra_last_page + 1) {
        file->ra_window = (file->ra_window < 4)
                              ? (file->ra_window == 0 ? 1 : file->ra_window * 2)
                              : 4;
        page_cache::readahead(ino, page_idx + 1, file->ra_window);
    } else {
        file->ra_window = 0;
    }
    file->ra_last_page = page_idx;
}
```

`page_cache::readahead()` 会自动以文件总页数 `max_pages = (inode->size + PAGE_SIZE - 1) >> 12` 封顶，并跳过已缓存的页，防止无效磁盘读。

---

## 4. 工程踩坑与设计权衡

1. **CoW 不可变性与增量块计数精确校验**：`cowfs::run_selftests()` 用严格的物理块计数验证整套引用计数无泄漏：
   - 写入 8 KiB（2 块）→ `allocated_blocks == 2`；
   - `create_snapshot("snap1")` → 断言 `allocated_blocks` **严格 +0**；
   - 仅覆盖 Block 0 前 19 字节 → Block 0 触发 CoW（旧块留给快照、新分 1 块），Block 1 继续共享 → 断言 `allocated_blocks == 3`（**精确 +1 增量块**），且 `read_snapshot_file("snap1", ...)` 读出的依然是原始 `'A'`；
   - `reflink("data.bin", "clone.bin")` → 断言 `allocated_blocks` **严格 +0**，写 `clone.bin` 绝不影响原文件；
   - `rollback_snapshot("snap1")` → 活跃卷瞬间回到原始 `'A'`，中间被放弃的块由 `put_root_locked()` 级联归零释放。
2. **为何即便块引用为 1 也坚持不原地写？** 因为引用为 1 的块仍属于当前已提交的活跃槽位；一旦原地改写途中断电，旧槽位指向的块就损坏了。只有坚持“对已提交块绝不原地修改”，双槽切换才具备真正的掉电原子性。
3. **`O_DIRECT` 零缓存污染 vs `1 → 2 → 4` 预读的平衡**：
   - `vfs.cpp` 自检先调用 `page_cache::invalidate_inode(ino)` 清空目标文件缓存，再用 `O_RDONLY | O_DIRECT` 读 4 KiB，严格断言 `pc_after_direct.misses == pc_before.misses && cached_pages == pc_before.cached_pages`（**零缓存污染**）。
   - 随后用普通 `O_RDONLY` 顺序读 4 页：读 Page 0 时不盲目预读（尚未确认不是随机读）；连续读到 Page 1 时才开启窗口 `1` 预取 Page 2；读到 Page 2 时窗口翻倍至 `2` 预取 Page 3，既保护随机 I/O，又让顺序流立刻吃到预读红利。

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 符号 / 文件 | Linux 6.x 对应文件与符号 | 设计共性与教学简化 |
| :--- | :--- | :--- |
| `CowRoot` / `g_sb_slots[2]` (`cowfs.cpp`) | `fs/btrfs/ctree.h` (`btrfs_super_block`), `fs/btrfs/transaction.c` | 同为永不原地改写的 CoW 树 + 新代际根原子切换；真实 Btrfs 落盘多副本超级块并带 CRC32C/XXHASH 校验 |
| `cowfs::create_snapshot` | `fs/btrfs/ioctl.c` (`create_snapshot`) | 同为 $O(1)$ 钉住根指针实现瞬时快照 |
| `cowfs::reflink` | `fs/btrfs/reflink.c` (`btrfs_clone`, `FICLONE` ioctl) | 同为共享物理块引用计数、零拷贝克隆，写入时按块分裂 |
| `cowfs::rollback_snapshot` | `btrfs subvolume set-default` / ZFS `zfs rollback` | 原子切换活跃根指向历史快照 |
| `pc_file_read` (`O_DIRECT` 分支，`vfs.cpp`) | `fs/iomap/direct-io.c` (`iomap_dio_rw`) | 同为旁路 Page Cache 直通底层存储；Linux 真实路径还会直接将用户态物理页组 DMA 散列表（零内核临时页拷贝）并先刷出已有脏缓存 |
| `file->ra_window` + `page_cache::readahead` | `mm/readahead.c` (`ondemand_readahead`, `struct file_ra_state`) | 相同的按句柄顺序检测 + 窗口倍增策略；Linux 异步发起后台预读，不阻塞当前读返回 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验
1. 运行 Phase 6 存储测试，观察 CoW、O_DIRECT 与预读结果：
   ```bash
   make test-p6
   # 预期日志：
   # [topic-a] A3 CoW FS (B-Tree dual-slot gen=..., O(1) snap=1, reflink=1, rollback=1, cow_splits=...): PASS
   # [topic-a] A4 O_DIRECT (0 cache pollution) + Sequential Readahead (prefetched=... pages): PASS
   ```
2. 进入交互式 Shell 查看挂载表与 `/cow` 内容：
   ```bash
   make shell
   minios> mounts            # 确认 /cow (cowfs) 已挂载
   minios> ls /cow
   minios> cat /cow/data.bin
   ```

### GDB 单步观察点
```gdb
b fs::cowfs::create_snapshot
b fs::cowfs::cow_file_write
b fs::page_cache::readahead
# 在 cow_file_write 命中时打印 g_active_slot 与 g_generation，步过 commit_new_root_locked 后观察双槽 0<->1 翻转
```

### 思考题
1. 如果进程 A 先用普通缓冲写修改了 `/mnt/a.bin`（脏页还在 Page Cache 里没刷盘），紧接着进程 B 用 `O_DIRECT` 直接去读磁盘，为什么会读到旧数据？真实 Linux `iomap_dio_rw()` 在发起 `O_DIRECT` 读之前必须先做什么同步动作？
2. 在 `cowfs` 中，若用户把一个 100 MiB 的文件 `reflink` 克隆出 5 份，然后只修改克隆文件末尾 1 字节，为什么磁盘几乎不涨空间？但如果用户频繁对数据库文件做大量 4 KiB 随机覆盖写，CoW 文件系统相比原地写会遇到什么著名的性能退化（提示：碎片化与写放大）？
3. 为什么真实硬盘上的 `O_DIRECT` 通常要求用户缓冲区地址和读写长度都是 512B 或 4096B 对齐的？（提示：回想硬件 DMA 控制器按扇区搬运数据的特性。）
