# 第 06 课：四层 VFS、RCU-walk、Page Cache、持久化 `minifs`+WAL 与 OverlayFS

> - **Git 标签**：`lesson-06`（基准对比：`git diff lesson-05..lesson-06`）
> - **核心文件**：`kernel/fs/include/fs/{vfs,page_cache,journal}.hpp`、`kernel/fs/{vfs,page_cache,journal,tmpfs,procfs,minifs,overlayfs}.cpp`、`kernel/drivers/virtio_blk.cpp`、`scripts/test_phase6.sh`
> - **对标 Linux 6.x 源码**：`fs/{super,inode,dcache,namei,namespace}.c`、`mm/filemap.c`、`fs/ext2/`、`fs/jbd2/{transaction,commit,recovery}.c`、`fs/overlayfs/{copy_up,namei}.c`、`drivers/block/virtio_blk.c`
> - **本课验收命令**：`make test-p6`（连续启动 2 次 QEMU 共享同一 `build/disk_phase6.img`，验证真实 VirtIO-Blk 跨重启持久化与 WAL 断电重放恢复）

---

## 1. 为什么需要这一层？（问题与架构）

没有统一抽象时，每增加一种存储介质（内存盘、`/proc` 伪文件、块设备磁盘、分层容器镜像，乃至后续的 Pipe、Socket、Epoll）都要让上层调用者写一套独立接口。Linux 的解法是经典的**四层 VFS 对象模型**，把“已挂载实例”、“文件实体”、“目录路径名”、“打开会话”彻底正交解耦：

```mermaid
flowchart TD
    FDT["FdTable (fd -> File*, MAX_FDS=64)"] --> F["Layer 1: File (offset / flags / FileOps)"]
    F --> D["Layer 2: Dentry (name / parent / Atomic Inode* / SeqLock d_seq / mounted)"]
    D -->|"RCU-walk / REF-walk (128 桶 Dcache)"| I["Layer 3: Inode (ino / type / size / nlink / InodeOps / cached_pages)"]
    I -->|"g_page_cache_fops"| PC["Unified Page Cache (4 KiB CachedPage + 全局 LRU)"]
    I --> SB["Layer 4: Superblock"]
    SB --> T["/ (tmpfs)"]
    SB --> P["/proc (procfs)"]
    SB --> M["/mnt (minifs + JBD2 WAL -> VirtIO-Blk)"]
    SB --> O["/overlay (overlayfs = /lower RO + /upper RW)"]
```

这四层分工解决了四个经典操作系统难题：
1. **硬链接与目录分离**：文件名属于 `Dentry`，文件本体与数据块属于 `Inode`；同一 `Inode` 可被多个 `Dentry` 引用（`nlink >= 2`），删除其中一个文件名只减 `nlink` 而不破坏数据。
2. **多进程独立读写偏移**：两个进程打开同一文件共享 `Dentry`/`Inode`，但各持独立 `File`（各自维护 `offset` 与 `flags`）。
3. **无锁高并发路径解析**：路径解析是全内核最热路径之一，`Dentry` 内嵌 `sync::SeqLock d_seq`，配合 `sync::rcu::ReadGuard` 实现零锁、零引用计数原子写的 **RCU-walk**。
4. **跨重启崩溃一致性与容器分层**：底层 `minifs` 经由 **Page Cache → WAL 预写日志 → VirtIO-Blk DMA** 落盘；上层 `overlayfs` 在 VFS 之上叠出 Docker 镜像的 Copy-Up 与 Whiteout 语义。

---

## 2. 核心数据结构与协议/磁盘布局

### 2.1 四层 VFS 对象（`kernel/fs/include/fs/vfs.hpp`）

- **`Superblock`**：`fs_type[24]`、`Dentry *root`、`sync_fs` 回调与 `fs_priv`。
- **`Inode`**：`ino`、`InodeType`（`Regular`/`Directory`/`CharDev`/`Pipe`/`Socket`/`Epoll`）、`size`、`nlink`、`InodeOps *iops`（`lookup`/`create`/`mkdir`/`unlink`/`link`/`readdir`/`read_page`/`write_page`/`truncate`）、`FileOps *fops`（`read`/`write`/`poll`/`sync`/`close`），以及内嵌的 Page Cache 链表头 `lib::ListHead cached_pages`。
- **`Dentry`**：`name[64]`、`parent`、`lib::Atomic<Inode *> inode`（**`nullptr` 即 Negative Dentry 负缓存**，避免反复穿透到底层磁盘查找不存在文件）、`lib::Atomic<Superblock *> mounted`（挂载点跳转入口）、`sync::SeqLock d_seq`。
- **`CachedPage`**（`page_cache.hpp`）：`(inode, page_index, data_pa, dirty, refcount)`，通过 `inode_link` 挂在 `Inode::cached_pages`，同时通过 `lru_link` 挂在全局 `g_lru_list` 参与 LRU 淘汰。

### 2.2 硬件背景：磁盘扇区、块、Page Cache 与 VirtIO DMA

对于零硬件背景的读者，先把“数据从程序落到硬盘”涉及的几个底层概念用大白话拆开：
- **扇区（512 B）与块（4 KiB）**：真实硬盘最小按 512 字节（1 个扇区）寻址；操作系统为了和内存页大小（4 KiB）对齐，把连续 **8 个扇区打包成 1 个 4 KiB 文件系统块（`BLOCK_SIZE = 4096`）** 统一管理。
- **为什么要有 Page Cache？**：硬盘读写比内存慢成千上万倍。内核在内存里划出一片“热数据缓存区”（Page Cache），读文件先查内存缓存，写文件先改内存页并标 `dirty = true`，等内存紧张（LRU 淘汰）或主动 `fsync()` 时再批量刷盘。
- **什么是 MMIO、DMA 与 Virtqueue？**：CPU 不能直接伸手拧硬盘开关，主板把外设控制寄存器伪装成一段特殊物理地址（**MMIO，内存映射 I/O**），如 QEMU `virt` 平台的 `0x10001000 .. 0x10008000`——往这些地址写数字就像按设备按钮。为了避免 CPU 逐字节搬运 4 KiB 数据，硬件支持 **DMA（直接内存访问）**：CPU 在内存里填好一张环形“快递派单表”（**Virtqueue**），再按一下门铃寄存器（`REG_QUEUE_NOTIFY`），磁盘控制器就自己把数据直接搬进/搬出内存，完成后把回执放进 `Used` 环！

`drivers/virtio_blk.cpp` 扫描上述 MMIO 槽位，匹配魔数 `VIRTIO_MAGIC = 0x74726976U`（`"virt"`）与 `REG_DEVICE_ID == 2`（兼容 v1 Legacy PFN 与 v2 Modern Split Queue）。每次 4 KiB 读写用 3 段串联描述符下达 DMA 订单：
`desc[0]`（只读 `VirtioBlkReq` 16B：写明读 `BLK_T_IN`/写 `BLK_T_OUT` 与起始扇区号 `block_no * 8`）→ `desc[1]`（4 KiB 物理缓冲 `g_dma_buf`，读盘时加 `DESC_F_WRITE` 允许硬件写入）→ `desc[2]`（1B 回执 `g_req_status`，成功时硬件写回 `0`）。

### 2.3 `minifs` 磁盘布局与 WAL 日志结构（4 KiB 块）

```text
Block 0          | Blocks 1 .. 32 (128 KiB) | Blk 33  | Blk 34  | Blks 35 .. 42 | Blks 43 .. N
MiniSuperblock   | WAL Journal (JBD2)       | IBitmap | BBitmap | Inode Table   | Data Blocks
("MINI"=0x4D494E49)                         | (256 ino)|(32K blk)| (256 x 128B) | (blk 200 留作测试)
```

- **`DiskInode`（`static_assert(sizeof == 128)`）**：32 个/块，含 `direct[12]` 直接块指针与 1 个 `indirect` 一级间接块指针（1024 个 `u32` 块号），单文件容量 $12 \times 4\text{ KiB} + 1024 \times 4\text{ KiB} = 4144\text{ KiB}$。
- **`DiskDirEntry`（`static_assert(sizeof == 64)`）**：`ino`、`type`、`name_len`、`name[58]`，每块容纳 64 条目录项。
- **WAL 日志区（`kernel/fs/journal.cpp`）**：Block `g_jstart` 存放 `JournalSuperblock`（魔数 `JOURNAL_MAGIC = 0x4A424432U` `"JBD2"`）；事务区自 `g_jstart + 1` 起依次写入：`TxHeader`（`"TXHD"`，记录 `seq`、`block_count` 与最多 `MAX_TX_BLOCKS = 16` 个 `target_blocks[]`）→ `K` 个 4 KiB 元数据镜像块 → `TxCommit`（`"TXCM"`，携带覆盖 `TxHeader` 与全部镜像块的 **CRC32 校验和**）。

---

## 3. 关键代码逐段精读

### 3.1 RCU-walk 无锁路径查找与挂载点穿越（`kernel/fs/vfs.cpp`）

```cpp
Dentry *dcache_lookup_rcu(Dentry *parent, const char *name) {
    usize bucket = dcache_hash(parent, name);
    sync::rcu::ReadGuard rcu_guard;
    for (lib::ListHead *cur = g_dcache_buckets[bucket].next;
         cur != &g_dcache_buckets[bucket]; cur = cur->next) {
        Dentry *d = lib::container_of(cur, &Dentry::hash_link);
        u64 seq = d->d_seq.read_begin();
        bool match = (d->parent == parent && strcmp(d->name, name) == 0);
        if (d->d_seq.read_retry(seq)) {
            return nullptr; // 遇并发修改，优雅退化到加锁 REF-walk
        }
        if (match) {
            g_rcu_hits.fetch_add(1, lib::MemoryOrder::Relaxed);
            return d;
        }
    }
    return nullptr;
}
```

`lookup_child()` 执行三级查找流水线：**RCU-walk 快路径** → 失败则降级到持 `g_dcache_lock` 的 **`dcache_lookup_ref()`** → 未命中则调用底层 `dir_ino->iops->lookup()` 并缓存新 `Dentry`（哪怕返回 `nullptr` 也插入为 Negative Dentry）。每走一步都调用 `follow_mount(d)` 循环读取 `d->mounted.load(Acquire)`，从而无感跨越 `/` → `/proc`、`/mnt`、`/overlay` 挂载边界。

### 3.2 Page Cache 与 LRU 脏页回写（`kernel/fs/page_cache.cpp`）

`g_page_cache_fops` 让 `tmpfs` 与 `minifs` 共享同一套缓冲读写逻辑：`pc_file_read`/`pc_file_write` 按 `page_idx = offset >> PAGE_SHIFT` 调用 `page_cache::get_page()`。命中时将其移至 `g_lru_list` 头部（MRU）并递增 `cp->refcount`；未命中时从 Buddy 分配 4 KiB 零页并经 `inode->iops->read_page()` 载入。当 `g_cached_pages >= g_max_pages`（默认 64）时，`evict_one_lru_locked()` 从 `g_lru_list.prev` 反向扫描第一个 `refcount == 0` 的页面；若是脏页，**先释放 `g_pc_lock` 再执行慢速块设备回写**，避免持关中断自旋锁做磁盘 I/O。

### 3.3 WAL 三阶段提交与掉电重放（`kernel/fs/journal.cpp`）

`minifs` 的每次元数据变更（分配块/Inode、更新目录项、写回 `DiskInode`）均包裹在 `journal::begin_tx()` → `log_write()` → `commit_tx()` 中。`log_write()` 会自动**合并同一事务对同一目标块的重复修改**；`commit_tx()` 严格按顺序落盘：
1. **Phase 1（写日志镜像）**：将 `TxHeader` 写入 `g_jstart + 1`，所有脏元数据块写入 `g_jstart + 2 .. + 1 + count`，同步累计 CRC32。
2. **Phase 2（持久化原子点）**：写入含最终 `~crc` 的 `TxCommit` 块到 `g_jstart + 2 + count`。**此块落盘前掉电 = 事务未发生；此块落盘后掉电 = 事务已永久提交。**
3. **Phase 3（Checkpoint 与清日志）**：把各镜像块写回 `g_tx_targets[i]` 真实位置，全部成功后清零 `g_jstart + 1` 并递增 `JournalSuperblock::seq`。

下次挂载 `minifs` 时先调用 `journal::replay()`：若发现完整且 CRC32 校验通过的 `TxHeader` + 数据块 + `TxCommit`，即幂等地重放到目标块；若 CRC32 不匹配（提交前掉电导致的半截事务），直接清零日志头丢弃。

### 3.4 OverlayFS 的 Copy-Up 与 Whiteout（`kernel/fs/overlayfs.cpp`）

`ovl_lookup()` 遵循严格的容器联合视图优先级：
1. 先查 `upper/.wh.<name>`：**存在 Whiteout 则直接返回 `nullptr`**，逻辑隐藏只读底层文件；
2. 再查 `upper/<name>`，命中则构造 `is_upper = true` 的包装 Inode；
3. 最后回退到 `lower/<name>`（`is_upper = false`）。

当对 `is_upper == false` 的文件调用 `ovl_file_write()` 或 `ovl_truncate()` 时，触发 **`copy_up()`** 将整个文件从 `/lower` 复制到 `/upper` 再重定向写入，确保只读镜像层纤尘不染；`ovl_unlink()` 删除 `lower` 文件时则绝不触碰 `/lower`，仅在 `/upper` 创建空文件 `.wh.<name>`。

---

## 4. 工程踩坑与设计权衡

1. **WAL 崩溃注入的精确时序设计**：仅靠“正常关机重挂载”无法证明 WAL 有效。我们在 `virtio_blk` 预埋了 `set_crash_after_writes(4)` 故障注入器：单块事务需写 `TxHeader`(1) + `Data`(2) + `TxCommit`(3) 后才开始 Checkpoint(4)，第 4 次写瞬间返回 `false` 模拟断电。此时目标块 200 仍保留旧字节 `0x11`，调用 `journal::replay()` 后自动恢复为新字节 `0x99`，零猜测地证明了原子提交点。
2. **VirtIO DMA 内存屏障（为什么必须写 `fence_iorw_iorw()`）**：现代 CPU 为了加速会先把写内存操作暂存在私有写缓冲里，或者乱序执行指令。如果 CPU 还没把快递单（`g_avail->ring`）真正刷到主内存，就先按下了硬件门铃（`REG_QUEUE_NOTIFY`），磁盘 DMA 引擎就会读到过期的垃圾数据！因此更新描述符、更新 `g_avail->idx`、按门铃之间必须插入 `arch::fence_iorw_iorw()`（硬件同步栅栏），强迫所有内存写先对设备可见。
3. **内核栈仅有 16 KiB，禁止在栈上放 4 KiB 局部数组**：和普通桌面程序动辄 8 MiB 的调用栈不同，操作系统每个线程的内核栈固定只有 **16 KiB**（`KSTACK_SIZE`），且没有自动扩容——栈溢出就会默默踩烂相邻内核结构！`lesson-06` 初期在 `alloc_block_wal_locked()`、`vfs.cpp` 和 `minifs.cpp` 中直接在栈上开了多个 `u8[4096]` 局部变量，下一课启用 `-Wframe-larger-than=2048` 编译器硬约束后立即暴露并全部迁至锁保护的静态区或堆内存。
4. **`evict_one_lru_locked()` 解锁回写的权衡**：回写脏页前必须先 `unlink()` 并解锁 `g_pc_lock`，否则在 SMP 下持关中断锁等待 VirtIO-Blk 轮询会阻塞时钟中断并放大锁竞争。

---

## 5. 与真实 Linux 6.x 内核源码对照

| `minios` 模块与符号 | 真实 Linux 6.x 对应源码与符号 | 核心一致性与教学简化 |
| :--- | :--- | :--- |
| `fs::{Superblock,Inode,Dentry,File}` (`vfs.hpp`) | `struct super_block` / `inode` / `dentry` / `file` (`include/linux/fs.h`, `dcache.h`) | 完整保留四层职责与 `InodeOps`/`FileOps` 虚表分离 |
| `dcache_lookup_rcu()` + `Dentry::d_seq` | `fs/namei.c` (`walk_component`, `unlazy_walk`) & `fs/dcache.c` (`__d_lookup_rcu`) | 同样采用 RCU 读临界区 + 每 dentry SeqLock 校验 + 冲突退化 REF-walk |
| `page_cache::{get_page,shrink_lru,sync_inode}` | `mm/filemap.c` (`filemap_get_folio`)、`mm/vmscan.c`、`fs/fs-writeback.c` | 用每 Inode 链表替代 XArray，保留统一 Page Cache 与全局 LRU 回写语义 |
| `journal::{begin_tx,log_write,commit_tx,replay}` | `fs/jbd2/{transaction,commit,recovery}.c` | 同样使用 `JBD2` 预写日志、CRC32 Commit Block 与开机重放；简化为单活跃事务槽 |
| `overlayfs.cpp` (`copy_up`, `.wh.<name>`) | `fs/overlayfs/{copy_up,namei,readdir}.c` | 完整复刻 Copy-Up 与 Whiteout（Linux 使用 0/0 字符设备白化节点，本课用 `.wh.` 前缀文件便于肉眼观察） |
| `drivers::virtio_blk::do_virtio_io()` | `drivers/block/virtio_blk.c` (`virtblk_add_req`) | 标准 3 描述符链（Header/Data/Status），同步轮询 `Used` 环替代中断异步完成 |

---

## 6. 动手实验、GDB 观察点与思考题

```bash
# 1. 检出本课并查看相对第 5 课的完整增量
git checkout lesson-06
git diff --stat lesson-05..lesson-06

# 2. 运行双次启动持久化 + WAL 掉电恢复验收测试
make clean && make build && make test-p6

# 3. 挂载 GDB 观察 RCU-walk、WAL 提交点与 OverlayFS Copy-Up
make debug
# 另一终端：
riscv64-unknown-elf-gdb build/kernel.elf -ex "target remote :1234" \
  -ex "b fs::journal::commit_tx" \
  -ex "b fs::journal::replay" \
  -ex "b fs::page_cache::shrink_lru" \
  -ex "c"
```

**思考题**：
1. 在 `dcache_lookup_rcu()` 中，如果去掉 `d->d_seq.read_retry(seq)` 只保留 `sync::rcu::ReadGuard`，在并发 `unlink`/`rename` 场景下会出现什么致命错误？
2. 如果 `set_crash_after_writes(3)`（把断电提前到 `TxCommit` 写入本身失败）而非 `4`，`journal::replay()` 会如何处理？为什么 CRC32 对防止磁盘乱序写或扇区撕裂至关重要？
3. 若进程先以 `O_RDONLY` 打开 `/overlay/base.txt`（指向 `lower`），随后另一进程写入 `/overlay/base.txt` 触发 `copy_up()`，两个已打开的 `File*` 看到的数据一致性该如何设计？对比 Linux `overlayfs` 的 `ovl_real_fdget()` 是怎么做的。
