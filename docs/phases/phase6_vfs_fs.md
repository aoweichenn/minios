# Phase 6 深度解析：4 层 VFS、RCU-walk、Page Cache、持久化 `minifs`、WAL 崩溃恢复与 OverlayFS

> **Git 标签**：`phase-6` | **验收命令**：`make test-p6`（连跑 2 次 QEMU 启动验证真实 VirtIO-Blk 跨重启持久化！）

---

## 一、Linux 4 层 VFS 抽象与挂载树 ([vfs.hpp](file:///Users/aoweichen/demos/stus/cpps/base/os/kernel/fs/include/fs/vfs.hpp))

```text
  FdTable (fd -> File*)
     │
     ▼
  File        ── 打开会话状态 (offset / flags / FileOps: 统一普通文件、/proc、Pipe、Socket、Epoll!)
     │
     ▼
  Dentry      ── 路径树节点 (name / parent / Atomic<Inode*> / mounted_sb / SeqLock d_seq)
     │           ├── Dcache 哈希表: RCU-walk 无锁快路径 + REF-walk 慢路径
     │           └── inode == nullptr => Negative Dentry (负缓存)
     ▼
  Inode       ── 唯一文件实体 (ino / type / size / nlink / InodeOps / Page Cache 链表)
     │
     ▼
  Superblock  ── 已挂载文件系统实例: "/" (tmpfs), "/proc" (procfs), "/mnt" (minifs), "/overlay" (overlayfs)
```

---

## 二、五大核心机制与真实 Linux 对照

1. **Dcache RCU-walk 无锁路径查找 (`kernel/fs/vfs.cpp`)**
   - `dcache_lookup_rcu()` 进入 `sync::rcu::ReadGuard`，先 `d_seq.read_begin()` 读出偶版本号，比较 `parent` 与 `name`，再 `d_seq.read_retry()` 校验期间无并发修改——全程零锁、零引用计数原子写；遇并发冲突自动退化到 `dcache_lookup_ref()`。
   - **Linux 对照**：`fs/namei.c` (`walk_component`, `unlazy_walk`)、`fs/dcache.c`。
2. **统一 Page Cache + LRU 淘汰与回写 (`kernel/fs/page_cache.cpp`)**
   - `g_page_cache_fops` 屏蔽底层存储差异：`read`/`write` 读写 4 KiB `CachedPage`，脏页打 `dirty` 标记，由 `fsync` 或 LRU 水位淘汰时回写到 `inode->iops->write_page()`。
   - **Linux 对照**：`mm/filemap.c`、`mm/vmscan.c`。
3. **类 ext2 持久化文件系统 `minifs` (`kernel/fs/minifs.cpp`)**
   - 磁盘布局：`Superblock (Blk 0)` | `WAL Journal (Blk 1..32)` | `Inode Bitmap (33)` | `Block Bitmap (34)` | `Inode Table (35..42, 256×128B)` | `Data Blocks (43..N)`；支持 12 个直接块 + 1 个一级间接块（单文件最大 4+ MiB）。
   - **Linux 对照**：`fs/ext2/`、`drivers/block/virtio_blk.c`。
4. **WAL 预写日志与断电故障注入恢复 (`kernel/fs/journal.cpp`)**
   - 严格三阶段提交：先将 `TxHeader` + 元数据块写入日志区 → 写入带 **CRC32 校验**的 `TxCommit`（持久化原子点）→ 再 Checkpoint 写回真实块位置。
   - `make test-p6` 通过 `virtio_blk::set_crash_after_writes(4)` 精确在 `TxCommit` 落盘后、Checkpoint 前注入掉电，验证开机 `journal::replay()` 自动重放恢复 100% 一致数据！
   - **Linux 对照**：`fs/jbd2/transaction.c`、`fs/jbd2/commit.c`、`fs/jbd2/recovery.c`。
5. **迷你 OverlayFS 联合挂载 (`kernel/fs/overlayfs.cpp`)**
   - 挂在 `/overlay` 合并只读 `/lower` 与可写 `/upper`：读优先查 `upper` 回落 `lower`；写 `lower` 文件触发 **Copy-Up** 到 `upper`（不污染只读底层）；删除 `lower` 文件在 `upper` 写 `.wh.<name>` **Whiteout** 标记——这正是 Docker 镜像分层存储的内核本质！
   - **Linux 对照**：`fs/overlayfs/copy_up.c`、`fs/overlayfs/namei.c`。
