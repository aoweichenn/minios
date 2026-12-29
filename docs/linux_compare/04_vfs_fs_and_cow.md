# 04. VFS、ext4 WAL、CoW 快照与 OverlayFS 对照：`minios` vs Linux 6.x

## 核心机制一对一映射

| 机制 | `minios` 实现位置 | Linux 6.x 对应源码 | 关键原理与差异 |
| :--- | :--- | :--- | :--- |
| **VFS 四层抽象与挂载树** | `kernel/include/fs/vfs.hpp`、`kernel/src/fs/vfs.cpp` | `fs/super.c`, `fs/inode.c`, `fs/dcache.c`, `fs/namespace.c` | 完整实现 `Superblock` / `Inode` / `Dentry` / `File` 四层解耦与多文件系统挂载点切换 (`/`, `/proc`, `/mnt`, `/overlay`, `/cow`)。 |
| **Dcache RCU-walk 无锁路径查找** | `kernel/src/fs/vfs.cpp` (`lookup_child`) | `fs/namei.c` (`walk_component`, `unlazy_walk`) | 热路径在 `RcuReadGuard` + `Dentry::d_seq` `SeqLock` 校验下零锁零原子写命中 Dcache，并支持 Negative Dentry 缓存不存在路径；冲突或未命中时退化到加锁慢路径。 |
| **ext4 风格 `minifs-v3` + JBD2 WAL** | `kernel/src/fs/minifs.cpp`、`kernel/src/fs/journal.cpp` | `fs/ext4/extents.c`, `fs/ext4/balloc.c`, `fs/jbd2/` | 128 MiB Block Groups、`BG_BLOCK_UNINIT | BG_INODE_UNINIT` 懒初始化支持 64 GiB 磁盘秒级格式化、Extent Tree (`0xF30A`) 合并与深度分裂、CRC32 两阶段 WAL 事务与掉电故障注入 Replay。 |
| **CoW 文件系统与瞬时快照 (`cowfs`)** | `kernel/src/fs/cowfs.cpp` | `fs/btrfs/ctree.c`, `fs/btrfs/transaction.c` | 永不原地覆写已提交块；双槽交替 Superblock 根指针原子提交 (`generation` 递增)；$O(1)$ 零拷贝快照 (`create_snapshot`)、零拷贝文件克隆 (`reflink`) 与一键原子回滚 (`rollback_snapshot`)。 |
| **OverlayFS + `O_DIRECT` + 预读 (`readahead`)** | `kernel/src/fs/overlayfs.cpp`、`kernel/src/fs/page_cache.cpp`、`kernel/src/fs/vfs.cpp` | `fs/overlayfs/copy_up.c`, `mm/readahead.c`, `fs/iomap/direct-io.c` | 只读 `lowerdir` + 可写 `upperdir` + Copy-Up + Whiteout；`O_DIRECT` 冷读不填充页缓存，命中脏页先回写，直接写成功后更新已有缓存和共享映射；顺序读自动触发 `1 -> 2 -> 4` 页自适应预读窗口。 |
