#include <drivers/virtio_blk.hpp>
#include <fs/journal.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace fs {

namespace {

// On-disk ext2-like layout for `minifs` (4 KiB blocks):
//   Block  0       : MiniSuperblock
//   Blocks 1 .. 32 : WAL Journal (32 blocks = 128 KiB)
//   Block 33       : Inode Bitmap (1 block = up to 32768 inodes; we use 256)
//   Block 34       : Block Bitmap (1 block = up to 32768 blocks)
//   Blocks 35 .. 42: Inode Table  (8 blocks * 32 inodes/block = 256 inodes x 128 B)
//   Blocks 43 .. N : Data Blocks

constexpr u32 kMinifsMagic = 0x4D494E49U;  // "MINI"
constexpr u64 kBlkSuper = 0;
constexpr u64 kBlkJournal = 1;
constexpr u64 kJournalLen = 32;
constexpr u64 kBlkIbitmap = 33;
constexpr u64 kBlkBbitmap = 34;
constexpr u64 kBlkItable = 35;
constexpr u64 kItableBlocks = 8;
constexpr u64 kBlkDataStart = kBlkItable + kItableBlocks;  // 43
constexpr u32 kMaxInodes = 256;
constexpr usize kDirectBlocks = 12;

struct MiniSuperblock {
    u32 magic;
    u32 version;
    u64 total_blocks;
    u32 inode_count;
    u32 root_ino;
    u64 journal_start;
    u64 journal_blocks;
    u64 data_start;
};

struct DiskInode {
    u32 ino;
    u8 type;
    u8 pad[3];
    u32 nlink;
    u32 pad2;
    u64 size;
    u32 direct[kDirectBlocks];
    u32 indirect;  // Single-indirect block (holds 1024 u32 block numbers -> 4 MiB files)
    u8 reserved[48];
};

static_assert(sizeof(DiskInode) == 128, "DiskInode must be 128 bytes");
constexpr usize kInodesPerBlk = drivers::virtio_blk::kBlockSize / sizeof(DiskInode);  // 32

struct DiskDirEntry {
    u32 ino;
    u8 type;
    u8 name_len;
    char name[58];
};

static_assert(sizeof(DiskDirEntry) == 64, "DiskDirEntry must be 64 bytes");
constexpr usize kDentsPerBlk = drivers::virtio_blk::kBlockSize / sizeof(DiskDirEntry);  // 64

sync::IrqSpinLock g_fs_lock;
MiniSuperblock g_sb_disk{};
Inode* g_inode_cache[kMaxInodes]{};
Superblock* g_vfs_sb = nullptr;

u8 g_blk_buf[drivers::virtio_blk::kBlockSize];
u8 g_bmap_buf[drivers::virtio_blk::kBlockSize];
u8 g_imap_buf[drivers::virtio_blk::kBlockSize];

extern const InodeOps g_minifs_iops;

bool bit_get(const u8* bm, u32 idx) {
    return (bm[idx / 8] & (1U << (idx % 8))) != 0;
}

void bit_set(u8* bm, u32 idx) {
    bm[idx / 8] |= static_cast<u8>(1U << (idx % 8));
}

void bit_clear(u8* bm, u32 idx) {
    bm[idx / 8] &= static_cast<u8>(~(1U << (idx % 8)));
}

bool read_disk_inode_locked(u32 ino, DiskInode& out) {
    if (ino == 0 || ino >= kMaxInodes) {
        return false;
    }
    u64 blk = kBlkItable + (ino / kInodesPerBlk);
    usize slot = ino % kInodesPerBlk;
    if (!drivers::virtio_blk::read_block(blk, g_blk_buf)) {
        return false;
    }
    memcpy(&out, g_blk_buf + slot * sizeof(DiskInode), sizeof(DiskInode));
    return true;
}

bool write_disk_inode_wal_locked(const DiskInode& di) {
    u64 blk = kBlkItable + (di.ino / kInodesPerBlk);
    usize slot = di.ino % kInodesPerBlk;
    if (!drivers::virtio_blk::read_block(blk, g_blk_buf)) {
        return false;
    }
    memcpy(g_blk_buf + slot * sizeof(DiskInode), &di, sizeof(DiskInode));
    return journal::log_write(blk, g_blk_buf);
}

u32 alloc_block_wal_locked() {
    if (!drivers::virtio_blk::read_block(kBlkBbitmap, g_bmap_buf)) {
        return 0;
    }
    u64 limit = g_sb_disk.total_blocks;
    if (limit > 32768) {
        limit = 32768;
    }
    // Reserve block 200 for WAL crash-injection self-test scratch
    for (u32 b = static_cast<u32>(kBlkDataStart); b < static_cast<u32>(limit); ++b) {
        if (b == 200) {
            continue;
        }
        if (!bit_get(g_bmap_buf, b)) {
            bit_set(g_bmap_buf, b);
            journal::log_write(kBlkBbitmap, g_bmap_buf);
            u8 zero[drivers::virtio_blk::kBlockSize];
            memset(zero, 0, sizeof(zero));
            drivers::virtio_blk::write_block(b, zero);
            return b;
        }
    }
    return 0;
}

u32 alloc_inode_wal_locked() {
    if (!drivers::virtio_blk::read_block(kBlkIbitmap, g_imap_buf)) {
        return 0;
    }
    for (u32 i = 2; i < kMaxInodes; ++i) {
        if (!bit_get(g_imap_buf, i)) {
            bit_set(g_imap_buf, i);
            journal::log_write(kBlkIbitmap, g_imap_buf);
            return i;
        }
    }
    return 0;
}

Inode* load_vfs_inode_locked(u32 ino) {
    if (ino == 0 || ino >= kMaxInodes) {
        return nullptr;
    }
    if (g_inode_cache[ino] != nullptr) {
        return g_inode_cache[ino];
    }
    DiskInode di{};
    if (!read_disk_inode_locked(ino, di) || di.type == 0) {
        return nullptr;
    }
    auto* v = new Inode();
    v->ino = ino;
    v->type = static_cast<InodeType>(di.type);
    v->size = di.size;
    v->nlink = di.nlink;
    v->sb = g_vfs_sb;
    v->iops = &g_minifs_iops;
    v->fops = &g_page_cache_fops;
    v->init_lists();
    g_inode_cache[ino] = v;
    return v;
}

bool format_disk() {
    u64 total = drivers::virtio_blk::total_blocks();
    if (total < kBlkDataStart + 16) {
        return false;
    }

    // 1. Initialize WAL Journal
    if (!journal::init(kBlkJournal, kJournalLen, /*format=*/true)) {
        return false;
    }

    // 2. Zero inode bitmap, block bitmap, and inode table
    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    for (u64 b = kBlkIbitmap; b < kBlkDataStart + 1; ++b) {
        drivers::virtio_blk::write_block(b, g_blk_buf);
    }

    // 3. Mark metadata blocks + root dir data block (BLK_DATA_START) used
    memset(g_bmap_buf, 0, sizeof(g_bmap_buf));
    for (u32 b = 0; b <= static_cast<u32>(kBlkDataStart); ++b) {
        bit_set(g_bmap_buf, b);
    }
    drivers::virtio_blk::write_block(kBlkBbitmap, g_bmap_buf);

    // 4. Mark inode 0 (unused) and inode 1 (root dir) used
    memset(g_imap_buf, 0, sizeof(g_imap_buf));
    bit_set(g_imap_buf, 0);
    bit_set(g_imap_buf, 1);
    drivers::virtio_blk::write_block(kBlkIbitmap, g_imap_buf);

    // 5. Write root directory DiskInode (ino = 1)
    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    auto* root_di = reinterpret_cast<DiskInode*>(g_blk_buf + 1 * sizeof(DiskInode));
    root_di->ino = 1;
    root_di->type = static_cast<u8>(InodeType::Directory);
    root_di->nlink = 2;
    root_di->size = 0;
    root_di->direct[0] = static_cast<u32>(kBlkDataStart);
    drivers::virtio_blk::write_block(kBlkItable, g_blk_buf);

    // 6. Write MiniSuperblock (Block 0)
    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    auto* sb = reinterpret_cast<MiniSuperblock*>(g_blk_buf);
    sb->magic = kMinifsMagic;
    sb->version = 1;
    sb->total_blocks = total;
    sb->inode_count = kMaxInodes;
    sb->root_ino = 1;
    sb->journal_start = kBlkJournal;
    sb->journal_blocks = kJournalLen;
    sb->data_start = kBlkDataStart;
    drivers::virtio_blk::write_block(kBlkSuper, g_blk_buf);
    memcpy(&g_sb_disk, sb, sizeof(MiniSuperblock));

    lib::kprintf("[minifs] Formatted disk (%lu blocks, WAL journal=%lu blocks)\n", total, kJournalLen);
    return true;
}

// ---------------------------------------------------------------------------
// minifs InodeOps
// ---------------------------------------------------------------------------

Inode* mini_lookup(Inode* dir, const char* name) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode ddi{};
    if (!read_disk_inode_locked(static_cast<u32>(dir->ino), ddi)) {
        return nullptr;
    }

    u8 dir_blk[drivers::virtio_blk::kBlockSize];
    for (usize i = 0; i < kDirectBlocks; ++i) {
        if (ddi.direct[i] == 0) {
            continue;
        }
        if (!drivers::virtio_blk::read_block(ddi.direct[i], dir_blk)) {
            continue;
        }
        auto* ents = reinterpret_cast<const DiskDirEntry*>(dir_blk);
        for (usize j = 0; j < kDentsPerBlk; ++j) {
            if (ents[j].ino != 0 && strcmp(ents[j].name, name) == 0) {
                return load_vfs_inode_locked(ents[j].ino);
            }
        }
    }
    return nullptr;
}

Inode* mini_create_common(Inode* dir, const char* name, InodeType type) {
    if (mini_lookup(dir, name) != nullptr) {
        return nullptr;
    }

    sync::IrqLockGuard g(g_fs_lock);
    DiskInode ddi{};
    if (!read_disk_inode_locked(static_cast<u32>(dir->ino), ddi)) {
        return nullptr;
    }

    journal::begin_tx();
    u32 new_ino = alloc_inode_wal_locked();
    if (new_ino == 0) {
        journal::abort_tx();
        return nullptr;
    }

    DiskInode child{};
    child.ino = new_ino;
    child.type = static_cast<u8>(type);
    child.nlink = (type == InodeType::Directory) ? 2 : 1;
    child.size = 0;
    if (type == InodeType::Directory) {
        child.direct[0] = alloc_block_wal_locked();
    }
    write_disk_inode_wal_locked(child);

    // Find free directory entry slot in parent dir's direct blocks
    u8 dir_blk[drivers::virtio_blk::kBlockSize];
    bool placed = false;
    for (usize i = 0; i < kDirectBlocks && !placed; ++i) {
        if (ddi.direct[i] == 0) {
            ddi.direct[i] = alloc_block_wal_locked();
            if (ddi.direct[i] == 0) {
                break;
            }
            write_disk_inode_wal_locked(ddi);
        }
        drivers::virtio_blk::read_block(ddi.direct[i], dir_blk);
        auto* ents = reinterpret_cast<DiskDirEntry*>(dir_blk);
        for (usize j = 0; j < kDentsPerBlk; ++j) {
            if (ents[j].ino == 0) {
                ents[j].ino = new_ino;
                ents[j].type = static_cast<u8>(type);
                ents[j].name_len = static_cast<u8>(strlen(name));
                strncpy(ents[j].name, name, sizeof(ents[j].name) - 1);
                journal::log_write(ddi.direct[i], dir_blk);
                placed = true;
                break;
            }
        }
    }

    if (!placed || !journal::commit_tx()) {
        return nullptr;
    }
    return load_vfs_inode_locked(new_ino);
}

Inode* mini_create(Inode* dir, const char* name) {
    return mini_create_common(dir, name, InodeType::Regular);
}

Inode* mini_mkdir(Inode* dir, const char* name) {
    return mini_create_common(dir, name, InodeType::Directory);
}

bool mini_unlink(Inode* dir, const char* name) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode ddi{};
    if (!read_disk_inode_locked(static_cast<u32>(dir->ino), ddi)) {
        return false;
    }

    u8 dir_blk[drivers::virtio_blk::kBlockSize];
    for (usize i = 0; i < kDirectBlocks; ++i) {
        if (ddi.direct[i] == 0) {
            continue;
        }
        drivers::virtio_blk::read_block(ddi.direct[i], dir_blk);
        auto* ents = reinterpret_cast<DiskDirEntry*>(dir_blk);
        for (usize j = 0; j < kDentsPerBlk; ++j) {
            if (ents[j].ino != 0 && strcmp(ents[j].name, name) == 0) {
                journal::begin_tx();
                ents[j].ino = 0;
                ents[j].name[0] = '\0';
                journal::log_write(ddi.direct[i], dir_blk);
                return journal::commit_tx();
            }
        }
    }
    return false;
}

usize mini_readdir(Inode* dir, DirEntryInfo* out, usize max_entries) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode ddi{};
    if (!read_disk_inode_locked(static_cast<u32>(dir->ino), ddi)) {
        return 0;
    }

    usize count = 0;
    u8 dir_blk[drivers::virtio_blk::kBlockSize];
    for (usize i = 0; i < kDirectBlocks && count < max_entries; ++i) {
        if (ddi.direct[i] == 0) {
            continue;
        }
        drivers::virtio_blk::read_block(ddi.direct[i], dir_blk);
        auto* ents = reinterpret_cast<const DiskDirEntry*>(dir_blk);
        for (usize j = 0; j < kDentsPerBlk && count < max_entries; ++j) {
            if (ents[j].ino != 0) {
                strncpy(out[count].name, ents[j].name, sizeof(out[count].name) - 1);
                out[count].ino = ents[j].ino;
                out[count].type = static_cast<InodeType>(ents[j].type);
                DiskInode ci{};
                out[count].size = read_disk_inode_locked(ents[j].ino, ci) ? ci.size : 0;
                ++count;
            }
        }
    }
    return count;
}

bool mini_read_page(Inode* ino, u64 page_idx, void* buf) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    if (!read_disk_inode_locked(static_cast<u32>(ino->ino), di)) {
        return false;
    }

    u32 blk_no = 0;
    if (page_idx < kDirectBlocks) {
        blk_no = di.direct[page_idx];
    } else if (di.indirect != 0 && page_idx < kDirectBlocks + 1024) {
        u32 ptrs[1024];
        drivers::virtio_blk::read_block(di.indirect, ptrs);
        blk_no = ptrs[page_idx - kDirectBlocks];
    }

    if (blk_no == 0) {
        memset(buf, 0, mm::kPageSize);
        return true;
    }
    return drivers::virtio_blk::read_block(blk_no, buf);
}

bool mini_write_page(Inode* ino, u64 page_idx, const void* buf) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    if (!read_disk_inode_locked(static_cast<u32>(ino->ino), di)) {
        return false;
    }

    u32 blk_no = 0;
    bool meta_changed = false;

    if (page_idx < kDirectBlocks) {
        if (di.direct[page_idx] == 0) {
            journal::begin_tx();
            di.direct[page_idx] = alloc_block_wal_locked();
            if (di.direct[page_idx] == 0) {
                journal::abort_tx();
                return false;
            }
            di.size = ino->size;
            write_disk_inode_wal_locked(di);
            journal::commit_tx();
        }
        blk_no = di.direct[page_idx];
    } else if (page_idx < kDirectBlocks + 1024) {
        u32 ptrs[1024];
        if (di.indirect == 0) {
            journal::begin_tx();
            di.indirect = alloc_block_wal_locked();
            if (di.indirect == 0) {
                journal::abort_tx();
                return false;
            }
            write_disk_inode_wal_locked(di);
            journal::commit_tx();
        }
        drivers::virtio_blk::read_block(di.indirect, ptrs);
        if (ptrs[page_idx - kDirectBlocks] == 0) {
            journal::begin_tx();
            ptrs[page_idx - kDirectBlocks] = alloc_block_wal_locked();
            journal::log_write(di.indirect, ptrs);
            di.size = ino->size;
            write_disk_inode_wal_locked(di);
            journal::commit_tx();
        }
        blk_no = ptrs[page_idx - kDirectBlocks];
    } else {
        return false;
    }

    bool ok = drivers::virtio_blk::write_block(blk_no, buf);
    if (ok && di.size != ino->size) {
        meta_changed = true;
    }
    if (meta_changed) {
        di.size = ino->size;
        journal::begin_tx();
        write_disk_inode_wal_locked(di);
        journal::commit_tx();
    }
    return ok;
}

void mini_truncate(Inode* ino, u64 new_size) {
    page_cache::invalidate_inode(ino);
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    if (read_disk_inode_locked(static_cast<u32>(ino->ino), di)) {
        di.size = new_size;
        journal::begin_tx();
        write_disk_inode_wal_locked(di);
        journal::commit_tx();
    }
    ino->size = new_size;
}

const InodeOps g_minifs_iops = {
    .lookup = mini_lookup,
    .create = mini_create,
    .mkdir = mini_mkdir,
    .unlink = mini_unlink,
    .link = nullptr,
    .readdir = mini_readdir,
    .read_page = mini_read_page,
    .write_page = mini_write_page,
    .truncate = mini_truncate,
};

}  // namespace

Superblock* create_minifs(bool format_if_needed) {
    for (usize i = 0; i < kMaxInodes; ++i) {
        g_inode_cache[i] = nullptr;
    }

    if (!drivers::virtio_blk::read_block(kBlkSuper, g_blk_buf)) {
        return nullptr;
    }
    memcpy(&g_sb_disk, g_blk_buf, sizeof(MiniSuperblock));

    if (g_sb_disk.magic != kMinifsMagic) {
        if (!format_if_needed || !format_disk()) {
            return nullptr;
        }
    } else {
        journal::init(g_sb_disk.journal_start, g_sb_disk.journal_blocks, /*format=*/false);
        u32 replayed = journal::replay();
        lib::kprintf("[minifs] Mounted existing disk (replayed %u WAL tx)\n", replayed);
    }

    g_vfs_sb = new Superblock();
    strncpy(g_vfs_sb->fs_type, "minifs", sizeof(g_vfs_sb->fs_type) - 1);

    Inode* root_ino = load_vfs_inode_locked(g_sb_disk.root_ino);
    if (!root_ino) {
        return nullptr;
    }

    auto* root_d = new Dentry();
    strncpy(root_d->name, "mnt", sizeof(root_d->name) - 1);
    root_d->inode.store(root_ino, lib::MemoryOrder::Release);
    root_d->init_lists();

    g_vfs_sb->root = root_d;
    return g_vfs_sb;
}

}  // namespace fs
