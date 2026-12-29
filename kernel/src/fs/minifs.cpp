#include <drivers/virtio_blk.hpp>
#include <fs/journal.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace fs {

namespace {

// On-disk ext2-like layout for `minifs` v2 (4 KiB blocks, scales to 64 GiB .. 1 TiB+ disks!):
//   Block  0                          : MiniSuperblock
//   Blocks 1 .. 32                    : WAL Journal (32 blocks = 128 KiB)
//   Block  33                         : Inode Bitmap (up to 32768 inodes; we use 256)
//   Blocks 34 .. 41                   : Inode Table  (8 blocks * 32 inodes/block = 256 inodes)
//   Blocks 42 .. 42 + bbitmap_blks -1 : Multi-Block Block Bitmap (1 blk per 128 MiB -> 512 blks = 64 GiB!)
//   Blocks data_start .. total - 2    : Data Blocks (last block reserved for WAL self-test scratch)

constexpr u32 MINIOS_FS_MINIFS_SUPER_MAGIC = 0x4D494E49U;  // "MINI"
constexpr u32 MINIOS_FS_MINIFS_SUPER_VERSION = 2U;
constexpr u64 MINIOS_FS_MINIFS_SUPER_BLOCK = 0;
constexpr u64 MINIOS_FS_MINIFS_JOURNAL_BLOCK = 1;
constexpr u64 MINIOS_FS_MINIFS_JOURNAL_BLOCKS = 32;
constexpr u64 MINIOS_FS_MINIFS_INODE_BITMAP_BLOCK = 33;
constexpr u64 MINIOS_FS_MINIFS_INODE_TABLE_BLOCK = 34;
constexpr u64 MINIOS_FS_MINIFS_INODE_TABLE_BLOCKS = 8;
constexpr u64 MINIOS_FS_MINIFS_BLOCK_BITMAP_BLOCK =
    MINIOS_FS_MINIFS_INODE_TABLE_BLOCK + MINIOS_FS_MINIFS_INODE_TABLE_BLOCKS;  // 42
constexpr u32 MINIOS_FS_MINIFS_INODE_LIMIT = 256;
constexpr usize MINIOS_FS_MINIFS_DIRECT_BLOCKS = 12;
constexpr u64 MINIOS_FS_MINIFS_BLOCK_BITS =
    drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES * 8ULL;  // 32768 blocks = 128 MiB/blk
constexpr u64 MINIOS_FS_MINIFS_BLOCK_POINTERS =
    drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(u32);  // 1024

struct MiniSuperblock {
    u32 magic;
    u32 version;
    u64 total_blocks;
    u32 inode_count;
    u32 root_ino;
    u64 journal_start;
    u64 journal_blocks;
    u64 bbitmap_start;
    u64 bbitmap_blocks;
    u64 data_start;
};

struct DiskInode {
    u32 ino;
    u8 type;
    u8 pad[3];
    u32 nlink;
    u32 pad2;
    u64 size;
    u32 direct[MINIOS_FS_MINIFS_DIRECT_BLOCKS];
    u32 indirect;         // Single-indirect: 1024 blocks (4 MiB)
    u32 double_indirect;  // Double-indirect: 1024 * 1024 blocks (4 GiB max single file!)
    u8 reserved[44];
};

static_assert(sizeof(DiskInode) == 128, "DiskInode must be 128 bytes");
constexpr usize MINIOS_FS_MINIFS_BLOCK_INODES =
    drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(DiskInode);  // 32

struct DiskDirEntry {
    u32 ino;
    u8 type;
    u8 name_len;
    char name[58];
};

static_assert(sizeof(DiskDirEntry) == 64, "DiskDirEntry must be 64 bytes");
constexpr usize MINIOS_FS_MINIFS_BLOCK_DIRENTS =
    drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(DiskDirEntry);  // 64

sync::IrqSpinLock g_fs_lock;
MiniSuperblock g_sb_disk{};
Inode* g_inode_cache[MINIOS_FS_MINIFS_INODE_LIMIT]{};
Superblock* g_vfs_sb = nullptr;
u64 g_bmap_hint_blk = 0;

// Scratch buffers protected by g_fs_lock (never allocate 4 KiB arrays on kernel stack!)
u8 g_blk_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u8 g_bmap_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u8 g_imap_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u8 g_dir_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u8 g_zero_blk[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u32 g_indirect_buf[MINIOS_FS_MINIFS_BLOCK_POINTERS];
u32 g_dindirect_buf[MINIOS_FS_MINIFS_BLOCK_POINTERS];

extern const InodeOps MINIOS_FS_MINIFS_INODE_OPS;

bool bit_get(const u8* bm, u32 idx) {
    return (bm[idx / 8] & (1U << (idx % 8))) != 0;
}

void bit_set(u8* bm, u32 idx) {
    bm[idx / 8] |= static_cast<u8>(1U << (idx % 8));
}

bool read_disk_inode_locked(u32 ino, DiskInode& out) {
    if (ino == 0 || ino >= MINIOS_FS_MINIFS_INODE_LIMIT) {
        return false;
    }
    u64 blk = MINIOS_FS_MINIFS_INODE_TABLE_BLOCK + (ino / MINIOS_FS_MINIFS_BLOCK_INODES);
    usize slot = ino % MINIOS_FS_MINIFS_BLOCK_INODES;
    if (!drivers::virtio_blk::read_block(blk, g_blk_buf)) {
        return false;
    }
    memcpy(&out, g_blk_buf + slot * sizeof(DiskInode), sizeof(DiskInode));
    return true;
}

bool write_disk_inode_wal_locked(const DiskInode& di) {
    u64 blk = MINIOS_FS_MINIFS_INODE_TABLE_BLOCK + (di.ino / MINIOS_FS_MINIFS_BLOCK_INODES);
    usize slot = di.ino % MINIOS_FS_MINIFS_BLOCK_INODES;
    if (!drivers::virtio_blk::read_block(blk, g_blk_buf)) {
        return false;
    }
    memcpy(g_blk_buf + slot * sizeof(DiskInode), &di, sizeof(DiskInode));
    return journal::log_write(blk, g_blk_buf);
}

// O(1) amortized multi-block bitmap allocator (scans 64 bits per step across up to 1 TiB+ disks)
u32 alloc_block_wal_locked() {
    u64 usable_limit = g_sb_disk.total_blocks > 1 ? (g_sb_disk.total_blocks - 1) : 0;
    u64 nbmap = g_sb_disk.bbitmap_blocks;

    for (u64 iter = 0; iter < nbmap; ++iter) {
        u64 bm_idx = (g_bmap_hint_blk + iter) % nbmap;
        u64 bm_disk_blk = g_sb_disk.bbitmap_start + bm_idx;
        if (!drivers::virtio_blk::read_block(bm_disk_blk, g_bmap_buf)) {
            continue;
        }

        auto* words = reinterpret_cast<u64*>(g_bmap_buf);
        constexpr usize MINIOS_FS_MINIFS_BLOCK_WORDS =
            drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(u64);
        for (usize w = 0; w < MINIOS_FS_MINIFS_BLOCK_WORDS; ++w) {
            if (words[w] == ~0ULL) {
                continue;
            }
            for (u32 bit = 0; bit < 64; ++bit) {
                if ((words[w] & (1ULL << bit)) == 0) {
                    u64 blk_no = bm_idx * MINIOS_FS_MINIFS_BLOCK_BITS + static_cast<u64>(w) * 64ULL + bit;
                    if (blk_no < g_sb_disk.data_start || blk_no >= usable_limit) {
                        continue;
                    }
                    words[w] |= (1ULL << bit);
                    journal::log_write(bm_disk_blk, g_bmap_buf);
                    g_bmap_hint_blk = bm_idx;

                    memset(g_zero_blk, 0, sizeof(g_zero_blk));
                    drivers::virtio_blk::write_block(blk_no, g_zero_blk);
                    return static_cast<u32>(blk_no);
                }
            }
        }
    }
    return 0;
}

u32 alloc_inode_wal_locked() {
    if (!drivers::virtio_blk::read_block(MINIOS_FS_MINIFS_INODE_BITMAP_BLOCK, g_imap_buf)) {
        return 0;
    }
    for (u32 i = 2; i < MINIOS_FS_MINIFS_INODE_LIMIT; ++i) {
        if (!bit_get(g_imap_buf, i)) {
            bit_set(g_imap_buf, i);
            journal::log_write(MINIOS_FS_MINIFS_INODE_BITMAP_BLOCK, g_imap_buf);
            return i;
        }
    }
    return 0;
}

Inode* load_vfs_inode_locked(u32 ino) {
    if (ino == 0 || ino >= MINIOS_FS_MINIFS_INODE_LIMIT) {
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
    v->iops = &MINIOS_FS_MINIFS_INODE_OPS;
    v->fops = &MINIOS_FS_CACHE_FILE_OPS;
    v->init_lists();
    g_inode_cache[ino] = v;
    return v;
}

bool format_disk() {
    u64 total = drivers::virtio_blk::total_blocks();
    // Cap bitmap metadata to 4096 blocks (4096 * 128 MiB = 512 GiB max disk capacity)
    u64 bbitmap_blks = (total + MINIOS_FS_MINIFS_BLOCK_BITS - 1ULL) / MINIOS_FS_MINIFS_BLOCK_BITS;
    if (bbitmap_blks == 0) {
        bbitmap_blks = 1;
    }
    if (bbitmap_blks > 4096) {
        bbitmap_blks = 4096;
    }

    u64 data_start = MINIOS_FS_MINIFS_BLOCK_BITMAP_BLOCK + bbitmap_blks;
    if (total <= data_start + 16) {
        return false;
    }

    // 1. Initialize WAL Journal
    if (!journal::init(MINIOS_FS_MINIFS_JOURNAL_BLOCK, MINIOS_FS_MINIFS_JOURNAL_BLOCKS, /*format=*/true)) {
        return false;
    }

    // 2. Zero inode bitmap, inode table, multi-block block bitmap, and root dir block
    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    for (u64 b = MINIOS_FS_MINIFS_INODE_BITMAP_BLOCK; b <= data_start; ++b) {
        if (!drivers::virtio_blk::write_block(b, g_blk_buf)) {
            return false;
        }
    }

    // 3. Mark metadata blocks [0 .. data_start] used in the block bitmap (handles multi-block spans)
    u64 last_meta = data_start;
    u64 meta_bm_blks = (last_meta / MINIOS_FS_MINIFS_BLOCK_BITS) + 1ULL;
    for (u64 bm_idx = 0; bm_idx < meta_bm_blks; ++bm_idx) {
        memset(g_bmap_buf, 0, sizeof(g_bmap_buf));
        u64 base = bm_idx * MINIOS_FS_MINIFS_BLOCK_BITS;
        for (u32 bit = 0; bit < MINIOS_FS_MINIFS_BLOCK_BITS && (base + bit) <= last_meta; ++bit) {
            bit_set(g_bmap_buf, bit);
        }
        drivers::virtio_blk::write_block(MINIOS_FS_MINIFS_BLOCK_BITMAP_BLOCK + bm_idx, g_bmap_buf);
    }
    g_bmap_hint_blk = last_meta / MINIOS_FS_MINIFS_BLOCK_BITS;

    // 4. Mark inode 0 (unused) and inode 1 (root dir) used
    memset(g_imap_buf, 0, sizeof(g_imap_buf));
    bit_set(g_imap_buf, 0);
    bit_set(g_imap_buf, 1);
    drivers::virtio_blk::write_block(MINIOS_FS_MINIFS_INODE_BITMAP_BLOCK, g_imap_buf);

    // 5. Write root directory DiskInode (ino = 1)
    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    auto* root_di = reinterpret_cast<DiskInode*>(g_blk_buf + 1 * sizeof(DiskInode));
    root_di->ino = 1;
    root_di->type = static_cast<u8>(InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
    root_di->nlink = 2;
    root_di->size = 0;
    root_di->direct[0] = static_cast<u32>(data_start);
    drivers::virtio_blk::write_block(MINIOS_FS_MINIFS_INODE_TABLE_BLOCK, g_blk_buf);

    // 6. Write MiniSuperblock (Block 0)
    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    auto* sb = reinterpret_cast<MiniSuperblock*>(g_blk_buf);
    sb->magic = MINIOS_FS_MINIFS_SUPER_MAGIC;
    sb->version = MINIOS_FS_MINIFS_SUPER_VERSION;
    sb->total_blocks = total;
    sb->inode_count = MINIOS_FS_MINIFS_INODE_LIMIT;
    sb->root_ino = 1;
    sb->journal_start = MINIOS_FS_MINIFS_JOURNAL_BLOCK;
    sb->journal_blocks = MINIOS_FS_MINIFS_JOURNAL_BLOCKS;
    sb->bbitmap_start = MINIOS_FS_MINIFS_BLOCK_BITMAP_BLOCK;
    sb->bbitmap_blocks = bbitmap_blks;
    sb->data_start = data_start;
    drivers::virtio_blk::write_block(MINIOS_FS_MINIFS_SUPER_BLOCK, g_blk_buf);
    memcpy(&g_sb_disk, sb, sizeof(MiniSuperblock));

    u64 size_mib = (total * 4ULL) / 1024ULL;
    lib::kprintf("[minifs] Formatted v%u disk (%lu blocks = %lu MiB, bbitmap=%lu blks, WAL=%lu blks)\n",
                 MINIOS_FS_MINIFS_SUPER_VERSION, total, size_mib, bbitmap_blks, MINIOS_FS_MINIFS_JOURNAL_BLOCKS);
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

    for (usize i = 0; i < MINIOS_FS_MINIFS_DIRECT_BLOCKS; ++i) {
        if (ddi.direct[i] == 0) {
            continue;
        }
        if (!drivers::virtio_blk::read_block(ddi.direct[i], g_dir_buf)) {
            continue;
        }
        auto* ents = reinterpret_cast<const DiskDirEntry*>(g_dir_buf);
        for (usize j = 0; j < MINIOS_FS_MINIFS_BLOCK_DIRENTS; ++j) {
            if (ents[j].ino != 0 && strcmp(ents[j].name, name) == 0) {
                return load_vfs_inode_locked(ents[j].ino);
            }
        }
    }
    return nullptr;
}

Inode* mini_create_common(Inode* dir, const char* name, InodeType type) {
    // 磁盘目录项的宽度由格式版本决定，不能把不同长名称静默截成同一个名字。
    if (strlen(name) >= sizeof(DiskDirEntry::name)) {
        return nullptr;
    }
    if (mini_lookup(dir, name) != nullptr) {
        return nullptr;
    }

    sync::IrqLockGuard g(g_fs_lock);
    DiskInode ddi{};
    if (!read_disk_inode_locked(static_cast<u32>(dir->ino), ddi)) {
        return nullptr;
    }

    if (!journal::begin_tx()) {
        return nullptr;
    }
    u32 new_ino = alloc_inode_wal_locked();
    if (new_ino == 0) {
        journal::abort_tx();
        return nullptr;
    }

    DiskInode child{};
    child.ino = new_ino;
    child.type = static_cast<u8>(type);
    child.nlink = (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) ? 2 : 1;
    child.size = 0;
    if (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        child.direct[0] = alloc_block_wal_locked();
    }
    write_disk_inode_wal_locked(child);

    bool placed = false;
    for (usize i = 0; i < MINIOS_FS_MINIFS_DIRECT_BLOCKS && !placed; ++i) {
        if (ddi.direct[i] == 0) {
            ddi.direct[i] = alloc_block_wal_locked();
            if (ddi.direct[i] == 0) {
                break;
            }
            write_disk_inode_wal_locked(ddi);
        }
        drivers::virtio_blk::read_block(ddi.direct[i], g_dir_buf);
        auto* ents = reinterpret_cast<DiskDirEntry*>(g_dir_buf);
        for (usize j = 0; j < MINIOS_FS_MINIFS_BLOCK_DIRENTS; ++j) {
            if (ents[j].ino == 0) {
                ents[j].ino = new_ino;
                ents[j].type = static_cast<u8>(type);
                ents[j].name_len = static_cast<u8>(strlen(name));
                strncpy(ents[j].name, name, sizeof(ents[j].name) - 1);
                journal::log_write(ddi.direct[i], g_dir_buf);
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
    return mini_create_common(dir, name, InodeType::MINIOS_FS_INODE_REGULAR_TYPE);
}

Inode* mini_mkdir(Inode* dir, const char* name) {
    return mini_create_common(dir, name, InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
}

bool mini_unlink(Inode* dir, const char* name) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode ddi{};
    if (!read_disk_inode_locked(static_cast<u32>(dir->ino), ddi)) {
        return false;
    }

    for (usize i = 0; i < MINIOS_FS_MINIFS_DIRECT_BLOCKS; ++i) {
        if (ddi.direct[i] == 0) {
            continue;
        }
        drivers::virtio_blk::read_block(ddi.direct[i], g_dir_buf);
        auto* ents = reinterpret_cast<DiskDirEntry*>(g_dir_buf);
        for (usize j = 0; j < MINIOS_FS_MINIFS_BLOCK_DIRENTS; ++j) {
            if (ents[j].ino != 0 && strcmp(ents[j].name, name) == 0) {
                if (!journal::begin_tx()) {
                    return false;
                }
                ents[j].ino = 0;
                ents[j].name[0] = '\0';
                journal::log_write(ddi.direct[i], g_dir_buf);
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
    for (usize i = 0; i < MINIOS_FS_MINIFS_DIRECT_BLOCKS && count < max_entries; ++i) {
        if (ddi.direct[i] == 0) {
            continue;
        }
        drivers::virtio_blk::read_block(ddi.direct[i], g_dir_buf);
        auto* ents = reinterpret_cast<const DiskDirEntry*>(g_dir_buf);
        for (usize j = 0; j < MINIOS_FS_MINIFS_BLOCK_DIRENTS && count < max_entries; ++j) {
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
    if (page_idx < MINIOS_FS_MINIFS_DIRECT_BLOCKS) {
        blk_no = di.direct[page_idx];
    } else if (page_idx < MINIOS_FS_MINIFS_DIRECT_BLOCKS + MINIOS_FS_MINIFS_BLOCK_POINTERS) {
        if (di.indirect != 0) {
            drivers::virtio_blk::read_block(di.indirect, g_indirect_buf);
            blk_no = g_indirect_buf[page_idx - MINIOS_FS_MINIFS_DIRECT_BLOCKS];
        }
    } else if (page_idx < MINIOS_FS_MINIFS_DIRECT_BLOCKS + MINIOS_FS_MINIFS_BLOCK_POINTERS +
                              MINIOS_FS_MINIFS_BLOCK_POINTERS * MINIOS_FS_MINIFS_BLOCK_POINTERS) {
        if (di.double_indirect != 0) {
            u64 rel = page_idx - MINIOS_FS_MINIFS_DIRECT_BLOCKS - MINIOS_FS_MINIFS_BLOCK_POINTERS;
            u64 l1 = rel / MINIOS_FS_MINIFS_BLOCK_POINTERS;
            u64 l0 = rel % MINIOS_FS_MINIFS_BLOCK_POINTERS;
            drivers::virtio_blk::read_block(di.double_indirect, g_dindirect_buf);
            if (g_dindirect_buf[l1] != 0) {
                drivers::virtio_blk::read_block(g_dindirect_buf[l1], g_indirect_buf);
                blk_no = g_indirect_buf[l0];
            }
        }
    }

    if (blk_no == 0) {
        memset(buf, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES);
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

    if (page_idx < MINIOS_FS_MINIFS_DIRECT_BLOCKS) {
        if (di.direct[page_idx] == 0) {
            if (!journal::begin_tx()) {
                return false;
            }
            di.direct[page_idx] = alloc_block_wal_locked();
            if (di.direct[page_idx] == 0) {
                journal::abort_tx();
                return false;
            }
            di.size = ino->size;
            write_disk_inode_wal_locked(di);
            if (!journal::commit_tx()) {
                return false;
            }
        }
        blk_no = di.direct[page_idx];
    } else if (page_idx < MINIOS_FS_MINIFS_DIRECT_BLOCKS + MINIOS_FS_MINIFS_BLOCK_POINTERS) {
        if (di.indirect == 0) {
            if (!journal::begin_tx()) {
                return false;
            }
            di.indirect = alloc_block_wal_locked();
            if (di.indirect == 0) {
                journal::abort_tx();
                return false;
            }
            write_disk_inode_wal_locked(di);
            if (!journal::commit_tx()) {
                return false;
            }
        }
        drivers::virtio_blk::read_block(di.indirect, g_indirect_buf);
        u64 slot = page_idx - MINIOS_FS_MINIFS_DIRECT_BLOCKS;
        if (g_indirect_buf[slot] == 0) {
            if (!journal::begin_tx()) {
                return false;
            }
            g_indirect_buf[slot] = alloc_block_wal_locked();
            if (g_indirect_buf[slot] == 0) {
                journal::abort_tx();
                return false;
            }
            journal::log_write(di.indirect, g_indirect_buf);
            di.size = ino->size;
            write_disk_inode_wal_locked(di);
            if (!journal::commit_tx()) {
                return false;
            }
        }
        blk_no = g_indirect_buf[slot];
    } else if (page_idx < MINIOS_FS_MINIFS_DIRECT_BLOCKS + MINIOS_FS_MINIFS_BLOCK_POINTERS +
                              MINIOS_FS_MINIFS_BLOCK_POINTERS * MINIOS_FS_MINIFS_BLOCK_POINTERS) {
        u64 rel = page_idx - MINIOS_FS_MINIFS_DIRECT_BLOCKS - MINIOS_FS_MINIFS_BLOCK_POINTERS;
        u64 l1 = rel / MINIOS_FS_MINIFS_BLOCK_POINTERS;
        u64 l0 = rel % MINIOS_FS_MINIFS_BLOCK_POINTERS;

        if (di.double_indirect == 0) {
            if (!journal::begin_tx()) {
                return false;
            }
            di.double_indirect = alloc_block_wal_locked();
            if (di.double_indirect == 0) {
                journal::abort_tx();
                return false;
            }
            write_disk_inode_wal_locked(di);
            if (!journal::commit_tx()) {
                return false;
            }
        }
        drivers::virtio_blk::read_block(di.double_indirect, g_dindirect_buf);
        if (g_dindirect_buf[l1] == 0) {
            if (!journal::begin_tx()) {
                return false;
            }
            g_dindirect_buf[l1] = alloc_block_wal_locked();
            if (g_dindirect_buf[l1] == 0) {
                journal::abort_tx();
                return false;
            }
            journal::log_write(di.double_indirect, g_dindirect_buf);
            if (!journal::commit_tx()) {
                return false;
            }
        }
        u32 l1_blk = g_dindirect_buf[l1];
        drivers::virtio_blk::read_block(l1_blk, g_indirect_buf);
        if (g_indirect_buf[l0] == 0) {
            if (!journal::begin_tx()) {
                return false;
            }
            g_indirect_buf[l0] = alloc_block_wal_locked();
            if (g_indirect_buf[l0] == 0) {
                journal::abort_tx();
                return false;
            }
            journal::log_write(l1_blk, g_indirect_buf);
            di.size = ino->size;
            write_disk_inode_wal_locked(di);
            if (!journal::commit_tx()) {
                return false;
            }
        }
        blk_no = g_indirect_buf[l0];
    } else {
        return false;
    }

    bool ok = drivers::virtio_blk::write_block(blk_no, buf);
    if (ok && di.size != ino->size) {
        di.size = ino->size;
        if (!journal::begin_tx()) {
            return false;
        }
        write_disk_inode_wal_locked(di);
        if (!journal::commit_tx()) {
            return false;
        }
    }
    return ok;
}

void mini_truncate(Inode* ino, u64 new_size) {
    page_cache::invalidate_inode(ino);
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    if (read_disk_inode_locked(static_cast<u32>(ino->ino), di)) {
        di.size = new_size;
        if (!journal::begin_tx()) {
            return;
        }
        write_disk_inode_wal_locked(di);
        if (!journal::commit_tx()) {
            return;
        }
    }
    ino->size = new_size;
}

const InodeOps MINIOS_FS_MINIFS_INODE_OPS = {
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
    for (usize i = 0; i < MINIOS_FS_MINIFS_INODE_LIMIT; ++i) {
        g_inode_cache[i] = nullptr;
    }
    g_bmap_hint_blk = 0;

    if (!drivers::virtio_blk::read_block(MINIOS_FS_MINIFS_SUPER_BLOCK, g_blk_buf)) {
        return nullptr;
    }
    memcpy(&g_sb_disk, g_blk_buf, sizeof(MiniSuperblock));

    if (g_sb_disk.magic != MINIOS_FS_MINIFS_SUPER_MAGIC || g_sb_disk.version != MINIOS_FS_MINIFS_SUPER_VERSION) {
        // 只初始化全零超级块。保留不兼容或不可识别的磁盘。
        for (const auto byte : g_blk_buf) {
            if (byte != 0) {
                return nullptr;
            }
        }
        if (!format_if_needed) {
            return nullptr;
        }
        if (!format_disk()) {
            return nullptr;
        }
    } else {
        if (g_sb_disk.journal_start != MINIOS_FS_MINIFS_JOURNAL_BLOCK ||
            g_sb_disk.journal_blocks != MINIOS_FS_MINIFS_JOURNAL_BLOCKS) {
            return nullptr;
        }
        if (!journal::init(g_sb_disk.journal_start, g_sb_disk.journal_blocks, false)) {
            return nullptr;
        }
        const auto replayed = journal::replay();
        if (replayed < 0) {
            return nullptr;
        }
        u64 size_mib = (g_sb_disk.total_blocks * 4ULL) / 1024ULL;
        lib::kprintf("[minifs] Mounted existing disk (v%u, %lu MiB, replayed %u WAL tx)\n", g_sb_disk.version, size_mib,
                     replayed);
    }

    g_vfs_sb = new Superblock();
    strncpy(g_vfs_sb->fs_type, "minifs", sizeof(g_vfs_sb->fs_type) - 1);

    Inode* root_ino = load_vfs_inode_locked(g_sb_disk.root_ino);
    if (!root_ino) {
        return nullptr;
    }

    auto* root_d = new Dentry();
    strncpy(root_d->name, "mnt", sizeof(root_d->name) - 1);
    root_d->inode.store(root_ino, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_d->init_lists();

    g_vfs_sb->root = root_d;
    return g_vfs_sb;
}

}  // namespace fs
