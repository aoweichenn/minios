#include <drivers/virtio_blk.hpp>
#include <fs/detail/minifs_layout.hpp>
#include <fs/journal.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace fs {

namespace {
using namespace minifs;

sync::IrqSpinLock g_fs_lock;
MiniSuperblock g_sb_disk{};
Inode* g_inode_cache[MINIOS_FS_MINIFS_INODE_LIMIT]{};
Superblock* g_vfs_sb = nullptr;
u64 g_bmap_hint_blk = 0;

// Scratch buffers protected by g_fs_lock (never allocate 4 KiB arrays on kernel stack!)
alignas(u64) u8 g_blk_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
alignas(u64) u8 g_bmap_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
alignas(u64) u8 g_imap_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
alignas(u64) u8 g_dir_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
alignas(u64) u8 g_zero_blk[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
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

bool read_meta_blk(u64 blk_no, void* dst) {
    const auto staged = journal::read_staged(blk_no, dst);
    if (staged) {
        return true;
    }
    return drivers::virtio_blk::read_block(blk_no, dst);
}

bool write_disk_inode_wal_locked(const DiskInode& di) {
    u64 blk = MINIOS_FS_MINIFS_INODE_TABLE_BLOCK + (di.ino / MINIOS_FS_MINIFS_BLOCK_INODES);
    usize slot = di.ino % MINIOS_FS_MINIFS_BLOCK_INODES;
    if (!read_meta_blk(blk, g_blk_buf)) {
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
        if (!read_meta_blk(bm_disk_blk, g_bmap_buf)) {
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
                    if (!journal::log_write(bm_disk_blk, g_bmap_buf)) {
                        return 0;
                    }
                    g_bmap_hint_blk = bm_idx;

                    memset(g_zero_blk, 0, sizeof(g_zero_blk));
                    if (!drivers::virtio_blk::write_block(blk_no, g_zero_blk)) {
                        return 0;
                    }
                    return static_cast<u32>(blk_no);
                }
            }
        }
    }
    return 0;
}

u32 alloc_inode_wal_locked() {
    if (!read_meta_blk(MINIOS_FS_MINIFS_INODE_BITMAP_BLOCK, g_imap_buf)) {
        return 0;
    }
    for (u32 i = 2; i < MINIOS_FS_MINIFS_INODE_LIMIT; ++i) {
        if (!bit_get(g_imap_buf, i)) {
            bit_set(g_imap_buf, i);
            if (!journal::log_write(MINIOS_FS_MINIFS_INODE_BITMAP_BLOCK, g_imap_buf)) {
                return 0;
            }
            return i;
        }
    }
    return 0;
}

bool clear_bitmap_bit_locked(u64 bitmap, u32 bit) {
    const auto loaded = read_meta_blk(bitmap, g_bmap_buf);
    if (!loaded || !bit_get(g_bmap_buf, bit)) {
        return false;
    }
    g_bmap_buf[bit / 8] &= static_cast<u8>(~(1U << (bit % 8)));
    return journal::log_write(bitmap, g_bmap_buf);
}

bool free_block_wal_locked(u32 block) {
    if (!block) {
        return true;
    }
    if (block < g_sb_disk.data_start || block >= g_sb_disk.total_blocks) {
        return false;
    }
    const auto index = block / MINIOS_FS_MINIFS_BLOCK_BITS;
    if (index >= g_sb_disk.bbitmap_blocks) {
        return false;
    }
    const auto bit = static_cast<u32>(block % MINIOS_FS_MINIFS_BLOCK_BITS);
    return clear_bitmap_bit_locked(g_sb_disk.bbitmap_start + index, bit);
}

bool free_indirect_locked(u32 block) {
    if (!block) {
        return true;
    }
    const auto loaded = read_meta_blk(block, g_indirect_buf);
    if (!loaded) {
        return false;
    }
    for (const auto data : g_indirect_buf) {
        const auto freed = free_block_wal_locked(data);
        if (!freed) {
            return false;
        }
    }
    return free_block_wal_locked(block);
}

bool free_data_locked(const DiskInode& di) {
    for (const auto block : di.direct) {
        const auto freed = free_block_wal_locked(block);
        if (!freed) {
            return false;
        }
    }
    if (di.double_indirect) {
        const auto loaded = read_meta_blk(di.double_indirect, g_dindirect_buf);
        if (!loaded) {
            return false;
        }
        for (const auto block : g_dindirect_buf) {
            const auto freed = free_indirect_locked(block);
            if (!freed) {
                return false;
            }
        }
        const auto released = free_block_wal_locked(di.double_indirect);
        if (!released) {
            return false;
        }
    }
    return free_indirect_locked(di.indirect);
}

Inode* cache_inode_locked(const DiskInode& di) {
    auto* v = new Inode();
    v->ino = di.ino;
    v->type = static_cast<InodeType>(di.type);
    v->size = di.size;
    v->nlink = di.nlink;
    v->sb = g_vfs_sb;
    v->iops = &MINIOS_FS_MINIFS_INODE_OPS;
    v->fops = &MINIOS_FS_CACHE_FILE_OPS;
    v->init_lists();
    g_inode_cache[di.ino] = v;
    return v;
}

Inode* load_vfs_inode_locked(u32 ino) {
    if (ino == 0 || ino >= MINIOS_FS_MINIFS_INODE_LIMIT) {
        return nullptr;
    }
    if (g_inode_cache[ino] != nullptr) {
        return g_inode_cache[ino];
    }
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(ino, di);
    if (!loaded) {
        return nullptr;
    }
    if (di.ino != ino || !di.nlink) {
        return nullptr;
    }
    return cache_inode_locked(di);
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

// 成功且 ino 为零表示不存在。读取失败不允许据此创建或删除名字。
// name 为空指针时搜索任一有效项，给删除目录的判空步骤使用。
struct DirectorySlot {
    u64 block = 0;
    usize index = 0;
    u32 ino = 0;
};

bool find_entry_locked(const DiskInode& di, const char* name, DirectorySlot& slot) {
    for (const auto block : di.direct) {
        if (!block) {
            continue;
        }
        const auto loaded = read_meta_blk(block, g_dir_buf);
        if (!loaded) {
            return false;
        }
        const auto* const entries = reinterpret_cast<const DiskDirEntry*>(g_dir_buf);
        for (usize i = 0; i < MINIOS_FS_MINIFS_BLOCK_DIRENTS; ++i) {
            const auto& entry = entries[i];
            if (entry.ino == 0) {
                continue;
            }
            if (name && strncmp(entry.name, name, sizeof(entry.name)) != 0) {
                continue;
            }
            slot = {block, i, entry.ino};
            return true;
        }
    }
    return true;
}

LookupResult mini_lookup(Inode* dir, const char* name) {
    sync::IrqLockGuard guard(g_fs_lock);
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(static_cast<u32>(dir->ino), di);
    if (!loaded) {
        return {.failed = true};
    }
    DirectorySlot slot{};
    const auto scanned = find_entry_locked(di, name, slot);
    if (!scanned) {
        return {.failed = true};
    }
    if (!slot.ino) {
        return {};
    }
    auto* const inode = load_vfs_inode_locked(slot.ino);
    return {inode, inode == nullptr};
}

bool insert_child_locked(DiskInode& parent, const DiskInode& child, const char* name) {
    for (auto& block : parent.direct) {
        if (!block) {
            block = alloc_block_wal_locked();
            if (!block) {
                return false;
            }
            const auto saved = write_disk_inode_wal_locked(parent);
            if (!saved) {
                return false;
            }
        }
        const auto loaded = read_meta_blk(block, g_dir_buf);
        if (!loaded) {
            return false;
        }
        auto* entries = reinterpret_cast<DiskDirEntry*>(g_dir_buf);
        for (usize i = 0; i < MINIOS_FS_MINIFS_BLOCK_DIRENTS; ++i) {
            auto& entry = entries[i];
            if (entry.ino) {
                continue;
            }
            entry = {};
            entry.ino = child.ino;
            entry.type = child.type;
            entry.name_len = static_cast<u8>(strlen(name));
            // 调用者已经确认名字和 NUL 能一起放进磁盘目录项。
            memcpy(entry.name, name, entry.name_len + 1);
            return journal::log_write(block, g_dir_buf);
        }
    }
    return false;
}

Inode* mini_create_common(Inode* dir, const char* name, InodeType type) {
    // 磁盘目录项的宽度由格式版本决定，不能把不同长名称静默截成同一个名字。
    if (strlen(name) >= sizeof(DiskDirEntry::name)) {
        return nullptr;
    }
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode ddi{};
    const auto loaded_inode = read_disk_inode_locked(static_cast<u32>(dir->ino), ddi);
    if (!loaded_inode) {
        return nullptr;
    }

    DirectorySlot existing{};
    const auto scanned = find_entry_locked(ddi, name, existing);
    if (!scanned || existing.ino) {
        return nullptr;
    }
    journal::Transaction tx;
    if (!tx) {
        return nullptr;
    }
    u32 new_ino = alloc_inode_wal_locked();
    if (new_ino == 0) {
        return nullptr;
    }

    DiskInode child{};
    child.ino = new_ino;
    child.type = static_cast<u8>(type);
    child.nlink = (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) ? 2 : 1;
    child.size = 0;
    if (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        child.direct[0] = alloc_block_wal_locked();
        if (!child.direct[0]) {
            return nullptr;
        }
    }
    const auto saved = write_disk_inode_wal_locked(child);
    if (!saved) {
        return nullptr;
    }

    const auto placed = insert_child_locked(ddi, child, name);
    if (!placed) {
        return nullptr;
    }
    const auto committed = tx.commit();
    if (!committed) {
        return nullptr;
    }
    return cache_inode_locked(child);
}

Inode* mini_create(Inode* dir, const char* name) {
    return mini_create_common(dir, name, InodeType::MINIOS_FS_INODE_REGULAR_TYPE);
}

Inode* mini_mkdir(Inode* dir, const char* name) {
    return mini_create_common(dir, name, InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
}

bool reclaim_inode_locked(const DiskInode& di) {
    const auto freed = free_data_locked(di);
    if (!freed) {
        return false;
    }
    // 写回时仍需要原编号定位 inode 表中的槽位。
    DiskInode cleared{};
    cleared.ino = di.ino;
    const auto saved = write_disk_inode_wal_locked(cleared);
    if (!saved) {
        return false;
    }
    return clear_bitmap_bit_locked(MINIOS_FS_MINIFS_INODE_BITMAP_BLOCK, di.ino);
}

bool detachable_locked(const DiskInode& di) {
    if (di.type != static_cast<u8>(InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE)) {
        return true;
    }
    DirectorySlot child{};
    const auto scanned = find_entry_locked(di, nullptr, child);
    return scanned && !child.ino;
}

bool mini_unlink(Inode* dir, const char* name, Inode* target) {
    sync::IrqLockGuard guard(g_fs_lock);
    const auto number = static_cast<u32>(target->ino);
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(number, di);
    if (!loaded || di.ino != number) {
        return false;
    }
    if (di.type != static_cast<u8>(target->type) || !di.nlink) {
        return false;
    }
    const auto detachable = detachable_locked(di);
    if (!detachable) {
        return false;
    }

    DiskInode parent{};
    const auto parent_loaded = read_disk_inode_locked(static_cast<u32>(dir->ino), parent);
    if (!parent_loaded) {
        return false;
    }
    DirectorySlot entry{};
    const auto scanned = find_entry_locked(parent, name, entry);
    if (!scanned || entry.ino != number) {
        return false;
    }

    journal::Transaction tx;
    if (!tx) {
        return false;
    }
    // find_entry_locked 命中时，g_dir_buf 仍是该目录块。
    auto* const entries = reinterpret_cast<DiskDirEntry*>(g_dir_buf);
    entries[entry.index] = {};
    const auto logged = journal::log_write(entry.block, g_dir_buf);
    if (!logged) {
        return false;
    }
    const auto references = target->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    const auto held = references > 1;  // 目录树自身保留一个引用。
    di.nlink = 0;
    if (held) {
        const auto saved = write_disk_inode_wal_locked(di);
        if (!saved) {
            return false;
        }
    } else {
        const auto released = reclaim_inode_locked(di);
        if (!released) {
            return false;
        }
    }
    const auto committed = tx.commit();
    if (!committed) {
        return false;
    }
    target->nlink = 0;
    if (!held) {
        g_inode_cache[number] = nullptr;
    }
    return true;
}

bool reclaim_unlinked_locked(u32 number) {
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(number, di);
    if (!loaded || di.ino != number) {
        return false;
    }
    if (di.nlink != 0) {
        return false;
    }
    journal::Transaction tx;
    if (!tx) {
        return false;
    }
    const auto freed = reclaim_inode_locked(di);
    if (!freed) {
        return false;
    }
    return tx.commit();
}

void mini_destroy_inode(Inode* inode) {
    page_cache::invalidate_inode(inode);
    {
        sync::IrqLockGuard guard(g_fs_lock);
        const auto number = static_cast<u32>(inode->ino);
        // 已同步回收的编号可能已被新文件复用，必须比较对象身份。
        if (g_inode_cache[number] == inode) {
            const auto freed = reclaim_unlinked_locked(number);
            if (!freed) {
                lib::kprintf("[minifs] deferred reclaim failed for inode %u\n", number);
            }
            g_inode_cache[number] = nullptr;
        }
    }
    delete inode;
}

usize mini_readdir(Inode* dir, DirEntryInfo* out, usize max_entries) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode ddi{};
    const auto loaded_inode = read_disk_inode_locked(static_cast<u32>(dir->ino), ddi);
    if (!loaded_inode) {
        return 0;
    }

    usize count = 0;
    for (usize i = 0; i < MINIOS_FS_MINIFS_DIRECT_BLOCKS && count < max_entries; ++i) {
        if (ddi.direct[i] == 0) {
            continue;
        }
        const auto loaded = read_meta_blk(ddi.direct[i], g_dir_buf);
        if (!loaded) {
            return count;
        }
        auto* ents = reinterpret_cast<const DiskDirEntry*>(g_dir_buf);
        for (usize j = 0; j < MINIOS_FS_MINIFS_BLOCK_DIRENTS && count < max_entries; ++j) {
            if (ents[j].ino != 0) {
                strncpy(out[count].name, ents[j].name, sizeof(out[count].name) - 1);
                out[count].ino = ents[j].ino;
                out[count].type = static_cast<InodeType>(ents[j].type);
                DiskInode ci{};
                const auto child_loaded = read_disk_inode_locked(ents[j].ino, ci);
                out[count].size = child_loaded ? ci.size : 0;
                ++count;
            }
        }
    }
    return count;
}

bool mini_read_page(Inode* ino, u64 page_idx, void* buf) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    const auto loaded_inode = read_disk_inode_locked(static_cast<u32>(ino->ino), di);
    if (!loaded_inode) {
        return false;
    }

    u32 blk_no = 0;
    if (page_idx < MINIOS_FS_MINIFS_DIRECT_BLOCKS) {
        blk_no = di.direct[page_idx];
    } else if (page_idx < MINIOS_FS_MINIFS_DIRECT_BLOCKS + MINIOS_FS_MINIFS_BLOCK_POINTERS) {
        if (di.indirect != 0) {
            const auto inner = read_meta_blk(di.indirect, g_indirect_buf);
            if (!inner) {
                return false;
            }
            blk_no = g_indirect_buf[page_idx - MINIOS_FS_MINIFS_DIRECT_BLOCKS];
        }
    } else if (page_idx < MINIOS_FS_MINIFS_DIRECT_BLOCKS + MINIOS_FS_MINIFS_BLOCK_POINTERS +
                              MINIOS_FS_MINIFS_BLOCK_POINTERS * MINIOS_FS_MINIFS_BLOCK_POINTERS) {
        if (di.double_indirect != 0) {
            u64 rel = page_idx - MINIOS_FS_MINIFS_DIRECT_BLOCKS - MINIOS_FS_MINIFS_BLOCK_POINTERS;
            u64 l1 = rel / MINIOS_FS_MINIFS_BLOCK_POINTERS;
            u64 l0 = rel % MINIOS_FS_MINIFS_BLOCK_POINTERS;
            const auto outer = read_meta_blk(di.double_indirect, g_dindirect_buf);
            if (!outer) {
                return false;
            }
            if (g_dindirect_buf[l1] != 0) {
                const auto inner = read_meta_blk(g_dindirect_buf[l1], g_indirect_buf);
                if (!inner) {
                    return false;
                }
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

bool map_indirect_locked(u32& table, u64 slot, u32& block) {
    if (!table) {
        table = alloc_block_wal_locked();
        if (!table) {
            return false;
        }
    }
    const auto loaded = read_meta_blk(table, g_indirect_buf);
    if (!loaded) {
        return false;
    }
    block = g_indirect_buf[slot];
    if (block) {
        return true;
    }
    block = alloc_block_wal_locked();
    if (!block) {
        return false;
    }
    g_indirect_buf[slot] = block;
    return journal::log_write(table, g_indirect_buf);
}

bool map_write_locked(DiskInode& di, u64 page, u32& block) {
    if (page < MINIOS_FS_MINIFS_DIRECT_BLOCKS) {
        if (!di.direct[page]) {
            di.direct[page] = alloc_block_wal_locked();
        }
        block = di.direct[page];
        return block != 0;
    }
    const auto relative = page - MINIOS_FS_MINIFS_DIRECT_BLOCKS;
    if (relative < MINIOS_FS_MINIFS_BLOCK_POINTERS) {
        return map_indirect_locked(di.indirect, relative, block);
    }
    const auto nested = relative - MINIOS_FS_MINIFS_BLOCK_POINTERS;
    const auto outer = nested / MINIOS_FS_MINIFS_BLOCK_POINTERS;
    if (outer >= MINIOS_FS_MINIFS_BLOCK_POINTERS) {
        return false;
    }
    if (!di.double_indirect) {
        di.double_indirect = alloc_block_wal_locked();
        if (!di.double_indirect) {
            return false;
        }
    }
    const auto loaded = read_meta_blk(di.double_indirect, g_dindirect_buf);
    if (!loaded) {
        return false;
    }
    const auto inner = nested % MINIOS_FS_MINIFS_BLOCK_POINTERS;
    const auto mapped = map_indirect_locked(g_dindirect_buf[outer], inner, block);
    if (!mapped) {
        return false;
    }
    return journal::log_write(di.double_indirect, g_dindirect_buf);
}

bool mini_write_page(Inode* ino, u64 page_idx, const void* buf) {
    sync::IrqLockGuard guard(g_fs_lock);
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(static_cast<u32>(ino->ino), di);
    if (!loaded) {
        return false;
    }
    journal::Transaction tx;
    if (!tx) {
        return false;
    }
    u32 block{};
    const auto mapped = map_write_locked(di, page_idx, block);
    if (!mapped) {
        return false;
    }
    const auto written = drivers::virtio_blk::write_block(block, buf);
    if (!written) {
        return false;
    }
    di.size = ino->size;
    const auto saved = write_disk_inode_wal_locked(di);
    if (!saved) {
        return false;
    }
    return tx.commit();
}

void mini_truncate(Inode* ino, u64 new_size) {
    sync::IrqLockGuard guard(g_fs_lock);
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(static_cast<u32>(ino->ino), di);
    if (!loaded) {
        return;
    }
    journal::Transaction tx;
    if (!tx) {
        return;
    }
    if (new_size == 0) {
        const auto freed = free_data_locked(di);
        if (!freed) {
            return;
        }
        memset(di.direct, 0, sizeof(di.direct));
        di.indirect = 0;
        di.double_indirect = 0;
    }
    di.size = new_size;
    const auto saved = write_disk_inode_wal_locked(di);
    if (!saved) {
        return;
    }
    const auto committed = tx.commit();
    if (!committed) {
        return;
    }
    page_cache::invalidate_inode(ino);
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
    .destroy = mini_destroy_inode,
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
