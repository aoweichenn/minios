#include <arch/timer.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/journal.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace fs {

namespace {

// ===========================================================================
// minifs v3 — Modern ext4-style On-Disk Filesystem
// ===========================================================================
// Features modeled directly after Linux ext4 (fs/ext4/):
//   1. Block Groups (128 MiB = 32,768 blocks per group, exact ext4 4 KiB
//   geometry)
//      with per-group Data Bitmap, Inode Bitmap, and Inode Table.
//   2. Lazy Block Group Initialization (`BG_BLOCK_UNINIT | BG_INODE_UNINIT` +
//      per-group `itable_zeroed_blks`, analogous to `mke2fs -O uninit_bg`):
//      formatting a 64 GiB / 4.19M-inode disk writes only ~14 blocks (< 5 ms)!
//   3. Extent Tree (`EXT_MAGIC = 0xF30A`, depth 0 inline + automatic depth 1
//      B-tree promotion & split, 64-bit physical block numbers, sequential
//      contiguous extent coalescing).
//   4. Linux-style Inode Hash Table (`g_inode_ht[256]`) instead of a fixed-size
//      `inode_cache[MAX_INODES]` array — supports millions of on-disk inodes
//      with O(1) lookup and minimal RAM footprint.
//   5. Crash-consistent WAL Journal (JBD2-style) across all metadata updates.
//
// On-disk layout (4 KiB blocks):
//   Block  0                         : MiniSuperblock (version = 3)
//   Blocks 1 .. 32                   : WAL Journal (32 blocks = 128 KiB)
//   Blocks 33 .. 33 + gdt_blocks - 1 : Group Descriptor Table (64 desc / block)
//   Group 0 : [33 + gdt_blocks, min(32768, usable_total))
//   Group g : [g * 32768,       min((g + 1) * 32768, usable_total))
//     Inside each Group g:
//       +0                        : Data Block Bitmap (1 block -> up to 32768
//       data blks) +1                        : Inode Bitmap      (1 block -> up
//       to 32768 inodes) +2 .. +2 + itbl_blks - 1  : Inode Table       (32
//       DiskInodes / block) +2 + itbl_blks .. end     : Data / Extent /
//       Directory Blocks
//   Last block (total_blocks - 1) : Reserved scratch for WAL crash-injection
//   self-test
// ===========================================================================

constexpr u32 MINIOS_FS_MINIFS_SUPER_MAGIC = 0x4D494E49U;  // "MINI"
constexpr u32 MINIOS_FS_MINIFS_SUPER_VERSION = 3U;
constexpr u16 MINIOS_FS_MINIFS_EXTENT_MAGIC = 0xF30AU;  // Identical to Linux EXT4_EXT_MAGIC

constexpr u64 MINIOS_FS_MINIFS_SUPER_BLOCK = 0;
constexpr u64 MINIOS_FS_MINIFS_JOURNAL_BLOCK = 1;
constexpr u64 MINIOS_FS_MINIFS_JOURNAL_BLOCKS = 32;
constexpr u64 MINIOS_FS_MINIFS_GDT_BLOCK =
    MINIOS_FS_MINIFS_JOURNAL_BLOCK + MINIOS_FS_MINIFS_JOURNAL_BLOCKS;  // Block 33

constexpr u64 MINIOS_FS_MINIFS_GROUP_BLOCKS =
    drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES * 8ULL;  // 32768 blks = 128 MiB
constexpr u32 MINIOS_FS_MINIFS_GROUP_BLOCK_UNINIT_MASK = 1U << 0;
constexpr u32 MINIOS_FS_MINIFS_GROUP_INODE_UNINIT_MASK = 1U << 1;

constexpr u16 MINIOS_FS_MINIFS_EXTENT_LENGTH_LIMIT = 32768U;  // 128 MiB in a single contiguous extent!
constexpr u16 MINIOS_FS_MINIFS_INLINE_EXTENTS = 4U;
constexpr u16 MINIOS_FS_MINIFS_LEAF_EXTENTS = 255U;  // (4096 - 16) / 16 = 255 extents per 4 KiB leaf block

struct MiniSuperblock {
    u32 magic;
    u32 version;
    u64 total_blocks;  // Usable disk blocks (excludes last WAL scratch block)
    u64 total_inodes;
    u32 blocks_per_group;
    u32 inodes_per_group;
    u32 itable_blocks_per_group;
    u32 num_groups;
    u64 gdt_start;
    u64 gdt_blocks;
    u64 journal_start;
    u64 journal_blocks;
    u32 root_ino;
    u32 reserved;
};

struct GroupDesc {
    u64 block_bitmap_blk;
    u64 inode_bitmap_blk;
    u64 inode_table_blk;
    u64 data_start_blk;
    u32 data_blocks_cnt;
    u32 free_blocks_cnt;
    u32 free_inodes_cnt;
    u32 flags;               // BG_BLOCK_UNINIT | BG_INODE_UNINIT
    u32 itable_zeroed_blks;  // Number of leading inode-table blocks already
                             // zeroed on disk
    u32 reserved_u32;
    u64 reserved_u64;
};

static_assert(sizeof(GroupDesc) == 64, "GroupDesc must be 64 bytes (64 per 4 KiB block)");
constexpr usize MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS =
    drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(GroupDesc);  // 64

struct ExtentHeader {
    u16 magic;
    u16 entries;
    u16 max_entries;
    u16 depth;  // 0 = leaf extents, 1 = index pointers to leaf blocks
    u64 reserved;
};
static_assert(sizeof(ExtentHeader) == 16, "ExtentHeader must be 16 bytes");

struct MiniExtent {
    u32 logical_blk;
    u16 len;  // Contiguous blocks (1 .. 32768)
    u16 flags;
    u64 phys_blk;  // 64-bit physical block number
};
static_assert(sizeof(MiniExtent) == 16, "MiniExtent must be 16 bytes");

struct MiniExtentIdx {
    u32 logical_blk;
    u32 pad;
    u64 leaf_blk;
};
static_assert(sizeof(MiniExtentIdx) == 16, "MiniExtentIdx must be 16 bytes");

struct DiskInode {
    u32 ino;
    u8 type;
    u8 pad[3];
    u32 nlink;
    u32 pad2;
    u64 size;
    u64 ctime_tick;
    u64 mtime_tick;
    u64 reserved_u64;
    ExtentHeader eh;
    union {
        MiniExtent extents[MINIOS_FS_MINIFS_INLINE_EXTENTS];
        MiniExtentIdx indices[MINIOS_FS_MINIFS_INLINE_EXTENTS];
    };
};

static_assert(sizeof(DiskInode) == 128, "DiskInode must be 128 bytes");
constexpr usize MINIOS_FS_MINIFS_BLOCK_INODES =
    drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(DiskInode);  // 32

struct DiskDirEntry {
    u32 ino;
    u8 type;
    char name[59];
};

static_assert(sizeof(DiskDirEntry) == 64, "DiskDirEntry must be 64 bytes");
constexpr usize MINIOS_FS_MINIFS_BLOCK_DIRENTS =
    drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(DiskDirEntry);  // 64

struct ExtentBlock {
    ExtentHeader eh;
    MiniExtent extents[MINIOS_FS_MINIFS_LEAF_EXTENTS];
};
static_assert(sizeof(ExtentBlock) == drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES,
              "ExtentBlock must be 4 KiB");

// Linux-style Inode Hash Table (analogous to `fs/inode.c: inode_hashtable`)
struct InodeHashNode {
    Inode* inode;
    InodeHashNode* next;
};
constexpr usize MINIOS_FS_MINIFS_INODE_BUCKETS = 256;

sync::IrqSpinLock g_fs_lock;
MiniSuperblock g_sb_disk{};
GroupDesc* g_gdt = nullptr;
Superblock* g_vfs_sb = nullptr;
InodeHashNode* g_inode_ht[MINIOS_FS_MINIFS_INODE_BUCKETS]{};
bool g_mounted = false;

u32 g_blk_group_hint = 0;
u32 g_ino_group_hint = 0;
u64 g_ext_coalesces = 0;
u64 g_ext_tree_splits = 0;

// Module-static 4 KiB scratch buffers (all protected by g_fs_lock -> zero stack
// bloat!)
u8 g_blk_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u8 g_ext_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u8 g_ext_buf2[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u8 g_gdt_blk_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u8 g_dir_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u8 g_zero_blk[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];

extern const InodeOps MINIOS_FS_MINIFS_INODE_OPS;

// Read metadata block coherently: returns active WAL-staged copy if modified in
// current tx
bool read_meta_blk(u64 blk_no, void* dst) {
    if (journal::read_staged(blk_no, dst)) {
        return true;
    }
    return drivers::virtio_blk::read_block(blk_no, dst);
}

// ---------------------------------------------------------------------------
// Inode Hash Table helpers
// ---------------------------------------------------------------------------

void inode_ht_clear_locked() {
    for (usize i = 0; i < MINIOS_FS_MINIFS_INODE_BUCKETS; ++i) {
        InodeHashNode* cur = g_inode_ht[i];
        while (cur) {
            InodeHashNode* next = cur->next;
            delete cur;
            cur = next;
        }
        g_inode_ht[i] = nullptr;
    }
}

Inode* inode_ht_find_locked(u32 ino) {
    usize bucket = ino & (MINIOS_FS_MINIFS_INODE_BUCKETS - 1);
    for (InodeHashNode* cur = g_inode_ht[bucket]; cur != nullptr; cur = cur->next) {
        if (cur->inode->ino == ino) {
            return cur->inode;
        }
    }
    return nullptr;
}

void inode_ht_insert_locked(Inode* inode) {
    usize bucket = static_cast<usize>(inode->ino) & (MINIOS_FS_MINIFS_INODE_BUCKETS - 1);
    auto* node = new InodeHashNode{inode, g_inode_ht[bucket]};
    g_inode_ht[bucket] = node;
}

// ---------------------------------------------------------------------------
// Block Group Descriptor & Lazy Group Initialization
// ---------------------------------------------------------------------------

void flush_group_desc_wal_locked(u32 group) {
    u64 blk_idx = group / MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS;
    u32 base_g = static_cast<u32>(blk_idx * MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS);
    u32 count = g_sb_disk.num_groups - base_g;
    if (count > MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS) {
        count = static_cast<u32>(MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS);
    }

    memset(g_gdt_blk_buf, 0, sizeof(g_gdt_blk_buf));
    memcpy(g_gdt_blk_buf, &g_gdt[base_g], count * sizeof(GroupDesc));
    journal::log_write(g_sb_disk.gdt_start + blk_idx, g_gdt_blk_buf);
}

void ensure_group_block_bitmap_wal_locked(u32 group) {
    if ((g_gdt[group].flags & MINIOS_FS_MINIFS_GROUP_BLOCK_UNINIT_MASK) != 0) {
        journal::log_write(g_gdt[group].block_bitmap_blk, g_zero_blk);
        g_gdt[group].flags &= ~MINIOS_FS_MINIFS_GROUP_BLOCK_UNINIT_MASK;
        flush_group_desc_wal_locked(group);
    }
}

void ensure_group_inode_bitmap_wal_locked(u32 group) {
    if ((g_gdt[group].flags & MINIOS_FS_MINIFS_GROUP_INODE_UNINIT_MASK) != 0) {
        journal::log_write(g_gdt[group].inode_bitmap_blk, g_zero_blk);
        g_gdt[group].flags &= ~MINIOS_FS_MINIFS_GROUP_INODE_UNINIT_MASK;
        flush_group_desc_wal_locked(group);
    }
}

// ---------------------------------------------------------------------------
// On-disk Inode Read / Write (per-group inode table + lazy zeroing)
// ---------------------------------------------------------------------------

bool read_disk_inode_locked(u32 ino, DiskInode& out) {
    if (ino == 0 || ino > g_sb_disk.total_inodes) {
        return false;
    }
    u32 idx = ino - 1;
    u32 group = idx / g_sb_disk.inodes_per_group;
    u32 local = idx % g_sb_disk.inodes_per_group;
    u32 tbl_blk_off = local / MINIOS_FS_MINIFS_BLOCK_INODES;
    u32 slot = local % MINIOS_FS_MINIFS_BLOCK_INODES;

    if (tbl_blk_off >= g_gdt[group].itable_zeroed_blks) {
        memset(&out, 0, sizeof(DiskInode));
        return true;
    }

    u64 disk_blk = g_gdt[group].inode_table_blk + tbl_blk_off;
    if (!read_meta_blk(disk_blk, g_blk_buf)) {
        return false;
    }
    auto* table = reinterpret_cast<const DiskInode*>(g_blk_buf);
    out = table[slot];
    return true;
}

bool write_disk_inode_wal_locked(const DiskInode& di) {
    if (di.ino == 0 || di.ino > g_sb_disk.total_inodes) {
        return false;
    }
    u32 idx = di.ino - 1;
    u32 group = idx / g_sb_disk.inodes_per_group;
    u32 local = idx % g_sb_disk.inodes_per_group;
    u32 tbl_blk_off = local / MINIOS_FS_MINIFS_BLOCK_INODES;
    u32 slot = local % MINIOS_FS_MINIFS_BLOCK_INODES;

    // Lazy-zero any untouched inode-table blocks up through tbl_blk_off
    if (tbl_blk_off >= g_gdt[group].itable_zeroed_blks) {
        for (u32 b = g_gdt[group].itable_zeroed_blks; b < tbl_blk_off; ++b) {
            journal::log_write(g_gdt[group].inode_table_blk + b, g_zero_blk);
        }
        memset(g_blk_buf, 0, sizeof(g_blk_buf));
        g_gdt[group].itable_zeroed_blks = tbl_blk_off + 1;
        flush_group_desc_wal_locked(group);
    } else {
        u64 disk_blk = g_gdt[group].inode_table_blk + tbl_blk_off;
        if (!read_meta_blk(disk_blk, g_blk_buf)) {
            return false;
        }
    }

    auto* table = reinterpret_cast<DiskInode*>(g_blk_buf);
    table[slot] = di;
    journal::log_write(g_gdt[group].inode_table_blk + tbl_blk_off, g_blk_buf);
    return true;
}

// ---------------------------------------------------------------------------
// Block & Inode Allocators (64-bit word bitmap scan across Block Groups)
// ---------------------------------------------------------------------------

u64 alloc_block_wal_locked(u32 preferred_group = 0xFFFFFFFFU) {
    constexpr usize MINIOS_FS_MINIFS_BLOCK_WORDS = drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(u64);
    u32 ng = g_sb_disk.num_groups;
    u32 start_g = (preferred_group < ng) ? preferred_group : g_blk_group_hint;

    for (u32 pass = 0; pass < ng; ++pass) {
        u32 g = (start_g + pass) % ng;
        if (g_gdt[g].free_blocks_cnt == 0) {
            continue;
        }

        ensure_group_block_bitmap_wal_locked(g);
        if (!read_meta_blk(g_gdt[g].block_bitmap_blk, g_blk_buf)) {
            return 0;
        }

        auto* words = reinterpret_cast<u64*>(g_blk_buf);
        u32 limit = g_gdt[g].data_blocks_cnt;

        for (usize w = 0; w < MINIOS_FS_MINIFS_BLOCK_WORDS; ++w) {
            if (words[w] == ~0ULL) {
                continue;
            }
            u64 inv = ~words[w];
            for (u32 bit = 0; bit < 64; ++bit) {
                if ((inv & (1ULL << bit)) == 0) {
                    continue;
                }
                u32 local_blk = static_cast<u32>(w * 64 + bit);
                if (local_blk >= limit) {
                    break;
                }

                words[w] |= (1ULL << bit);
                journal::log_write(g_gdt[g].block_bitmap_blk, g_blk_buf);
                --g_gdt[g].free_blocks_cnt;
                flush_group_desc_wal_locked(g);
                g_blk_group_hint = g;
                return g_gdt[g].data_start_blk + local_blk;
            }
        }
    }
    return 0;
}

void free_block_wal_locked(u64 phys_blk) {
    if (phys_blk == 0 || phys_blk >= g_sb_disk.total_blocks) {
        return;
    }
    u32 g = static_cast<u32>(phys_blk / g_sb_disk.blocks_per_group);
    if (g >= g_sb_disk.num_groups) {
        return;
    }
    if (phys_blk < g_gdt[g].data_start_blk) {
        return;
    }

    u32 local_blk = static_cast<u32>(phys_blk - g_gdt[g].data_start_blk);
    if (local_blk >= g_gdt[g].data_blocks_cnt) {
        return;
    }
    if ((g_gdt[g].flags & MINIOS_FS_MINIFS_GROUP_BLOCK_UNINIT_MASK) != 0) {
        return;
    }

    if (!read_meta_blk(g_gdt[g].block_bitmap_blk, g_blk_buf)) {
        return;
    }
    u32 byte_idx = local_blk / 8;
    u8 mask = static_cast<u8>(1U << (local_blk % 8));
    if ((g_blk_buf[byte_idx] & mask) != 0) {
        g_blk_buf[byte_idx] &= static_cast<u8>(~mask);
        journal::log_write(g_gdt[g].block_bitmap_blk, g_blk_buf);
        ++g_gdt[g].free_blocks_cnt;
        flush_group_desc_wal_locked(g);
    }
}

u32 alloc_inode_wal_locked(u32 preferred_group = 0xFFFFFFFFU) {
    constexpr usize MINIOS_FS_MINIFS_BLOCK_WORDS = drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(u64);
    u32 ng = g_sb_disk.num_groups;
    u32 start_g = (preferred_group < ng) ? preferred_group : g_ino_group_hint;

    for (u32 pass = 0; pass < ng; ++pass) {
        u32 g = (start_g + pass) % ng;
        if (g_gdt[g].free_inodes_cnt == 0) {
            continue;
        }

        ensure_group_inode_bitmap_wal_locked(g);
        if (!read_meta_blk(g_gdt[g].inode_bitmap_blk, g_blk_buf)) {
            return 0;
        }

        auto* words = reinterpret_cast<u64*>(g_blk_buf);
        u32 limit = g_sb_disk.inodes_per_group;

        for (usize w = 0; w < MINIOS_FS_MINIFS_BLOCK_WORDS; ++w) {
            if (words[w] == ~0ULL) {
                continue;
            }
            u64 inv = ~words[w];
            for (u32 bit = 0; bit < 64; ++bit) {
                if ((inv & (1ULL << bit)) == 0) {
                    continue;
                }
                u32 local_ino = static_cast<u32>(w * 64 + bit);
                if (local_ino >= limit) {
                    break;
                }

                words[w] |= (1ULL << bit);
                journal::log_write(g_gdt[g].inode_bitmap_blk, g_blk_buf);
                --g_gdt[g].free_inodes_cnt;
                flush_group_desc_wal_locked(g);
                g_ino_group_hint = g;
                return g * g_sb_disk.inodes_per_group + local_ino + 1U;
            }
        }
    }
    return 0;
}

void free_inode_wal_locked(u32 ino) {
    if (ino <= 1 || ino > g_sb_disk.total_inodes) {
        return;
    }
    u32 idx = ino - 1;
    u32 g = idx / g_sb_disk.inodes_per_group;
    u32 local = idx % g_sb_disk.inodes_per_group;
    if ((g_gdt[g].flags & MINIOS_FS_MINIFS_GROUP_INODE_UNINIT_MASK) != 0) {
        return;
    }

    if (!read_meta_blk(g_gdt[g].inode_bitmap_blk, g_blk_buf)) {
        return;
    }
    u32 byte_idx = local / 8;
    u8 mask = static_cast<u8>(1U << (local % 8));
    if ((g_blk_buf[byte_idx] & mask) != 0) {
        g_blk_buf[byte_idx] &= static_cast<u8>(~mask);
        journal::log_write(g_gdt[g].inode_bitmap_blk, g_blk_buf);
        ++g_gdt[g].free_inodes_cnt;
        flush_group_desc_wal_locked(g);
    }
}

// ---------------------------------------------------------------------------
// Modern ext4-style Extent Tree Operations (depth 0 inline -> depth 1 B-tree)
// ---------------------------------------------------------------------------

void init_inode_extents(DiskInode& di) {
    di.eh.magic = MINIOS_FS_MINIFS_EXTENT_MAGIC;
    di.eh.entries = 0;
    di.eh.max_entries = MINIOS_FS_MINIFS_INLINE_EXTENTS;
    di.eh.depth = 0;
    di.eh.reserved = 0;
    memset(di.extents, 0, sizeof(di.extents));
}

u64 extent_array_lookup(const MiniExtent* exts, u16 count, u32 logical_blk) {
    // Binary search over sorted non-overlapping extents
    u32 lo = 0, hi = count;
    while (lo < hi) {
        u32 mid = lo + (hi - lo) / 2;
        const MiniExtent& e = exts[mid];
        if (logical_blk < e.logical_blk) {
            hi = mid;
        } else if (logical_blk >= e.logical_blk + e.len) {
            lo = mid + 1;
        } else {
            return e.phys_blk + (logical_blk - e.logical_blk);
        }
    }
    return 0;
}

u64 extent_lookup_locked(const DiskInode& di, u32 logical_blk) {
    if (di.eh.magic != MINIOS_FS_MINIFS_EXTENT_MAGIC || di.eh.entries == 0) {
        return 0;
    }

    if (di.eh.depth == 0) {
        return extent_array_lookup(di.extents, di.eh.entries, logical_blk);
    }

    // Depth 1: locate the rightmost index entry with idx.logical_blk <=
    // logical_blk
    i32 chosen = -1;
    for (u16 i = 0; i < di.eh.entries; ++i) {
        if (di.indices[i].logical_blk <= logical_blk) {
            chosen = i;
        } else {
            break;
        }
    }
    if (chosen < 0) {
        return 0;
    }

    if (!read_meta_blk(di.indices[chosen].leaf_blk, g_ext_buf)) {
        return 0;
    }
    auto* eb = reinterpret_cast<const ExtentBlock*>(g_ext_buf);
    if (eb->eh.magic != MINIOS_FS_MINIFS_EXTENT_MAGIC) {
        return 0;
    }
    return extent_array_lookup(eb->extents, eb->eh.entries, logical_blk);
}

// Try to coalesce or insert (logical_blk -> phys_blk) into a sorted MiniExtent
// array. Returns true if handled (coalesced or inserted); false if array is
// full and needs split/promotion.
bool extent_array_insert(MiniExtent* exts, u16& entries, u16 max_entries, u32 logical_blk, u64 phys_blk) {
    // Find sorted insertion position `pos` (first entry with logical_blk <
    // exts[pos].logical_blk)
    u16 pos = 0;
    while (pos < entries && exts[pos].logical_blk < logical_blk) {
        ++pos;
    }

    // 1. Coalesce with preceding contiguous extent (most common
    // sequential-write case!)
    if (pos > 0) {
        MiniExtent& prev = exts[pos - 1];
        const auto adjacent = prev.logical_blk + prev.len == logical_blk && prev.phys_blk + prev.len == phys_blk;
        if (adjacent && prev.len < MINIOS_FS_MINIFS_EXTENT_LENGTH_LIMIT) {
            ++prev.len;
            ++g_ext_coalesces;
            return true;
        }
    }

    // 2. Coalesce with following contiguous extent (reverse sequential write)
    if (pos < entries) {
        MiniExtent& next = exts[pos];
        const auto adjacent = logical_blk + 1 == next.logical_blk && phys_blk + 1 == next.phys_blk;
        if (adjacent && next.len < MINIOS_FS_MINIFS_EXTENT_LENGTH_LIMIT) {
            next.logical_blk = logical_blk;
            next.phys_blk = phys_blk;
            ++next.len;
            ++g_ext_coalesces;
            return true;
        }
    }

    // 3. Insert new extent if space available
    if (entries >= max_entries) {
        return false;
    }
    for (u16 i = entries; i > pos; --i) {
        exts[i] = exts[i - 1];
    }
    exts[pos] = MiniExtent{logical_blk, 1, 0, phys_blk};
    ++entries;
    return true;
}

bool extent_insert_wal_locked(DiskInode& di, u32 logical_blk, u64 phys_blk) {
    u32 ino_group = (di.ino > 0) ? ((di.ino - 1) / g_sb_disk.inodes_per_group) : 0;

    if (di.eh.depth == 0) {
        if (extent_array_insert(di.extents, di.eh.entries, MINIOS_FS_MINIFS_INLINE_EXTENTS, logical_blk, phys_blk)) {
            return true;
        }

        // Inline extents full (4/4) -> promote Extent Tree from depth 0 to
        // depth 1!
        u64 leaf_blk = alloc_block_wal_locked(ino_group);
        if (leaf_blk == 0) {
            return false;
        }

        memset(g_ext_buf, 0, sizeof(g_ext_buf));
        auto* eb = reinterpret_cast<ExtentBlock*>(g_ext_buf);
        eb->eh.magic = MINIOS_FS_MINIFS_EXTENT_MAGIC;
        eb->eh.entries = di.eh.entries;
        eb->eh.max_entries = MINIOS_FS_MINIFS_LEAF_EXTENTS;
        eb->eh.depth = 0;
        memcpy(eb->extents, di.extents, di.eh.entries * sizeof(MiniExtent));

        if (!extent_array_insert(eb->extents, eb->eh.entries, MINIOS_FS_MINIFS_LEAF_EXTENTS, logical_blk, phys_blk)) {
            return false;
        }
        journal::log_write(leaf_blk, g_ext_buf);

        di.eh.depth = 1;
        di.eh.entries = 1;
        memset(di.indices, 0, sizeof(di.indices));
        di.indices[0] = MiniExtentIdx{eb->extents[0].logical_blk, 0, leaf_blk};
        ++g_ext_tree_splits;
        return true;
    }

    // Depth 1: locate target leaf block
    u16 idx_i = 0;
    for (u16 i = 0; i < di.eh.entries; ++i) {
        if (di.indices[i].logical_blk <= logical_blk) {
            idx_i = i;
        } else {
            break;
        }
    }

    u64 leaf_blk = di.indices[idx_i].leaf_blk;
    if (!read_meta_blk(leaf_blk, g_ext_buf)) {
        return false;
    }
    auto* eb = reinterpret_cast<ExtentBlock*>(g_ext_buf);

    if (extent_array_insert(eb->extents, eb->eh.entries, MINIOS_FS_MINIFS_LEAF_EXTENTS, logical_blk, phys_blk)) {
        di.indices[idx_i].logical_blk = eb->extents[0].logical_blk;
        journal::log_write(leaf_blk, g_ext_buf);
        return true;
    }

    // Leaf block full (255/255) -> split into two leaf blocks if index root has
    // room!
    if (di.eh.entries >= MINIOS_FS_MINIFS_INLINE_EXTENTS) {
        return false;
    }
    u64 new_leaf_blk = alloc_block_wal_locked(ino_group);
    if (new_leaf_blk == 0) {
        return false;
    }

    memset(g_ext_buf2, 0, sizeof(g_ext_buf2));
    auto* right = reinterpret_cast<ExtentBlock*>(g_ext_buf2);
    right->eh.magic = MINIOS_FS_MINIFS_EXTENT_MAGIC;
    right->eh.max_entries = MINIOS_FS_MINIFS_LEAF_EXTENTS;
    right->eh.depth = 0;

    u16 mid = eb->eh.entries / 2;
    u16 right_cnt = static_cast<u16>(eb->eh.entries - mid);
    memcpy(right->extents, &eb->extents[mid], right_cnt * sizeof(MiniExtent));
    right->eh.entries = right_cnt;
    eb->eh.entries = mid;

    if (logical_blk >= right->extents[0].logical_blk) {
        extent_array_insert(right->extents, right->eh.entries, MINIOS_FS_MINIFS_LEAF_EXTENTS, logical_blk, phys_blk);
    } else {
        extent_array_insert(eb->extents, eb->eh.entries, MINIOS_FS_MINIFS_LEAF_EXTENTS, logical_blk, phys_blk);
    }

    journal::log_write(leaf_blk, g_ext_buf);
    journal::log_write(new_leaf_blk, g_ext_buf2);

    di.indices[idx_i].logical_blk = eb->extents[0].logical_blk;
    u16 ins = static_cast<u16>(idx_i + 1);
    for (u16 i = di.eh.entries; i > ins; --i) {
        di.indices[i] = di.indices[i - 1];
    }
    di.indices[ins] = MiniExtentIdx{right->extents[0].logical_blk, 0, new_leaf_blk};
    ++di.eh.entries;
    ++g_ext_tree_splits;
    return true;
}

void extent_free_all_wal_locked(DiskInode& di) {
    if (di.eh.magic != MINIOS_FS_MINIFS_EXTENT_MAGIC) {
        return;
    }

    if (di.eh.depth == 0) {
        for (u16 i = 0; i < di.eh.entries; ++i) {
            for (u16 k = 0; k < di.extents[i].len; ++k) {
                free_block_wal_locked(di.extents[i].phys_blk + k);
            }
        }
    } else {
        for (u16 i = 0; i < di.eh.entries; ++i) {
            u64 leaf_blk = di.indices[i].leaf_blk;
            if (read_meta_blk(leaf_blk, g_ext_buf)) {
                auto* eb = reinterpret_cast<const ExtentBlock*>(g_ext_buf);
                for (u16 j = 0; j < eb->eh.entries; ++j) {
                    for (u16 k = 0; k < eb->extents[j].len; ++k) {
                        free_block_wal_locked(eb->extents[j].phys_blk + k);
                    }
                }
            }
            free_block_wal_locked(leaf_blk);
        }
    }
    init_inode_extents(di);
}

// ---------------------------------------------------------------------------
// Load VFS Inode (backed by Linux-style Inode Hash Table)
// ---------------------------------------------------------------------------

Inode* load_vfs_inode_locked(u32 ino) {
    if (ino == 0 || ino > g_sb_disk.total_inodes) {
        return nullptr;
    }
    if (Inode* cached = inode_ht_find_locked(ino)) {
        return cached;
    }

    DiskInode di{};
    if (!read_disk_inode_locked(ino, di) || di.ino == 0) {
        return nullptr;
    }

    auto* v = new Inode();
    v->ino = di.ino;
    v->type = static_cast<InodeType>(di.type);
    v->size = di.size;
    v->nlink = di.nlink;
    v->sb = g_vfs_sb;
    v->iops = &MINIOS_FS_MINIFS_INODE_OPS;
    v->fops = &MINIOS_FS_CACHE_FILE_OPS;
    inode_ht_insert_locked(v);
    return v;
}

// ---------------------------------------------------------------------------
// Disk Formatting (Block Groups + Lazy UNINIT Groups -> ~14 blocks for 64 GiB!)
// ---------------------------------------------------------------------------

bool format_disk() {
    u64 raw_blocks = drivers::virtio_blk::total_blocks();
    if (raw_blocks < 64) {
        lib::kprintf("[minifs] Disk too small (%lu blocks)\n", raw_blocks);
        return false;
    }

    // Reserve the very last disk block for WAL crash-injection testing in
    // vfs.cpp
    u64 usable_total = raw_blocks - 1ULL;
    u32 num_groups =
        static_cast<u32>((usable_total + MINIOS_FS_MINIFS_GROUP_BLOCKS - 1ULL) / MINIOS_FS_MINIFS_GROUP_BLOCKS);
    u64 gdt_blocks = (num_groups + MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS - 1ULL) / MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS;

    // Scale inodes_per_group: 8192/group (exact ext4 16 KiB/inode ratio) on
    // large disks, proportionally smaller on tiny 2..4 MiB test disks so
    // metadata doesn't crowd out data.
    u32 itable_blks = 256U;
    if (usable_total < MINIOS_FS_MINIFS_GROUP_BLOCKS) {
        u64 scaled = usable_total / 64ULL;
        if (scaled < 8ULL) {
            scaled = 8ULL;
        }
        if (scaled > 256ULL) {
            scaled = 256ULL;
        }
        itable_blks = static_cast<u32>(scaled);
    }
    u32 inodes_per_group = itable_blks * static_cast<u32>(MINIOS_FS_MINIFS_BLOCK_INODES);

    memset(&g_sb_disk, 0, sizeof(g_sb_disk));
    g_sb_disk.magic = MINIOS_FS_MINIFS_SUPER_MAGIC;
    g_sb_disk.version = MINIOS_FS_MINIFS_SUPER_VERSION;
    g_sb_disk.total_blocks = usable_total;
    g_sb_disk.total_inodes = static_cast<u64>(num_groups) * inodes_per_group;
    g_sb_disk.blocks_per_group = static_cast<u32>(MINIOS_FS_MINIFS_GROUP_BLOCKS);
    g_sb_disk.inodes_per_group = inodes_per_group;
    g_sb_disk.itable_blocks_per_group = itable_blks;
    g_sb_disk.num_groups = num_groups;
    g_sb_disk.gdt_start = MINIOS_FS_MINIFS_GDT_BLOCK;
    g_sb_disk.gdt_blocks = gdt_blocks;
    g_sb_disk.journal_start = MINIOS_FS_MINIFS_JOURNAL_BLOCK;
    g_sb_disk.journal_blocks = MINIOS_FS_MINIFS_JOURNAL_BLOCKS;
    g_sb_disk.root_ino = 1;

    delete[] g_gdt;
    g_gdt = new GroupDesc[num_groups];
    memset(g_gdt, 0, num_groups * sizeof(GroupDesc));

    for (u32 g = 0; g < num_groups; ++g) {
        u64 grp_start = (g == 0) ? (MINIOS_FS_MINIFS_GDT_BLOCK + gdt_blocks)
                                 : (static_cast<u64>(g) * MINIOS_FS_MINIFS_GROUP_BLOCKS);
        u64 grp_end = static_cast<u64>(g + 1) * MINIOS_FS_MINIFS_GROUP_BLOCKS;
        if (grp_end > usable_total) {
            grp_end = usable_total;
        }

        u64 bmap_blk = grp_start;
        u64 imap_blk = grp_start + 1;
        u64 itbl_blk = grp_start + 2;
        u64 data_blk = itbl_blk + itable_blks;
        u32 data_cnt = (grp_end > data_blk) ? static_cast<u32>(grp_end - data_blk) : 0U;

        g_gdt[g].block_bitmap_blk = bmap_blk;
        g_gdt[g].inode_bitmap_blk = imap_blk;
        g_gdt[g].inode_table_blk = itbl_blk;
        g_gdt[g].data_start_blk = data_blk;
        g_gdt[g].data_blocks_cnt = data_cnt;
        g_gdt[g].free_blocks_cnt = data_cnt;
        g_gdt[g].free_inodes_cnt = inodes_per_group;
        // Group 0 initialized eagerly; Groups 1..N-1 marked UNINIT for < 5 ms
        // format!
        g_gdt[g].flags =
            (g == 0) ? 0U : (MINIOS_FS_MINIFS_GROUP_BLOCK_UNINIT_MASK | MINIOS_FS_MINIFS_GROUP_INODE_UNINIT_MASK);
        g_gdt[g].itable_zeroed_blks = (g == 0) ? 1U : 0U;
    }

    // 1. Write Superblock (Block 0) & format WAL Journal (Blocks 1..32)
    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    memcpy(g_blk_buf, &g_sb_disk, sizeof(MiniSuperblock));
    if (!drivers::virtio_blk::write_block(MINIOS_FS_MINIFS_SUPER_BLOCK, g_blk_buf)) {
        return false;
    }

    if (!journal::init(MINIOS_FS_MINIFS_JOURNAL_BLOCK, MINIOS_FS_MINIFS_JOURNAL_BLOCKS, /*format=*/true)) {
        return false;
    }

    // 2. Initialize Group 0's bitmaps & first inode-table block + root
    // directory (ino 1)
    drivers::virtio_blk::write_block(g_gdt[0].block_bitmap_blk, g_zero_blk);
    drivers::virtio_blk::write_block(g_gdt[0].inode_bitmap_blk, g_zero_blk);
    drivers::virtio_blk::write_block(g_gdt[0].inode_table_blk, g_zero_blk);

    // Mark ino 1 (bit 0) allocated in Group 0's inode bitmap
    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    g_blk_buf[0] = 0x01U;
    drivers::virtio_blk::write_block(g_gdt[0].inode_bitmap_blk, g_blk_buf);
    --g_gdt[0].free_inodes_cnt;

    // Write root directory DiskInode (ino = 1)
    DiskInode root_di{};
    root_di.ino = 1;
    root_di.type = static_cast<u8>(InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
    root_di.nlink = 2;
    root_di.size = 0;
    root_di.ctime_tick = arch::timer::ticks();
    root_di.mtime_tick = root_di.ctime_tick;
    init_inode_extents(root_di);

    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    reinterpret_cast<DiskInode*>(g_blk_buf)[0] = root_di;
    drivers::virtio_blk::write_block(g_gdt[0].inode_table_blk, g_blk_buf);

    // 3. Persist Group Descriptor Table (just 1..8 blocks even for 64 GiB!)
    for (u64 b = 0; b < gdt_blocks; ++b) {
        u32 base_g = static_cast<u32>(b * MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS);
        u32 cnt = num_groups - base_g;
        if (cnt > MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS) {
            cnt = static_cast<u32>(MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS);
        }
        memset(g_gdt_blk_buf, 0, sizeof(g_gdt_blk_buf));
        memcpy(g_gdt_blk_buf, &g_gdt[base_g], cnt * sizeof(GroupDesc));
        if (!drivers::virtio_blk::write_block(MINIOS_FS_MINIFS_GDT_BLOCK + b, g_gdt_blk_buf)) {
            return false;
        }
    }

    u64 size_mib = (raw_blocks * static_cast<u64>(4)) / static_cast<u64>(1024);
    lib::kprintf(
        "[minifs] Formatted v3-ext4 disk (%lu MiB, %u groups, %lu inodes "
        "[%u/grp], extents+lazy-bg, WAL=%lu blks)\n",
        size_mib, num_groups, g_sb_disk.total_inodes, inodes_per_group, MINIOS_FS_MINIFS_JOURNAL_BLOCKS);
    return true;
}

// ---------------------------------------------------------------------------
// Directory Entry Helpers (Extent-Tree-backed directories!)
// ---------------------------------------------------------------------------

u32 dir_block_count(const DiskInode& di) {
    return static_cast<u32>((di.size + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL) / mm::MINIOS_MM_PAGE_SIZE_BYTES);
}

Inode* mini_lookup(Inode* dir, const char* name) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    if (!read_disk_inode_locked(static_cast<u32>(dir->ino), di)) {
        return nullptr;
    }

    u32 nblks = dir_block_count(di);
    for (u32 lb = 0; lb < nblks; ++lb) {
        u64 pblk = extent_lookup_locked(di, lb);
        if (pblk == 0) {
            continue;
        }
        if (!drivers::virtio_blk::read_block(pblk, g_dir_buf)) {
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

Inode* mini_create_entry(Inode* dir, const char* name, InodeType type) {
    // 磁盘目录项的宽度由格式版本决定，不能把不同长名称静默截成同一个名字。
    if (strlen(name) >= sizeof(DiskDirEntry::name)) {
        return nullptr;
    }
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode parent_di{};
    if (!read_disk_inode_locked(static_cast<u32>(dir->ino), parent_di)) {
        return nullptr;
    }

    u32 parent_grp = (parent_di.ino > 0) ? ((parent_di.ino - 1) / g_sb_disk.inodes_per_group) : 0;

    if (!journal::begin_tx()) {
        return nullptr;
    }

    // Regular files stay in parent's block group (locality); subdirectories
    // spread across groups (Orlov-style!)
    u32 pref_grp = (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE && g_sb_disk.num_groups > 1)
                       ? ((parent_grp + 1) % g_sb_disk.num_groups)
                       : parent_grp;
    u32 new_ino = alloc_inode_wal_locked(pref_grp);
    if (new_ino == 0) {
        journal::abort_tx();
        return nullptr;
    }

    DiskInode child_di{};
    child_di.ino = new_ino;
    child_di.type = static_cast<u8>(type);
    child_di.nlink = (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) ? 2 : 1;
    child_di.size = 0;
    child_di.ctime_tick = arch::timer::ticks();
    child_di.mtime_tick = child_di.ctime_tick;
    init_inode_extents(child_di);
    write_disk_inode_wal_locked(child_di);

    // Search existing directory blocks for a free slot
    bool placed = false;
    u32 nblks = dir_block_count(parent_di);
    for (u32 lb = 0; lb < nblks && !placed; ++lb) {
        u64 pblk = extent_lookup_locked(parent_di, lb);
        if (pblk == 0) {
            continue;
        }
        if (!read_meta_blk(pblk, g_dir_buf)) {
            continue;
        }
        auto* ents = reinterpret_cast<DiskDirEntry*>(g_dir_buf);
        for (usize j = 0; j < MINIOS_FS_MINIFS_BLOCK_DIRENTS; ++j) {
            if (ents[j].ino == 0) {
                ents[j].ino = new_ino;
                ents[j].type = static_cast<u8>(type);
                memset(ents[j].name, 0, sizeof(ents[j].name));
                strncpy(ents[j].name, name, sizeof(ents[j].name) - 1);
                journal::log_write(pblk, g_dir_buf);
                placed = true;
                break;
            }
        }
    }

    // Grow directory by 1 extent-mapped block if full
    if (!placed) {
        u64 new_blk = alloc_block_wal_locked(parent_grp);
        if (new_blk == 0 || !extent_insert_wal_locked(parent_di, nblks, new_blk)) {
            journal::abort_tx();
            return nullptr;
        }
        memset(g_dir_buf, 0, sizeof(g_dir_buf));
        auto* ents = reinterpret_cast<DiskDirEntry*>(g_dir_buf);
        ents[0].ino = new_ino;
        ents[0].type = static_cast<u8>(type);
        strncpy(ents[0].name, name, sizeof(ents[0].name) - 1);
        journal::log_write(new_blk, g_dir_buf);

        parent_di.size = static_cast<u64>(nblks + 1) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
        parent_di.mtime_tick = arch::timer::ticks();
        write_disk_inode_wal_locked(parent_di);
        dir->size = parent_di.size;
        placed = true;
    }

    if (!placed || !journal::commit_tx()) {
        journal::abort_tx();
        return nullptr;
    }

    return load_vfs_inode_locked(new_ino);
}

Inode* mini_create(Inode* dir, const char* name) {
    return mini_create_entry(dir, name, InodeType::MINIOS_FS_INODE_REGULAR_TYPE);
}

Inode* mini_mkdir(Inode* dir, const char* name) {
    return mini_create_entry(dir, name, InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
}

bool mini_unlink(Inode* dir, const char* name) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode parent_di{};
    if (!read_disk_inode_locked(static_cast<u32>(dir->ino), parent_di)) {
        return false;
    }

    u32 nblks = dir_block_count(parent_di);
    for (u32 lb = 0; lb < nblks; ++lb) {
        u64 pblk = extent_lookup_locked(parent_di, lb);
        if (pblk == 0) {
            continue;
        }
        if (!drivers::virtio_blk::read_block(pblk, g_dir_buf)) {
            continue;
        }
        auto* ents = reinterpret_cast<DiskDirEntry*>(g_dir_buf);
        for (usize j = 0; j < MINIOS_FS_MINIFS_BLOCK_DIRENTS; ++j) {
            if (ents[j].ino != 0 && strcmp(ents[j].name, name) == 0) {
                u32 target_ino = ents[j].ino;
                if (!journal::begin_tx()) {
                    return false;
                }
                ents[j].ino = 0;
                ents[j].name[0] = '\0';
                journal::log_write(pblk, g_dir_buf);

                DiskInode target_di{};
                if (read_disk_inode_locked(target_ino, target_di) && target_di.ino != 0) {
                    extent_free_all_wal_locked(target_di);
                    target_di.ino = 0;
                    target_di.size = 0;
                    write_disk_inode_wal_locked(target_di);
                    free_inode_wal_locked(target_ino);
                }
                if (!journal::commit_tx()) {
                    return false;
                }
                return true;
            }
        }
    }
    return false;
}

usize mini_readdir(Inode* dir, DirEntryInfo* out, usize max_entries) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    if (!read_disk_inode_locked(static_cast<u32>(dir->ino), di)) {
        return 0;
    }

    usize count = 0;
    u32 nblks = dir_block_count(di);
    for (u32 lb = 0; lb < nblks && count < max_entries; ++lb) {
        u64 pblk = extent_lookup_locked(di, lb);
        if (pblk == 0) {
            continue;
        }
        if (!drivers::virtio_blk::read_block(pblk, g_dir_buf)) {
            continue;
        }
        auto* ents = reinterpret_cast<const DiskDirEntry*>(g_dir_buf);
        for (usize j = 0; j < MINIOS_FS_MINIFS_BLOCK_DIRENTS && count < max_entries; ++j) {
            if (ents[j].ino != 0) {
                memset(&out[count], 0, sizeof(DirEntryInfo));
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

// ---------------------------------------------------------------------------
// Extent-backed Page Read / Write / Truncate
// ---------------------------------------------------------------------------

bool mini_read_page(Inode* ino, u64 page_idx, void* buf) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    if (!read_disk_inode_locked(static_cast<u32>(ino->ino), di)) {
        return false;
    }

    u64 pblk = extent_lookup_locked(di, static_cast<u32>(page_idx));
    if (pblk == 0) {
        memset(buf, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        return true;
    }
    return drivers::virtio_blk::read_block(pblk, buf);
}

bool mini_write_page(Inode* ino, u64 page_idx, const void* buf) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    if (!read_disk_inode_locked(static_cast<u32>(ino->ino), di)) {
        return false;
    }

    u32 logical = static_cast<u32>(page_idx);
    u64 pblk = extent_lookup_locked(di, logical);

    if (pblk == 0) {
        u32 pref_grp = (di.ino > 0) ? ((di.ino - 1) / g_sb_disk.inodes_per_group) : 0;
        if (!journal::begin_tx()) {
            return false;
        }
        pblk = alloc_block_wal_locked(pref_grp);
        if (pblk == 0 || !extent_insert_wal_locked(di, logical, pblk)) {
            journal::abort_tx();
            return false;
        }
        di.size = ino->size;
        di.mtime_tick = arch::timer::ticks();
        write_disk_inode_wal_locked(di);
        if (!journal::commit_tx()) {
            return false;
        }
    }

    bool ok = drivers::virtio_blk::write_block(pblk, buf);
    if (ok && di.size != ino->size) {
        di.size = ino->size;
        di.mtime_tick = arch::timer::ticks();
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
        if (!journal::begin_tx()) {
            return;
        }
        if (new_size == 0) {
            extent_free_all_wal_locked(di);
        }
        di.size = new_size;
        di.mtime_tick = arch::timer::ticks();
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
    inode_ht_clear_locked();
    g_blk_group_hint = 0;
    g_ino_group_hint = 0;
    g_ext_coalesces = 0;
    g_ext_tree_splits = 0;
    g_mounted = false;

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

        // Reload Group Descriptor Table into RAM after WAL replay
        delete[] g_gdt;
        g_gdt = new GroupDesc[g_sb_disk.num_groups];
        for (u64 b = 0; b < g_sb_disk.gdt_blocks; ++b) {
            if (!drivers::virtio_blk::read_block(g_sb_disk.gdt_start + b, g_gdt_blk_buf)) {
                return nullptr;
            }
            u32 base_g = static_cast<u32>(b * MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS);
            u32 cnt = g_sb_disk.num_groups - base_g;
            if (cnt > MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS) {
                cnt = static_cast<u32>(MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS);
            }
            memcpy(&g_gdt[base_g], g_gdt_blk_buf, cnt * sizeof(GroupDesc));
        }

        u64 size_mib = ((g_sb_disk.total_blocks + 1ULL) * static_cast<u64>(4)) / static_cast<u64>(1024);
        lib::kprintf(
            "[minifs] Mounted existing disk (v3-ext4, %lu MiB, %u groups, %lu "
            "inodes, replayed %u WAL tx)\n",
            size_mib, g_sb_disk.num_groups, g_sb_disk.total_inodes, replayed);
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
    g_mounted = true;
    return g_vfs_sb;
}

bool get_minifs_stats(MiniFsStats& out) {
    sync::IrqLockGuard g(g_fs_lock);
    if (!g_mounted || !g_gdt) {
        return false;
    }

    u64 free_blks = 0;
    u64 free_inos = 0;
    for (u32 i = 0; i < g_sb_disk.num_groups; ++i) {
        free_blks += g_gdt[i].free_blocks_cnt;
        free_inos += g_gdt[i].free_inodes_cnt;
    }

    out.version = g_sb_disk.version;
    out.num_groups = g_sb_disk.num_groups;
    out.inodes_per_group = g_sb_disk.inodes_per_group;
    out.total_blocks = g_sb_disk.total_blocks;
    out.free_blocks = free_blks;
    out.total_inodes = g_sb_disk.total_inodes;
    out.free_inodes = free_inos;
    out.ext_coalesces = g_ext_coalesces;
    out.ext_tree_splits = g_ext_tree_splits;
    return true;
}

}  // namespace fs
