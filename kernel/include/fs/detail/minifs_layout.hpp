#pragma once
#include <drivers/virtio_blk.hpp>
#include <lib/types.hpp>
namespace fs::minifs {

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
    drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES * __CHAR_BIT__;  // 32768 blks = 128 MiB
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
    u16 depth;     // 0 = leaf extents, 1 = index pointers to leaf blocks
    u64 reserved;  // DiskInode.eh.reserved 保存扩展属性块号，叶子块保持零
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

static_assert(offsetof(DiskInode, size) == 16);
static_assert(drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES % sizeof(DiskInode) == 0);
static_assert(drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES % sizeof(DiskDirEntry) == 0);

constexpr u32 MINIOS_FS_MINIFS_ANY_GROUP = UINT32_MAX;
}  // namespace fs::minifs
