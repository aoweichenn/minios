#pragma once
#include <drivers/virtio_blk.hpp>
#include <lib/types.hpp>
namespace fs::minifs {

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
constexpr u64 MINIOS_FS_MINIFS_INODE_BITMAP_BLOCK = MINIOS_FS_MINIFS_JOURNAL_BLOCK + MINIOS_FS_MINIFS_JOURNAL_BLOCKS;
constexpr u64 MINIOS_FS_MINIFS_INODE_TABLE_BLOCK = MINIOS_FS_MINIFS_INODE_BITMAP_BLOCK + 1;
constexpr u64 MINIOS_FS_MINIFS_INODE_TABLE_BLOCKS = 8;
constexpr u64 MINIOS_FS_MINIFS_BLOCK_BITMAP_BLOCK =
    MINIOS_FS_MINIFS_INODE_TABLE_BLOCK + MINIOS_FS_MINIFS_INODE_TABLE_BLOCKS;  // 42
constexpr u32 MINIOS_FS_MINIFS_INODE_LIMIT = 256;
constexpr usize MINIOS_FS_MINIFS_DIRECT_BLOCKS = 12;
constexpr u64 MINIOS_FS_MINIFS_BLOCK_BITS =
    drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES * __CHAR_BIT__;  // 32768 blocks = 128 MiB/blk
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

static_assert(offsetof(DiskInode, size) == 16);
static_assert(drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES % sizeof(DiskInode) == 0);
static_assert(drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES % sizeof(DiskDirEntry) == 0);
static_assert(MINIOS_FS_MINIFS_INODE_TABLE_BLOCKS * MINIOS_FS_MINIFS_BLOCK_INODES == MINIOS_FS_MINIFS_INODE_LIMIT);
}  // namespace fs::minifs
