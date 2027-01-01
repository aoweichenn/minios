#include <arch/timer.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/detail/extents.hpp>
#include <fs/journal.hpp>
#include <fs/verity.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <mm/vma.hpp>
#include <sync/spinlock.hpp>

namespace fs {

using enum abi::PublishResult;

namespace {
using namespace minifs;

// Linux-style Inode Hash Table (analogous to `fs/inode.c: inode_hashtable`)
struct InodeHashNode {
    Inode* inode;
    InodeHashNode* next;
};
constexpr u64 MINIOS_FS_MINIFS_FILE_LIMIT_BYTES = (static_cast<u64>(UINT32_MAX) + 1) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
constexpr usize MINIOS_FS_MINIFS_INODE_BUCKETS = 256;
constexpr u32 MINIOS_FS_MINIFS_OWNER_ID_SHIFT_BITS = 32;
constexpr u64 MINIOS_FS_MINIFS_OWNER_ID_MASK = 0xFFFFFFFFULL;
constexpr u32 MINIOS_FS_MINIFS_RESERVED_ATIME_SHIFT_BITS = 32;
constexpr u64 MINIOS_FS_MINIFS_RESERVED_XATTR_MASK = 0xFFFFFFFFULL;

sync::IrqSpinLock g_fs_lock;
MiniSuperblock g_sb_disk{};
GroupDesc* g_gdt = nullptr;
Superblock* g_vfs_sb = nullptr;
InodeHashNode* g_inode_ht[MINIOS_FS_MINIFS_INODE_BUCKETS]{};
bool g_mounted = false;
// Reuse the detached hash node. Final close can fail under memory pressure.
InodeHashNode* g_pending_reclaims = nullptr;

u32 g_blk_group_hint = 0;
u32 g_ino_group_hint = 0;
u64 g_ext_coalesces = 0;
u64 g_ext_tree_splits = 0;

// Module-static 4 KiB scratch buffers (all protected by g_fs_lock -> zero stack
// bloat!)
alignas(u64) u8 g_blk_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
alignas(u64) u8 g_ext_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
alignas(u64) u8 g_ext_buf2[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
alignas(u64) u8 g_gdt_blk_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
alignas(u64) u8 g_copy_buf[mm::MINIOS_MM_PAGE_SIZE_BYTES];
alignas(u64) u8 g_dir_buf[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
alignas(u64) u8 g_xattr_buf[detail::MINIOS_FS_XATTR_BLOCK_BYTES];
alignas(u64) u8 g_zero_blk[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];

extern const InodeOps MINIOS_FS_MINIFS_INODE_OPS;

u64 inode_xattr_block(const DiskInode& di) {
    return di.eh.reserved & MINIOS_FS_MINIFS_RESERVED_XATTR_MASK;
}

u32 inode_atime_tick(const DiskInode& di) {
    return static_cast<u32>(di.eh.reserved >> MINIOS_FS_MINIFS_RESERVED_ATIME_SHIFT_BITS);
}

void set_inode_reserved(DiskInode& di, u64 xattr_block, u32 atime_tick) {
    di.eh.reserved = (xattr_block & MINIOS_FS_MINIFS_RESERVED_XATTR_MASK) |
                     (static_cast<u64>(atime_tick) << MINIOS_FS_MINIFS_RESERVED_ATIME_SHIFT_BITS);
}

// 挂载后持有 g_fs_lock。提交时已保留组描述符和 inode 的新版本，
// 只需重放日志，不得在原位置混有新旧块时读取元数据或覆盖日志。
bool recover_locked() {
    if (!journal::pending()) {
        return true;
    }
    const auto replayed = journal::replay();
    return replayed >= 0;
}

bool read_meta_blk(u64 blk_no, void* dst) {
    const auto ready = recover_locked();
    if (!ready) {
        return false;
    }
    const auto staged = journal::read_staged(blk_no, dst);
    if (staged) {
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
            delete cur->inode;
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

bool inode_ht_insert_locked(Inode* inode) {
    usize bucket = static_cast<usize>(inode->ino) & (MINIOS_FS_MINIFS_INODE_BUCKETS - 1);
    auto* node = new InodeHashNode{inode, g_inode_ht[bucket]};
    if (!node) {
        return false;
    }
    g_inode_ht[bucket] = node;
    return true;
}
InodeHashNode* inode_ht_detach_locked(u32 ino) {
    const auto bucket = static_cast<usize>(ino) & (MINIOS_FS_MINIFS_INODE_BUCKETS - 1);
    InodeHashNode** link = &g_inode_ht[bucket];
    while (*link != nullptr) {
        InodeHashNode* node = *link;
        if (node->inode->ino != ino) {
            link = &node->next;
            continue;
        }
        *link = node->next;
        node->next = nullptr;
        return node;
    }
    return nullptr;
}

enum class CommitResult : u8 {
    MINIOS_FS_MINIFS_COMMIT_ABORTED,
    MINIOS_FS_MINIFS_COMMIT_PENDING,
    MINIOS_FS_MINIFS_COMMIT_COMPLETE,
};
using enum CommitResult;

// 位图由 WAL 撤销。组描述符、分配提示和统计量只在内存中修改，必须一起恢复。
// 每个改动的组至少占一个日志块，故快照的上界与日志一致。调用者持有 g_fs_lock。
class MetadataTransaction {
public:
    explicit operator bool() const { return static_cast<bool>(this->journal_); }

    [[nodiscard]] bool remember(u32 group) {
        for (usize i = 0; i < this->count_; ++i) {
            if (this->saved_[i].group == group) {
                return true;
            }
        }
        if (this->count_ == journal::MINIOS_FS_JOURNAL_BLOCK_LIMIT) {
            return false;
        }
        this->saved_[this->count_] = {group, g_gdt[group]};
        ++this->count_;
        return true;
    }

    [[nodiscard]] CommitResult commit() {
        const auto complete = this->journal_.commit();
        // 提交记录落盘后只能重放，不能再恢复旧计数。
        this->durable_ = complete || journal::pending();
        if (complete) {
            return MINIOS_FS_MINIFS_COMMIT_COMPLETE;
        }
        return this->durable_ ? MINIOS_FS_MINIFS_COMMIT_PENDING : MINIOS_FS_MINIFS_COMMIT_ABORTED;
    }

    ~MetadataTransaction() {
        if (this->durable_) {
            return;
        }
        for (usize i = 0; i < this->count_; ++i) {
            const auto& entry = this->saved_[i];
            g_gdt[entry.group] = entry.desc;
        }
        g_blk_group_hint = this->block_hint_;
        g_ino_group_hint = this->inode_hint_;
        g_ext_coalesces = this->merges_;
        g_ext_tree_splits = this->splits_;
    }

private:
    struct SavedGroup {
        u32 group;
        GroupDesc desc;
    };
    journal::Transaction journal_;
    SavedGroup saved_[journal::MINIOS_FS_JOURNAL_BLOCK_LIMIT];
    usize count_ = 0;
    const u32 block_hint_ = g_blk_group_hint;
    const u32 inode_hint_ = g_ino_group_hint;
    const u64 merges_ = g_ext_coalesces;
    const u64 splits_ = g_ext_tree_splits;
    bool durable_ = false;
};

[[nodiscard]] bool flush_group_desc_wal_locked(u32 group) {
    u64 blk_idx = group / MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS;
    u32 base_g = static_cast<u32>(blk_idx * MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS);
    u32 count = g_sb_disk.num_groups - base_g;
    if (count > MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS) {
        count = static_cast<u32>(MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS);
    }

    memset(g_gdt_blk_buf, 0, sizeof(g_gdt_blk_buf));
    memcpy(g_gdt_blk_buf, &g_gdt[base_g], count * sizeof(GroupDesc));
    return journal::log_write(g_sb_disk.gdt_start + blk_idx, g_gdt_blk_buf);
}

[[nodiscard]] bool ensure_group_block_bitmap_wal_locked(u32 group) {
    if ((g_gdt[group].flags & MINIOS_FS_MINIFS_GROUP_BLOCK_UNINIT_MASK) != 0) {
        const auto initialized = journal::log_write(g_gdt[group].block_bitmap_blk, g_zero_blk);
        if (!initialized) {
            return false;
        }
        g_gdt[group].flags &= ~MINIOS_FS_MINIFS_GROUP_BLOCK_UNINIT_MASK;
        return flush_group_desc_wal_locked(group);
    }
    return true;
}

[[nodiscard]] bool ensure_group_inode_bitmap_wal_locked(u32 group) {
    if ((g_gdt[group].flags & MINIOS_FS_MINIFS_GROUP_INODE_UNINIT_MASK) != 0) {
        const auto initialized = journal::log_write(g_gdt[group].inode_bitmap_blk, g_zero_blk);
        if (!initialized) {
            return false;
        }
        g_gdt[group].flags &= ~MINIOS_FS_MINIFS_GROUP_INODE_UNINIT_MASK;
        return flush_group_desc_wal_locked(group);
    }
    return true;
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
    const auto loaded = read_meta_blk(disk_blk, g_blk_buf);
    if (!loaded) {
        return false;
    }
    auto* table = reinterpret_cast<const DiskInode*>(g_blk_buf);
    out = table[slot];
    return true;
}

bool write_disk_inode_wal_locked(MetadataTransaction& tx, const DiskInode& di) {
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
        const auto saved_group = tx.remember(group);
        if (!saved_group) {
            return false;
        }
        for (u32 b = g_gdt[group].itable_zeroed_blks; b < tbl_blk_off; ++b) {
            const auto zeroed = journal::log_write(g_gdt[group].inode_table_blk + b, g_zero_blk);
            if (!zeroed) {
                return false;
            }
        }
        memset(g_blk_buf, 0, sizeof(g_blk_buf));
        g_gdt[group].itable_zeroed_blks = tbl_blk_off + 1;
        const auto flushed = flush_group_desc_wal_locked(group);
        if (!flushed) {
            return false;
        }
    } else {
        u64 disk_blk = g_gdt[group].inode_table_blk + tbl_blk_off;
        const auto loaded = read_meta_blk(disk_blk, g_blk_buf);
        if (!loaded) {
            return false;
        }
    }

    auto* table = reinterpret_cast<DiskInode*>(g_blk_buf);
    table[slot] = di;
    return journal::log_write(g_gdt[group].inode_table_blk + tbl_blk_off, g_blk_buf);
}

// ---------------------------------------------------------------------------
// Block & Inode Allocators (64-bit word bitmap scan across Block Groups)
// ---------------------------------------------------------------------------

u64 alloc_block_wal_locked(MetadataTransaction& tx, u32 preferred_group = MINIOS_FS_MINIFS_ANY_GROUP) {
    constexpr usize MINIOS_FS_MINIFS_BLOCK_WORDS = drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(u64);
    u32 ng = g_sb_disk.num_groups;
    u32 start_g = (preferred_group < ng) ? preferred_group : g_blk_group_hint;

    for (u32 pass = 0; pass < ng; ++pass) {
        u32 g = (start_g + pass) % ng;
        if (g_gdt[g].free_blocks_cnt == 0) {
            continue;
        }

        const auto saved_group = tx.remember(g);
        if (!saved_group) {
            return 0;
        }
        const auto initialized = ensure_group_block_bitmap_wal_locked(g);
        if (!initialized) {
            return 0;
        }
        const auto loaded = read_meta_blk(g_gdt[g].block_bitmap_blk, g_blk_buf);
        if (!loaded) {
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
                const auto staged = journal::log_write(g_gdt[g].block_bitmap_blk, g_blk_buf);
                if (!staged) {
                    return 0;
                }
                --g_gdt[g].free_blocks_cnt;
                const auto flushed = flush_group_desc_wal_locked(g);
                if (!flushed) {
                    return 0;
                }
                g_blk_group_hint = g;
                return g_gdt[g].data_start_blk + local_blk;
            }
        }
    }
    return 0;
}

bool free_block_wal_locked(MetadataTransaction& tx, u64 phys_blk) {
    if (phys_blk == 0 || phys_blk >= g_sb_disk.total_blocks) {
        return false;
    }
    u32 g = static_cast<u32>(phys_blk / g_sb_disk.blocks_per_group);
    if (g >= g_sb_disk.num_groups) {
        return false;
    }
    if (phys_blk < g_gdt[g].data_start_blk) {
        return false;
    }

    u32 local_blk = static_cast<u32>(phys_blk - g_gdt[g].data_start_blk);
    if (local_blk >= g_gdt[g].data_blocks_cnt) {
        return false;
    }
    if ((g_gdt[g].flags & MINIOS_FS_MINIFS_GROUP_BLOCK_UNINIT_MASK) != 0) {
        return false;
    }

    const auto loaded = read_meta_blk(g_gdt[g].block_bitmap_blk, g_blk_buf);
    if (!loaded) {
        return false;
    }
    u32 byte_idx = local_blk / 8;
    u8 mask = static_cast<u8>(1U << (local_blk % 8));
    if ((g_blk_buf[byte_idx] & mask) == 0) {
        return false;
    }
    const auto saved_group = tx.remember(g);
    if (!saved_group) {
        return false;
    }
    g_blk_buf[byte_idx] &= static_cast<u8>(~mask);
    const auto staged = journal::log_write(g_gdt[g].block_bitmap_blk, g_blk_buf);
    if (!staged) {
        return false;
    }
    ++g_gdt[g].free_blocks_cnt;
    return flush_group_desc_wal_locked(g);
}

bool parse_xattr_chain_header(const u8* block, detail::XattrChainHeader& out) {
    detail::XattrChainHeader header{};
    memcpy(&header, block, sizeof(header));
    if (header.magic != detail::MINIOS_FS_XATTR_CHAIN_MAGIC ||
        header.version != detail::MINIOS_FS_XATTR_CHAIN_VERSION) {
        return false;
    }
    if (!header.payload_len || header.payload_len > detail::MINIOS_FS_XATTR_CHAIN_PAYLOAD_BYTES) {
        return false;
    }
    if (!header.total_length || header.total_length > detail::MINIOS_FS_XATTR_MAX_ENCODED_BYTES) {
        return false;
    }
    out = header;
    return true;
}

bool load_minifs_xattrs(Inode* v, u64 root_block) {
    if (!root_block) {
        return true;
    }
    if (!read_meta_blk(root_block, g_xattr_buf)) {
        return false;
    }
    u32 magic = 0;
    memcpy(&magic, g_xattr_buf, sizeof(magic));
    if (magic != detail::MINIOS_FS_XATTR_CHAIN_MAGIC) {
        return load_xattr_block(v, g_xattr_buf, sizeof(g_xattr_buf));
    }
    detail::XattrChainHeader header{};
    if (!parse_xattr_chain_header(g_xattr_buf, header)) {
        return false;
    }
    const auto total = static_cast<usize>(header.total_length);
    auto* const logical = new u8[total];
    if (!logical) {
        return false;
    }
    u64 visited[detail::MINIOS_FS_XATTR_CHAIN_BLOCK_LIMIT]{};
    usize visited_count = 0;
    usize offset = 0;
    u64 current = root_block;
    while (true) {
        if (visited_count >= detail::MINIOS_FS_XATTR_CHAIN_BLOCK_LIMIT) {
            delete[] logical;
            return false;
        }
        for (usize i = 0; i < visited_count; ++i) {
            if (visited[i] == current) {
                delete[] logical;
                return false;
            }
        }
        visited[visited_count++] = current;
        if (!parse_xattr_chain_header(g_xattr_buf, header) || header.total_length != total) {
            delete[] logical;
            return false;
        }
        const auto payload = static_cast<usize>(header.payload_len);
        if (offset + payload > total) {
            delete[] logical;
            return false;
        }
        memcpy(logical + offset, g_xattr_buf + detail::MINIOS_FS_XATTR_CHAIN_HEADER_BYTES, payload);
        offset += payload;
        const auto next = header.next_block;
        if (!next) {
            break;
        }
        if (offset == total || next >= g_sb_disk.total_blocks) {
            delete[] logical;
            return false;
        }
        if (!read_meta_blk(next, g_xattr_buf)) {
            delete[] logical;
            return false;
        }
        current = next;
    }
    if (offset != total) {
        delete[] logical;
        return false;
    }
    const auto loaded = load_xattr_block(v, logical, total);
    delete[] logical;
    return loaded;
}

bool free_xattr_chain_wal_locked(MetadataTransaction& tx, u64 root_block) {
    if (!root_block) {
        return true;
    }
    if (!read_meta_blk(root_block, g_xattr_buf)) {
        return false;
    }
    u32 magic = 0;
    memcpy(&magic, g_xattr_buf, sizeof(magic));
    if (magic != detail::MINIOS_FS_XATTR_CHAIN_MAGIC) {
        return free_block_wal_locked(tx, root_block);
    }
    u64 visited[detail::MINIOS_FS_XATTR_CHAIN_BLOCK_LIMIT]{};
    usize visited_count = 0;
    u64 current = root_block;
    while (current) {
        if (visited_count >= detail::MINIOS_FS_XATTR_CHAIN_BLOCK_LIMIT) {
            return false;
        }
        for (usize i = 0; i < visited_count; ++i) {
            if (visited[i] == current) {
                return false;
            }
        }
        if (visited_count && current >= g_sb_disk.total_blocks) {
            return false;
        }
        if (visited_count && !read_meta_blk(current, g_xattr_buf)) {
            return false;
        }
        detail::XattrChainHeader header{};
        if (!parse_xattr_chain_header(g_xattr_buf, header)) {
            return false;
        }
        const auto next = header.next_block;
        if (!free_block_wal_locked(tx, current)) {
            return false;
        }
        visited[visited_count++] = current;
        current = next;
    }
    return true;
}

u32 alloc_inode_wal_locked(MetadataTransaction& tx, u32 preferred_group, FileError& error) {
    constexpr usize MINIOS_FS_MINIFS_BLOCK_WORDS = drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / sizeof(u64);
    u32 ng = g_sb_disk.num_groups;
    u32 start_g = (preferred_group < ng) ? preferred_group : g_ino_group_hint;

    for (u32 pass = 0; pass < ng; ++pass) {
        u32 g = (start_g + pass) % ng;
        if (g_gdt[g].free_inodes_cnt == 0) {
            continue;
        }

        const auto saved_group = tx.remember(g);
        if (!saved_group) {
            return 0;
        }
        const auto initialized = ensure_group_inode_bitmap_wal_locked(g);
        if (!initialized) {
            return 0;
        }
        const auto loaded = read_meta_blk(g_gdt[g].inode_bitmap_blk, g_blk_buf);
        if (!loaded) {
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
                const auto staged = journal::log_write(g_gdt[g].inode_bitmap_blk, g_blk_buf);
                if (!staged) {
                    return 0;
                }
                --g_gdt[g].free_inodes_cnt;
                const auto flushed = flush_group_desc_wal_locked(g);
                if (!flushed) {
                    return 0;
                }
                g_ino_group_hint = g;
                return g * g_sb_disk.inodes_per_group + local_ino + 1U;
            }
        }
    }
    error = FileError::MINIOS_FS_ERROR_FULL_CODE;
    return 0;
}

bool free_inode_wal_locked(MetadataTransaction& tx, u32 ino) {
    if (ino <= 1 || ino > g_sb_disk.total_inodes) {
        return false;
    }
    u32 idx = ino - 1;
    u32 g = idx / g_sb_disk.inodes_per_group;
    u32 local = idx % g_sb_disk.inodes_per_group;
    if ((g_gdt[g].flags & MINIOS_FS_MINIFS_GROUP_INODE_UNINIT_MASK) != 0) {
        return false;
    }

    const auto loaded = read_meta_blk(g_gdt[g].inode_bitmap_blk, g_blk_buf);
    if (!loaded) {
        return false;
    }
    u32 byte_idx = local / 8;
    u8 mask = static_cast<u8>(1U << (local % 8));
    if ((g_blk_buf[byte_idx] & mask) == 0) {
        return false;
    }
    const auto saved_group = tx.remember(g);
    if (!saved_group) {
        return false;
    }
    g_blk_buf[byte_idx] &= static_cast<u8>(~mask);
    const auto staged = journal::log_write(g_gdt[g].inode_bitmap_blk, g_blk_buf);
    if (!staged) {
        return false;
    }
    ++g_gdt[g].free_inodes_cnt;
    return flush_group_desc_wal_locked(g);
}

void init_inode_extents(DiskInode& di) {
    di.eh.magic = MINIOS_FS_MINIFS_EXTENT_MAGIC;
    di.eh.entries = 0;
    di.eh.max_entries = MINIOS_FS_MINIFS_INLINE_EXTENTS;
    di.eh.depth = 0;
    di.eh.reserved = 0;
    memset(di.extents, 0, sizeof(di.extents));
}

// 只有成功查询且没有映射时，block == 0 才表示空洞。
bool extent_lookup_locked(const DiskInode& di, u32 logical_blk, u64& block) {
    block = 0;
    if (!valid_root(di.eh)) {
        return false;
    }

    if (di.eh.depth == 0) {
        block = extent_array_lookup(di.extents, di.eh.entries, logical_blk);
        return true;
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
        return true;
    }

    const auto loaded = read_meta_blk(di.indices[chosen].leaf_blk, g_ext_buf);
    if (!loaded) {
        return false;
    }
    auto* eb = reinterpret_cast<const ExtentBlock*>(g_ext_buf);
    if (!valid_leaf(eb->eh)) {
        return false;
    }
    block = extent_array_lookup(eb->extents, eb->eh.entries, logical_blk);
    return true;
}

bool extent_insert_wal_locked(MetadataTransaction& tx, DiskInode& di, u32 logical_blk, u64 phys_blk) {
    if (!valid_root(di.eh)) {
        return false;
    }
    u32 ino_group = (di.ino > 0) ? ((di.ino - 1) / g_sb_disk.inodes_per_group) : 0;

    if (di.eh.depth == 0) {
        const auto inserted = insert_extent(di.extents, di.eh.entries, logical_blk, phys_blk, g_ext_coalesces);
        if (inserted) {
            return true;
        }

        // Inline extents full (4/4) -> promote Extent Tree from depth 0 to
        // depth 1!
        u64 leaf_blk = alloc_block_wal_locked(tx, ino_group);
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

        const auto promoted = insert_extent(eb->extents, eb->eh.entries, logical_blk, phys_blk, g_ext_coalesces);
        if (!promoted) {
            return false;
        }
        const auto staged = journal::log_write(leaf_blk, g_ext_buf);
        if (!staged) {
            return false;
        }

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
    const auto loaded = read_meta_blk(leaf_blk, g_ext_buf);
    if (!loaded) {
        return false;
    }
    auto* eb = reinterpret_cast<ExtentBlock*>(g_ext_buf);

    if (!valid_leaf(eb->eh)) {
        return false;
    }
    const auto inserted = insert_extent(eb->extents, eb->eh.entries, logical_blk, phys_blk, g_ext_coalesces);
    if (inserted) {
        di.indices[idx_i].logical_blk = eb->extents[0].logical_blk;
        return journal::log_write(leaf_blk, g_ext_buf);
    }

    // Leaf block full (255/255) -> split into two leaf blocks if index root has
    // room!
    if (di.eh.entries >= MINIOS_FS_MINIFS_INLINE_EXTENTS) {
        return false;
    }
    u64 new_leaf_blk = alloc_block_wal_locked(tx, ino_group);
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

    auto* const dest = logical_blk >= right->extents[0].logical_blk ? right : eb;
    const auto split_inserted = insert_extent(dest->extents, dest->eh.entries, logical_blk, phys_blk, g_ext_coalesces);
    if (!split_inserted) {
        return false;
    }

    const auto staged = journal::log_write(leaf_blk, g_ext_buf);
    if (!staged) {
        return false;
    }
    const auto split_staged = journal::log_write(new_leaf_blk, g_ext_buf2);
    if (!split_staged) {
        return false;
    }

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

bool free_extents_locked(MetadataTransaction& tx, const MiniExtent* entries, u16 count) {
    for (u16 i = 0; i < count; ++i) {
        for (u32 k = 0; k < entries[i].len; ++k) {
            const auto freed = free_block_wal_locked(tx, entries[i].phys_blk + k);
            if (!freed) {
                return false;
            }
        }
    }
    return true;
}

bool free_data_locked(MetadataTransaction& tx, const DiskInode& di) {
    if (!valid_root(di.eh)) {
        return false;
    }
    if (di.eh.depth == 0) {
        return free_extents_locked(tx, di.extents, di.eh.entries);
    }
    for (u16 i = 0; i < di.eh.entries; ++i) {
        const auto leaf = di.indices[i].leaf_blk;
        const auto loaded = read_meta_blk(leaf, g_ext_buf);
        if (!loaded) {
            return false;
        }
        const auto* const block = reinterpret_cast<const ExtentBlock*>(g_ext_buf);
        if (!valid_leaf(block->eh)) {
            return false;
        }
        const auto released = free_extents_locked(tx, block->extents, block->eh.entries);
        if (!released) {
            return false;
        }
        const auto freed = free_block_wal_locked(tx, leaf);
        if (!freed) {
            return false;
        }
    }
    return true;
}

Inode* cache_inode_locked(const DiskInode& di) {
    auto* v = new Inode();
    if (!v) {
        return nullptr;
    }
    v->max_bytes = MINIOS_FS_MINIFS_FILE_LIMIT_BYTES;
    v->ino = di.ino;
    v->type = static_cast<InodeType>(di.type);
    v->size = di.size;
    v->nlink = di.nlink;
    v->mode = di.pad2 & MINIOS_FS_PERMISSION_MODE_MASK;
    v->uid = static_cast<u32>(di.reserved_u64 >> MINIOS_FS_MINIFS_OWNER_ID_SHIFT_BITS);
    v->gid = static_cast<u32>(di.reserved_u64 & MINIOS_FS_MINIFS_OWNER_ID_MASK);
    const auto mtime = di.mtime_tick * MINIOS_FS_TIME_NS_PER_TIMER_TICK;
    const auto ctime = di.ctime_tick * MINIOS_FS_TIME_NS_PER_TIMER_TICK;
    const auto atime = static_cast<u64>(inode_atime_tick(di)) * MINIOS_FS_TIME_NS_PER_TIMER_TICK;
    v->mtime_ns = mtime ? mtime : current_time_ns();
    v->ctime_ns = ctime ? ctime : v->mtime_ns;
    v->atime_ns = atime ? atime : v->mtime_ns;
    v->sb = g_vfs_sb;
    v->iops = &MINIOS_FS_MINIFS_INODE_OPS;
    v->fops = &MINIOS_FS_CACHE_FILE_OPS;
    const auto xattr_block = inode_xattr_block(di);
    if (xattr_block && !load_minifs_xattrs(v, xattr_block)) {
        delete v;
        return nullptr;
    }
    if (v->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        v->verity_capable = true;
        v->verity_persist = true;
        if (!load_inode_verity_metadata(*v)) {
            delete v;
            return nullptr;
        }
    }
    const auto inserted = inode_ht_insert_locked(v);
    if (!inserted) {
        delete v;
        return nullptr;
    }
    return v;
}

bool mini_set_metadata(Inode* inode, u32 mode, u32 uid, u32 gid) {
    if (!inode) {
        return false;
    }
    sync::IrqLockGuard guard(g_fs_lock);
    const auto ready = recover_locked();
    if (!ready) {
        return false;
    }
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(static_cast<u32>(inode->ino), di);
    if (!loaded || di.ino != inode->ino) {
        return false;
    }
    di.pad2 = mode & MINIOS_FS_PERMISSION_MODE_MASK;
    di.reserved_u64 = (static_cast<u64>(uid) << MINIOS_FS_MINIFS_OWNER_ID_SHIFT_BITS) |
                      (static_cast<u64>(gid) & MINIOS_FS_MINIFS_OWNER_ID_MASK);
    di.ctime_tick = arch::timer::ticks();
    MetadataTransaction tx;
    if (!tx) {
        return false;
    }
    const auto saved = write_disk_inode_wal_locked(tx, di);
    if (!saved) {
        return false;
    }
    const auto committed = tx.commit();
    if (committed == MINIOS_FS_MINIFS_COMMIT_ABORTED) {
        return false;
    }
    if (committed == MINIOS_FS_MINIFS_COMMIT_PENDING) {
        page_cache::record_writeback_error(*inode);
    }
    return true;
}

bool mini_set_times(Inode* inode, u64 atime_ns, u64 mtime_ns) {
    if (!inode) {
        return false;
    }
    sync::IrqLockGuard guard(g_fs_lock);
    const auto ready = recover_locked();
    if (!ready) {
        return false;
    }
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(static_cast<u32>(inode->ino), di);
    if (!loaded || di.ino != inode->ino) {
        return false;
    }
    di.mtime_tick = mtime_ns / MINIOS_FS_TIME_NS_PER_TIMER_TICK;
    const auto atime_tick = static_cast<u32>(atime_ns / MINIOS_FS_TIME_NS_PER_TIMER_TICK);
    set_inode_reserved(di, inode_xattr_block(di), atime_tick);
    di.ctime_tick = arch::timer::ticks();
    MetadataTransaction tx;
    if (!tx) {
        return false;
    }
    const auto saved = write_disk_inode_wal_locked(tx, di);
    if (!saved) {
        return false;
    }
    const auto committed = tx.commit();
    if (committed == MINIOS_FS_MINIFS_COMMIT_ABORTED) {
        return false;
    }
    if (committed == MINIOS_FS_MINIFS_COMMIT_PENDING) {
        page_cache::record_writeback_error(*inode);
    }
    inode->pending_atime_ns.store(0);
    return true;
}

bool store_atime_locked(Inode* inode, u64 atime_ns) {
    const auto ready = recover_locked();
    if (!ready) {
        return false;
    }
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(static_cast<u32>(inode->ino), di);
    if (!loaded || di.ino != inode->ino) {
        return false;
    }
    MetadataTransaction tx;
    if (!tx) {
        return false;
    }
    const auto atime_tick = static_cast<u32>(atime_ns / MINIOS_FS_TIME_NS_PER_TIMER_TICK);
    set_inode_reserved(di, inode_xattr_block(di), atime_tick);
    const auto saved = write_disk_inode_wal_locked(tx, di);
    if (!saved) {
        return false;
    }
    const auto committed = tx.commit();
    if (committed == MINIOS_FS_MINIFS_COMMIT_ABORTED) {
        return false;
    }
    if (committed == MINIOS_FS_MINIFS_COMMIT_PENDING) {
        page_cache::record_writeback_error(*inode);
    }
    return true;
}

bool flush_atime_locked(Inode& inode) {
    const auto pending = inode.pending_atime_ns.exchange(0);
    if (!pending || store_atime_locked(&inode, pending)) {
        return true;
    }
    // Do not overwrite a newer read published during the failed commit.
    u64 empty = 0;
    (void)inode.pending_atime_ns.compare_exchange_strong(empty, pending);
    page_cache::record_writeback_error(inode);
    return false;
}

bool mini_flush_atime(Inode* inode) {
    sync::IrqLockGuard guard(g_fs_lock);
    return flush_atime_locked(*inode);
}

bool mini_store_xattrs(Inode* inode, const u8* data, usize length) {
    if (!inode) {
        return false;
    }
    sync::IrqLockGuard guard(g_fs_lock);
    const auto ready = recover_locked();
    if (!ready) {
        return false;
    }
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(static_cast<u32>(inode->ino), di);
    if (!loaded || di.ino != inode->ino) {
        return false;
    }
    if (length > detail::MINIOS_FS_XATTR_MAX_ENCODED_BYTES) {
        return false;
    }
    if (length && !data) {
        return false;
    }
    const auto block_count =
        (length + detail::MINIOS_FS_XATTR_CHAIN_PAYLOAD_BYTES - 1) / detail::MINIOS_FS_XATTR_CHAIN_PAYLOAD_BYTES;
    if (block_count > detail::MINIOS_FS_XATTR_CHAIN_BLOCK_LIMIT) {
        return false;
    }
    MetadataTransaction tx;
    if (!tx) {
        return false;
    }
    const auto old_block = inode_xattr_block(di);
    const auto atime_tick = inode_atime_tick(di);
    u64 blocks[detail::MINIOS_FS_XATTR_CHAIN_BLOCK_LIMIT]{};
    if (block_count) {
        const auto group = (di.ino - 1) / g_sb_disk.inodes_per_group;
        for (usize i = 0; i < block_count; ++i) {
            blocks[i] = alloc_block_wal_locked(tx, group);
            if (!blocks[i]) {
                return false;
            }
        }
        for (usize i = 0; i < block_count; ++i) {
            const auto offset = i * detail::MINIOS_FS_XATTR_CHAIN_PAYLOAD_BYTES;
            auto chunk = length - offset;
            if (chunk > detail::MINIOS_FS_XATTR_CHAIN_PAYLOAD_BYTES) {
                chunk = detail::MINIOS_FS_XATTR_CHAIN_PAYLOAD_BYTES;
            }
            memset(g_xattr_buf, 0, sizeof(g_xattr_buf));
            detail::XattrChainHeader header{
                .magic = detail::MINIOS_FS_XATTR_CHAIN_MAGIC,
                .version = detail::MINIOS_FS_XATTR_CHAIN_VERSION,
                .next_block = i + 1 < block_count ? blocks[i + 1] : 0,
                .payload_len = static_cast<u32>(chunk),
                .total_length = static_cast<u32>(length),
            };
            memcpy(g_xattr_buf, &header, sizeof(header));
            memcpy(g_xattr_buf + detail::MINIOS_FS_XATTR_CHAIN_HEADER_BYTES, data + offset, chunk);
            if (!drivers::virtio_blk::write_block(blocks[i], g_xattr_buf)) {
                return false;
            }
        }
    }
    const auto new_block = block_count ? blocks[0] : 0ULL;
    set_inode_reserved(di, new_block, atime_tick);
    di.ctime_tick = arch::timer::ticks();
    const auto saved = write_disk_inode_wal_locked(tx, di);
    if (!saved) {
        return false;
    }
    if (old_block && !free_xattr_chain_wal_locked(tx, old_block)) {
        return false;
    }
    const auto committed = tx.commit();
    if (committed == MINIOS_FS_MINIFS_COMMIT_ABORTED) {
        return false;
    }
    if (committed == MINIOS_FS_MINIFS_COMMIT_PENDING) {
        page_cache::record_writeback_error(*inode);
    }
    return true;
}

Inode* load_vfs_inode_locked(u32 ino) {
    if (ino == 0 || ino > g_sb_disk.total_inodes) {
        return nullptr;
    }
    if (Inode* cached = inode_ht_find_locked(ino)) {
        return cached;
    }

    DiskInode di{};
    const auto loaded = read_disk_inode_locked(ino, di);
    if (!loaded) {
        return nullptr;
    }
    if (di.ino != ino || di.nlink == 0) {
        return nullptr;
    }

    return cache_inode_locked(di);
}

// ---------------------------------------------------------------------------
// Disk Formatting (Block Groups + Lazy UNINIT Groups -> ~14 blocks for 64 GiB!)
// ---------------------------------------------------------------------------

bool valid_layout(const MiniSuperblock& sb, u64 capacity) {
    if (capacity < 64 || sb.total_blocks != capacity - 1) {
        return false;
    }
    if (sb.root_ino != 1 || sb.blocks_per_group != MINIOS_FS_MINIFS_GROUP_BLOCKS) {
        return false;
    }
    if (sb.journal_start != MINIOS_FS_MINIFS_JOURNAL_BLOCK || sb.journal_blocks != MINIOS_FS_MINIFS_JOURNAL_BLOCKS) {
        return false;
    }
    const auto groups = 1 + (sb.total_blocks - 1) / MINIOS_FS_MINIFS_GROUP_BLOCKS;
    if (groups != sb.num_groups || sb.gdt_start != MINIOS_FS_MINIFS_GDT_BLOCK) {
        return false;
    }
    const auto tables = 1 + (groups - 1) / MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS;
    if (sb.gdt_blocks != tables || sb.gdt_start + tables >= MINIOS_FS_MINIFS_GROUP_BLOCKS) {
        return false;
    }
    if (!sb.inodes_per_group || sb.inodes_per_group > MINIOS_FS_MINIFS_GROUP_BLOCKS) {
        return false;
    }
    if (sb.itable_blocks_per_group * MINIOS_FS_MINIFS_BLOCK_INODES != sb.inodes_per_group) {
        return false;
    }
    if (sb.total_inodes > UINT32_MAX || sb.total_inodes != groups * sb.inodes_per_group) {
        return false;
    }
    const auto metadata = 2ULL + sb.itable_blocks_per_group;
    const auto last = (groups - 1) * MINIOS_FS_MINIFS_GROUP_BLOCKS;
    if (last + metadata > sb.total_blocks) {
        return false;
    }
    const auto first_end = groups == 1 ? sb.total_blocks : MINIOS_FS_MINIFS_GROUP_BLOCKS;
    return sb.gdt_start + tables + metadata < first_end;
}

bool valid_group(const GroupDesc& group, u64 index) {
    const auto start = index ? index * MINIOS_FS_MINIFS_GROUP_BLOCKS : g_sb_disk.gdt_start + g_sb_disk.gdt_blocks;
    const auto end =
        index + 1 == g_sb_disk.num_groups ? g_sb_disk.total_blocks : (index + 1) * MINIOS_FS_MINIFS_GROUP_BLOCKS;
    if (group.block_bitmap_blk != start || group.inode_bitmap_blk != start + 1) {
        return false;
    }
    const auto data = start + 2 + g_sb_disk.itable_blocks_per_group;
    if (group.inode_table_blk != start + 2 || group.data_start_blk != data) {
        return false;
    }
    if (data > end || group.data_blocks_cnt != end - data) {
        return false;
    }
    if (group.free_blocks_cnt > group.data_blocks_cnt || group.free_inodes_cnt > g_sb_disk.inodes_per_group) {
        return false;
    }
    constexpr u32 MINIOS_FS_MINIFS_KNOWN_GROUP_FLAGS =
        MINIOS_FS_MINIFS_GROUP_BLOCK_UNINIT_MASK | MINIOS_FS_MINIFS_GROUP_INODE_UNINIT_MASK;
    return !(group.flags & ~MINIOS_FS_MINIFS_KNOWN_GROUP_FLAGS) &&
           group.itable_zeroed_blks <= g_sb_disk.itable_blocks_per_group;
}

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

    if (!valid_layout(g_sb_disk, raw_blocks)) {
        return false;
    }
    g_gdt = new GroupDesc[num_groups];
    if (!g_gdt) {
        return false;
    }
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

    // Publish the superblock last, so an interrupted format remains unmounted.
    if (!journal::init(MINIOS_FS_MINIFS_JOURNAL_BLOCK, MINIOS_FS_MINIFS_JOURNAL_BLOCKS, /*format=*/true)) {
        return false;
    }

    // 2. Initialize Group 0's bitmaps & first inode-table block + root
    // directory (ino 1)
    const auto cleared = drivers::virtio_blk::write_block(g_gdt[0].block_bitmap_blk, g_zero_blk);
    if (!cleared) {
        return false;
    }

    // Mark ino 1 (bit 0) allocated in Group 0's inode bitmap
    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    g_blk_buf[0] = 0x01U;
    const auto inode_bitmap_written = drivers::virtio_blk::write_block(g_gdt[0].inode_bitmap_blk, g_blk_buf);
    if (!inode_bitmap_written) {
        return false;
    }
    --g_gdt[0].free_inodes_cnt;

    // Write root directory DiskInode (ino = 1)
    DiskInode root_di{};
    root_di.ino = 1;
    root_di.type = static_cast<u8>(InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
    root_di.nlink = 2;
    root_di.pad2 = MINIOS_FS_MODE_DIRECTORY_DEFAULT;
    root_di.size = 0;
    root_di.ctime_tick = arch::timer::ticks();
    root_di.mtime_tick = root_di.ctime_tick;
    init_inode_extents(root_di);

    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    reinterpret_cast<DiskInode*>(g_blk_buf)[0] = root_di;
    const auto inode_table_written = drivers::virtio_blk::write_block(g_gdt[0].inode_table_blk, g_blk_buf);
    if (!inode_table_written) {
        return false;
    }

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

    memset(g_blk_buf, 0, sizeof(g_blk_buf));
    memcpy(g_blk_buf, &g_sb_disk, sizeof(MiniSuperblock));
    const auto published = drivers::virtio_blk::write_block(MINIOS_FS_MINIFS_SUPER_BLOCK, g_blk_buf);
    if (!published) {
        return false;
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

// 成功且 ino 为零表示不存在。读取失败不允许据此创建或删除名字。
// name 为空指针时搜索任一有效项，给删除目录的判空步骤使用。
struct DirectorySlot {
    u64 block = 0;
    usize index = 0;
    u32 ino = 0;
};

bool find_entry_locked(const DiskInode& di, const char* name, DirectorySlot& slot) {
    const auto count = dir_block_count(di);
    for (u32 i_block = 0; i_block < count; ++i_block) {
        u64 block{};
        const auto mapped = extent_lookup_locked(di, i_block, block);
        if (!mapped || !block) {
            return false;
        }
        const auto loaded = read_meta_blk(block, g_dir_buf);
        if (!loaded) {
            return false;
        }
        const auto* const entries = reinterpret_cast<const DiskDirEntry*>(g_dir_buf);
        for (usize i = 0; i < MINIOS_FS_MINIFS_BLOCK_DIRENTS; ++i) {
            const auto& entry = entries[i];
            if (entry.ino == 0) {
                // 记住首个空位，仍须查完整个目录才能确认没有重名。
                if (!slot.block) {
                    slot = {block, i, 0};
                }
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

LookupResult mini_lookup(Inode* dir, const char* name, Inode*) {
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

bool insert_child_locked(MetadataTransaction& tx, DiskInode& parent, const DiskInode& child, const char* name,
                         DirectorySlot slot) {
    if (slot.block) {
        const auto loaded = read_meta_blk(slot.block, g_dir_buf);
        if (!loaded) {
            return false;
        }
    } else {
        const auto group = (parent.ino - 1) / g_sb_disk.inodes_per_group;
        slot.block = alloc_block_wal_locked(tx, group);
        if (!slot.block) {
            return false;
        }
        const auto logical = dir_block_count(parent);
        const auto inserted = extent_insert_wal_locked(tx, parent, logical, slot.block);
        if (!inserted) {
            return false;
        }
        parent.size = static_cast<u64>(logical + 1) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
        parent.mtime_tick = arch::timer::ticks();
        const auto saved = write_disk_inode_wal_locked(tx, parent);
        if (!saved) {
            return false;
        }
        memset(g_dir_buf, 0, sizeof(g_dir_buf));
    }
    auto& entry = reinterpret_cast<DiskDirEntry*>(g_dir_buf)[slot.index];
    entry = {};
    entry.ino = child.ino;
    entry.type = child.type;
    // 入口已验证容量，复制名字及结尾 NUL。
    memcpy(entry.name, name, strlen(name) + 1);
    return journal::log_write(slot.block, g_dir_buf);
}

void retry_reclaim_locked();

bool stage_blocks_locked(MetadataTransaction& tx, DiskInode& next, Inode* stage);

Inode* mini_create_entry(Inode* dir, const char* name, InodeType type, FileError& error, Inode* stage,
                         const InodeAttributes& attributes) {
    // 磁盘目录项的宽度由格式版本决定，不能把不同长名称静默截成同一个名字。
    if (strlen(name) >= sizeof(DiskDirEntry::name)) {
        error = FileError::MINIOS_FS_ERROR_NAME_LENGTH_CODE;
        return nullptr;
    }
    sync::IrqLockGuard g(g_fs_lock);
    // Retry one final-close failure before starting another transaction.
    retry_reclaim_locked();
    DiskInode parent_di{};
    const auto loaded_inode = read_disk_inode_locked(static_cast<u32>(dir->ino), parent_di);
    if (!loaded_inode) {
        return nullptr;
    }

    DirectorySlot existing{};
    const auto scanned = find_entry_locked(parent_di, name, existing);
    if (!scanned || existing.ino) {
        return nullptr;
    }
    u32 parent_grp = (parent_di.ino > 0) ? ((parent_di.ino - 1) / g_sb_disk.inodes_per_group) : 0;

    MetadataTransaction tx;
    if (!tx) {
        return nullptr;
    }

    // Regular files stay in parent's block group (locality); subdirectories
    // spread across groups (Orlov-style!)
    u32 pref_grp = (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE && g_sb_disk.num_groups > 1)
                       ? ((parent_grp + 1) % g_sb_disk.num_groups)
                       : parent_grp;
    u32 new_ino = alloc_inode_wal_locked(tx, pref_grp, error);
    if (new_ino == 0) {
        return nullptr;
    }
    DiskInode child_di{};
    child_di.ino = new_ino;
    child_di.type = static_cast<u8>(type);
    child_di.nlink = (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) ? 2 : 1;
    child_di.pad2 = attributes.mode;
    child_di.reserved_u64 = (static_cast<u64>(attributes.uid) << MINIOS_FS_MINIFS_OWNER_ID_SHIFT_BITS) |
                            (static_cast<u64>(attributes.gid) & MINIOS_FS_MINIFS_OWNER_ID_MASK);
    child_di.size = 0;
    child_di.ctime_tick = arch::timer::ticks();
    child_di.mtime_tick = child_di.ctime_tick;
    init_inode_extents(child_di);
    if (stage) {
        if (stage->size > MINIOS_FS_MINIFS_FILE_LIMIT_BYTES) {
            error = FileError::MINIOS_FS_ERROR_TOO_LARGE_CODE;
            return nullptr;
        }
        const auto staged = stage_blocks_locked(tx, child_di, stage);
        if (!staged) {
            return nullptr;
        }
        child_di.size = stage->size;
    }
    const auto saved = write_disk_inode_wal_locked(tx, child_di);
    if (!saved) {
        return nullptr;
    }

    const auto placed = insert_child_locked(tx, parent_di, child_di, name, existing);
    if (!placed) {
        return nullptr;
    }
    // 锁内先准备所有会分配内存的对象。提交前失败可直接撤回哈希索引。
    auto* const child = cache_inode_locked(child_di);
    if (!child) {
        error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    const auto committed = tx.commit();
    if (committed == MINIOS_FS_MINIFS_COMMIT_ABORTED) {
        delete inode_ht_detach_locked(child_di.ino);
        delete child;
        return nullptr;
    }
    if (committed == MINIOS_FS_MINIFS_COMMIT_PENDING) {
        page_cache::record_writeback_error(*child);
    }
    dir->size = parent_di.size;
    return child;
}

Inode* mini_create(Inode* dir, const char* name, Inode* stage, FileError& error, const InodeAttributes& attributes) {
    return mini_create_entry(dir, name, InodeType::MINIOS_FS_INODE_REGULAR_TYPE, error, stage, attributes);
}

Inode* mini_mkdir(Inode* dir, const char* name, const InodeAttributes& attributes, FileError& error) {
    return mini_create_entry(dir, name, InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE, error, nullptr, attributes);
}

bool reclaim_inode_locked(MetadataTransaction& tx, const DiskInode& di) {
    const auto freed = free_data_locked(tx, di);
    if (!freed) {
        return false;
    }
    const auto xattr_block = inode_xattr_block(di);
    if (xattr_block && !free_xattr_chain_wal_locked(tx, xattr_block)) {
        return false;
    }
    // 写回时仍需要原编号定位 inode 表中的槽位。
    DiskInode cleared{};
    cleared.ino = di.ino;
    const auto saved = write_disk_inode_wal_locked(tx, cleared);
    if (!saved) {
        return false;
    }
    return free_inode_wal_locked(tx, di.ino);
}

bool detachable_locked(const DiskInode& di) {
    if (di.type != static_cast<u8>(InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE)) {
        return true;
    }
    DirectorySlot child{};
    const auto scanned = find_entry_locked(di, nullptr, child);
    return scanned && !child.ino;
}

// unlink 和覆盖式 rename 共用最后一个名字的事务边界。
// 调用方持有目标写回锁和文件系统锁，事务中已记录目录项修改。
bool commit_detach_locked(MetadataTransaction& tx, Inode* target, DiskInode& di) {
    const auto number = di.ino;
    const auto references = target->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    const auto held = references > 1;  // 目录树自身保留一个引用。
    di.nlink = 0;
    if (held) {
        const auto saved = write_disk_inode_wal_locked(tx, di);
        if (!saved) {
            return false;
        }
    } else {
        const auto released = reclaim_inode_locked(tx, di);
        if (!released) {
            return false;
        }
    }
    const auto committed = tx.commit();
    if (committed == MINIOS_FS_MINIFS_COMMIT_ABORTED) {
        return false;
    }
    target->nlink = 0;
    if (!held) {
        page_cache::discard_inode(target);
        delete inode_ht_detach_locked(number);
    }
    return true;
}

bool mini_unlink(Inode* dir, const char* name, Inode* target) {
    // Serialize the last reference check with cache eviction. A late eviction
    // must see invalidation before this number can refer to another file.
    sync::IrqLockGuard writer(target->writeback_lock);
    sync::IrqLockGuard guard(g_fs_lock);
    const auto number = static_cast<u32>(target->ino);
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(number, di);
    if (!loaded || di.ino != number) {
        return false;
    }
    // v3 没有硬链接。拒绝不支持的计数，避免一次删除释放其他名字引用的块。
    const auto expected_links = target->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE ? 2U : 1U;
    if (di.type != static_cast<u8>(target->type) || di.nlink != expected_links) {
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

    MetadataTransaction tx;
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
    return commit_detach_locked(tx, target, di);
}

bool load_rename_slot(const RenameEntry& entry, DiskInode& parent, DirectorySlot& slot) {
    const auto loaded = read_disk_inode_locked(static_cast<u32>(entry.directory->ino), parent);
    if (!loaded || parent.ino != entry.directory->ino) {
        return false;
    }
    if (parent.type != static_cast<u8>(InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE)) {
        return false;
    }
    const auto scanned = find_entry_locked(parent, entry.name, slot);
    if (!scanned) {
        return false;
    }
    return slot.ino == (entry.inode ? entry.inode->ino : 0);
}

bool load_rename_inode(Inode& inode, DiskInode& disk) {
    const auto loaded = read_disk_inode_locked(static_cast<u32>(inode.ino), disk);
    if (!loaded || disk.ino != inode.ino) {
        return false;
    }
    const auto links = inode.type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE ? 2U : 1U;
    return disk.nlink == links && disk.type == static_cast<u8>(inode.type);
}

FileError check_victim(Inode& victim, DiskInode& disk) {
    using enum FileError;
    const auto loaded = load_rename_inode(victim, disk);
    if (!loaded) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    if (victim.type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        DirectorySlot child{};
        const auto scanned = find_entry_locked(disk, nullptr, child);
        if (!scanned) {
            return MINIOS_FS_ERROR_IO_CODE;
        }
        if (child.ino) {
            return MINIOS_FS_ERROR_NOT_EMPTY_CODE;
        }
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError move_disk_entry(const RenameEntry& from, const RenameEntry& to) {
    using enum FileError;
    sync::IrqLockGuard guard(g_fs_lock);
    DiskInode source{};
    DiskInode victim{};
    const auto loaded = load_rename_inode(*from.inode, source);
    if (!loaded) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    if (to.inode) {
        const auto checked = check_victim(*to.inode, victim);
        if (checked != MINIOS_FS_ERROR_NONE_CODE) {
            return checked;
        }
    }
    DiskInode dest{};
    DiskInode parent{};
    DirectorySlot before{};
    DirectorySlot after{};
    const auto found = load_rename_slot(to, dest, after);
    if (!found) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    const auto matched = load_rename_slot(from, parent, before);
    if (!matched) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    MetadataTransaction tx;
    if (!tx) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    if (from.directory == to.directory && !to.inode) {
        // 同目录且目标不存在，复用原槽，满目录也不必分配块。
        after = before;
    } else {
        // 最后一次查找命中了源块。目标若在同一块，insert_child_locked 读取本次暂存的版本。
        auto* const entries = reinterpret_cast<DiskDirEntry*>(g_dir_buf);
        entries[before.index] = {};
        const auto logged = journal::log_write(before.block, g_dir_buf);
        if (!logged) {
            return MINIOS_FS_ERROR_IO_CODE;
        }
    }
    const auto inserted = insert_child_locked(tx, dest, source, to.name, after);
    if (!inserted) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    if (to.inode) {
        const auto committed = commit_detach_locked(tx, to.inode, victim);
        if (!committed) {
            return MINIOS_FS_ERROR_IO_CODE;
        }
    } else {
        const auto committed = tx.commit();
        if (committed == MINIOS_FS_MINIFS_COMMIT_ABORTED) {
            return MINIOS_FS_ERROR_IO_CODE;
        }
    }
    if (journal::pending()) {
        page_cache::record_writeback_error(*from.inode);
    }
    to.directory->size = dest.size;
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError mini_rename(const RenameEntry& from, const RenameEntry& to) {
    if (strlen(to.name) >= sizeof(DiskDirEntry::name)) {
        return FileError::MINIOS_FS_ERROR_NAME_LENGTH_CODE;
    }
    if (to.inode) {
        sync::IrqLockGuard writer(to.inode->writeback_lock);
        return move_disk_entry(from, to);
    }
    return move_disk_entry(from, to);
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
    MetadataTransaction tx;
    if (!tx) {
        return false;
    }
    const auto freed = reclaim_inode_locked(tx, di);
    if (!freed) {
        return false;
    }
    const auto outcome = tx.commit();
    return outcome != MINIOS_FS_MINIFS_COMMIT_ABORTED;
}

// 挂载期间还没有并发读写。先回放日志，再按分配位扫描，跳过惰性初始化的组。
// g_copy_buf 保留位图快照，回收事务只改动当前编号，不改变待检查的其他位。
bool recover_group_orphans(u32 group, u32& recovered) {
    const auto& desc = g_gdt[group];
    if (desc.flags & MINIOS_FS_MINIFS_GROUP_INODE_UNINIT_MASK) {
        return true;
    }
    const auto loaded = read_meta_blk(desc.inode_bitmap_blk, g_copy_buf);
    if (!loaded) {
        return false;
    }
    for (u32 index = 0; index < g_sb_disk.inodes_per_group; ++index) {
        if (!(g_copy_buf[index / 8] & (1U << (index % 8)))) {
            continue;
        }
        const auto number = group * g_sb_disk.inodes_per_group + index + 1;
        DiskInode di{};
        const auto found = read_disk_inode_locked(number, di);
        if (!found || di.ino != number) {
            return false;
        }
        if (di.nlink) {
            continue;
        }
        if (number == g_sb_disk.root_ino) {
            return false;
        }
        const auto type = static_cast<InodeType>(di.type);
        if (type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE && type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            return false;
        }
        const auto empty_or_file = detachable_locked(di);
        if (!empty_or_file) {
            return false;
        }
        const auto freed = reclaim_unlinked_locked(number);
        if (!freed || journal::pending()) {
            return false;
        }
        ++recovered;
    }
    return true;
}

void retry_reclaim_locked() {
    auto* const node = g_pending_reclaims;
    if (!node || journal::pending()) {
        return;
    }
    const auto freed = reclaim_unlinked_locked(static_cast<u32>(node->inode->ino));
    if (freed) {
        g_pending_reclaims = node->next;
        delete node->inode;
        delete node;
    }
}

bool mini_sync(Superblock*, bool whole_filesystem) {
    sync::IrqLockGuard guard(g_fs_lock);
    const auto ready = recover_locked();
    if (!ready) {
        return false;
    }
    while (g_pending_reclaims) {
        auto* const waiting = g_pending_reclaims;
        retry_reclaim_locked();
        if (waiting == g_pending_reclaims) {
            return false;
        }
        const auto complete = recover_locked();
        if (!complete) {
            return false;
        }
    }
    bool metadata_ok = true;
    if (whole_filesystem) {
        for (auto* head : g_inode_ht) {
            for (auto* node = head; node; node = node->next) {
                if (node->inode->pending_atime_ns.load() && !flush_atime_locked(*node->inode)) {
                    metadata_ok = false;
                }
            }
        }
    }
    const auto flushed = drivers::virtio_blk::flush();
    return flushed && metadata_ok;
}

void mini_destroy_inode(Inode* inode) {
    page_cache::discard_inode(inode);
    {
        sync::IrqLockGuard guard(g_fs_lock);
        const auto number = static_cast<u32>(inode->ino);
        // 已同步回收的编号可能已被新文件复用，必须比较对象身份。
        if (inode_ht_find_locked(number) == inode) {
            auto* const node = inode_ht_detach_locked(number);
            const auto freed = reclaim_unlinked_locked(number);
            if (!freed) {
                node->next = g_pending_reclaims;
                g_pending_reclaims = node;
                return;
            }
            delete node;
        }
    }
    delete inode;
}

isize mini_readdir(Inode* dir, DirEntryInfo* out, usize max_entries, usize skip) {
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    const auto loaded_inode = read_disk_inode_locked(static_cast<u32>(dir->ino), di);
    if (!loaded_inode) {
        return -1;
    }

    usize count = 0;
    u32 nblks = dir_block_count(di);
    for (u32 lb = 0; lb < nblks && count < max_entries; ++lb) {
        u64 pblk{};
        const auto mapped = extent_lookup_locked(di, lb, pblk);
        if (!mapped || !pblk) {
            return -1;
        }
        const auto loaded = read_meta_blk(pblk, g_dir_buf);
        if (!loaded) {
            return -1;
        }
        auto* ents = reinterpret_cast<const DiskDirEntry*>(g_dir_buf);
        for (usize j = 0; j < MINIOS_FS_MINIFS_BLOCK_DIRENTS && count < max_entries; ++j) {
            if (ents[j].ino != 0) {
                if (skip) {
                    --skip;
                    continue;
                }
                usize length = 0;
                while (length < sizeof(ents[j].name) && ents[j].name[length]) {
                    ++length;
                }
                if (length == sizeof(ents[j].name)) {
                    return -1;
                }
                memset(&out[count], 0, sizeof(DirEntryInfo));
                memcpy(out[count].name, ents[j].name, length);
                out[count].ino = ents[j].ino;
                out[count].type = static_cast<InodeType>(ents[j].type);
                DiskInode ci{};
                const auto child_loaded = read_disk_inode_locked(ents[j].ino, ci);
                if (!child_loaded) {
                    return -1;
                }
                out[count].size = ci.size;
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
    if (page_idx > UINT32_MAX) {
        return false;
    }
    sync::IrqLockGuard g(g_fs_lock);
    DiskInode di{};
    const auto loaded_inode = read_disk_inode_locked(static_cast<u32>(ino->ino), di);
    if (!loaded_inode) {
        return false;
    }

    u64 pblk{};
    const auto mapped = extent_lookup_locked(di, static_cast<u32>(page_idx), pblk);
    if (!mapped) {
        return false;
    }
    if (pblk == 0) {
        memset(buf, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        return true;
    }
    return drivers::virtio_blk::read_block(pblk, buf);
}

bool mini_write_page(Inode* ino, u64 page_idx, const void* buf) {
    if (page_idx > UINT32_MAX) {
        return false;
    }
    sync::IrqLockGuard guard(g_fs_lock);
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(static_cast<u32>(ino->ino), di);
    if (!loaded) {
        return false;
    }
    const auto logical = static_cast<u32>(page_idx);
    u64 block{};
    const auto mapped = extent_lookup_locked(di, logical, block);
    if (!mapped) {
        return false;
    }
    if (block && di.size == ino->size) {
        return drivers::virtio_blk::write_block(block, buf);
    }
    MetadataTransaction tx;
    if (!tx) {
        return false;
    }
    const auto existing = block != 0;
    if (!block) {
        const auto group = (di.ino - 1) / g_sb_disk.inodes_per_group;
        block = alloc_block_wal_locked(tx, group);
        if (!block) {
            return false;
        }
        const auto inserted = extent_insert_wal_locked(tx, di, logical, block);
        if (!inserted) {
            return false;
        }
    }
    // 在已有块内扩展文件时，旧前缀和长度必须同时提交。未发布的新块可以直接写。
    bool written = false;
    if (existing) {
        written = journal::log_write(block, buf);
    } else {
        written = drivers::virtio_blk::write_block(block, buf);
    }
    if (!written) {
        return false;
    }
    di.size = ino->size;
    di.mtime_tick = arch::timer::ticks();
    di.ctime_tick = di.mtime_tick;
    const auto saved = write_disk_inode_wal_locked(tx, di);
    if (!saved) {
        return false;
    }
    const auto committed = tx.commit();
    if (committed == MINIOS_FS_MINIFS_COMMIT_PENDING) {
        page_cache::record_writeback_error(*ino);
    }
    return committed != MINIOS_FS_MINIFS_COMMIT_ABORTED;
}

// 只删除文件末尾的映射。已保留的 extent 顺序不变，页内剩余字节和索引同时记入日志。
bool trim_extents_locked(MetadataTransaction& tx, MiniExtent* extents, u16& count, u64 pages) {
    while (count) {
        auto& last = extents[count - 1];
        const auto end = static_cast<u64>(last.logical_blk) + last.len;
        if (end <= pages) {
            break;
        }
        const auto keep = pages > last.logical_blk ? pages - last.logical_blk : 0;
        for (auto i = keep; i < last.len; ++i) {
            const auto released = free_block_wal_locked(tx, last.phys_blk + i);
            if (!released) {
                return false;
            }
        }
        last.len = static_cast<u16>(keep);
        if (keep) {
            break;
        }
        --count;
    }
    return true;
}

bool trim_tree_locked(MetadataTransaction& tx, DiskInode& di, u64 pages) {
    if (!valid_root(di.eh)) {
        return false;
    }
    if (!di.eh.depth) {
        return trim_extents_locked(tx, di.extents, di.eh.entries, pages);
    }
    while (di.eh.entries) {
        const auto block = di.indices[di.eh.entries - 1].leaf_blk;
        const auto loaded = read_meta_blk(block, g_ext_buf);
        if (!loaded) {
            return false;
        }
        auto* const leaf = reinterpret_cast<ExtentBlock*>(g_ext_buf);
        if (!valid_leaf(leaf->eh)) {
            return false;
        }
        const auto trimmed = trim_extents_locked(tx, leaf->extents, leaf->eh.entries, pages);
        if (!trimmed) {
            return false;
        }
        if (leaf->eh.entries) {
            return journal::log_write(block, g_ext_buf);
        }
        const auto released = free_block_wal_locked(tx, block);
        if (!released) {
            return false;
        }
        --di.eh.entries;
    }
    const auto xattr_block = di.eh.reserved;
    init_inode_extents(di);
    di.eh.reserved = xattr_block;
    return true;
}

bool shrink_disk_locked(MetadataTransaction& tx, DiskInode& di, u64 size) {
    const auto page = size / mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto tail = size % mm::MINIOS_MM_PAGE_SIZE_BYTES;
    if (tail) {
        u64 block{};
        const auto mapped = extent_lookup_locked(di, static_cast<u32>(page), block);
        if (!mapped) {
            return false;
        }
        if (block) {
            const auto loaded = read_meta_blk(block, g_copy_buf);
            if (!loaded) {
                return false;
            }
            memset(g_copy_buf + tail, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES - tail);
            const auto logged = journal::log_write(block, g_copy_buf);
            if (!logged) {
                return false;
            }
        }
    }
    return trim_tree_locked(tx, di, page + (tail != 0));
}

bool mini_truncate(Inode* ino, u64 new_size) {
    if (ino->verity_active) {
        return false;
    }
    if (new_size > ino->max_bytes) {
        return false;
    }
    sync::IrqLockGuard io(ino->io_lock);
    mm::unmap_cached_pages(ino);
    if (new_size) {
        const auto synced = page_cache::sync_inode(ino);
        if (!synced) {
            return false;
        }
    }
    sync::IrqLockGuard writer(ino->writeback_lock);
    sync::IrqLockGuard guard(g_fs_lock);
    DiskInode di{};
    const auto loaded = read_disk_inode_locked(static_cast<u32>(ino->ino), di);
    if (!loaded || di.ino != ino->ino) {
        return false;
    }
    MetadataTransaction tx;
    if (!tx) {
        return false;
    }
    if (!new_size || new_size < di.size) {
        const auto trimmed = shrink_disk_locked(tx, di, new_size);
        if (!trimmed) {
            return false;
        }
    }
    di.mtime_tick = arch::timer::ticks();
    di.ctime_tick = di.mtime_tick;
    di.size = new_size;
    const auto saved = write_disk_inode_wal_locked(tx, di);
    if (!saved) {
        return false;
    }
    const auto complete = tx.commit();
    if (complete == MINIOS_FS_MINIFS_COMMIT_ABORTED) {
        return false;
    }
    page_cache::discard_inode(ino);
    ino->size = new_size;
    // 日志已经提交，不能再回到旧文件。返回句柄并让 fsync 报告尚未完成的写回。
    if (complete == MINIOS_FS_MINIFS_COMMIT_PENDING) {
        page_cache::record_writeback_error(*ino);
    }
    return true;
}

// 全部数据只写到新块。旧映射一直保留到同一笔 WAL 事务切换 inode 并归还旧块。
bool stage_blocks_locked(MetadataTransaction& tx, DiskInode& next, Inode* stage) {
    const auto group = (next.ino - 1) / g_sb_disk.inodes_per_group;
    for (u32 index = 0; index * mm::MINIOS_MM_PAGE_SIZE_BYTES < stage->size; ++index) {
        const auto loaded = stage->iops->read_page(stage, index, g_copy_buf);
        if (!loaded) {
            return false;
        }
        const auto block = alloc_block_wal_locked(tx, group);
        if (!block) {
            return false;
        }
        const auto inserted = extent_insert_wal_locked(tx, next, index, block);
        if (!inserted) {
            return false;
        }
        const auto written = drivers::virtio_blk::write_block(block, g_copy_buf);
        if (!written) {
            return false;
        }
    }
    return true;
}

abi::PublishResult mini_replace(Inode* target, Inode* stage) {
    if (target->verity_active) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    sync::IrqLockGuard io(target->io_lock);
    mm::unmap_cached_pages(target);
    sync::IrqLockGuard writer(target->writeback_lock);
    sync::IrqLockGuard guard(g_fs_lock);
    DiskInode old{};
    const auto loaded = read_disk_inode_locked(static_cast<u32>(target->ino), old);
    if (!loaded || old.ino != target->ino) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    MetadataTransaction tx;
    if (!tx) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    const auto xattr_block = old.eh.reserved;
    auto next = old;
    init_inode_extents(next);
    next.eh.reserved = xattr_block;
    const auto staged = stage_blocks_locked(tx, next, stage);
    if (!staged) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    const auto freed = free_data_locked(tx, old);
    if (!freed) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    next.size = stage->size;
    next.mtime_tick = arch::timer::ticks();
    next.ctime_tick = next.mtime_tick;
    const auto saved = write_disk_inode_wal_locked(tx, next);
    if (!saved) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    const auto committed = tx.commit();
    if (committed == MINIOS_FS_MINIFS_COMMIT_ABORTED) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    // 提交记录已落盘，恢复只能安装新版本。提示调用方保留源并单独重试同步。
    page_cache::discard_inode(target);
    target->size = next.size;
    if (committed == MINIOS_FS_MINIFS_COMMIT_PENDING) {
        return MINIOS_ABI_FILE_SYNC_PENDING;
    }
    return MINIOS_ABI_FILE_PUBLISH_COMPLETE;
}

const InodeOps MINIOS_FS_MINIFS_INODE_OPS = {
    .lookup = mini_lookup,
    .create = mini_create,
    .mkdir = mini_mkdir,
    .unlink = mini_unlink,
    .rename = mini_rename,
    .link = nullptr,
    .readdir = mini_readdir,
    .read_page = mini_read_page,
    .write_page = mini_write_page,
    .block_writeback = true,
    .truncate = mini_truncate,
    .replace = mini_replace,
    .set_metadata = mini_set_metadata,
    .set_times = mini_set_times,
    .flush_atime = mini_flush_atime,
    .store_xattrs = mini_store_xattrs,
    .destroy = mini_destroy_inode,
};

}  // namespace

static Superblock* mount_minifs(bool format_if_needed) {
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
        if (!valid_layout(g_sb_disk, drivers::virtio_blk::total_blocks())) {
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
        g_gdt = new GroupDesc[g_sb_disk.num_groups];
        if (!g_gdt) {
            return nullptr;
        }
        for (u64 b = 0; b < g_sb_disk.gdt_blocks; ++b) {
            if (!drivers::virtio_blk::read_block(g_sb_disk.gdt_start + b, g_gdt_blk_buf)) {
                return nullptr;
            }
            u32 base_g = static_cast<u32>(b * MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS);
            if (base_g >= g_sb_disk.num_groups) {
                return nullptr;
            }
            u32 cnt = g_sb_disk.num_groups - base_g;
            if (cnt > MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS) {
                cnt = static_cast<u32>(MINIOS_FS_MINIFS_BLOCK_DESCRIPTORS);
            }
            memcpy(&g_gdt[base_g], g_gdt_blk_buf, cnt * sizeof(GroupDesc));
            for (u32 i = 0; i < cnt; ++i) {
                if (!valid_group(g_gdt[base_g + i], base_g + i)) {
                    return nullptr;
                }
            }
        }

        u64 size_mib = ((g_sb_disk.total_blocks + 1ULL) * static_cast<u64>(4)) / static_cast<u64>(1024);
        lib::kprintf(
            "[minifs] Mounted existing disk (v3-ext4, %lu MiB, %u groups, %lu "
            "inodes, replayed %u WAL tx)\n",
            size_mib, g_sb_disk.num_groups, g_sb_disk.total_inodes, replayed);
    }

    g_vfs_sb = new Superblock();
    if (!g_vfs_sb) {
        return nullptr;
    }
    g_vfs_sb->sync_fs = mini_sync;
    g_vfs_sb->magic = minifs::MINIOS_FS_MINIFS_SUPER_MAGIC;
    g_vfs_sb->read_usage = [](const Superblock&, FilesystemUsage& usage) {
        MiniFsStats stats{};
        if (!get_minifs_stats(stats)) {
            return false;
        }
        usage.block_bytes = drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES;
        usage.blocks = stats.total_blocks;
        usage.free_blocks = stats.free_blocks;
        usage.files = stats.total_inodes;
        usage.free_files = stats.free_inodes;
        return true;
    };
    constexpr char MINIOS_FS_MINIFS_DRIVER_NAME[] = "minifs";
    // 包含结尾的 NUL，保证整个名称可直接读取。
    memcpy(g_vfs_sb->fs_type, MINIOS_FS_MINIFS_DRIVER_NAME, sizeof(MINIOS_FS_MINIFS_DRIVER_NAME));

    Inode* root_ino = load_vfs_inode_locked(g_sb_disk.root_ino);
    if (!root_ino) {
        return nullptr;
    }

    if (root_ino->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return nullptr;
    }
    u32 recovered = 0;
    for (u32 group = 0; group < g_sb_disk.num_groups; ++group) {
        const auto checked = recover_group_orphans(group, recovered);
        if (!checked) {
            return nullptr;
        }
    }
    if (recovered) {
        lib::kprintf("[minifs] Reclaimed %u unlinked inodes after replay\n", recovered);
    }
    auto* root_d = new Dentry();
    if (!root_d) {
        return nullptr;
    }
    strncpy(root_d->name, "mnt", sizeof(root_d->name) - 1);
    root_d->inode.store(root_ino, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_d->init_lists();

    g_vfs_sb->root = root_d;
    g_mounted = true;
    return g_vfs_sb;
}

Superblock* create_minifs(bool format_if_needed) {
    if (g_mounted) {
        return nullptr;
    }
    auto* const mounted = mount_minifs(format_if_needed);
    if (!mounted) {
        inode_ht_clear_locked();
        delete[] g_gdt;
        g_gdt = nullptr;
        delete g_vfs_sb;
        g_vfs_sb = nullptr;
    }
    return mounted;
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
