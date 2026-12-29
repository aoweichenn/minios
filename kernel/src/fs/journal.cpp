#include <drivers/virtio_blk.hpp>
#include <fs/journal.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <sync/spinlock.hpp>

namespace fs::journal {

namespace {

constexpr u32 MINIOS_FS_JOURNAL_FORMAT_VERSION = 1;

struct JournalSuperblock {
    u32 magic;
    u32 version;
    u64 seq;
    u64 start_block;
    u64 num_blocks;
};

struct TxHeader {
    u32 magic;
    u32 block_count;
    u64 seq;
    u64 target_blocks[MINIOS_FS_JOURNAL_BLOCK_LIMIT];
};

struct TxCommit {
    u32 magic;
    u32 crc32;
    u64 seq;
    u32 block_count;
    u32 reserved;
};

sync::IrqSpinLock g_jlock;
bool g_saved_irq = false;
u64 g_jstart = 0;
u64 g_jblocks = 0;
u64 g_next_seq = 1;

bool g_tx_active = false;
bool g_tx_failed = false;
// 一旦磁盘上可能已有已提交记录，必须先重放，禁止复用唯一的日志槽。
bool g_pending = false;
u32 g_tx_count = 0;
u64 g_tx_targets[MINIOS_FS_JOURNAL_BLOCK_LIMIT];
u8 g_tx_bufs[MINIOS_FS_JOURNAL_BLOCK_LIMIT][drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
u8 g_scratch_blk[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];

JournalStats g_stats{};

u32 calc_crc32(const u8* data, usize len, u32 init_crc = 0xFFFFFFFFU) {
    u32 crc = init_crc;
    for (usize i = 0; i < len; ++i) {
        crc ^= data[i];
        for (i32 b = 0; b < 8; ++b) {
            crc = (crc & 1U) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
        }
    }
    return crc;
}

// 先持久化下一序号，最后清空头。任一写入失败都允许重复覆盖相同的数据块。
bool finish_checkpoint(u64 next) {
    memset(g_scratch_blk, 0, sizeof(g_scratch_blk));
    auto* sb = reinterpret_cast<JournalSuperblock*>(g_scratch_blk);
    *sb = {MINIOS_FS_JOURNAL_SUPER_MAGIC, 1, next, g_jstart, g_jblocks};
    const auto advanced = drivers::virtio_blk::write_block(g_jstart, g_scratch_blk);
    if (!advanced) {
        return false;
    }
    // 先持久化原位块与下一序号，再撤除本次提交的回放入口。
    const auto persisted = drivers::virtio_blk::flush();
    if (!persisted) {
        return false;
    }
    memset(g_scratch_blk, 0, sizeof(g_scratch_blk));
    const auto cleared = drivers::virtio_blk::write_block(g_jstart + 1, g_scratch_blk);
    if (!cleared) {
        return false;
    }
    const auto completed = drivers::virtio_blk::flush();
    if (!completed) {
        return false;
    }
    g_pending = false;
    return true;
}

// 日志写入和回放都只能指向日志区以外的有效磁盘块。
bool valid_target(u64 block) {
    if (block >= drivers::virtio_blk::total_blocks()) {
        return false;
    }
    if (block < g_jstart) {
        return true;
    }
    return block - g_jstart >= g_jblocks;
}
}  // namespace

bool init(u64 journal_start_block, u64 journal_num_blocks, bool format) {
    const auto total = drivers::virtio_blk::total_blocks();
    if (journal_start_block >= total) {
        return false;
    }
    if (journal_num_blocks > total - journal_start_block) {
        return false;
    }
    if (journal_num_blocks < MINIOS_FS_JOURNAL_BLOCK_LIMIT + 3) {
        return false;
    }
    g_pending = !format;
    g_jstart = journal_start_block;
    g_jblocks = journal_num_blocks;
    g_tx_active = false;
    g_tx_count = 0;

    if (format) {
        memset(g_scratch_blk, 0, sizeof(g_scratch_blk));
        auto* jsb = reinterpret_cast<JournalSuperblock*>(g_scratch_blk);
        jsb->magic = MINIOS_FS_JOURNAL_SUPER_MAGIC;
        jsb->version = MINIOS_FS_JOURNAL_FORMAT_VERSION;
        jsb->seq = 1;
        jsb->start_block = g_jstart;
        jsb->num_blocks = g_jblocks;
        if (!drivers::virtio_blk::write_block(g_jstart, g_scratch_blk)) {
            return false;
        }
        // Clear first tx header slot
        memset(g_scratch_blk, 0, sizeof(g_scratch_blk));
        if (!drivers::virtio_blk::write_block(g_jstart + 1, g_scratch_blk)) {
            return false;
        }
        g_next_seq = 1;
        return drivers::virtio_blk::flush();
    }

    if (!drivers::virtio_blk::read_block(g_jstart, g_scratch_blk)) {
        return false;
    }
    auto* jsb = reinterpret_cast<const JournalSuperblock*>(g_scratch_blk);
    if (jsb->magic != MINIOS_FS_JOURNAL_SUPER_MAGIC || jsb->version != MINIOS_FS_JOURNAL_FORMAT_VERSION) {
        return false;
    }
    if (jsb->start_block != g_jstart || jsb->num_blocks != g_jblocks) {
        return false;
    }
    g_next_seq = jsb->seq;
    return true;
}

bool begin_tx() {
    g_saved_irq = g_jlock.lock_irqsave();
    if (g_pending) {
        g_jlock.unlock_irqrestore(g_saved_irq);
        return false;
    }
    g_tx_failed = false;
    g_tx_active = true;
    g_tx_count = 0;
    return true;
}

bool log_write(u64 target_block_no, const void* data_4k) {
    if (!g_tx_active) {
        return false;
    }

    if (g_tx_failed) {
        return false;
    }
    if (!data_4k || !valid_target(target_block_no)) {
        g_tx_failed = true;
        return false;
    }

    // Coalesce repeated writes to the same block within the same transaction!
    for (u32 i = 0; i < g_tx_count; ++i) {
        if (g_tx_targets[i] == target_block_no) {
            memcpy(g_tx_bufs[i], data_4k, drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
            return true;
        }
    }

    if (g_tx_count >= MINIOS_FS_JOURNAL_BLOCK_LIMIT) {
        g_tx_failed = true;
        return false;
    }
    g_tx_targets[g_tx_count] = target_block_no;
    memcpy(g_tx_bufs[g_tx_count], data_4k, drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
    ++g_tx_count;
    return true;
}

bool read_staged(u64 target_block_no, void* out_4k) {
    if (!g_tx_active || !out_4k) {
        return false;
    }
    for (u32 i = 0; i < g_tx_count; ++i) {
        if (g_tx_targets[i] == target_block_no) {
            memcpy(out_4k, g_tx_bufs[i], drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
            return true;
        }
    }
    return false;
}

void abort_tx() {
    if (g_tx_active) {
        g_tx_active = false;
        g_tx_count = 0;
        ++g_stats.tx_aborted;
        g_jlock.unlock_irqrestore(g_saved_irq);
    }
}

bool commit_tx() {
    if (!g_tx_active) {
        return false;
    }
    if (g_tx_failed) {
        abort_tx();
        return false;
    }
    if (g_tx_count == 0) {
        g_tx_active = false;
        g_jlock.unlock_irqrestore(g_saved_irq);
        return true;
    }

    u64 seq = g_next_seq;
    u32 count = g_tx_count;

    // Phase 1: Write TxHeader + all data blocks to the WAL area (slot starts at
    // g_jstart + 1)
    memset(g_scratch_blk, 0, sizeof(g_scratch_blk));
    auto* hdr = reinterpret_cast<TxHeader*>(g_scratch_blk);
    hdr->magic = MINIOS_FS_JOURNAL_HEADER_MAGIC;
    hdr->block_count = count;
    hdr->seq = seq;
    for (u32 i = 0; i < count; ++i) {
        hdr->target_blocks[i] = g_tx_targets[i];
    }

    u32 crc = calc_crc32(reinterpret_cast<const u8*>(hdr), sizeof(TxHeader));
    if (!drivers::virtio_blk::write_block(g_jstart + 1, g_scratch_blk)) {
        abort_tx();
        return false;
    }

    for (u32 i = 0; i < count; ++i) {
        crc = calc_crc32(g_tx_bufs[i], drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES, crc);
        if (!drivers::virtio_blk::write_block(g_jstart + 2 + i, g_tx_bufs[i])) {
            abort_tx();
            return false;
        }
    }

    // 元数据和前序数据必须先于提交标记到达设备。
    const auto staged = drivers::virtio_blk::flush();
    if (!staged) {
        abort_tx();
        return false;
    }
    // 标记写入后禁止回滚。若确认屏障失败，保留 pending，在重放前再次确认。
    memset(g_scratch_blk, 0, sizeof(g_scratch_blk));
    auto* commit = reinterpret_cast<TxCommit*>(g_scratch_blk);
    commit->magic = MINIOS_FS_JOURNAL_COMMIT_MAGIC;
    commit->crc32 = ~crc;
    commit->seq = seq;
    commit->block_count = count;
    if (!drivers::virtio_blk::write_block(g_jstart + 2 + count, g_scratch_blk)) {
        abort_tx();
        return false;
    }

    g_pending = true;
    ++g_next_seq;
    ++g_stats.tx_committed;
    g_stats.blocks_logged += count;

    bool checkpoint_ok = drivers::virtio_blk::flush();
    if (checkpoint_ok) {
        for (u32 i = 0; i < count; ++i) {
            const auto stored = drivers::virtio_blk::write_block(g_tx_targets[i], g_tx_bufs[i]);
            if (!stored) {
                checkpoint_ok = false;
                break;
            }
        }
    }
    if (checkpoint_ok) {
        checkpoint_ok = finish_checkpoint(g_next_seq);
    }
    g_tx_active = false;
    g_tx_count = 0;
    g_jlock.unlock_irqrestore(g_saved_irq);
    return checkpoint_ok;
}

i32 replay() {
    sync::IrqLockGuard guard(g_jlock);
    g_pending = true;
    const auto synced = drivers::virtio_blk::flush();
    if (!synced) {
        return -1;
    }
    if (!drivers::virtio_blk::read_block(g_jstart + 1, g_scratch_blk)) {
        return -1;
    }
    TxHeader hdr{};
    memcpy(&hdr, g_scratch_blk, sizeof(hdr));
    if (hdr.magic == 0) {
        g_pending = false;
        return 0;
    }
    if (hdr.magic != MINIOS_FS_JOURNAL_HEADER_MAGIC) {
        return -1;
    }
    if (hdr.block_count == 0 || hdr.block_count > MINIOS_FS_JOURNAL_BLOCK_LIMIT) {
        return -1;
    }
    auto crc = calc_crc32(reinterpret_cast<const u8*>(&hdr), sizeof(hdr));
    for (u32 index = 0; index < hdr.block_count; ++index) {
        const auto target = hdr.target_blocks[index];
        if (!valid_target(target)) {
            return -1;
        }
        if (!drivers::virtio_blk::read_block(g_jstart + 2 + index, g_tx_bufs[index])) {
            return -1;
        }
        crc = calc_crc32(g_tx_bufs[index], sizeof(g_tx_bufs[index]), crc);
    }
    if (!drivers::virtio_blk::read_block(g_jstart + 2 + hdr.block_count, g_scratch_blk)) {
        return -1;
    }
    TxCommit commit{};
    memcpy(&commit, g_scratch_blk, sizeof(commit));
    if (commit.magic != MINIOS_FS_JOURNAL_COMMIT_MAGIC || commit.seq != hdr.seq) {
        // 提交标记尚未写入，可以丢弃这笔未完成的事务。
        memset(g_scratch_blk, 0, sizeof(g_scratch_blk));
        if (!drivers::virtio_blk::write_block(g_jstart + 1, g_scratch_blk)) {
            return -1;
        }
        const auto cleared = drivers::virtio_blk::flush();
        if (!cleared) {
            return -1;
        }
        g_pending = false;
        return 0;
    }
    if (commit.block_count != hdr.block_count || commit.crc32 != ~crc) {
        return -1;
    }
    for (u32 index = 0; index < hdr.block_count; ++index) {
        if (!drivers::virtio_blk::write_block(hdr.target_blocks[index], g_tx_bufs[index])) {
            return -1;
        }
    }
    if (hdr.seq >= g_next_seq) {
        g_next_seq = hdr.seq + 1;
    }
    if (!finish_checkpoint(g_next_seq)) {
        return -1;
    }
    ++g_stats.tx_replayed;
    return 1;
}

bool pending() {
    return g_pending;
}

JournalStats stats() {
    return g_stats;
}

}  // namespace fs::journal
