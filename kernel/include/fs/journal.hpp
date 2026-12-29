#pragma once

#include <lib/types.hpp>

namespace fs::journal {

// WAL (Write-Ahead Log) Journal for crash-consistent on-disk metadata updates.
// Analogous to Linux JBD2 (fs/jbd2/transaction.c, commit.c, recovery.c).
//
// Disk layout inside reserved journal region [start_block, start_block + num_blocks):
//   Block 0: JournalSuperblock (magic, sequence, head)
//   Blocks 1..N-1: One transaction slot:
//     [TxHeader] [Data Block 0] ... [Data Block K-1] [TxCommit (with CRC32)]

constexpr u32 MINIOS_FS_JOURNAL_SUPER_MAGIC = 0x4A424432U;   // "JBD2"
constexpr u32 MINIOS_FS_JOURNAL_HEADER_MAGIC = 0x54584844U;  // "TXHD"
constexpr u32 MINIOS_FS_JOURNAL_COMMIT_MAGIC = 0x5458434DU;  // "TXCM"
constexpr usize MINIOS_FS_JOURNAL_BLOCK_LIMIT = 16;

struct JournalStats {
    u64 tx_committed;
    u64 tx_replayed;
    u64 tx_aborted;
    u64 blocks_logged;
};

bool init(u64 journal_start_block, u64 journal_num_blocks, bool format);

// 成功后持有日志锁，调用者必须在同一核提交或取消。暂存失败后禁止部分提交。
bool begin_tx();
bool log_write(u64 target_block_no, const void* data_4k);
// 日志块、提交记录、目标块依次写入。提交记录写入后若写回失败，必须先恢复日志。
bool commit_tx();
void abort_tx();
// 在持有文件系统锁、排除并发事务时读取最近暂存的一个完整块。未命中时不改输出。
// 最多检查 MINIOS_FS_JOURNAL_BLOCK_LIMIT 项。输出至少能容纳一个设备块。
[[nodiscard]] bool read_staged(u64 target_block_no, void* out_4k);

// 独占一次日志事务，不分配。必须在同一核、同一临界区内使用，禁止嵌套。
// 构造时尝试获取日志锁，未提交就离开作用域会取消暂存。提交失败也会消费锁的所有权。
// 已有提交记录的事务可能还需要回放，不能再用 abort_tx 撤销。
class [[nodiscard]] Transaction {
public:
    Transaction() : active_(begin_tx()) {}
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
    ~Transaction() {
        if (this->active_) {
            abort_tx();
        }
    }
    explicit operator bool() const { return this->active_; }
    [[nodiscard]] bool commit() {
        if (!this->active_) {
            return false;
        }
        this->active_ = false;
        return commit_tx();
    }

private:
    bool active_;
};

// 挂载或故障恢复时独占调用。1 表示全部写回，0 表示无提交，负值表示失败并保留日志。
i32 replay();

// True after a commit record was durably written and checkpoint/replay work remains.
bool pending();

JournalStats stats();

}  // namespace fs::journal
