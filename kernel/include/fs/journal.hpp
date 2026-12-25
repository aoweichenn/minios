#pragma once

#include <lib/types.hpp>

namespace fs::journal {

// WAL (Write-Ahead Log) Journal for crash-consistent on-disk metadata updates.
// Analogous to Linux JBD2 (fs/jbd2/transaction.c, commit.c, recovery.c).
//
// Disk layout inside reserved journal region [start_block, start_block +
// num_blocks):
//   Block 0: JournalSuperblock (magic, sequence, head)
//   Blocks 1..N-1: Circular log transactions:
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

// Begin an atomic metadata transaction, stage block writes, commit with 2-phase
// ordering + CRC32
bool begin_tx();
bool log_write(u64 target_block_no, const void* data_4k);
bool read_staged(u64 target_block_no,
                 void* out_4k);  // Returns latest tx-staged copy if active
bool commit_tx();                // Writes log blocks -> Flush -> TxCommit -> Checkpoint to
                                 // real blocks!
void abort_tx();

// Boot-time crash recovery: scan journal for valid CRC32 committed transactions
// & replay them
u32 replay();

JournalStats stats();

}  // namespace fs::journal
