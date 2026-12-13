#include "lib/panic.hpp"

// Appended to journal.cpp in the disposable build only.
static_assert(sizeof(fs::journal::TxHeader) == 80);
static_assert(sizeof(fs::journal::TxCommit) == 24);

extern "C" void book_one_failure();
extern "C" void book_storage() {
    namespace blk = drivers::virtio_blk;
    using namespace fs::journal;
    static u8 data[4096];
    KASSERT(blk::init() && blk::is_real_virtio() && blk::total_blocks() == 1024, "lab disk");
    KASSERT(blk::read_block(1023, data), "control");
    const u32 mode = data[0], cut = data[1];
    KASSERT(init(1, 32, mode == 1), "journal");
    if (mode == 1) {
        memset(data, 0x11, sizeof(data));
        KASSERT(blk::write_block(70, data), "old A");
        memset(data, 0x22, sizeof(data));
        KASSERT(blk::write_block(71, data), "old B");
        KASSERT(begin_tx(), "begin");
        memset(data, 0x33, sizeof(data));
        KASSERT(log_write(70, data), "A");
        memset(data, 0xaa, sizeof(data));
        KASSERT(log_write(71, data), "B");
        memset(data, 0x99, sizeof(data));
        KASSERT(log_write(70, data), "replace A");
        blk::set_crash_after_writes(cut);
        bool ok = commit_tx();
        JournalStats s = stats();
        kprintf("[tx] ok=%u committed=%lu aborted=%lu blocks=%lu\n",
                static_cast<u32>(ok), s.tx_committed, s.tx_aborted, s.blocks_logged);
    } else if (mode == 2 || mode == 4) {
        if (mode == 4) book_one_failure();
        blk::set_crash_after_writes(cut);
        kprintf("[redo] n=%u\n", replay());
    } else {
        KASSERT(mode == 3 && begin_tx(), "capacity");
        for (u64 i = 0; i < 8; ++i) KASSERT(log_write(80 + i, data), "stage");
        KASSERT(!log_write(88, data) && log_write(80, data), "full transaction");
        abort_tx();
        kprintf("[full] distinct=8 ninth=0 overwrite=1\n");
    }
}
