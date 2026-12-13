#include "fs/page_cache.hpp"
namespace scale {
using namespace fs;
alignas(8) u8 data[PAGE_SIZE];

void inspect() {
    constexpr u32 count = BOOK_EXTENTS;
    auto* f = open("/mnt/stride", O_RDONLY);
    if (f) {
        for (u32 i = 0; i < 2 * count - 1; ++i) {
            KASSERT(read(f, data, PAGE_SIZE) == PAGE_SIZE, "read page");
            for (u8 c : data) KASSERT(c == (i % 2 ? 0 : i / 2 % 251 + 1), "page or hole");
        }
        KASSERT(!read(f, data, PAGE_SIZE), "eof");
        close(f);
        kprintf("[scale] reboot verified=%u holes=%u\n", count, count - 1);
        return;
    }
    f = open("/mnt/stride", O_CREAT | O_RDWR);
    KASSERT(f, "stride");
    for (u32 i = 0; i < count; ++i) {
        f->offset = u64(2 * i) * PAGE_SIZE;
        memset(data, i % 251 + 1, sizeof(data));
        KASSERT(write(f, data, PAGE_SIZE) == PAGE_SIZE && fsync(f), "sync");
        if (i == 3 || i == 4 || i == 254 || i == 255 || i == 382 || i == 509 || i == 635) {
            DiskInode di{};
            KASSERT(read_disk_inode_locked(2, di), "inode");
            kprintf("[scale] n=%u depth=%u entries=%u splits=%lu\n", i+1,
                    unsigned(di.eh.depth), unsigned(di.eh.entries), g_ext_tree_splits);
        }
    }
    if (count == 636) {
        u32 before = g_gdt[0].free_blocks_cnt;
        f->offset = u64(2 * count) * PAGE_SIZE;
        KASSERT(write(f, data, PAGE_SIZE) == PAGE_SIZE, "cached");
        KASSERT(!fsync(f), "full extent root");
        DiskInode di{};
        KASSERT(read_disk_inode_locked(2, di), "durable size");
        kprintf("[scale] rejected=%u free=%u->%u memory=%lu disk=%lu\n",
                count+1, before, g_gdt[0].free_blocks_cnt,
                f->inode->size / PAGE_SIZE, di.size / PAGE_SIZE);
        return;  // Stop before close or another attempt at writeback.
    }
    close(f);
}
}  // namespace scale
