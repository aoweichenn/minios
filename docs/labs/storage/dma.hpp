extern "C" void book_storage() {
    using namespace drivers::virtio_blk;
    static u8 buf[4096];
    KASSERT(init() && is_real_virtio() && total_blocks() == 1024, "lab disk");
    for (u32 i = 1; i <= 5; ++i) {
        memset(buf, i, sizeof(buf));
        KASSERT(write_block(70, buf), "write");
        memset(buf, 0, sizeof(buf));
        KASSERT(read_block(70, buf), "read");
        for (usize j = 0; j < sizeof(buf); ++j) KASSERT(buf[j] == i, "wrong content");
    }
    KASSERT(!read_block(1024, buf), "out of bounds");
    kprintf("[dma] end=%u\n", static_cast<u32>(g_last_used_idx));
}
