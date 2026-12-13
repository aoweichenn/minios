namespace scale {
using namespace drivers::virtio_blk;
alignas(8) u8 pattern[BLOCK_SIZE], copy[BLOCK_SIZE];

void inspect() {
    KASSERT(g_real_virtio, "real device");
    auto q = reinterpret_cast<paddr_t>(g_desc);
    auto dma = reinterpret_cast<paddr_t>(g_dma_buf);
    kprintf("[scale] desc=%lx avail=%lx used=%lx dma=%lx\n", q,
            reinterpret_cast<paddr_t>(g_avail), reinterpret_cast<paddr_t>(g_used), dma);
    if (g_is_pci) {
        kprintf("[scale] status=%u queue=%u off=%u mult=%u notify=%lx\n",
                unsigned(g_pci_common->device_status), unsigned(g_pci_common->queue_size),
                unsigned(g_pci_q_notify_off), g_pci_notify_mult,
                g_pci_notify_base + u64(g_pci_q_notify_off) * g_pci_notify_mult);
    }
    for (usize i = 0; i < BLOCK_SIZE; ++i) pattern[i] = u8(3 + i * 17);
    u64 last = total_blocks() - 1;
    for (u32 round = 0; round < 5; ++round) {
        u64 block = last - 4 + round;
        pattern[0] = u8(round);
        for (u32 dir = 0; dir < 2; ++dir) {
            u16 slot = g_avail->idx % QSIZE;
            bool ok = dir ? read_block(block, copy) : write_block(block, pattern);
            KASSERT(ok && g_desc[0].flags == 1 && g_desc[0].next == 1 &&
                    g_desc[1].flags == (dir ? 3 : 1) && g_desc[1].next == 2 &&
                    g_desc[2].flags == 2 && g_avail->ring[slot] == 0 &&
                    !*g_req_status && g_used->idx == g_avail->idx, "descriptors");
            KASSERT(g_desc[0].addr == dma + PAGE_SIZE && g_desc[0].len == 16 &&
                    g_desc[1].addr == dma && g_desc[1].len == 4096 &&
                    g_desc[2].addr == dma + PAGE_SIZE + 64 && g_desc[2].len == 1, "dma");
            if (round == 0 || round == 4)
                kprintf("[scale] slot=%u used=%u sector=%lu data_flags=%u\n",
                        unsigned(slot), unsigned(g_used->idx), u64(g_req_hdr->sector),
                        unsigned(g_desc[1].flags));
        }
        KASSERT(memcmp(pattern, copy, BLOCK_SIZE) == 0, "bytes");
    }
    KASSERT(!read_block(last + 1, copy) && !write_block(last + 1, pattern), "bounds");
    kprintf("[scale] rejected past-end idx=%u\n", unsigned(g_avail->idx));
}
}  // namespace scale
