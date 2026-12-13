extern "C" void book_probe() {
    paddr_t source = buddy::alloc_page(true);
    paddr_t dest = buddy::alloc_page(true);
    KASSERT(source && dest, "book: run pages");
    auto p = reinterpret_cast<u8 *>(source);
    auto q = reinterpret_cast<u8 *>(dest);
    const u32 widths[] = {4096, 256, 255, 9, 8, 7, 1};
    for (u32 width : widths) {
        for (usize i=0; i<P; ++i) p[i] = (i / width) & 1;
        i64 id = swap_alloc_slot();
        KASSERT(id >= 0 && swap_write(id,source), "book: RLE store");
        const auto &s = g_swap_slots[id];
        memset(q, 0xfd, P);
        KASSERT(swap_read(id,dest), "book: RLE restore");
        for (usize i=0; i<P; ++i) KASSERT(p[i]==q[i], "book: RLE mismatch");
        kprintf("[vm] width=%u bytes=%u raw=%d verified=4096\n", width,
                static_cast<u32>(s.comp_len), static_cast<int>(s.raw_frame_idx));
        swap_free_slot(id);
    }
    for (usize i = 0; i < MAX_SWAP_SLOTS; ++i) {
        memset(p, i, P);
        KASSERT(swap_alloc_slot() == static_cast<i64>(i) && swap_write(i,source), "slot order");
    }
    const auto s = stats();
    kprintf("[vm] compressed slots=%lu live=%lu bytes=%lu cumulative=%lu next=%ld\n",
            s.swap_used_slots,s.zswap_compressed_pages,s.zswap_stored_bytes,
            s.zswap_total_compressed,swap_alloc_slot());
    for (usize i=0; i<MAX_SWAP_SLOTS; ++i) {
        KASSERT(swap_read(i,dest), "full store");
        for (usize j=0; j<P; ++j) KASSERT(q[j]==i, "full compare");
        swap_free_slot(i);
    }
    buddy::free_page(source);
    buddy::free_page(dest);
    audit();
}
