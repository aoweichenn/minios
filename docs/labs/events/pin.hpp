namespace fs::book {
static Inode node;
static File in, out;
u32 loads;
bool fill(Inode*, u64 idx, void* p) {
    memset(p, 11+idx, 4096);
    ++loads;
    return true;
}
isize push(File*, const void* buf, usize n) {
    KASSERT(n == 4096, "one page");
    const auto* data = static_cast<const u8*>(buf);
    const u8 first = data[0];
    page_cache::shrink_lru(0);
    KASSERT(size(node.cached_pages) == 1, "one survives");
    auto* cp = lib::container_of(node.cached_pages.next, &CachedPage::inode_link);
    KASSERT(cp->refcount == 1 && cp->data_pa == reinterpret_cast<paddr_t>(data), "borrow");
    for (usize j = 0; j < n; ++j) KASSERT(data[j] == first, "still live");
    kprintf("[book] [pin] page=%lu ref=%u cached=%u byte=%u loads=%u\n",
            cp->page_index, cp->refcount, size(node.cached_pages), static_cast<u32>(first), loads);
    return static_cast<isize>(n);
}
void test() {
    static const InodeOps backing{.read_page = fill};
    static const FileOps sink{.write = push};
    node.init_lists();
    node.iops = &backing;
    node.size = 8192;
    in.inode = &node;
    out.fops = &sink;
    for (u32 i = 0; i < 2; ++i) {
        auto* cp = page_cache::get_page(&node, i, false);
        KASSERT(cp, "prefill");
        page_cache::release_page(cp);
    }
    KASSERT(size(node.cached_pages) == 2 && sendfile(&out, &in, nullptr, 8192) == 8192, "send");
    page_cache::shrink_lru(0);
    kprintf("[book] [pin] cached=%u loads=%u\n", size(node.cached_pages), loads);
}
}
