namespace fs::book {
static Inode node;
static File in, sink;
u64 cursor;
int script, calls, fault = -1;
u8 value(u64 n) { return static_cast<u8>((n*37 + (n>>8)*17 + 11) % 251); }
bool load(Inode*, u64 i, void* p) {
    if (static_cast<int>(i) == fault) return false;
    for (usize j = 0; j < 4096; ++j) static_cast<u8*>(p)[j] = value(i*4096+j);
    return true;
}
isize consume(File*, const void* src, usize n) {
    ++calls;
    const auto* data = static_cast<const u8*>(src);
    for (usize i = 0; i < n; ++i) KASSERT(data[i] == value(cursor+i), "page bytes");
    auto* cp = page_cache::get_page(&node, cursor >> 12, false);
    KASSERT(cp && data == reinterpret_cast<const u8*>(cp->data_pa)+(cursor&4095)
            && cp->refcount == 2, "borrowed pointer");
    page_cache::release_page(cp);
    isize take = static_cast<isize>(n);
    if (script == 1 && calls == 1) take = 2;
    if (script == 1 && calls == 2) take = 0;
    if (script == 2 || (script == 3 && calls == 2)) take = -1;
    kprintf("[book] [slice] pos=%lu n=%lu take=%ld\n", cursor, n, take);
    if (take > 0) cursor += static_cast<u64>(take);
    return take;
}
void trial(u64* off, usize n, int mode, isize expected) {
    script = mode;
    calls = 0;
    u64 start = cursor = off ? *off : in.offset;
    isize result = sendfile(&sink, &in, off, n);
    KASSERT(result == expected && cursor == start+expected && cursor == (off ? *off : in.offset),
            "advancement");
    for (auto* p = node.cached_pages.next; p != &node.cached_pages; p = p->next)
        KASSERT(lib::container_of(p, &CachedPage::inode_link)->refcount == 0, "released");
    kprintf("[book] [pos] ret=%ld file=%lu cursor=%lu calls=%d\n", result, in.offset, cursor, calls);
}
void test() {
    static const InodeOps backing{.read_page = load};
    static const FileOps ops{.write = consume};
    node.init_lists();
    node.iops = &backing;
    node.size = 8200;
    in.inode = &node;
    sink.fops = &ops;
    in.offset = 8190;
    u64 off = 4093;
    trial(&off, 4102, 0, 4102);
    trial(nullptr, 50, 0, 10);
    trial(nullptr, 1, 0, 0);
    off = 4093;
    trial(&off, 10, 1, 2);
    trial(&off, 8, 0, 8);
    off = 4093;
    trial(&off, 10, 2, 0);
    trial(&off, 10, 3, 3);
    page_cache::invalidate_inode(&node);
    fault = 1;
    off = 4093;
    trial(&off, 10, 0, 3);
    trial(&off, 7, 0, 0);
    fault = -1;
    trial(&off, 7, 0, 7);
    page_cache::invalidate_inode(&node);
}
}
