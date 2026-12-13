namespace book_cache {
using namespace fs;
using namespace fs::page_cache;
u32 calls, failures;
CachedPage* nested;
bool reenter;

bool fetch(Inode* ino, u64 idx, void*) {
    if (reenter) {
        reenter = false;
        nested = get_page(ino, idx, true);
    }
    return true;
}

bool store(Inode*, u64, const void*) {
    ++calls;
    return !failures;
}

const InodeOps ops = {.read_page = fetch, .write_page = store};

void test() {
    Inode file{};
    file.init_lists();
    file.iops = &ops;
    fs::page_cache::init(64);
    static CachedPage* pins[65];
    for (usize i = 0; i < 65; ++i) {
        pins[i] = get_page(&file, i, true);
        KASSERT(pins[i], "load");
        mark_dirty(pins[i]);
        mark_dirty(pins[i]);
    }
    usize shrunk = shrink_lru(0);
    kprintf("[pin] cached=%lu dirty=%lu reclaimed=%lu\n",
            stats().cached_pages, stats().dirty_pages, static_cast<u64>(shrunk));
    for (auto* cp : pins) release_page(cp);
    for (int i = 0; i < 2; ++i) {
        bool ok = sync_inode(&file);
        kprintf("[batch] ok=%u calls=%u dirty=%lu\n",
                static_cast<u32>(ok), calls, stats().dirty_pages);
    }
    KASSERT(shrink_lru(0) == 65, "drain");
    CachedPage* cp = get_page(&file, 0, true);
    KASSERT(cp, "fail page");
    mark_dirty(cp);
    release_page(cp);
    failures = 1;
    KASSERT(!sync_inode(&file) && stats().dirty_pages == 1, "sync failure");
    KASSERT(shrink_lru(0) == 1, "evict failure");
    kprintf("[fail] calls=%u counted=%lu cached=%lu dirty=%lu\n",
            calls, stats().writebacks, stats().cached_pages, stats().dirty_pages);
    failures = 0;
    reenter = true;
    cp = get_page(&file, 7, true);
    KASSERT(cp && nested && nested != cp && nested->data_pa != cp->data_pa, "duplicate");
    *reinterpret_cast<u8*>(cp->data_pa) = 9;
    CachedPage* next = get_page(&file, 7, true);
    KASSERT(next == nested, "first inserted");
    kprintf("[miss] cached=%lu outer=%u next=%u\n", stats().cached_pages,
            static_cast<u32>(*reinterpret_cast<u8*>(cp->data_pa)),
            static_cast<u32>(*reinterpret_cast<u8*>(next->data_pa)));
    release_page(next);
    release_page(nested);
    release_page(cp);
    KASSERT(shrink_lru(0) == 2, "cleanup");
}
}  // namespace book_cache

extern "C" void book_storage() {
    KASSERT(drivers::virtio_blk::init(), "disk");
    book_cache::test();
}
