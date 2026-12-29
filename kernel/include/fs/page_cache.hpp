#pragma once

#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/types.hpp>
#include <sync/spinlock.hpp>

namespace fs {

struct Inode;

// Cached 4 KiB file page (analogous to Linux Page Cache entry in struct
// address_space)
struct CachedPage {
    Inode* inode = nullptr;
    u64 page_index = 0;
    paddr_t data_pa = 0;  // 4 KiB physical page from Buddy
    bool dirty = false;
    bool writing = false;
    bool invalidated = false;  // 摘链后等待正在同步或读取的调用者归还引用。
    u32 refcount = 0;
    lib::ListHead inode_link{};  // Linked into inode->page_cache_list
    lib::ListHead lru_link{};    // Linked into global LRU eviction list
};

struct PageCacheStats {
    u64 cached_pages;
    u64 dirty_pages;
    u64 hits;
    u64 misses;
    u64 evictions;
    u64 writebacks;
    u64 readahead_pages;
};

namespace page_cache {

constexpr usize MINIOS_FS_CACHE_DEFAULT_PAGES = 4096;
void init(usize max_pages = MINIOS_FS_CACHE_DEFAULT_PAGES);

// Fetch a cache page, loading it through inode->iops->read_page() on a miss.
// A backing-store read failure returns nullptr so callers can report an I/O
// error; sparse holes must be zero-filled by read_page() and return true.
// Increments page refcount; caller must call release_page() when done.
CachedPage* get_page(Inode* inode, u64 page_index);
void mark_dirty(CachedPage* cp);
void release_page(CachedPage* cp);

// Flush all dirty pages of `inode` to backing store via
// inode->ops->write_page()
bool sync_inode(Inode* inode);

// Evict all pages belonging to `inode` (on unlink/unmount/reload)
void invalidate_inode(Inode* inode);

// Shrink cache to <= target_pages by evicting least-recently-used pages
// (writing back dirty ones)
usize shrink_lru(usize target_pages);

// Sequential readahead prefetch (Topic A4): pre-populate up to `nr_pages`
// ahead of current sequential read position without blocking on already-cached
// pages.
usize readahead(Inode* inode, u64 start_page, usize nr_pages);

PageCacheStats stats();

}  // namespace page_cache
}  // namespace fs
