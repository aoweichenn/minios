#include <arch/address.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <proc/container.hpp>

namespace fs::page_cache {

namespace {

sync::IrqSpinLock g_pc_lock;
lib::ListHead g_lru_list;
usize g_max_pages = MINIOS_FS_CACHE_DEFAULT_PAGES;
u64 g_cached_pages = 0;
u64 g_dirty_pages = 0;
u64 g_hits = 0;
u64 g_misses = 0;
u64 g_evictions = 0;
u64 g_writebacks = 0;
// 错误序号跨 inode 单调递增，联合文件切换后备 inode 时也能比较打开时间。
// 序号只在后端写回失败时分配，不能用成功写回计数或缓存页的生命周期替代。
u64 g_writeback_sequence = 0;
u64 g_readahead_pages = 0;

void record_error_locked(Inode& inode) {
    ++g_writeback_sequence;
    inode.writeback_error = g_writeback_sequence;
    if (inode.sb) {
        inode.sb->superblock_writeback_error = g_writeback_sequence;
        inode.sb->superblock_writeback_error_seen = false;
    }
}

CachedPage* find_page_locked(Inode& inode, u64 page_index) {
#ifdef MINIOS_FS_PAGE_CACHE_RADIX_TREE_ENABLED
    return inode.page_cache_tree.find(page_index);
#else
    for (auto* cur = inode.cached_pages.next; cur != &inode.cached_pages; cur = cur->next) {
        auto* const page = lib::container_of(cur, &CachedPage::inode_link);
        if (page->page_index == page_index) {
            return page;
        }
    }
    return nullptr;
#endif
}

bool insert_page_locked(Inode& inode, CachedPage& page) {
#ifdef MINIOS_FS_PAGE_CACHE_RADIX_TREE_ENABLED
    return inode.page_cache_tree.insert(page.page_index, &page);
#else
    (void)inode;
    (void)page;
    return true;
#endif
}

void erase_page_locked(Inode& inode, CachedPage& page) {
#ifdef MINIOS_FS_PAGE_CACHE_RADIX_TREE_ENABLED
    const auto removed = inode.page_cache_tree.erase(page.page_index);
    KASSERT(removed == &page, "page cache index erase mismatch");
#else
    (void)inode;
    (void)page;
#endif
}

void clear_page_index_locked(Inode& inode) {
#ifdef MINIOS_FS_PAGE_CACHE_RADIX_TREE_ENABLED
    inode.page_cache_tree.clear();
#else
    (void)inode;
#endif
}

bool writeback_page_unlocked(CachedPage* cp) {
    auto* const inode = cp->inode;
    sync::IrqLockGuard writer(inode->writeback_lock);
    {
        sync::IrqLockGuard guard(g_pc_lock);
        if (cp->writing || cp->invalidated) {
            return false;
        }
        if (!cp->dirty) {
            return true;
        }
        if (!inode->iops || !inode->iops->write_page) {
            return false;
        }
        cp->writing = true;
        cp->dirty = false;
        --g_dirty_pages;
    }
    // 安装可写共享映射也经过写回锁。撤销所有已有写权限后，写回期间页内容稳定。
    if (mm::buddy::pa_to_page(cp->data_pa)->refcount.load() > 1) {
        mm::protect_cached_page(inode, cp->page_index, cp->data_pa);
    }
    // 回收线程可能运行于另一资源组，写回产生的后备页仍由原缓存页的所有者承担。
    const auto* const page = mm::buddy::pa_to_page(cp->data_pa);
    const auto charged = page->flags & mm::MINIOS_MM_PAGE_CHARGED_MASK;
    proc::container::AllocationScope allocation(charged ? page->slab.owner : nullptr);
    const auto ok = inode->iops->write_page(inode, cp->page_index, arch::direct_ptr<const void>(cp->data_pa));
    sync::IrqLockGuard guard(g_pc_lock);
    cp->writing = false;
    if (!ok) {
        record_error_locked(*inode);
        if (!cp->invalidated && !cp->dirty) {
            cp->dirty = true;
            ++g_dirty_pages;
        }
        return false;
    }
    ++g_writebacks;
    return true;
}

// 最后一次 put 可能正在等待页缓存锁。仅当仍有外部引用时才能固定对象。
bool pin_cached_inode(Inode* inode) {
    auto refs = inode->refcount.load();
    while (refs && refs < UINT32_MAX) {
        const auto pinned = inode->refcount.compare_exchange_weak(refs, refs + 1);
        if (pinned) {
            return true;
        }
    }
    return false;
}

// 锁内固定候选页，锁外写回。失败、重新变脏或重新被引用时保留缓存。
bool evict_one(usize target) {
    CachedPage* page = nullptr;
    {
        sync::IrqLockGuard guard(g_pc_lock);
        if (g_cached_pages <= target) {
            return false;
        }
        for (auto* link = g_lru_list.prev; link != &g_lru_list; link = link->prev) {
            auto* const candidate = lib::container_of(link, &CachedPage::lru_link);
            if (mm::buddy::pa_to_page(candidate->data_pa)->refcount.load() > 1) {
                continue;
            }
            if (candidate->refcount == 0) {
                const auto pinned = pin_cached_inode(candidate->inode);
                if (!pinned) {
                    continue;
                }
                page = candidate;
                ++page->refcount;
                break;
            }
        }
    }
    if (!page) {
        return false;
    }
    const auto ok = writeback_page_unlocked(page);
    bool evicted = false;
    {
        sync::IrqLockGuard guard(g_pc_lock);
        const auto unmapped = mm::buddy::pa_to_page(page->data_pa)->refcount.load() == 1;
        const auto exclusive = unmapped && page->refcount == 1;
        const auto clean = !page->invalidated && !page->dirty;
        const auto ready = ok && clean;
        if (exclusive && ready) {
            erase_page_locked(*page->inode, *page);
            page->lru_link.unlink();
            page->inode_link.unlink();
            page->invalidated = true;
            --g_cached_pages;
            ++g_evictions;
            evicted = true;
        }
    }
    auto* const inode = page->inode;
    release_page(page);
    inode_put_ref(inode);
    return evicted;
}

}  // namespace

void init(usize max_pages) {
    g_lru_list.init();
    g_max_pages = max_pages;
    g_cached_pages = 0;
    g_dirty_pages = 0;
    g_hits = 0;
    g_misses = 0;
    g_evictions = 0;
    g_writebacks = 0;
    g_readahead_pages = 0;
}

CachedPage* get_page(Inode* inode, u64 page_index, FileError* failure) {
    if (!inode) {
        return nullptr;
    }

    u64 generation{};
    {
        sync::IrqLockGuard g(g_pc_lock);
        generation = inode->cache_generation;
        auto* const cached = find_page_locked(*inode, page_index);
        if (cached != nullptr) {
            ++cached->refcount;
            // Promote to MRU head
            cached->lru_link.unlink();
            g_lru_list.push_front(&cached->lru_link);
            ++g_hits;
            return cached;
        }
        ++g_misses;
    }

    // Cache miss: allocate physical 4 KiB page and load from backing filesystem
    mm::vmscan::notify_file_pressure();
    auto* const owner = proc::container::allocation_group();
    const auto shared = inode->sb && !inode->sb->private_mount;
    proc::container::AllocationScope allocation(shared ? nullptr : owner);
    const auto pa = mm::buddy::alloc_kernel_pages();
    if (pa == 0) {
        if (failure) {
            *failure = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        }
        return nullptr;
    }

    if (inode->iops && inode->iops->read_page) {
        const auto loaded = inode->iops->read_page(inode, page_index, arch::direct_ptr<void>(pa));
        if (!loaded) {
            mm::buddy::free_page(pa);
            return nullptr;
        }
    }

    auto* cp = new CachedPage();
    if (!cp) {
        if (failure) {
            *failure = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        }
        mm::buddy::free_page(pa);
        return nullptr;
    }
    cp->inode = inode;
    cp->page_index = page_index;
    cp->data_pa = pa;
    cp->dirty = false;
    cp->refcount = 1;
    cp->inode_link.init();
    cp->lru_link.init();

    if (g_max_pages > 0) {
        shrink_lru(g_max_pages - 1);
    }
    const auto irq = g_pc_lock.lock_irqsave();
    if (generation != inode->cache_generation) {
        g_pc_lock.unlock_irqrestore(irq);
        mm::buddy::free_page(pa);
        delete cp;
        return nullptr;
    }
    // 从磁盘读入期间另一个核可能已发布同一页。
    auto* const current = find_page_locked(*inode, page_index);
    if (current != nullptr) {
        ++current->refcount;
        g_pc_lock.unlock_irqrestore(irq);
        mm::buddy::free_page(pa);
        delete cp;
        return current;
    }
    if (!insert_page_locked(*inode, *cp)) {
        g_pc_lock.unlock_irqrestore(irq);
        mm::buddy::free_page(pa);
        delete cp;
        if (failure) {
            *failure = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        }
        return nullptr;
    }
    mm::buddy::pa_to_page(pa)->flags |= mm::MINIOS_MM_PAGE_CACHE_MASK;
    inode->cached_pages.push_back(&cp->inode_link);
    g_lru_list.push_front(&cp->lru_link);
    ++g_cached_pages;
    g_pc_lock.unlock_irqrestore(irq);

    return cp;
}

void mark_dirty(CachedPage* cp) {
    if (!cp) {
        return;
    }
    sync::IrqLockGuard g(g_pc_lock);
    if (!cp->dirty && !cp->invalidated) {
        cp->dirty = true;
        ++g_dirty_pages;
    }
}

void release_page(CachedPage* cp) {
    if (!cp) {
        return;
    }
    sync::IrqLockGuard g(g_pc_lock);
    if (cp->refcount > 0) {
        --cp->refcount;
        if (cp->refcount == 0 && cp->invalidated) {
            mm::buddy::put_page(cp->data_pa);
            delete cp;
        }
    }
}

bool prepare_direct(Inode& inode, u64 index, CachedPage*& pinned) {
    pinned = nullptr;
    {
        sync::IrqLockGuard guard(g_pc_lock);
        auto* const page = find_page_locked(inode, index);
        if (page != nullptr) {
            ++page->refcount;
            pinned = page;
        }
    }
    if (!pinned) {
        return true;
    }
    const auto flushed = writeback_page_unlocked(pinned);
    if (!flushed) {
        release_page(pinned);
        pinned = nullptr;
    }
    return flushed;
}

void record_writeback_error(Inode& inode) {
    sync::IrqLockGuard guard(g_pc_lock);
    record_error_locked(inode);
}

u64 writeback_cursor() {
    sync::IrqLockGuard guard(g_pc_lock);
    return g_writeback_sequence;
}

bool take_writeback_error(const Inode& inode, u64& cursor) {
    sync::IrqLockGuard guard(g_pc_lock);
    if (inode.writeback_error <= cursor) {
        return false;
    }
    cursor = inode.writeback_error;
    return true;
}

bool sample_superblock_writeback_error(const Superblock& sb, u64& cursor) {
    sync::IrqLockGuard guard(g_pc_lock);
    cursor = sb.superblock_writeback_error;
    return sb.superblock_writeback_error_seen;
}

bool superblock_writeback_error_since(const Superblock& sb, u64 cursor) {
    sync::IrqLockGuard guard(g_pc_lock);
    return sb.superblock_writeback_error != cursor;
}

void acknowledge_superblock_writeback_error(Superblock& sb) {
    sync::IrqLockGuard guard(g_pc_lock);
    sb.superblock_writeback_error_seen = true;
}

bool sync_inode(Inode* inode) {
    if (!inode) {
        return false;
    }
    // 只为本次同步的脏页保留指针。锁内固定快照，锁外发起 I/O，避免在内核栈堆放大数组。
    usize count = 0;
    CachedPage** pages = nullptr;
    {
        sync::IrqLockGuard guard(g_pc_lock);
        const auto& cached = inode->cached_pages;
        for (auto* node = cached.next; node != &cached; node = node->next) {
            if (lib::container_of(node, &CachedPage::inode_link)->writing) {
                return false;
            }
        }
        if (g_dirty_pages == 0) {
            return true;
        }
        pages = new CachedPage*[g_dirty_pages];
        if (!pages) {
            return false;
        }
        const auto& head = inode->cached_pages;
        for (auto* it = head.next; it != &head; it = it->next) {
            auto* const page = lib::container_of(it, &CachedPage::inode_link);
            if (page->dirty) {
                ++page->refcount;
                pages[count++] = page;
            }
        }
    }
    bool ok = true;
    for (usize i = 0; i < count; ++i) {
        if (!writeback_page_unlocked(pages[i])) {
            ok = false;
        }
        release_page(pages[i]);
    }
    delete[] pages;
    return ok;
}

namespace {
void discard_locked(Inode* inode) {
    ++inode->cache_generation;
    clear_page_index_locked(*inode);
    while (!inode->cached_pages.empty()) {
        lib::ListHead* node = inode->cached_pages.pop_front();
        CachedPage* cp = lib::container_of(node, &CachedPage::inode_link);
        cp->lru_link.unlink();
        if (cp->dirty && g_dirty_pages > 0) {
            --g_dirty_pages;
        }
        if (g_cached_pages > 0) {
            --g_cached_pages;
        }
        cp->dirty = false;
        cp->invalidated = true;
        if (!cp->refcount) {
            mm::buddy::put_page(cp->data_pa);
            delete cp;
        }
    }
}

}  // namespace

bool invalidate_inode(Inode* inode) {
    if (!inode) {
        return false;
    }
    sync::IrqLockGuard guard(g_pc_lock);
    // 检查和摘链在同一临界区，拒绝时连干净的前缀也保留，避免部分失效。
    const auto& pages = inode->cached_pages;
    for (auto* it = pages.next; it != &pages; it = it->next) {
        const auto* const page = lib::container_of(it, &CachedPage::inode_link);
        if (page->dirty || page->writing) {
            return false;
        }
        if (page->refcount || mm::buddy::pa_to_page(page->data_pa)->refcount.load() > 1) {
            return false;
        }
    }
    discard_locked(inode);
    return true;
}

void discard_inode(Inode* inode) {
    if (!inode) {
        return;
    }
    sync::IrqLockGuard guard(g_pc_lock);
    discard_locked(inode);
}

usize shrink_lru(usize target_pages) {
    usize evicted = 0;
    const auto count = stats().cached_pages;
    const auto budget = count > target_pages ? count - target_pages : 0;
    while (evicted < budget) {
        if (!evict_one(target_pages)) {
            break;
        }
        ++evicted;
    }
    return evicted;
}

namespace {
bool cached_page_in_cgroup(const CachedPage* page, const proc::Cgroup* group) {
    if (!page || !group) {
        return false;
    }
    const auto* const descriptor = mm::buddy::pa_to_page(page->data_pa);
    if (!descriptor) {
        return false;
    }
    if (!(descriptor->flags & mm::MINIOS_MM_PAGE_CHARGED_MASK)) {
        return false;
    }
    const auto* const owner = descriptor->slab.owner;
    if (!owner) {
        return false;
    }
    return proc::container::cgroup_is_descendant(owner, group);
}
}  // namespace

usize shrink_lru_for_group(proc::Cgroup* group, usize target_pages) {
    if (!group || !target_pages) {
        return 0;
    }
    usize evicted = 0;
    usize attempts = 0;
    usize max_attempts = 0;
    {
        sync::IrqLockGuard guard(g_pc_lock);
        max_attempts = g_cached_pages * 2 + 1;
    }
    while (evicted < target_pages && attempts < max_attempts) {
        ++attempts;
        CachedPage* page = nullptr;
        {
            sync::IrqLockGuard guard(g_pc_lock);
            for (auto* link = g_lru_list.prev; link != &g_lru_list; link = link->prev) {
                auto* const candidate = lib::container_of(link, &CachedPage::lru_link);
                if (!cached_page_in_cgroup(candidate, group)) {
                    continue;
                }
                if (mm::buddy::pa_to_page(candidate->data_pa)->refcount.load() > 1) {
                    continue;
                }
                if (candidate->refcount != 0) {
                    continue;
                }
                if (!pin_cached_inode(candidate->inode)) {
                    continue;
                }
                page = candidate;
                ++page->refcount;
                break;
            }
        }
        if (!page) {
            break;
        }
        const auto ok = writeback_page_unlocked(page);
        bool page_evicted = false;
        {
            sync::IrqLockGuard guard(g_pc_lock);
            const auto unmapped = mm::buddy::pa_to_page(page->data_pa)->refcount.load() == 1;
            const auto exclusive = unmapped && page->refcount == 1;
            const auto clean = !page->invalidated && !page->dirty;
            if (exclusive) {
                if (ok && clean) {
                    erase_page_locked(*page->inode, *page);
                    page->lru_link.unlink();
                    page->inode_link.unlink();
                    page->invalidated = true;
                    --g_cached_pages;
                    ++g_evictions;
                    page_evicted = true;
                } else if (!page->lru_link.empty()) {
                    // 本轮无法回收的页移到表头，继续尝试其他候选。
                    page->lru_link.unlink();
                    g_lru_list.push_front(&page->lru_link);
                }
            } else if (!page->invalidated && !page->lru_link.empty()) {
                page->lru_link.unlink();
                g_lru_list.push_front(&page->lru_link);
            }
        }
        auto* const inode = page->inode;
        release_page(page);
        inode_put_ref(inode);
        if (page_evicted) {
            ++evicted;
        }
    }
    return evicted;
}

usize readahead(Inode* inode, u64 start_page, usize nr_pages) {
    if (!inode || !inode->iops) {
        return 0;
    }
    if (!inode->iops->read_page || nr_pages == 0) {
        return 0;
    }
    u64 max_pages = (inode->size + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL) >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
    usize prefetched = 0;
    for (usize i = 0; i < nr_pages; ++i) {
        u64 idx = start_page + i;
        if (idx >= max_pages) {
            break;
        }
        // Skip if already cached
        bool exists = false;
        {
            sync::IrqLockGuard g(g_pc_lock);
            exists = find_page_locked(*inode, idx) != nullptr;
        }
        if (exists) {
            continue;
        }
        CachedPage* cp = get_page(inode, idx);
        if (cp) {
            release_page(cp);
            {
                sync::IrqLockGuard g(g_pc_lock);
                ++g_readahead_pages;
            }
            ++prefetched;
        }
    }
    return prefetched;
}

PageCacheStats stats() {
    sync::IrqLockGuard g(g_pc_lock);
    return PageCacheStats{
        .cached_pages = g_cached_pages,
        .dirty_pages = g_dirty_pages,
        .hits = g_hits,
        .misses = g_misses,
        .evictions = g_evictions,
        .writebacks = g_writebacks,
        .readahead_pages = g_readahead_pages,
    };
}

}  // namespace fs::page_cache
