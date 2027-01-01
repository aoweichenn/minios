#include <arch/address.hpp>
#include <arch/timer.hpp>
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
#include <sched/sched.hpp>

namespace fs::page_cache {

namespace {

using enum mm::CacheLru;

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

// Bounded shadow-only nodes indexed by inode lifetime and logical page
// range. No shadow owns an inode, a cache page, or a cgroup reference.
constexpr usize MINIOS_FS_CACHE_SHADOW_NODE_COUNT = 256;
constexpr usize MINIOS_FS_CACHE_SHADOW_NODE_PAGES = 8;
static_assert(MINIOS_FS_CACHE_SHADOW_NODE_PAGES <= sizeof(u8) * __CHAR_BIT__);
struct ShadowNode {
    u64 inode_id = 0;
    u64 range = 0;
    u64 ages[MINIOS_FS_CACHE_SHADOW_NODE_PAGES]{};
    u64 groups[MINIOS_FS_CACHE_SHADOW_NODE_PAGES]{};
    u8 present = 0;
    u8 active = 0;
};

ShadowNode g_shadow_nodes[MINIOS_FS_CACHE_SHADOW_NODE_COUNT]{};
u64 g_last_shadow_id = 0;

struct ShadowIndex {
    u64 range;
    usize offset;
    u8 bit;
    ShadowNode& node;

    ShadowIndex(u64 inode_id, u64 index)
            : range(index / MINIOS_FS_CACHE_SHADOW_NODE_PAGES),
              offset(index % MINIOS_FS_CACHE_SHADOW_NODE_PAGES),
              bit(static_cast<u8>(1U << offset)),
              node(g_shadow_nodes[(inode_id + range) % MINIOS_FS_CACHE_SHADOW_NODE_COUNT]) {}

    [[nodiscard]] bool matches(u64 inode_id) const {
        return this->node.inode_id == inode_id && this->node.range == this->range;
    }
};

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

proc::Cgroup* pin_dirty_group() {
    const auto* const task = sched::current();
    if (!task) {
        return proc::container::root_cgroup();
    }
    sync::IrqLockGuard membership(task->cgroup_membership_lock);
    auto* const group = task->cgroup ? task->cgroup : proc::container::root_cgroup();
    proc::container::get_cgroup(group);
    return group;
}

class WritebackScope {
public:
    explicit WritebackScope(proc::Cgroup* owner) : task_(*sched::current()), previous_(this->task_.writeback_group) {
        this->task_.writeback_group = owner;
    }
    ~WritebackScope() { this->task_.writeback_group = this->previous_; }
    WritebackScope(const WritebackScope&) = delete;
    WritebackScope& operator=(const WritebackScope&) = delete;

private:
    sched::Task& task_;
    proc::Cgroup* previous_;
};

proc::Cgroup* cached_page_owner(const CachedPage& page) {
    const auto* const descriptor = mm::buddy::pa_to_page(page.data_pa);
    return descriptor->flags & mm::MINIOS_MM_PAGE_CHARGED_MASK ? descriptor->slab.owner : nullptr;
}

void set_lru_locked(CachedPage& page, mm::CacheLru next) {
    if (page.lru == next) {
        return;
    }
    if (auto* const group = cached_page_owner(page)) {
        group->change_cache_lru(page.lru, next);
    }
    page.lru = next;
    if (next == MINIOS_MM_CACHE_LRU_ACTIVE) {
        page.workingset = true;
    }
}

proc::Cgroup& history_owner(const CachedPage& page) {
    auto* const owner = cached_page_owner(page);
    return owner ? *owner : *proc::container::root_cgroup();
}

void remember_eviction_locked(const CachedPage& page) {
    auto& id = page.inode->cache_shadow_id;
    if (!id) {
        if (g_last_shadow_id == UINT64_MAX) {
            return;
        }
        id = ++g_last_shadow_id;
    }
    const ShadowIndex index(id, page.page_index);
    auto& node = index.node;
    const auto replace = !index.matches(id);
    auto& owner = history_owner(page);
    const auto age = owner.record_eviction(replace && node.present);
    if (replace) {
        node.inode_id = id;
        node.range = index.range;
        node.present = 0;
        node.active = 0;
    }
    node.groups[index.offset] = owner.id;
    node.ages[index.offset] = age;
    node.present |= index.bit;
    if (page.workingset) {
        node.active |= index.bit;
    } else {
        node.active &= static_cast<u8>(~index.bit);
    }
}

void consume_shadow_locked(CachedPage& page) {
    const auto id = page.inode->cache_shadow_id;
    if (!id) {
        return;
    }
    const ShadowIndex index(id, page.page_index);
    auto& node = index.node;
    if (!index.matches(id) || !(node.present & index.bit)) {
        return;
    }
    node.present &= static_cast<u8>(~index.bit);
    const auto kind = page.inode->shm_locked ? proc::RefaultKind::MINIOS_PROC_MEMORY_REFAULT_LOCKED_FILE
                                             : proc::RefaultKind::MINIOS_PROC_MEMORY_REFAULT_FILE;
    const auto recent = history_owner(page).record_refault(kind, node.groups[index.offset], node.ages[index.offset],
                                                           (node.active & index.bit) != 0);
    if (recent) {
        set_lru_locked(page, MINIOS_MM_CACHE_LRU_ACTIVE);
    }
}

void cache_hit_locked(CachedPage& page) {
    ++page.refcount;
    if (!page.inode->shm_locked) {
        set_lru_locked(page, MINIOS_MM_CACHE_LRU_ACTIVE);
    }
    page.lru_link.unlink();
    g_lru_list.push_front(&page.lru_link);
}

void change_cache_state_locked(const CachedPage& page, proc::CacheState from, proc::CacheState to) {
    if (auto* const group = cached_page_owner(page)) {
        group->change_cache_state(from, to);
    }
}

bool writeback_page_unlocked(CachedPage* cp) {
    using enum proc::CacheState;
    auto* const inode = cp->inode;
    decltype(cp->writeback_group) owner(nullptr);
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
        change_cache_state_locked(*cp, MINIOS_PROC_MEMORY_CACHE_DIRTY, MINIOS_PROC_MEMORY_CACHE_WRITEBACK);
        owner.reset(cp->writeback_group.release());
        --g_dirty_pages;
    }
    // 安装可写共享映射也经过写回锁。撤销所有已有写权限后，写回期间页内容稳定。
    if (mm::buddy::pa_to_page(cp->data_pa)->refcount.load() > 1) {
        mm::protect_cached_page(inode, cp->page_index, cp->data_pa);
    }
    // 回收线程可能运行于另一资源组，写回产生的后备页仍由原缓存页的所有者承担。
    proc::container::AllocationScope allocation(cached_page_owner(*cp));
    const WritebackScope writeback(owner.get());
    const auto ok = inode->iops->write_page(inode, cp->page_index, arch::direct_ptr<const void>(cp->data_pa));
    sync::IrqLockGuard guard(g_pc_lock);
    cp->writing = false;
    const auto retry = !ok && !cp->invalidated && !cp->dirty;
    change_cache_state_locked(*cp, MINIOS_PROC_MEMORY_CACHE_WRITEBACK,
                              retry ? MINIOS_PROC_MEMORY_CACHE_DIRTY : MINIOS_PROC_MEMORY_CACHE_CLEAN);
    if (!ok) {
        record_error_locked(*inode);
        if (retry) {
            cp->dirty = true;
            cp->writeback_group.reset(owner.release());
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
            // Match inode_put_ref on both failed and successful eviction.
            superblock_retain_user(inode->sb);
            return true;
        }
    }
    return false;
}

void detach_clean_locked(CachedPage& page) {
    remember_eviction_locked(page);
    erase_page_locked(*page.inode, page);
    page.lru_link.unlink();
    page.inode_link.unlink();
    page.invalidated = true;
    --g_cached_pages;
    ++g_evictions;
}

bool writeback_delayed(const CachedPage& page, u64* retry_us) {
    if (!page.dirty || !page.writeback_group) {
        return false;
    }
    const auto ready_us = proc::container::writeback_ready_us(*page.writeback_group);
    if (!ready_us || ready_us <= arch::timer::microseconds()) {
        return false;
    }
    if (retry_us && (!*retry_us || ready_us < *retry_us)) {
        *retry_us = ready_us;
    }
    return true;
}

bool pin_for_eviction_locked(CachedPage& page, bool clean_only) {
    if (!clean_only && !pin_cached_inode(page.inode)) {
        return false;
    }
    ++page.refcount;
    if (clean_only) {
        // Only the detached page and its charge survive dropping g_pc_lock.
        detach_clean_locked(page);
    }
    return true;
}

CachedPage* pin_candidate(proc::container::MemoryReclaim& scan, usize retain_pages, bool clean_only, u64* retry_us) {
    sync::IrqLockGuard guard(g_pc_lock);
    if (g_cached_pages <= retain_pages) {
        return nullptr;
    }
    CachedPage* candidate = nullptr;
    for (auto* link = g_lru_list.prev; link != &g_lru_list; link = link->prev) {
        auto* const page = lib::container_of(link, &CachedPage::lru_link);
        if (page->inode->shm_locked) {
            continue;
        }
        if (page->refcount || mm::buddy::pa_to_page(page->data_pa)->refcount.load() != 1) {
            continue;
        }
        if (clean_only && (page->dirty || page->writing)) {
            continue;
        }
        if (!scan.allows(cached_page_owner(*page))) {
            continue;
        }
        if (writeback_delayed(*page, retry_us)) {
            continue;
        }
        scan.note_scan(cached_page_owner(*page));
        if (page->lru == MINIOS_MM_CACHE_LRU_INACTIVE) {
            if (pin_for_eviction_locked(*page, clean_only)) {
                return page;
            }
            continue;
        }
        // Remember the oldest eligible page so even an all-active cache can
        // make progress in a single bounded pass. Skip protected pages above.
        set_lru_locked(*page, MINIOS_MM_CACHE_LRU_INACTIVE);
        if (!candidate) {
            candidate = page;
        }
    }
    if (candidate && pin_for_eviction_locked(*candidate, clean_only)) {
        return candidate;
    }
    return nullptr;
}

// The page pin keeps the charging group alive through writeback and accounting.
bool evict_pinned(CachedPage* page, proc::container::MemoryReclaim& scan) {
    auto* const owner = cached_page_owner(*page);
    const auto ok = writeback_page_unlocked(page);
    bool evicted = false;
    {
        sync::IrqLockGuard guard(g_pc_lock);
        const auto unmapped = mm::buddy::pa_to_page(page->data_pa)->refcount.load() == 1;
        const auto exclusive = unmapped && page->refcount == 1;
        const auto clean = !page->invalidated && !page->dirty;
        const auto ready = ok && clean;
        // The owner can lock the segment while writeback drops g_pc_lock.
        const auto eligible = exclusive && ready;
        // A racing reader can release its pin before writeback finishes.
        // Its promotion must still cancel this eviction.
        const auto cold = !page->inode->shm_locked && page->lru == MINIOS_MM_CACHE_LRU_INACTIVE;
        const auto reclaimable = eligible && cold;
        if (reclaimable && scan.allows(owner)) {
            detach_clean_locked(*page);
            evicted = true;
        } else if (!page->invalidated && scan.root()) {
            page->lru_link.unlink();
            g_lru_list.push_front(&page->lru_link);
        }
    }
    if (evicted) {
        scan.note_eviction(owner);
    }
    auto* const inode = page->inode;
    release_page(page);
    inode_put_ref(inode);
    return evicted;
}

usize scan_cache(proc::container::MemoryReclaim& scan, usize budget_pages, usize retain_pages,
                 u64* retry_us = nullptr) {
    usize evicted = 0;
    const auto* const task = sched::current();
    const auto clean_only = task && task->io_flusher;
    const auto attempts = stats().cached_pages;
    for (usize index = 0; index < attempts && evicted < budget_pages; ++index) {
        auto* const page = pin_candidate(scan, retain_pages, clean_only, retry_us);
        if (!page) {
            break;
        }
        if (clean_only) {
            scan.note_eviction(cached_page_owner(*page));
            release_page(page);
            ++evicted;
        } else if (evict_pinned(page, scan)) {
            ++evicted;
        } else if (!scan.root()) {
            // Preserve a global writeback failure for the caller's next retry.
            break;
        }
    }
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

CachedPage* get_page(Inode* inode, u64 page_index, FileError* failure, bool* block_read) {
    if (block_read) {
        *block_read = false;
    }
    if (!inode) {
        return nullptr;
    }

    u64 generation{};
    {
        sync::IrqLockGuard g(g_pc_lock);
        generation = inode->cache_generation;
        auto* const cached = find_page_locked(*inode, page_index);
        if (cached != nullptr) {
            cache_hit_locked(*cached);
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
    constexpr char MINIOS_FS_CACHE_SHMEM_TYPE[] = "tmpfs";
    const auto tmpfs = inode->sb && !strcmp(inode->sb->fs_type, MINIOS_FS_CACHE_SHMEM_TYPE);
    const auto shmem = inode->shm_segment || tmpfs;
    const auto kind =
        shmem ? mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_SHMEM_CACHE : mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_CACHE;
    const auto pa = mm::buddy::alloc_kernel_pages(0, true, kind);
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
        if (block_read) {
            *block_read = inode->iops->block_writeback;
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
        cache_hit_locked(*current);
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
    // Only the winning insertion consumes history. I/O failure, allocation
    // failure, invalidation and a racing fill leave it untouched.
    consume_shadow_locked(*cp);
    if (inode->shm_locked) {
        set_lru_locked(*cp, MINIOS_MM_CACHE_LRU_UNEVICTABLE);
    }
    inode->cached_pages.push_back(&cp->inode_link);
    g_lru_list.push_front(&cp->lru_link);
    ++g_cached_pages;
    g_pc_lock.unlock_irqrestore(irq);

    return cp;
}

void mark_dirty(CachedPage* cp) {
    using enum proc::CacheState;
    if (!cp) {
        return;
    }
    sync::IrqLockGuard g(g_pc_lock);
    if (!cp->dirty && !cp->invalidated) {
        if (cp->inode->iops && cp->inode->iops->block_writeback) {
            cp->writeback_group.reset(pin_dirty_group());
            if (auto* const task = sched::current()) {
                task->account_io({.write_bytes = mm::MINIOS_MM_PAGE_SIZE_BYTES});
            }
        }
        cp->dirty = true;
        change_cache_state_locked(*cp, MINIOS_PROC_MEMORY_CACHE_CLEAN, MINIOS_PROC_MEMORY_CACHE_DIRTY);
        ++g_dirty_pages;
    }
}

bool mapped_page_dirty(Inode& inode, u64 index, paddr_t frame) {
    sync::IrqLockGuard guard(g_pc_lock);
    const auto* const page = find_page_locked(inode, index);
    const auto matches = page && page->data_pa == frame;
    return matches && (page->dirty || page->writing);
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

namespace {
template<typename Visit>
void visit_pending_locked(const Superblock& sb, Visit visit) {
    for (auto* link = g_lru_list.next; link != &g_lru_list; link = link->next) {
        auto* const page = lib::container_of(link, &CachedPage::lru_link);
        if (page->inode->sb != &sb) {
            continue;
        }
        if (page->dirty || page->writing) {
            visit(page);
        }
    }
}

void release_snapshot(CachedPage** pages) {
    delete[] pages;
}
}  // namespace

FileError sync_superblock(Superblock& sb, u64& cursor) {
    using enum FileError;
    lib::ScopedOwner<CachedPage*, release_snapshot> pages(nullptr);
    usize count = 0;
    {
        sync::IrqLockGuard guard(g_pc_lock);
        usize capacity = 0;
        visit_pending_locked(sb, [&](CachedPage*) { ++capacity; });
        if (capacity) {
            pages.reset(new CachedPage*[capacity]);
            if (!pages) {
                return MINIOS_FS_ERROR_MEMORY_CODE;
            }
            visit_pending_locked(sb, [&](CachedPage* page) {
                // A final unlink may already own teardown. Never revive it.
                if (pin_cached_inode(page->inode)) {
                    ++page->refcount;
                    pages.get()[count++] = page;
                }
            });
        }
    }
    bool ok = true;
    for (usize i = 0; i < count; ++i) {
        auto* const page = pages.get()[i];
        auto* const inode = page->inode;
        // The writer lock also waits for a writeback already in progress.
        if (!writeback_page_unlocked(page)) {
            ok = false;
        }
        release_page(page);
        inode_put_ref(inode);
    }
    if (sb.sync_fs && !sb.sync_fs(&sb, true)) {
        ok = false;
    }
    sync::IrqLockGuard guard(g_pc_lock);
    if (sb.superblock_writeback_error > cursor) {
        cursor = sb.superblock_writeback_error;
        sb.superblock_writeback_error_seen = true;
        return MINIOS_FS_ERROR_IO_CODE;
    }
    return ok ? MINIOS_FS_ERROR_NONE_CODE : MINIOS_FS_ERROR_IO_CODE;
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
    using enum proc::CacheState;
    ++inode->cache_generation;
    inode->cache_shadow_id = 0;
    clear_page_index_locked(*inode);
    while (!inode->cached_pages.empty()) {
        lib::ListHead* node = inode->cached_pages.pop_front();
        CachedPage* cp = lib::container_of(node, &CachedPage::inode_link);
        cp->lru_link.unlink();
        set_lru_locked(*cp, MINIOS_MM_CACHE_LRU_INACTIVE);
        if (cp->dirty && g_dirty_pages > 0) {
            if (cp->writeback_group) {
                if (auto* const task = sched::current()) {
                    task->account_io({.cancelled_bytes = mm::MINIOS_MM_PAGE_SIZE_BYTES});
                }
            }
            change_cache_state_locked(*cp, MINIOS_PROC_MEMORY_CACHE_DIRTY, MINIOS_PROC_MEMORY_CACHE_CLEAN);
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
    if (inode->shm_locked) {
        return false;
    }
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

void set_shm_locked(Inode& inode, bool locked) {
    KASSERT(inode.shm_segment, "expected a System V segment");
    sync::IrqLockGuard guard(g_pc_lock);
    if (inode.shm_locked == locked) {
        return;
    }
    inode.shm_locked = locked;
    const auto next = locked ? MINIOS_MM_CACHE_LRU_UNEVICTABLE : MINIOS_MM_CACHE_LRU_INACTIVE;
    for (auto* link = inode.cached_pages.next; link != &inode.cached_pages; link = link->next) {
        set_lru_locked(*lib::container_of(link, &CachedPage::inode_link), next);
    }
}

u64 cached_offset_mask(const Inode& inode) {
    constexpr usize MINIOS_FS_CACHE_OFFSET_MASK_BITS = sizeof(u64) * __CHAR_BIT__;
    sync::IrqLockGuard guard(g_pc_lock);
    u64 mask = 0;
    for (auto* link = inode.cached_pages.next; link != &inode.cached_pages; link = link->next) {
        const auto* const page = lib::container_of(link, &CachedPage::inode_link);
        if (page->page_index < MINIOS_FS_CACHE_OFFSET_MASK_BITS) {
            mask |= 1ULL << page->page_index;
        }
    }
    return mask;
}

usize shrink_lru(usize target_pages, u64* retry_us, mm::ReclaimMode mode) {
    if (retry_us) {
        *retry_us = 0;
    }
    const auto count = stats().cached_pages;
    if (count <= target_pages) {
        return 0;
    }
    const auto budget = count - target_pages;
    proc::container::MemoryReclaim scan(nullptr, mode);
    auto evicted = scan_cache(scan, budget, target_pages, retry_us);
    if (evicted < budget && scan.retry_low()) {
        evicted += scan_cache(scan, budget - evicted, target_pages, retry_us);
    }
    return evicted;
}

usize reclaim_pages(proc::container::MemoryReclaim& scan, usize budget_pages) {
    return scan_cache(scan, budget_pages, 0);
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
