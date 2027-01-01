#pragma once

#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/owner.hpp>
#include <lib/types.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace proc {
struct Cgroup;
namespace container {
class MemoryReclaim;
void destroy_cgroup(Cgroup* group);
}  // namespace container
}  // namespace proc
namespace fs {

struct Inode;
struct Superblock;
enum class FileError : i32;

// Cached 4 KiB file page (analogous to Linux Page Cache entry in struct
// address_space)
struct CachedPage {
    Inode* inode = nullptr;
    u64 page_index = 0;
    paddr_t data_pa = 0;  // 4 KiB physical page from Buddy
    bool dirty = false;
    bool writing = false;
    bool invalidated = false;                                       // 摘链后等待正在同步或读取的调用者归还引用。
    mm::CacheLru lru = mm::CacheLru::MINIOS_MM_CACHE_LRU_INACTIVE;  // Under the page cache lock.
    bool workingset = false;                                        // A previous activation survives LRU aging.
    u32 refcount = 0;
    // First dirtier of the current interval, guarded by the page cache lock.
    // A writeback attempt takes this reference and returns it on retry.
    lib::ScopedOwner<proc::Cgroup, proc::container::destroy_cgroup> writeback_group{nullptr};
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

// 缓存未命中时调用 read_page。后端只为稀疏空洞补零，读取失败返回空指针。
// 成功后调用者持有一个引用，必须用 release_page 归还。
// 内存不足时通过 failure 报告 ENOMEM，其他失败由调用方按后端 I/O 错误处理。
// On success block_read reports a cache miss requiring a block-backed
// read by this invocation. Cache hits and memory-backed reads leave it false.
CachedPage* get_page(Inode* inode, u64 page_index, FileError* failure = nullptr, bool* block_read = nullptr);
void mark_dirty(CachedPage* cp);
void release_page(CachedPage* cp);
// Sample an existing mapped frame without faulting it in or touching LRU
// state. Caller pins inode and frame. Under the cache lock, O(cached pages)
// with the list index, no allocation. Stale or absent entries return false.
[[nodiscard]] bool mapped_page_dirty(Inode& inode, u64 index, paddr_t frame);

// 调用者持有 io_lock。只同步与直接 I/O 重叠的缓存页，不填充缓存。
// 成功时若页已存在，通过 pinned 转交一个引用，调用者在直接传输结束后 release_page。
// 查询按该文件的缓存页数线性扫描。写回失败时保留脏页，不转交引用。
[[nodiscard]] bool prepare_direct(Inode& inode, u64 index, CachedPage*& pinned);

// 已提交的元数据在原位写回时失败，记录到同一 inode 的错误序列。仅获取页缓存锁。
void record_writeback_error(Inode& inode);

// 打开时采样当前序号。同步后仅消费对应 inode 的新失败，保留其他打开者各自的游标。
// 两者均在页缓存锁内完成，O(1)，不分配，不触发写回。
[[nodiscard]] u64 writeback_cursor();
[[nodiscard]] bool take_writeback_error(const Inode& inode, u64& cursor);

// 超级块级写回错误序号：挂载 volatile overlay 时采样上层次序号并拒绝未观察错误，
// 后续同步检查新错误并保持粘性；上层文件成功同步后确认错误已观察。
[[nodiscard]] bool sample_superblock_writeback_error(const Superblock& sb, u64& cursor);
[[nodiscard]] bool superblock_writeback_error_since(const Superblock& sb, u64 cursor);
/// Borrow a pinned superblock. Snapshot dirty and in-flight pages under
/// the cache lock, write them and issue the final barrier outside it.
/// Advance the caller's error cursor atomically, except on snapshot ENOMEM.
[[nodiscard]] FileError sync_superblock(Superblock& sb, u64& cursor);

// Flush all dirty pages of `inode` to backing store via
// inode->ops->write_page()
bool sync_inode(Inode* inode);

// 仅移除干净且没有使用者的缓存。若有脏页、写回、借用或映射则返回 false，整个集合保持不变。
// 调用方持有 inode 引用。页缓存锁内按该文件的缓存页数线性扫描，不分配，不发起 I/O。
[[nodiscard]] bool invalidate_inode(Inode* inode);

// 仅用于最后一次销毁、截断或已发布完整新版本。明确放弃旧内容，不执行写回。
// 调用方须已阻止并发修改并撤销旧映射。非零截断先同步保留范围。时间与缓存页数成正比。
void discard_inode(Inode* inode);

// Borrow a pinned System V inode under its IPC namespace lock. Serialize
// changes with LRU selection and final eviction. O(cached pages * charge
// depth), at most 64 segment pages, no I/O or allocation;
// locking a sparse segment does not populate absent pages.
void set_shm_locked(Inode& inode, bool locked);

// Snapshot the first 64 page offsets of a pinned inode under the cache
// lock. One bit per offset, O(cached pages), no allocation or I/O.
[[nodiscard]] u64 cached_offset_mask(const Inode& inode);

// Best-effort LRU eviction down to target_pages. A thread marked as an
// I/O flusher may only detach clean, unpinned pages in either reclaim API.
// If supplied, retry_us receives the earliest monotonic deadline among
// rate-limited dirty candidates, or zero. Never sleep under the cache lock.
usize shrink_lru(usize target_pages, u64* retry_us = nullptr,
                 mm::ReclaimMode mode = mm::ReclaimMode::MINIOS_MM_RECLAIM_DIRECT_MODE);
/// Run the current reclaim pass over at most one LRU of candidates. Borrow
/// the scan; writeback may block. Return the number evicted, up to budget_pages.
usize reclaim_pages(proc::container::MemoryReclaim& scan, usize budget_pages);

// Sequential readahead prefetch (Topic A4): pre-populate up to `nr_pages`
// ahead of current sequential read position without blocking on already-cached
// pages.
usize readahead(Inode* inode, u64 start_page, usize nr_pages);

PageCacheStats stats();

}  // namespace page_cache
}  // namespace fs
