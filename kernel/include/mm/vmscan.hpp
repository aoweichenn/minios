#pragma once

#include <lib/types.hpp>

namespace sched {
struct Task;
}
namespace proc {
struct Cgroup;
}

namespace mm {

struct MmStruct;

struct ReclaimedPages {
    u64 direct;
    u64 background;
};

struct VmScanStats {
    ReclaimedPages reclaimed;
    u64 active_pages;
    u64 inactive_pages;
    u64 rmap_entries;
    u64 pte_a_refreshes;
    u64 lru_demotions;
    u64 lru_promotions;
    u64 swap_outs;
    u64 swap_ins;
    u64 swap_used_slots;
    u64 swap_total_slots;
    u64 zswap_compressed_pages;
    u64 zswap_total_compressed;
    u64 zswap_stored_bytes;
    u64 oom_kills;
    u64 huge_allocs;
    u64 huge_splits;
    u64 file_mmap_faults;
    u64 mprotect_calls;
    u64 wmark_min;
    u64 wmark_flusher;
    u64 wmark_low;
    u64 wmark_high;
};

struct OomCandidate {
    u32 pid = 0;
    u64 score = 0;
};

namespace vmscan {

// Initialize Active/Inactive LRU, rmap hash table, zswap/swap backing pool,
// and compute Linux-style memory watermarks (min/low/high).
void init();

// ---------------------------------------------------------------------------
// Reverse Mapping (rmap) & Active/Inactive LRU Tracking
// ---------------------------------------------------------------------------

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
// Single-shot failure during the isolated boot tests, before userspace starts.
void fail_next_rmap_allocation();
#endif

// Register a (mm, va) -> pa anonymous user page mapping into rmap & Active LRU
// 已登记或新增成功返回 true。元数据分配失败返回 false，调用方仍拥有物理页。
// On swap-in, pass the pinned source slot. Consume its eviction history
// only after successful registration, before publishing the resident PTE.
constexpr u64 MINIOS_MM_RMAP_NO_SWAP_SLOT = UINT64_MAX;
[[nodiscard]] bool rmap_add(paddr_t pa, MmStruct* mm, vaddr_t va, u64 slot = MINIOS_MM_RMAP_NO_SWAP_SLOT);

// Remove a single (mm, va) mapping from rmap (drops TrackedPage when last
// mapping disappears)
void rmap_remove(paddr_t pa, MmStruct* mm, vaddr_t va);

// Remove ALL rmap entries belonging to `mm` (must be called by mm_destroy
// before freeing MmStruct)
void rmap_remove_all_mm(MmStruct* mm);

// ---------------------------------------------------------------------------
// Swap-Out / Swap-In Subsystem (RLE zswap + pre-reserved Swap Arena)
// ---------------------------------------------------------------------------

// Allocate a free swap slot (returns -1 if swap space full or owner swap.max rejects)
i64 swap_alloc_slot(proc::Cgroup* owner = nullptr);

// Increment reference count of a swap slot (used when COW-forking a swapped-out
// PTE)
void swap_dup_slot(u64 slot);
// Under the swap lock, sample a slot pinned by a PTE. Zero for an invalid
// or unused slot. O(1), no decompression, allocation or reference change.
[[nodiscard]] u32 swap_references(u64 slot);

// Decrement reference count of a swap slot (frees slot storage when refcount
// hits 0)
void swap_free_slot(u64 slot);

// Write a 4 KiB physical page into `slot` (attempts RLE zswap compression
// first, falling back to a reserved 4 KiB frame only if every ancestor
// permits writeback). Null owners use root policy. A rejected write leaves
// the reserved slot unreadable and available for retry.
// 槽位由引用保护。仅允许在预订成功后写入一次，重复写返回 false，原存储保持不变。
// 读写期间必须持有槽位引用。最后一次 free 释放压缩存储或归还原始页框。
[[nodiscard]] bool swap_write(u64 slot, paddr_t src_pa);

// Restore a 4 KiB physical page from `slot` into `dst_pa` (byte-exact)
bool swap_read(u64 slot, paddr_t dst_pa);

// Note a successful swap-in event for /proc/vmstat telemetry
void note_swap_in();

// ---------------------------------------------------------------------------
// Active/Inactive Dual-List LRU Aging & Reclaim (kswapd / Direct Reclaim)
// ---------------------------------------------------------------------------

// Scan up to `max_scan` pages from Active LRU tail:
// - If hardware MINIOS_MM_PTE_ACCESSED_MASK is set: clear MINIOS_MM_PTE_ACCESSED_MASK and rotate to Active head
// - If MINIOS_MM_PTE_ACCESSED_MASK is clear: demote to Inactive LRU head
usize shrink_active_list(usize max_scan = 32);

// Scan Inactive LRU tail to reclaim up to `target_reclaim` pages:
// - If MINIOS_MM_PTE_ACCESSED_MASK is set: promote back to Active LRU head
// - Otherwise: swap out to Swap store, replace all rmap PTEs with Swap PTEs,
//   shoot down TLBs via mm_cpumask, and release physical page to Buddy!
usize shrink_inactive_list(usize target_reclaim = 16);

// Combined reclaim entry point (shrinks Page Cache + Active/Inactive LRU)
usize reclaim_pages(usize target_pages);
constexpr u32 MINIOS_MM_RECLAIM_SWAPPINESS_MAX = 200;
constexpr u32 MINIOS_MM_RECLAIM_SWAPPINESS_ANON_ONLY = MINIOS_MM_RECLAIM_SWAPPINESS_MAX + 1;
constexpr u32 MINIOS_MM_RECLAIM_SWAPPINESS_DEFAULT = MINIOS_MM_RECLAIM_SWAPPINESS_ANON_ONLY + 1;
// Synchronously reclaim up to target_pages from the pinned group subtree.
// May write dirty pages and allocate swap storage. No mm or cache lock held
// by caller. Zero selects only file pages, 1..200 is a relative preference,
// ANON_ONLY excludes files, DEFAULT keeps the file-first order. Returns the
// actual number reclaimed; null group or invalid preference yields zero.
usize reclaim_cgroup_pages(proc::Cgroup* group, usize target_pages,
                           u32 swappiness = MINIOS_MM_RECLAIM_SWAPPINESS_DEFAULT);

// Watermark check: returns true if free pages < wmark_low
bool below_low_watermark();
// 调度器就绪后启动一个文件页回收线程。仅用户缺页入口允许同步扫描，调用时不得持有 mm 锁。
// 返回 false 时调用进程耗尽预算。中断和持锁分配仍使用不等待的 Buddy 接口。
void start_reclaimer();
// 文件页分配前调用，低于低水位时通知后台线程，不执行磁盘 I/O。
void notify_file_pressure();
bool prepare_user_page();
// User trap path after the global watermarks check. Caller pins the address
// space and holds no locks. A failed memory.max reservation permits bounded
// subtree scans and complete fault retries, which can allocate, write back
// and swap. Returns true on success, otherwise signal or a borrowed refusing
// ancestor (valid while the mm is pinned). No OOM victim selection here.
[[nodiscard]] bool resolve_user_fault(MmStruct& space, vaddr_t address, u64 cause, u32& signal, proc::Cgroup*& refused);
/// Allocate user fault data without reclaim or sleeping. Only order-zero
/// flusher faults can use the reserve. Same ownership, failure (zero) and
/// bounded splitting cost as buddy::alloc_pages. Safe under the mm lock.
[[nodiscard]] paddr_t alloc_fault_pages(usize order, bool zeroed);

// ---------------------------------------------------------------------------
// OOM Killer (Linux oom_badness scoring)
// ---------------------------------------------------------------------------

// Caller owns an unpublished task or holds the task registry. O(1), no
// allocation. Zero means ineligible or busy. Samples mm with a try-lock.
u64 oom_badness(const sched::Task* task);
// Normalize an eligible task's RSS + swap snapshot to the procfs range
// 0..2000. O(1), no allocation; uses boot-time managed memory.
u64 oom_score(u64 usage_pages, i32 adjustment);

// Snapshot only: PID may be reused after return. Zero PID means no eligible
// task. O(tasks), registry held, no allocation.
OomCandidate select_oom_victim();

// Choose and signal under the same registry lock. Optionally restrict to
// processes in a pinned memory.max subtree. False if no eligible candidate
// or a previous victim is still exiting. O(tasks * depth), no allocation.
bool oom_kill_victim(OomCandidate* out_victim = nullptr, proc::Cgroup* limiting = nullptr);

// Global Deep-MM telemetry hooks for /proc/vmstat
// Count one newly selected process, never a failed reservation or retry.
// IRQ-safe, O(1), no allocation.
void note_oom_kill();
void note_huge_alloc();
void note_huge_split(usize leaves = 1);
void note_file_fault();
void note_mprotect();

VmScanStats stats();

}  // namespace vmscan
}  // namespace mm
