#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/list.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/detail/rle.hpp>
#include <mm/page.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <proc/container.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace mm::vmscan {

namespace {

constexpr i32 MINIOS_MM_OOM_IMMUNE_SCORE = -sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT;
constexpr u64 MINIOS_MM_OOM_ADJUSTMENT_SCALE = sched::MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT;
constexpr usize MINIOS_MM_RMAP_HASH_BUCKETS = 128;
constexpr usize MINIOS_MM_SWAP_SLOT_LIMIT = 4096;
constexpr usize MINIOS_MM_SWAP_RESERVED_FRAMES = 256;  // 不可压缩页预留 1 MiB，独立于逻辑槽位数。
constexpr usize MINIOS_MM_ZSWAP_LIMIT_BYTES = 1024;    // Store compressed in SLUB if <= 1 KiB

struct RmapEntry {
    MmStruct* mm = nullptr;
    vaddr_t va = 0;
    lib::ListHead page_link{};
};

struct TrackedPage {
    paddr_t pa = 0;
    bool active = true;
    bool workingset = false;
    u32 rmap_count = 0;
    lib::ListHead lru_link{};
    lib::ListHead hash_link{};
    lib::ListHead rmap_list{};
};

enum class SlotState : u8 {
    MINIOS_MM_SWAP_FREE_STATE,
    MINIOS_MM_SWAP_RESERVED_STATE,
    MINIOS_MM_SWAP_COMPRESSED_STATE,
    MINIOS_MM_SWAP_RAW_STATE
};
using enum SlotState;
struct SwapSlot {
    SlotState state = MINIOS_MM_SWAP_FREE_STATE;
    bool has_shadow = false;
    bool was_active = false;
    u32 refcount = 0;
    u16 comp_len = 0;
    u16 raw_frame_idx = 0;
    u8* comp_buf = nullptr;
    proc::Cgroup* owner_group = nullptr;
    u64 eviction_age = 0;
};
static_assert(MINIOS_MM_SWAP_RESERVED_FRAMES <= UINT16_MAX);
static_assert(MINIOS_MM_ZSWAP_LIMIT_BYTES <= UINT16_MAX);

sync::IrqSpinLock g_vmscan_lock;
lib::ListHead g_active_lru;
lib::ListHead g_inactive_lru;
lib::ListHead g_page_hash[MINIOS_MM_RMAP_HASH_BUCKETS];

sync::IrqSpinLock g_swap_lock;
SwapSlot g_swap_slots[MINIOS_MM_SWAP_SLOT_LIMIT];
paddr_t g_raw_swap_frames[MINIOS_MM_SWAP_RESERVED_FRAMES]{};
bool g_raw_frame_used[MINIOS_MM_SWAP_RESERVED_FRAMES]{};

bool g_initialized = false;
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
lib::Atomic<bool> g_fail_rmap_allocation{false};
#endif

u64 g_active_pages = 0;
u64 g_inactive_pages = 0;
u64 g_rmap_entries = 0;
u64 g_pte_a_refreshes = 0;
u64 g_lru_demotions = 0;
u64 g_lru_promotions = 0;
u64 g_swap_outs = 0;
lib::Atomic<u64> g_swap_ins{0};
u64 g_swap_used_slots = 0;
usize g_next_slot = 0;
u64 g_zswap_compressed_pages = 0;
u64 g_zswap_total_compressed = 0;
u64 g_zswap_stored_bytes = 0;
lib::Atomic<u64> g_oom_kills{0};
u64 g_oom_total_pages = 1;  // Immutable after buddy initialization.
lib::Atomic<u64> g_huge_allocs{0};
lib::Atomic<u64> g_huge_splits{0};
lib::Atomic<u64> g_file_mmap_faults{0};
lib::Atomic<u64> g_mprotect_calls{0};

constexpr usize MINIOS_MM_RECLAIM_BATCH_PAGES = 32;
constexpr u64 MINIOS_MM_RECLAIM_FLUSHER_RESERVE_PAGES = 32;
constexpr u64 MINIOS_MM_RECLAIM_MIN_WATERMARK_PAGES = 64;
static_assert(MINIOS_MM_RECLAIM_FLUSHER_RESERVE_PAGES < MINIOS_MM_RECLAIM_MIN_WATERMARK_PAGES);
constexpr usize MINIOS_MM_RECLAIM_AGING_PASSES = 2;
constexpr usize MINIOS_MM_VMSCAN_RECLAIM_ALL_PAGES = ~static_cast<usize>(0);
sched::WaitQueueHead g_reclaim_wait;
lib::Atomic<bool> g_reclaim_requested{false};
lib::Atomic<u64> g_background_pages{0};
lib::Atomic<u64> g_direct_pages{0};
u64 g_wmark_min = MINIOS_MM_RECLAIM_MIN_WATERMARK_PAGES;
u64 g_wmark_low = 128;
u64 g_wmark_high = 256;

inline usize hash_pa(paddr_t pa) {
    return static_cast<usize>((pa >> mm::MINIOS_MM_PAGE_OFFSET_BITS) * 2654435761ULL) &
           (MINIOS_MM_RMAP_HASH_BUCKETS - 1);
}

TrackedPage* find_tracked_locked(paddr_t pa) {
    usize b = hash_pa(pa);
    for (lib::ListHead* cur = g_page_hash[b].next; cur != &g_page_hash[b]; cur = cur->next) {
        TrackedPage* tp = lib::container_of(cur, &TrackedPage::hash_link);
        if (tp->pa == pa) {
            return tp;
        }
    }
    return nullptr;
}

// The LRU tracks frames. RSS charges track mappings, including each fork
// alias. All membership changes and the initial bind share g_vmscan_lock.
void change_inactive_locked(MmStruct& space, bool added) {
    if (added) {
        ++space.inactive_anon_pages;
    } else {
        KASSERT(space.inactive_anon_pages, "unbalanced inactive anonymous mapping");
        --space.inactive_anon_pages;
    }
    if (space.group) {
        space.group->change_inactive_anon(1, added);
    }
}

void set_active_locked(TrackedPage& page, bool active) {
    KASSERT(page.active != active, "duplicate anonymous LRU transition");
    page.active = active;
    if (active) {
        page.workingset = true;
    }
    for (auto* link = page.rmap_list.next; link != &page.rmap_list; link = link->next) {
        auto* const entry = lib::container_of(link, &RmapEntry::page_link);
        change_inactive_locked(*entry->mm, !active);
    }
}

void detach_rmap_locked(TrackedPage& page, RmapEntry& entry) {
    if (!page.active) {
        change_inactive_locked(*entry.mm, false);
    }
    entry.page_link.unlink();
    KASSERT(page.rmap_count && g_rmap_entries, "unbalanced reverse mapping");
    --page.rmap_count;
    --g_rmap_entries;
}

void unlink_tracked_locked(TrackedPage* tp) {
    tp->lru_link.unlink();
    tp->hash_link.unlink();
    if (tp->active) {
        if (g_active_pages > 0) {
            --g_active_pages;
        }
    } else {
        if (g_inactive_pages > 0) {
            --g_inactive_pages;
        }
    }
}

// Hold a separate reference for each published swap PTE. The reservation
// survives until the scan has visited every alias, even if an earlier
// alias is concurrently unmapped.
void publish_swap_alias(u64 index, bool first, bool was_active) {
    sync::IrqLockGuard guard(g_swap_lock);
    auto& slot = g_swap_slots[index];
    if (first) {
        slot.eviction_age = slot.owner_group->record_eviction(false);
        slot.was_active = was_active;
        slot.has_shadow = true;
    }
    ++slot.refcount;
}

void consume_swap_shadow(TrackedPage& page, const MmStruct& space, u64 index) {
    sync::IrqLockGuard guard(g_swap_lock);
    auto& slot = g_swap_slots[index];
    if (!slot.has_shadow) {
        return;
    }
    slot.has_shadow = false;
    auto* const group = space.group ? space.group : proc::container::root_cgroup();
    page.workingset = group->record_refault(proc::RefaultKind::MINIOS_PROC_MEMORY_REFAULT_ANON, slot.owner_group->id,
                                            slot.eviction_age, slot.was_active);
}

void free_slot_storage_locked(SwapSlot& slot) {
    if (slot.state == MINIOS_MM_SWAP_COMPRESSED_STATE) {
        slub::kfree(slot.comp_buf);
        slot.comp_buf = nullptr;
        if (g_zswap_compressed_pages > 0) {
            --g_zswap_compressed_pages;
        }
        if (g_zswap_stored_bytes >= slot.comp_len) {
            g_zswap_stored_bytes -= slot.comp_len;
        }
    }
    if (slot.state == MINIOS_MM_SWAP_RAW_STATE) {
        g_raw_frame_used[slot.raw_frame_idx] = false;
    }
    slot.owner_group->uncharge_swap(1, slot.comp_len);
    slot = {};
    if (g_swap_used_slots > 0) {
        --g_swap_used_slots;
    }
}

bool maps_frame(const u64* pte, i32 level, paddr_t pa) {
    if (!pte || level != 0) {
        return false;
    }
    if (!(*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
        return false;
    }
    return sv39::pte_to_pa(*pte) == pa;
}

// 已持有 g_vmscan_lock，确认反向映射唯一后才能访问链表首项。
bool exclusive_owner(TrackedPage* page, const MmStruct* owner) {
    if (page->rmap_count != 1) {
        return false;
    }
    if (buddy::pa_to_page(page->pa)->refcount.load() != 1) {
        return false;
    }
    const auto* mapping = lib::container_of(page->rmap_list.next, &RmapEntry::page_link);
    return mapping->mm == owner;
}
}  // namespace

void init() {
    g_next_slot = 0;
    g_active_lru.init();
    g_inactive_lru.init();
    for (usize i = 0; i < MINIOS_MM_RMAP_HASH_BUCKETS; ++i) {
        g_page_hash[i].init();
    }
    for (usize i = 0; i < MINIOS_MM_SWAP_SLOT_LIMIT; ++i) {
        g_swap_slots[i] = SwapSlot{};
    }

    // 预留不可压缩页的后备空间，避免换出时向已经紧张的伙伴系统再次申请页。
    usize reserved_ok = 0;
    for (usize i = 0; i < MINIOS_MM_SWAP_RESERVED_FRAMES; ++i) {
        g_raw_swap_frames[i] = buddy::alloc_page(/*zeroed=*/true);
        g_raw_frame_used[i] = false;
        if (g_raw_swap_frames[i] != 0) {
            ++reserved_ok;
        }
    }

    BuddyStats bs = buddy::stats();
    g_oom_total_pages = bs.managed_pages ? bs.managed_pages : 1;
    g_wmark_min = bs.managed_pages / 128ULL;
    if (g_wmark_min < MINIOS_MM_RECLAIM_MIN_WATERMARK_PAGES) {
        g_wmark_min = MINIOS_MM_RECLAIM_MIN_WATERMARK_PAGES;
    }
    if (g_wmark_min > 4096ULL) {
        g_wmark_min = 4096ULL;
    }
    g_wmark_low = g_wmark_min * 2ULL;
    g_wmark_high = g_wmark_min * 4ULL;

    g_initialized = true;
    lib::kprintf(
        "[mm] vmscan ready: Active/Inactive LRU + rmap + zswap (%lu slots, "
        "%lu raw frames), wmarks(min=%lu, low=%lu, high=%lu)\n",
        static_cast<u64>(MINIOS_MM_SWAP_SLOT_LIMIT), static_cast<u64>(reserved_ok), g_wmark_min, g_wmark_low,
        g_wmark_high);
}

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
void fail_next_rmap_allocation() {
    g_fail_rmap_allocation.store(true);
}
#endif

bool rmap_add(paddr_t pa, MmStruct* mm, vaddr_t va, u64 slot) {
    if (!g_initialized) {
        return false;
    }
    if (pa == 0 || !mm) {
        return false;
    }
    if (slot != MINIOS_MM_RMAP_NO_SWAP_SLOT && slot >= MINIOS_MM_SWAP_SLOT_LIMIT) {
        return false;
    }

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    const auto fail = g_fail_rmap_allocation.exchange(false);
    if (fail) {
        return false;
    }
#endif
    auto* entry = new RmapEntry();
    if (!entry) {
        return false;
    }
    entry->mm = mm;
    entry->va = va & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
    entry->page_link.init();

    sync::IrqLockGuard g(g_vmscan_lock);
    TrackedPage* tp = find_tracked_locked(pa);
    if (!tp) {
        tp = new TrackedPage();
        if (!tp) {
            delete entry;
            return false;
        }
        tp->pa = pa;
        tp->active = true;
        tp->rmap_count = 0;
        tp->lru_link.init();
        tp->hash_link.init();
        tp->rmap_list.init();

        g_page_hash[hash_pa(pa)].push_front(&tp->hash_link);
        g_active_lru.push_front(&tp->lru_link);
        ++g_active_pages;
    } else {
        // Avoid duplicate (mm, va) rmap entries for the same physical page
        for (lib::ListHead* cur = tp->rmap_list.next; cur != &tp->rmap_list; cur = cur->next) {
            RmapEntry* existing = lib::container_of(cur, &RmapEntry::page_link);
            if (existing->mm == mm && existing->va == entry->va) {
                delete entry;
                return true;
            }
        }
    }

    tp->rmap_list.push_back(&entry->page_link);
    if (!tp->active) {
        change_inactive_locked(*mm, true);
    }
    ++tp->rmap_count;
    ++g_rmap_entries;
    if (slot != MINIOS_MM_RMAP_NO_SWAP_SLOT) {
        consume_swap_shadow(*tp, *mm, slot);
    }
    return true;
}

void rmap_remove(paddr_t pa, MmStruct* mm, vaddr_t va) {
    if (!g_initialized) {
        return;
    }
    if (pa == 0 || !mm) {
        return;
    }
    vaddr_t page_va = va & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);

    sync::IrqLockGuard g(g_vmscan_lock);
    TrackedPage* tp = find_tracked_locked(pa);
    if (!tp) {
        return;
    }

    for (lib::ListHead* cur = tp->rmap_list.next; cur != &tp->rmap_list; cur = cur->next) {
        RmapEntry* ent = lib::container_of(cur, &RmapEntry::page_link);
        if (ent->mm == mm && ent->va == page_va) {
            detach_rmap_locked(*tp, *ent);
            delete ent;
            break;
        }
    }

    if (tp->rmap_count == 0) {
        unlink_tracked_locked(tp);
        delete tp;
    }
}

void rmap_remove_all_mm(MmStruct* mm) {
    if (!g_initialized || !mm) {
        return;
    }

    sync::IrqLockGuard g(g_vmscan_lock);
    for (usize b = 0; b < MINIOS_MM_RMAP_HASH_BUCKETS; ++b) {
        lib::ListHead* cur = g_page_hash[b].next;
        while (cur != &g_page_hash[b]) {
            lib::ListHead* next_tp = cur->next;
            TrackedPage* tp = lib::container_of(cur, &TrackedPage::hash_link);

            lib::ListHead* rcur = tp->rmap_list.next;
            while (rcur != &tp->rmap_list) {
                lib::ListHead* rnext = rcur->next;
                RmapEntry* ent = lib::container_of(rcur, &RmapEntry::page_link);
                if (ent->mm == mm) {
                    detach_rmap_locked(*tp, *ent);
                    delete ent;
                }
                rcur = rnext;
            }

            if (tp->rmap_count == 0) {
                unlink_tracked_locked(tp);
                delete tp;
            }
            cur = next_tp;
        }
    }
    KASSERT(!mm->inactive_anon_pages, "inactive mappings survived address space teardown");
}

i64 swap_alloc_slot(proc::Cgroup* owner) {
    if (!owner) {
        owner = proc::container::root_cgroup();
    }
    sync::IrqLockGuard g(g_swap_lock);
    for (usize offset = 0; offset < MINIOS_MM_SWAP_SLOT_LIMIT; ++offset) {
        const auto i = (g_next_slot + offset) % MINIOS_MM_SWAP_SLOT_LIMIT;
        if (g_swap_slots[i].state == MINIOS_MM_SWAP_FREE_STATE) {
            if (!owner->try_charge_swap(1)) {
                return -1;
            }
            g_swap_slots[i] = SwapSlot{};
            g_swap_slots[i].state = MINIOS_MM_SWAP_RESERVED_STATE;
            g_swap_slots[i].refcount = 1;
            proc::container::get_cgroup(owner);
            g_swap_slots[i].owner_group = owner;
            ++g_swap_used_slots;
            g_next_slot = (i + 1) % MINIOS_MM_SWAP_SLOT_LIMIT;
            return static_cast<i64>(i);
        }
    }
    owner->note_swap_fail();
    return -1;
}

void swap_dup_slot(u64 slot) {
    if (slot >= MINIOS_MM_SWAP_SLOT_LIMIT) {
        return;
    }
    sync::IrqLockGuard g(g_swap_lock);
    if (g_swap_slots[slot].state != MINIOS_MM_SWAP_FREE_STATE) {
        ++g_swap_slots[slot].refcount;
    }
}

u32 swap_references(u64 slot) {
    if (slot >= MINIOS_MM_SWAP_SLOT_LIMIT) {
        return 0;
    }
    sync::IrqLockGuard guard(g_swap_lock);
    const auto& entry = g_swap_slots[slot];
    return entry.state == MINIOS_MM_SWAP_FREE_STATE ? 0 : entry.refcount;
}

void swap_free_slot(u64 slot) {
    if (slot >= MINIOS_MM_SWAP_SLOT_LIMIT) {
        return;
    }
    proc::Cgroup* owner = nullptr;
    {
        sync::IrqLockGuard g(g_swap_lock);
        auto& entry = g_swap_slots[slot];
        if (entry.state == MINIOS_MM_SWAP_FREE_STATE) {
            return;
        }
        if (entry.refcount > 1) {
            --entry.refcount;
            return;
        }
        owner = entry.owner_group;
        free_slot_storage_locked(entry);
    }
    proc::container::destroy_cgroup(owner);
}

bool swap_write(u64 slot, paddr_t src_pa) {
    if (slot >= MINIOS_MM_SWAP_SLOT_LIMIT || src_pa == 0) {
        return false;
    }

    // Attempt RLE zswap compression into a small stack buffer (<= 1024 B)
    u8 comp_tmp[MINIOS_MM_ZSWAP_LIMIT_BYTES];
    const auto clen = detail::rle_compress(arch::direct_ptr<const u8>(src_pa), mm::MINIOS_MM_PAGE_SIZE_BYTES, comp_tmp,
                                           sizeof(comp_tmp));

    u8* heap_comp = nullptr;
    if (clen > 0) {
        // The slot charges its owner at publication. A reclaiming task may
        // be in a different group and must not also pay for this buffer.
        proc::container::AllocationScope allocation(nullptr);
        heap_comp = static_cast<u8*>(slub::kmalloc(clen));
        if (heap_comp) {
            memcpy(heap_comp, comp_tmp, clen);
        }
    }

    sync::IrqLockGuard g(g_swap_lock);
    SwapSlot& s = g_swap_slots[slot];
    if (s.state != MINIOS_MM_SWAP_RESERVED_STATE) {
        if (heap_comp) {
            slub::kfree(heap_comp);
        }
        return false;
    }

    if (heap_comp && s.owner_group->try_charge_zswap(clen)) {
        s.state = MINIOS_MM_SWAP_COMPRESSED_STATE;
        s.comp_len = static_cast<u16>(clen);
        s.comp_buf = heap_comp;

        ++g_zswap_compressed_pages;
        ++g_zswap_total_compressed;
        g_zswap_stored_bytes += clen;
        return true;
    }

    slub::kfree(heap_comp);
    if (!s.owner_group->swap_writeback_allowed()) {
        return false;
    }
    // Fallback: copy raw 4 KiB into a pre-reserved swap backing frame
    for (usize i = 0; i < MINIOS_MM_SWAP_RESERVED_FRAMES; ++i) {
        if (!g_raw_frame_used[i] && g_raw_swap_frames[i] != 0) {
            g_raw_frame_used[i] = true;
            s.state = MINIOS_MM_SWAP_RAW_STATE;
            s.raw_frame_idx = static_cast<u16>(i);
            memcpy(arch::direct_ptr<void>(g_raw_swap_frames[i]), arch::direct_ptr<const void>(src_pa),
                   mm::MINIOS_MM_PAGE_SIZE_BYTES);
            return true;
        }
    }
    return false;
}

bool swap_read(u64 slot, paddr_t dst_pa) {
    if (slot >= MINIOS_MM_SWAP_SLOT_LIMIT || dst_pa == 0) {
        return false;
    }

    sync::IrqLockGuard g(g_swap_lock);
    SwapSlot& s = g_swap_slots[slot];
    if (s.state == MINIOS_MM_SWAP_FREE_STATE) {
        return false;
    }

    if (s.state == MINIOS_MM_SWAP_COMPRESSED_STATE) {
        const auto restored =
            detail::rle_decompress(s.comp_buf, s.comp_len, arch::direct_ptr<u8>(dst_pa), mm::MINIOS_MM_PAGE_SIZE_BYTES);
        if (restored) {
            s.owner_group->note_zswap_load();
        }
        return restored;
    }
    if (s.state == MINIOS_MM_SWAP_RAW_STATE) {
        memcpy(arch::direct_ptr<void>(dst_pa), arch::direct_ptr<const void>(g_raw_swap_frames[s.raw_frame_idx]),
               mm::MINIOS_MM_PAGE_SIZE_BYTES);
        return true;
    }
    return false;
}

void note_swap_in() {
    g_swap_ins.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

bool page_in_cgroup_subtree_locked(TrackedPage* tp, const proc::Cgroup* group) {
    if (!group || group == proc::container::root_cgroup()) {
        return true;
    }
    bool any = false;
    for (auto* rcur = tp->rmap_list.next; rcur != &tp->rmap_list; rcur = rcur->next) {
        const auto* const entry = lib::container_of(rcur, &RmapEntry::page_link);
        if (!entry->mm) {
            return false;
        }
        // The mm pins this chain even after the group has been unlinked.
        const auto* cursor = entry->mm->group;
        while (cursor && cursor != group) {
            cursor = cursor->memory_parent;
        }
        if (!cursor) {
            return false;
        }
        any = true;
    }
    return any;
}

static usize age_pages(usize max_scan, bool revisit, const proc::Cgroup* group = nullptr) {
    if (!g_initialized) {
        return 0;
    }

    usize demoted = 0;
    sync::IrqLockGuard g(g_vmscan_lock);

    usize limit = (max_scan < g_active_pages) ? max_scan : static_cast<usize>(g_active_pages);
    usize scanned = 0;
    auto* cursor = revisit ? g_active_lru.next : g_active_lru.prev;
    while (scanned < limit && cursor != &g_active_lru) {
        auto* const tail = cursor;
        // Save the next candidate before rotating the current page to the head.
        cursor = revisit ? cursor->next : cursor->prev;
        TrackedPage* tp = lib::container_of(tail, &TrackedPage::lru_link);
        ++scanned;
        if (group && !page_in_cgroup_subtree_locked(tp, group)) {
            continue;
        }

        bool accessed = false;
        bool busy = false;

        // Inspect hardware MINIOS_MM_PTE_ACCESSED_MASK across all reverse-mapped (mm, va) PTEs
        for (lib::ListHead* rcur = tp->rmap_list.next; rcur != &tp->rmap_list; rcur = rcur->next) {
            RmapEntry* ent = lib::container_of(rcur, &RmapEntry::page_link);
            bool irq = false;
            if (!ent->mm->lock.try_lock_irqsave(irq)) {
                busy = true;
                break;
            }
            i32 level = 0;
            u64* pte = sv39::lookup_pte_raw(ent->mm->page_table, ent->va, &level);
            if (maps_frame(pte, level, tp->pa)) {
                if ((*pte & sv39::MINIOS_MM_PTE_ACCESSED_MASK) != 0) {
                    accessed = true;
                    *pte &= ~sv39::MINIOS_MM_PTE_ACCESSED_MASK;
                    arch::smp::tlb_shootdown_mask(ent->mm->cpu_mask, ent->va, mm::MINIOS_MM_PAGE_SIZE_BYTES);
                }
            }
            ent->mm->lock.unlock_irqrestore(irq);
        }

        if (busy) {
            // Rotate to head and move on to avoid blocking on contended
            // mm->lock
            tp->lru_link.unlink();
            g_active_lru.push_front(&tp->lru_link);
            continue;
        }

        tp->lru_link.unlink();
        if (accessed) {
            // Second-chance clock aging: page was recently referenced, keep on
            // Active LRU head
            g_active_lru.push_front(&tp->lru_link);
            ++g_pte_a_refreshes;
        } else {
            // Cold on Active tail -> demote to Inactive LRU head
            set_active_locked(*tp, false);
            if (g_active_pages > 0) {
                --g_active_pages;
            }
            g_inactive_lru.push_front(&tp->lru_link);
            ++g_inactive_pages;
            ++g_lru_demotions;
            ++demoted;
        }
    }
    return demoted;
}

usize shrink_active_list(usize max_scan) {
    return age_pages(max_scan, false);
}

// 反向映射从大页分配时就按 4 KiB 登记。只有确实要回收时才拆分一级叶项。
// 持有 mm 锁。分配页表失败要保留全部记录，等待下轮回收。
static bool split_cold_mapping(RmapEntry& entry, paddr_t pa, u64*& pte, i32& level) {
    if (!pte || level != 1) {
        return true;
    }
    const auto base = entry.va & ~(sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES - 1);
    if (sv39::pte_to_pa(*pte) + (entry.va - base) != pa) {
        return false;
    }
    const auto split = sv39::split_huge_page(entry.mm->page_table, base);
    if (!split) {
        return false;
    }
    entry.mm->note_thp_splits_locked();
    arch::smp::tlb_shootdown_mask(entry.mm->cpu_mask, base, sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES);
    pte = sv39::lookup_pte_raw(entry.mm->page_table, entry.va, &level);
    return maps_frame(pte, level, pa);
}

// One swap slot has one owner. Do not charge an arbitrary group for a
// shared frame or uncharge multiple mappings past the protected boundary.
static bool reclaimable_frame(TrackedPage* tp, MmStruct* owner, proc::container::MemoryReclaim& scan) {
    if (!tp->rmap_count) {
        return false;
    }
    if (owner && !exclusive_owner(tp, owner)) {
        return false;
    }
    const auto* const first = lib::container_of(tp->rmap_list.next, &RmapEntry::page_link);
    for (auto* rcur = tp->rmap_list.next; rcur != &tp->rmap_list; rcur = rcur->next) {
        const auto* const ent = lib::container_of(rcur, &RmapEntry::page_link);
        if (ent->mm->group != first->mm->group) {
            return false;
        }
    }
    return scan.allows(first->mm->group, tp->rmap_count);
}

static usize shrink_cold(usize target_reclaim, MmStruct* owner, proc::container::MemoryReclaim& scan) {
    if (!g_initialized || target_reclaim == 0) {
        return 0;
    }

    usize reclaimed = 0;
    sync::IrqLockGuard g(g_vmscan_lock);

    const auto max_iters = static_cast<usize>(g_inactive_pages);
    usize iters = 0;
    while (reclaimed < target_reclaim && iters < max_iters) {
        if (g_inactive_lru.empty()) {
            break;
        }
        ++iters;
        lib::ListHead* tail = g_inactive_lru.prev;
        TrackedPage* tp = lib::container_of(tail, &TrackedPage::lru_link);
        if (!reclaimable_frame(tp, owner, scan)) {
            tp->lru_link.unlink();
            g_inactive_lru.push_front(&tp->lru_link);
            continue;
        }
        auto* const swap_owner = lib::container_of(tp->rmap_list.next, &RmapEntry::page_link)->mm->group;
        scan.note_scan(swap_owner);
        // Pass 1: Verify all rmap mm locks are available & check MINIOS_MM_PTE_ACCESSED_MASK
        bool accessed = false;
        bool busy = false;
        usize valid_maps = 0;

        for (lib::ListHead* rcur = tp->rmap_list.next; rcur != &tp->rmap_list; rcur = rcur->next) {
            RmapEntry* ent = lib::container_of(rcur, &RmapEntry::page_link);
            bool irq = false;
            if (!ent->mm->lock.try_lock_irqsave(irq)) {
                busy = true;
                break;
            }
            i32 level = 0;
            u64* pte = sv39::lookup_pte_raw(ent->mm->page_table, ent->va, &level);
            const auto ready = split_cold_mapping(*ent, tp->pa, pte, level);
            if (!ready) {
                ent->mm->lock.unlock_irqrestore(irq);
                busy = true;
                break;
            }
            if (maps_frame(pte, level, tp->pa)) {
                ++valid_maps;
                if ((*pte & sv39::MINIOS_MM_PTE_ACCESSED_MASK) != 0) {
                    accessed = true;
                    *pte &= ~sv39::MINIOS_MM_PTE_ACCESSED_MASK;
                    arch::smp::tlb_shootdown_mask(ent->mm->cpu_mask, ent->va, mm::MINIOS_MM_PAGE_SIZE_BYTES);
                }
            }
            ent->mm->lock.unlock_irqrestore(irq);
        }

        if (busy) {
            tp->lru_link.unlink();
            g_inactive_lru.push_front(&tp->lru_link);
            continue;
        }

        if (valid_maps == 0) {
            // Stale tracked page: clean up
            while (!tp->rmap_list.empty()) {
                auto* const stale = lib::container_of(tp->rmap_list.next, &RmapEntry::page_link);
                detach_rmap_locked(*tp, *stale);
                delete stale;
            }
            unlink_tracked_locked(tp);
            delete tp;
            continue;
        }

        if (accessed) {
            // Referenced while on Inactive LRU -> promote back to Active LRU!
            tp->lru_link.unlink();
            set_active_locked(*tp, true);
            if (g_inactive_pages > 0) {
                --g_inactive_pages;
            }
            g_active_lru.push_front(&tp->lru_link);
            ++g_active_pages;
            ++g_lru_promotions;
            continue;
        }

        // Pass 2: Cold page! Allocate swap slot & persist 4 KiB page contents
        const auto slot = swap_alloc_slot(swap_owner);
        if (slot < 0) {
            if (!scan.root()) {
                break;
            }
            // A sibling may still have swap capacity.
            tp->lru_link.unlink();
            g_inactive_lru.push_front(&tp->lru_link);
            continue;
        }
        if (!swap_write(static_cast<u64>(slot), tp->pa)) {
            swap_free_slot(static_cast<u64>(slot));
            if (swap_owner) {
                swap_owner->note_swap_fail();
            }
            // A sibling or a compressible page can still make progress.
            // max_iters bounds this pass even when all stores are rejected.
            tp->lru_link.unlink();
            g_inactive_lru.push_front(&tp->lru_link);
            continue;
        }

        // Pass 3: try_to_unmap — install Swap PTE into every reverse-mapped
        // (mm, va)
        u64 swap_pte = sv39::make_swap_pte(static_cast<u64>(slot));
        usize unmapped = 0;
        paddr_t pa = tp->pa;

        while (!tp->rmap_list.empty()) {
            auto* const ent = lib::container_of(tp->rmap_list.next, &RmapEntry::page_link);
            bool irq = false;
            const auto locked = ent->mm->lock.try_lock_irqsave(irq);
            if (!locked) {
                // Keep this mapping and the unvisited suffix for a later scan.
                break;
            }
            detach_rmap_locked(*tp, *ent);
            i32 level = 0;
            u64* pte = sv39::lookup_pte_raw(ent->mm->page_table, ent->va, &level);
            if (maps_frame(pte, level, pa)) {
                publish_swap_alias(static_cast<u64>(slot), !unmapped, tp->workingset);
                *pte = swap_pte;
                if (ent->mm->rss_pages > 0) {
                    --ent->mm->rss_pages;
                    if (ent->mm->group) {
                        ent->mm->group->uncharge_memory(1);
                    }
                }
                ++ent->mm->swap_pages;
                arch::smp::tlb_shootdown_mask(ent->mm->cpu_mask, ent->va, mm::MINIOS_MM_PAGE_SIZE_BYTES);
                buddy::put_page(pa);
                ++unmapped;
            }
            ent->mm->lock.unlock_irqrestore(irq);
            delete ent;
        }

        swap_free_slot(static_cast<u64>(slot));
        if (unmapped) {
            ++g_swap_outs;
            proc::container::note_swap_out(swap_owner);
        }
        if (!tp->rmap_list.empty()) {
            tp->lru_link.unlink();
            g_inactive_lru.push_front(&tp->lru_link);
            continue;
        }
        if (unmapped != 0) {
            scan.note_eviction(swap_owner);
            ++reclaimed;
        }
        unlink_tracked_locked(tp);
        delete tp;
    }

    return reclaimed;
}

usize shrink_inactive_list(usize target_reclaim) {
    proc::container::MemoryReclaim scan;
    auto reclaimed = shrink_cold(target_reclaim, nullptr, scan);
    if (reclaimed < target_reclaim && scan.retry_low()) {
        reclaimed += shrink_cold(target_reclaim - reclaimed, nullptr, scan);
    }
    return reclaimed;
}

static usize reclaim_files(usize budget, u64& retry_us) {
    const auto count = fs::page_cache::stats().cached_pages;
    return fs::page_cache::shrink_lru(count > budget ? count - budget : 0, &retry_us,
                                      ReclaimMode::MINIOS_MM_RECLAIM_BACKGROUND_MODE);
}

static usize file_budget(usize target, u32 swappiness) {
    if (swappiness == MINIOS_MM_RECLAIM_SWAPPINESS_DEFAULT) {
        return target;
    }
    if (swappiness >= MINIOS_MM_RECLAIM_SWAPPINESS_MAX) {
        return 0;
    }
    // Round the anonymous share to the nearest page. Divide first so a
    // request near the addressable limit cannot wrap the product.
    constexpr usize MINIOS_MM_RECLAIM_WEIGHT_SCALE = MINIOS_MM_RECLAIM_SWAPPINESS_MAX;
    constexpr usize MINIOS_MM_RECLAIM_WEIGHT_HALF = MINIOS_MM_RECLAIM_WEIGHT_SCALE / 2;
    const auto whole = target / MINIOS_MM_RECLAIM_WEIGHT_SCALE * swappiness;
    const auto fraction = target % MINIOS_MM_RECLAIM_WEIGHT_SCALE * swappiness;
    const auto anonymous = whole + (fraction + MINIOS_MM_RECLAIM_WEIGHT_HALF) / MINIOS_MM_RECLAIM_WEIGHT_SCALE;
    return target - anonymous;
}

static usize reclaim_batch(proc::Cgroup* group, MmStruct* owner, usize target_pages, u32 swappiness, ReclaimMode mode) {
    if (!g_initialized || !target_pages) {
        return 0;
    }
    proc::container::MemoryReclaim scan(group, mode);
    const auto full_scan = group || target_pages > MINIOS_MM_VMSCAN_RECLAIM_ALL_PAGES / MINIOS_MM_RECLAIM_AGING_PASSES;
    const auto limit = full_scan ? MINIOS_MM_VMSCAN_RECLAIM_ALL_PAGES : target_pages * MINIOS_MM_RECLAIM_AGING_PASSES;
    usize reclaimed = 0;
    // Exhaust both ordinary LRUs before allowing low-protected pages of either type.
    do {
        const auto budget = file_budget(target_pages - reclaimed, swappiness);
        const auto files = budget ? fs::page_cache::reclaim_pages(scan, budget) : 0;
        reclaimed += files;
        if (!swappiness || (!group && !owner)) {
            continue;
        }
        for (usize pass = 0; pass < MINIOS_MM_RECLAIM_AGING_PASSES && reclaimed < target_pages; ++pass) {
            age_pages(limit, pass != 0, group);
            reclaimed += shrink_cold(target_pages - reclaimed, owner, scan);
        }
        // Only a satisfied file share has more candidates to offer. Complete
        // this protection tier before considering any low-protected page.
        const auto fallback = files == budget && swappiness != MINIOS_MM_RECLAIM_SWAPPINESS_ANON_ONLY;
        if (fallback && reclaimed < target_pages) {
            reclaimed += fs::page_cache::reclaim_pages(scan, target_pages - reclaimed);
        }
    } while (reclaimed < target_pages && scan.retry_low());
    return reclaimed;
}

usize reclaim_pages(usize target_pages) {
    const auto* const task = sched::current();
    return reclaim_batch(nullptr, task ? task->mm : nullptr, target_pages, MINIOS_MM_RECLAIM_SWAPPINESS_DEFAULT,
                         ReclaimMode::MINIOS_MM_RECLAIM_DIRECT_MODE);
}

usize reclaim_cgroup_pages(proc::Cgroup* group, usize target_pages, u32 swappiness) {
    if (!group || swappiness > MINIOS_MM_RECLAIM_SWAPPINESS_DEFAULT) {
        return 0;
    }
    return reclaim_batch(group, nullptr, target_pages, swappiness, ReclaimMode::MINIOS_MM_RECLAIM_PROACTIVE_MODE);
}

// A concurrent uncharge or limit change may already have made room.
static usize missing_fault_pages(proc::Cgroup& group) {
    sync::IrqLockGuard guard(group.lock);
    if (group.memory_current_pages < group.memory_max_pages) {
        return 0;
    }
    const auto excess = group.memory_current_pages - group.memory_max_pages;
    return excess >= MINIOS_MM_RECLAIM_BATCH_PAGES ? MINIOS_MM_RECLAIM_BATCH_PAGES : excess + 1;
}

bool resolve_user_fault(MmStruct& space, vaddr_t address, u64 cause, u32& signal, proc::Cgroup*& refused) {
    const auto started_us = arch::timer::microseconds();
    auto resolved = do_page_fault(&space, address, cause, &signal, &refused);
    if (!refused) {
        return resolved;
    }
    // Re-enter the complete fault path after dropping all mm, inode and
    // cache locks. A concurrent unmap or mprotect must win over this retry.
    constexpr usize MINIOS_MM_RECLAIM_LIMIT_RETRIES = 2;
    for (usize pass = 0; pass < MINIOS_MM_RECLAIM_LIMIT_RETRIES && refused; ++pass) {
        const auto needed = missing_fault_pages(*refused);
        if (needed) {
            const auto reclaimed = reclaim_batch(refused, nullptr, needed, MINIOS_MM_RECLAIM_SWAPPINESS_DEFAULT,
                                                 ReclaimMode::MINIOS_MM_RECLAIM_DIRECT_MODE);
            g_direct_pages.fetch_add(reclaimed);
            if (!reclaimed && missing_fault_pages(*refused)) {
                break;
            }
        }
        resolved = do_page_fault(&space, address, cause, &signal, &refused);
    }
    const auto finished_us = arch::timer::microseconds();
    auto* const task = sched::current();
    const auto own_space = task && task->mm == &space;
    if (own_space && finished_us > started_us) {
        const auto elapsed_us = finished_us - started_us;
        proc::container::cgroup_note_pressure(*task, proc::PressureResource::MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE,
                                              elapsed_us, elapsed_us);
    }
    return resolved;
}

static void retry_writeback(u64 deadline_us) {
    constexpr u64 MINIOS_MM_RECLAIM_IO_TICK_US =
        arch::timer::MINIOS_ARCH_TIMER_MICROSECONDS_PER_SECOND / arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
    constexpr u64 MINIOS_MM_RECLAIM_IO_RECHECK_TICKS = 10;
    const auto now_us = arch::timer::microseconds();
    if (now_us < deadline_us) {
        const auto ticks = (deadline_us - now_us - 1) / MINIOS_MM_RECLAIM_IO_TICK_US + 1;
        const auto delay = ticks < MINIOS_MM_RECLAIM_IO_RECHECK_TICKS ? ticks : MINIOS_MM_RECLAIM_IO_RECHECK_TICKS;
        sched::WaitEntry entry{};
        sched::prepare_to_wait(g_reclaim_wait, &entry);
        if (!g_reclaim_requested.load()) {
            sched::schedule_sleep_until(arch::timer::ticks() + delay);
        }
        sched::finish_wait(g_reclaim_wait, &entry);
    }
    // The deadline is only a hint; re-read the group limits on the next pass.
    g_reclaim_requested.store(true);
}

static void reclaim_worker(void*) {
    for (;;) {
        // Consume the request atomically. Any notification after this point
        // stays pending for the next pass, including while this worker runs.
        const auto requested = g_reclaim_requested.exchange(false);
        if (!requested) {
            sched::sleep_until(g_reclaim_wait, []() { return g_reclaim_requested.load(); });
            continue;
        }
        // 单次唤醒的总预算有上限，全部被引用或写回失败时立即休眠。
        for (usize pass = 0; pass < 8 && buddy::stats().free_pages < g_wmark_high; ++pass) {
            u64 retry_us = 0;
            const auto count = reclaim_files(MINIOS_MM_RECLAIM_BATCH_PAGES, retry_us);
            if (!count) {
                if (retry_us) {
                    retry_writeback(retry_us);
                }
                break;
            }
            g_background_pages.fetch_add(count);
        }
    }
}

void start_reclaimer() {
    g_reclaim_wait.init("reclaim");
    auto* const worker = sched::kthread_create("kswapd", reclaim_worker);
    KASSERT(worker, "missing required reclaim worker at boot");
}

void notify_file_pressure() {
    if (!below_low_watermark()) {
        return;
    }
    const auto requested = g_reclaim_requested.exchange(true);
    if (!requested) {
        g_reclaim_wait.wake_all();
    }
}

static u64 fault_floor_pages(usize order) {
    const auto* const task = sched::current();
    if (order || !task) {
        return g_wmark_min;
    }
    return task->io_flusher ? g_wmark_min - MINIOS_MM_RECLAIM_FLUSHER_RESERVE_PAGES : g_wmark_min;
}

paddr_t alloc_fault_pages(usize order, bool zeroed) {
    // Another CPU can allocate between the slow path and installing the PTE.
    return buddy::alloc_pages(order, zeroed, fault_floor_pages(order));
}

bool prepare_user_page() {
    const auto free = buddy::stats().free_pages;
    if (free >= g_wmark_low) {
        return true;
    }
    const auto requested = g_reclaim_requested.exchange(true);
    if (!requested) {
        g_reclaim_wait.wake_all();
    }
    if (free > g_wmark_min) {
        return true;
    }
    const auto started_us = arch::timer::microseconds();
    const auto reclaimed = reclaim_pages(MINIOS_MM_RECLAIM_BATCH_PAGES);
    g_direct_pages.fetch_add(reclaimed);
    const auto finished_us = arch::timer::microseconds();
    auto* const task = sched::current();
    if (task && finished_us > started_us) {
        proc::container::cgroup_note_pressure(*task, proc::PressureResource::MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE,
                                              finished_us - started_us, finished_us - started_us);
    }
    return buddy::stats().free_pages > fault_floor_pages(0);
}

void note_oom_kill() {
    g_oom_kills.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

bool below_low_watermark() {
    return buddy::stats().free_pages < g_wmark_low;
}

namespace {
i64 adjusted_pages(u64 usage, i32 adjustment, u64 total) {
    const auto scale = static_cast<i64>(total / MINIOS_MM_OOM_ADJUSTMENT_SCALE);
    return static_cast<i64>(usage) + static_cast<i64>(adjustment) * scale;
}

bool eligible_leader(const sched::Task& task) {
    if (task.is_idle || task.pid <= sched::MINIOS_SCHED_JOB_INIT_PID) {
        return false;
    }
    if (task.leader || task.vfork_parent) {
        return false;
    }
    if (task.reap_ready || !task.active_members.load()) {
        return false;
    }
    return task.group_exit.load() == sched::MINIOS_SCHED_GROUP_RUNNING_STATUS && !task.oom_killed.load();
}

// Registry and task state held. A local kill requires both membership
// and address space charges inside the limiting subtree.
bool in_oom_scope(const sched::Task& task, const proc::Cgroup* limiting) {
    if (!limiting) {
        return true;
    }
    if (!proc::container::cgroup_is_descendant(task.cgroup, limiting)) {
        return false;
    }
    for (auto* group = task.mm->group; group; group = group->memory_parent) {
        if (group == limiting) {
            return true;
        }
    }
    return false;
}

bool sample_badness(const sched::Task& task, const proc::Cgroup* limiting, u64 total, i64& score) {
    if (!eligible_leader(task)) {
        return false;
    }
    const auto adjustment = task.oom_adjustment();
    if (adjustment <= MINIOS_MM_OOM_IMMUNE_SCORE) {
        return false;
    }
    sync::IrqLockGuard state(task.state_lock);
    auto* const space = task.mm;
    if (!space || !in_oom_scope(task, limiting)) {
        return false;
    }
    if (task.state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE && !task.workers.load()) {
        return false;
    }
    // Never wait on an mm lock while the registry is held.
    bool irq = false;
    if (!space->lock.try_lock_irqsave(irq)) {
        return false;
    }
    const auto usage = space->rss_pages + space->swap_pages;
    space->lock.unlock_irqrestore(irq);
    score = adjusted_pages(usage, adjustment, total);
    return true;
}

u64 positive_score(i64 score) {
    return score > 0 ? static_cast<u64>(score) : 1;
}

struct OomScan {
    proc::Cgroup* limiting;
    u64 total;
    bool terminate;
    bool pending = false;
    sched::Task* best = nullptr;  // Cleared before dropping the registry.
    i64 rank = 0;
    OomCandidate result{};
    proc::Cgroup* owner = nullptr;
};

void rank_oom_task(sched::Task* task, void* raw) {
    auto& scan = *static_cast<OomScan*>(raw);
    if (scan.pending || task->leader) {
        return;
    }
    if (scan.terminate && task->oom_killed.load()) {
        sync::IrqLockGuard state(task->state_lock);
        scan.pending = task->mm && in_oom_scope(*task, scan.limiting);
        return;
    }
    i64 score = 0;
    if (!sample_badness(*task, scan.limiting, scan.total, score)) {
        return;
    }
    // Keep negative ranks distinct; zero in the public score means immune.
    if (!scan.best || score > scan.rank) {
        scan.best = task;
        scan.rank = score;
    }
}

void finish_oom_scan(void* raw) {
    auto& scan = *static_cast<OomScan*>(raw);
    auto* const task = scan.best;
    scan.best = nullptr;
    if (!task || scan.pending) {
        return;
    }
    if (scan.terminate) {
        if (scan.limiting && !missing_fault_pages(*scan.limiting)) {
            return;
        }
        {
            sync::IrqLockGuard state(task->state_lock);
            if (!task->mm || !in_oom_scope(*task, scan.limiting)) {
                return;
            }
            if (task->oom_killed.exchange(true)) {
                return;
            }
            scan.owner = task->mm->group ? task->mm->group : proc::container::root_cgroup();
            proc::container::get_cgroup(scan.owner);
        }
        if (task->process) {
            sched::queue_signal_locked(*task->process, sched::MINIOS_SCHED_SIGNAL_KILL_NUMBER,
                                       sched::MINIOS_SCHED_SIGNAL_KERNEL_CODE, 0, 0);
        } else {
            sched::wake_up_task(task);
        }
    }
    scan.result = {task->pid, positive_score(scan.rank)};
}
}  // namespace

u64 oom_badness(const sched::Task* task) {
    i64 rank = 0;
    return task && sample_badness(*task, nullptr, g_oom_total_pages, rank) ? positive_score(rank) : 0;
}

u64 oom_score(u64 usage_pages, i32 adjustment) {
    if (adjustment <= MINIOS_MM_OOM_IMMUNE_SCORE) {
        return 0;
    }
    const auto total = g_oom_total_pages;
    const auto badness = adjusted_pages(usage_pages, adjustment, total);
    auto score = (1000 + badness * 1000 / static_cast<i64>(total)) * 2 / 3;
    if (score < 0) {
        score = 0;
    }
    if (score > 2000) {
        score = 2000;
    }
    return static_cast<u64>(score);
}

OomCandidate select_oom_victim() {
    OomScan scan{nullptr, g_oom_total_pages, false};
    sched::for_each_task(rank_oom_task, &scan, finish_oom_scan);
    return scan.result;
}

bool oom_kill_victim(OomCandidate* out_victim, proc::Cgroup* limiting) {
    OomScan scan{limiting, g_oom_total_pages, true};
    if (limiting) {
        sync::IrqLockGuard guard(limiting->lock);
        if (limiting->memory_current_pages < limiting->memory_max_pages) {
            return false;
        }
        if (limiting->memory_max_pages < scan.total) {
            scan.total = limiting->memory_max_pages;
        }
    }
    sched::for_each_task(rank_oom_task, &scan, finish_oom_scan);
    if (!scan.owner) {
        return false;
    }
    lib::ScopedOwner<proc::Cgroup, proc::container::destroy_cgroup> owner(scan.owner);
    note_oom_kill();
    (void)proc::container::finish_oom_kill(owner.get(), limiting);
    if (out_victim) {
        *out_victim = scan.result;
    }
    return true;
}

void note_huge_alloc() {
    g_huge_allocs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}
void note_huge_split(usize leaves) {
    g_huge_splits.fetch_add(leaves, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}
void note_file_fault() {
    g_file_mmap_faults.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}
void note_mprotect() {
    g_mprotect_calls.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

VmScanStats stats() {
    VmScanStats st{};
    {
        sync::IrqLockGuard g(g_vmscan_lock);
        st.active_pages = g_active_pages;
        st.inactive_pages = g_inactive_pages;
        st.rmap_entries = g_rmap_entries;
        st.pte_a_refreshes = g_pte_a_refreshes;
        st.lru_demotions = g_lru_demotions;
        st.lru_promotions = g_lru_promotions;
        st.swap_outs = g_swap_outs;
    }
    {
        sync::IrqLockGuard g(g_swap_lock);
        st.swap_used_slots = g_swap_used_slots;
        st.swap_total_slots = MINIOS_MM_SWAP_SLOT_LIMIT;
        st.zswap_compressed_pages = g_zswap_compressed_pages;
        st.zswap_total_compressed = g_zswap_total_compressed;
        st.zswap_stored_bytes = g_zswap_stored_bytes;
    }
    st.swap_ins = g_swap_ins.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    st.oom_kills = g_oom_kills.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    st.huge_allocs = g_huge_allocs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    st.huge_splits = g_huge_splits.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    st.file_mmap_faults = g_file_mmap_faults.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    st.mprotect_calls = g_mprotect_calls.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    st.reclaimed = {.direct = g_direct_pages.load(), .background = g_background_pages.load()};
    st.wmark_min = g_wmark_min;
    st.wmark_flusher = g_wmark_min - MINIOS_MM_RECLAIM_FLUSHER_RESERVE_PAGES;
    st.wmark_low = g_wmark_low;
    st.wmark_high = g_wmark_high;
    return st;
}

}  // namespace mm::vmscan

bool mm::bind_memory_group(MmStruct* space, proc::Cgroup* group) {
    sync::IrqLockGuard guard(vmscan::g_vmscan_lock);
    if (space->group == group) {
        return true;
    }
    if (space->group || !group) {
        return false;
    }
    if (!group->try_charge_memory(space->rss_pages)) {
        return false;
    }
    proc::container::get_cgroup(group);
    space->group = group;
    group->change_mapped_pages(space->mappings.mapped, true);
    if (space->inactive_anon_pages) {
        group->change_inactive_anon(space->inactive_anon_pages, true);
    }
    return true;
}
