#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/list.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace mm::vmscan {

namespace {

constexpr usize MINIOS_MM_RLE_RUN_LIMIT = 255;
constexpr i32 MINIOS_MM_OOM_IMMUNE_SCORE = -1000;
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
    u32 rmap_count = 0;
    lib::ListHead lru_link{};
    lib::ListHead hash_link{};
    lib::ListHead rmap_list{};
};

struct SwapSlot {
    bool in_use = false;
    bool compressed = false;
    u32 refcount = 0;
    u16 comp_len = 0;
    i16 raw_frame_idx = -1;
    u8* comp_buf = nullptr;
};

sync::IrqSpinLock g_vmscan_lock;
lib::ListHead g_active_lru;
lib::ListHead g_inactive_lru;
lib::ListHead g_page_hash[MINIOS_MM_RMAP_HASH_BUCKETS];

sync::IrqSpinLock g_swap_lock;
SwapSlot g_swap_slots[MINIOS_MM_SWAP_SLOT_LIMIT];
paddr_t g_raw_swap_frames[MINIOS_MM_SWAP_RESERVED_FRAMES]{};
bool g_raw_frame_used[MINIOS_MM_SWAP_RESERVED_FRAMES]{};

bool g_initialized = false;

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
lib::Atomic<u64> g_huge_allocs{0};
lib::Atomic<u64> g_huge_splits{0};
lib::Atomic<u64> g_file_mmap_faults{0};
lib::Atomic<u64> g_mprotect_calls{0};

constexpr usize MINIOS_MM_RECLAIM_BATCH_PAGES = 32;
sched::WaitQueueHead g_reclaim_wait;
lib::Atomic<bool> g_reclaim_requested{false};
lib::Atomic<u64> g_background_pages{0};
lib::Atomic<u64> g_direct_pages{0};
u64 g_wmark_min = 64;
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

// Simple fast byte-run RLE compressor for zswap:
// Format: pairs of [count (1..255), value]. Returns compressed length, or 0 if
// output would exceed `max_out`.
usize rle_compress(const u8* src, usize src_len, u8* dst, usize max_out) {
    usize out = 0;
    usize i = 0;
    while (i < src_len) {
        u8 val = src[i];
        usize run = 1;
        while (run < src_len - i && run < MINIOS_MM_RLE_RUN_LIMIT) {
            if (src[i + run] != val) {
                break;
            }
            ++run;
        }
        if (out + 2 > max_out) {
            return 0;  // Incompressible -> fallback to raw swap frame
        }
        dst[out++] = static_cast<u8>(run);
        dst[out++] = val;
        i += run;
    }
    return out;
}

bool rle_decompress(const u8* src, usize src_len, u8* dst, usize dst_len) {
    usize out = 0;
    usize i = 0;
    while (i + 1 < src_len) {
        usize run = src[i];
        u8 val = src[i + 1];
        i += 2;
        if (out + run > dst_len) {
            return false;
        }
        memset(dst + out, val, run);
        out += run;
    }
    return out == dst_len;
}

void free_slot_storage_locked(SwapSlot& slot) {
    if (slot.compressed && slot.comp_buf) {
        slub::kfree(slot.comp_buf);
        slot.comp_buf = nullptr;
        if (g_zswap_compressed_pages > 0) {
            --g_zswap_compressed_pages;
        }
        if (g_zswap_stored_bytes >= slot.comp_len) {
            g_zswap_stored_bytes -= slot.comp_len;
        }
    }
    if (slot.raw_frame_idx >= 0 && slot.raw_frame_idx < static_cast<i16>(MINIOS_MM_SWAP_RESERVED_FRAMES)) {
        g_raw_frame_used[slot.raw_frame_idx] = false;
        slot.raw_frame_idx = -1;
    }
    slot.compressed = false;
    slot.comp_len = 0;
    slot.in_use = false;
    slot.refcount = 0;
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
    g_wmark_min = bs.managed_pages / 128ULL;
    if (g_wmark_min < 64ULL) {
        g_wmark_min = 64ULL;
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

void rmap_add(paddr_t pa, MmStruct* mm, vaddr_t va) {
    if (!g_initialized) {
        return;
    }
    if (pa == 0 || !mm) {
        return;
    }

    auto* entry = new RmapEntry();
    if (!entry) {
        return;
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
            return;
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
                return;
            }
        }
    }

    tp->rmap_list.push_back(&entry->page_link);
    ++tp->rmap_count;
    ++g_rmap_entries;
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
            ent->page_link.unlink();
            delete ent;
            if (tp->rmap_count > 0) {
                --tp->rmap_count;
            }
            if (g_rmap_entries > 0) {
                --g_rmap_entries;
            }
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
                    ent->page_link.unlink();
                    delete ent;
                    if (tp->rmap_count > 0) {
                        --tp->rmap_count;
                    }
                    if (g_rmap_entries > 0) {
                        --g_rmap_entries;
                    }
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
}

i64 swap_alloc_slot() {
    sync::IrqLockGuard g(g_swap_lock);
    for (usize offset = 0; offset < MINIOS_MM_SWAP_SLOT_LIMIT; ++offset) {
        const auto i = (g_next_slot + offset) % MINIOS_MM_SWAP_SLOT_LIMIT;
        if (!g_swap_slots[i].in_use) {
            g_swap_slots[i] = SwapSlot{};
            g_swap_slots[i].in_use = true;
            g_swap_slots[i].refcount = 1;
            ++g_swap_used_slots;
            g_next_slot = (i + 1) % MINIOS_MM_SWAP_SLOT_LIMIT;
            return static_cast<i64>(i);
        }
    }
    return -1;
}

void swap_dup_slot(u64 slot) {
    if (slot >= MINIOS_MM_SWAP_SLOT_LIMIT) {
        return;
    }
    sync::IrqLockGuard g(g_swap_lock);
    if (g_swap_slots[slot].in_use) {
        ++g_swap_slots[slot].refcount;
    }
}

void swap_free_slot(u64 slot) {
    if (slot >= MINIOS_MM_SWAP_SLOT_LIMIT) {
        return;
    }
    sync::IrqLockGuard g(g_swap_lock);
    SwapSlot& s = g_swap_slots[slot];
    if (!s.in_use) {
        return;
    }
    if (s.refcount > 1) {
        --s.refcount;
        return;
    }
    free_slot_storage_locked(s);
}

bool swap_write(u64 slot, paddr_t src_pa) {
    if (slot >= MINIOS_MM_SWAP_SLOT_LIMIT || src_pa == 0) {
        return false;
    }

    // Attempt RLE zswap compression into a small stack buffer (<= 1024 B)
    u8 comp_tmp[MINIOS_MM_ZSWAP_LIMIT_BYTES];
    usize clen =
        rle_compress(arch::direct_ptr<const u8>(src_pa), mm::MINIOS_MM_PAGE_SIZE_BYTES, comp_tmp, sizeof(comp_tmp));

    u8* heap_comp = nullptr;
    if (clen > 0) {
        heap_comp = static_cast<u8*>(slub::kmalloc(clen));
        if (heap_comp) {
            memcpy(heap_comp, comp_tmp, clen);
        }
    }

    sync::IrqLockGuard g(g_swap_lock);
    SwapSlot& s = g_swap_slots[slot];
    if (!s.in_use) {
        if (heap_comp) {
            slub::kfree(heap_comp);
        }
        return false;
    }

    if (heap_comp != nullptr) {
        s.compressed = true;
        s.comp_len = static_cast<u16>(clen);
        s.comp_buf = heap_comp;
        s.raw_frame_idx = -1;
        ++g_zswap_compressed_pages;
        ++g_zswap_total_compressed;
        g_zswap_stored_bytes += clen;
        return true;
    }

    // Fallback: copy raw 4 KiB into a pre-reserved swap backing frame
    for (usize i = 0; i < MINIOS_MM_SWAP_RESERVED_FRAMES; ++i) {
        if (!g_raw_frame_used[i] && g_raw_swap_frames[i] != 0) {
            g_raw_frame_used[i] = true;
            s.compressed = false;
            s.raw_frame_idx = static_cast<i16>(i);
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
    if (!s.in_use) {
        return false;
    }

    if (s.compressed && s.comp_buf != nullptr) {
        return rle_decompress(s.comp_buf, s.comp_len, arch::direct_ptr<u8>(dst_pa), mm::MINIOS_MM_PAGE_SIZE_BYTES);
    }
    if (s.raw_frame_idx >= 0 && s.raw_frame_idx < static_cast<i16>(MINIOS_MM_SWAP_RESERVED_FRAMES)) {
        memcpy(arch::direct_ptr<void>(dst_pa), arch::direct_ptr<const void>(g_raw_swap_frames[s.raw_frame_idx]),
               mm::MINIOS_MM_PAGE_SIZE_BYTES);
        return true;
    }
    return false;
}

void note_swap_in() {
    g_swap_ins.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

static usize age_pages(usize max_scan, bool revisit) {
    if (!g_initialized) {
        return 0;
    }

    usize demoted = 0;
    sync::IrqLockGuard g(g_vmscan_lock);

    usize limit = (max_scan < g_active_pages) ? max_scan : static_cast<usize>(g_active_pages);
    usize scanned = 0;
    while (scanned < limit && !g_active_lru.empty()) {
        auto* const tail = revisit ? g_active_lru.next : g_active_lru.prev;
        TrackedPage* tp = lib::container_of(tail, &TrackedPage::lru_link);
        ++scanned;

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
            tp->active = false;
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

static usize shrink_cold(usize target_reclaim, MmStruct* owner) {
    if (!g_initialized || target_reclaim == 0) {
        return 0;
    }

    usize reclaimed = 0;
    sync::IrqLockGuard g(g_vmscan_lock);

    usize max_iters = static_cast<usize>(g_inactive_pages) + 1;
    usize iters = 0;
    while (reclaimed < target_reclaim && iters < max_iters) {
        if (g_inactive_lru.empty()) {
            break;
        }
        ++iters;
        lib::ListHead* tail = g_inactive_lru.prev;
        TrackedPage* tp = lib::container_of(tail, &TrackedPage::lru_link);

        // 自动换出仅限本次缺页线程独占的匿名页，不复制别的 CPU 正在写的内容。
        if (owner && !exclusive_owner(tp, owner)) {
            tp->lru_link.unlink();
            g_inactive_lru.push_front(&tp->lru_link);
            continue;
        }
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
                lib::ListHead* rn = tp->rmap_list.pop_front();
                delete lib::container_of(rn, &RmapEntry::page_link);
                if (g_rmap_entries > 0) {
                    --g_rmap_entries;
                }
            }
            unlink_tracked_locked(tp);
            delete tp;
            continue;
        }

        if (accessed) {
            // Referenced while on Inactive LRU -> promote back to Active LRU!
            tp->lru_link.unlink();
            tp->active = true;
            if (g_inactive_pages > 0) {
                --g_inactive_pages;
            }
            g_active_lru.push_front(&tp->lru_link);
            ++g_active_pages;
            ++g_lru_promotions;
            continue;
        }

        // Pass 2: Cold page! Allocate swap slot & persist 4 KiB page contents
        i64 slot = swap_alloc_slot();
        if (slot < 0) {
            break;  // Swap space full
        }
        if (!swap_write(static_cast<u64>(slot), tp->pa)) {
            swap_free_slot(static_cast<u64>(slot));
            break;
        }

        // Pass 3: try_to_unmap — install Swap PTE into every reverse-mapped
        // (mm, va)
        u64 swap_pte = sv39::make_swap_pte(static_cast<u64>(slot));
        usize unmapped = 0;
        paddr_t pa = tp->pa;

        while (!tp->rmap_list.empty()) {
            lib::ListHead* rn = tp->rmap_list.pop_front();
            RmapEntry* ent = lib::container_of(rn, &RmapEntry::page_link);
            if (g_rmap_entries > 0) {
                --g_rmap_entries;
            }

            bool irq = false;
            if (ent->mm->lock.try_lock_irqsave(irq)) {
                i32 level = 0;
                u64* pte = sv39::lookup_pte_raw(ent->mm->page_table, ent->va, &level);
                if (maps_frame(pte, level, pa)) {
                    if (unmapped > 0) {
                        swap_dup_slot(static_cast<u64>(slot));
                    }
                    *pte = swap_pte;
                    if (ent->mm->rss_pages > 0) {
                        --ent->mm->rss_pages;
                    }
                    ++ent->mm->swap_pages;
                    arch::smp::tlb_shootdown_mask(ent->mm->cpu_mask, ent->va, mm::MINIOS_MM_PAGE_SIZE_BYTES);
                    buddy::put_page(pa);
                    ++unmapped;
                }
                ent->mm->lock.unlock_irqrestore(irq);
            }
            delete ent;
        }

        if (unmapped == 0) {
            swap_free_slot(static_cast<u64>(slot));
        } else {
            ++g_swap_outs;
            ++reclaimed;
        }

        unlink_tracked_locked(tp);
        delete tp;
    }

    return reclaimed;
}

usize shrink_inactive_list(usize target_reclaim) {
    return shrink_cold(target_reclaim, nullptr);
}

static usize reclaim_files(usize budget) {
    const auto count = fs::page_cache::stats().cached_pages;
    return fs::page_cache::shrink_lru(count > budget ? count - budget : 0);
}

usize reclaim_pages(usize target_pages) {
    if (!g_initialized || !target_pages) {
        return 0;
    }
    auto reclaimed = reclaim_files(target_pages);
    const auto* task = sched::current();
    if (!task || !task->mm) {
        return reclaimed;
    }
    // 最多两轮，第一次清除访问位，第二次才允许换出。
    for (usize pass = 0; pass < 2 && reclaimed < target_pages; ++pass) {
        // 首轮清访问位的页移到了表头，第二轮从表头复查同一批页。
        age_pages(target_pages * 2, pass != 0);
        reclaimed += shrink_cold(target_pages - reclaimed, task->mm);
    }
    return reclaimed;
}

static void reclaim_worker(void*) {
    for (;;) {
        sched::sleep_until(g_reclaim_wait, []() { return g_reclaim_requested.load(); });
        g_reclaim_requested.store(false);
        // 单次唤醒的总预算有上限，全部被引用或写回失败时立即休眠。
        for (usize pass = 0; pass < 8 && buddy::stats().free_pages < g_wmark_high; ++pass) {
            const auto count = reclaim_files(MINIOS_MM_RECLAIM_BATCH_PAGES);
            if (!count) {
                break;
            }
            g_background_pages.fetch_add(count);
        }
    }
}

void start_reclaimer() {
    g_reclaim_wait.init();
    sched::kthread_create("kswapd", reclaim_worker);
}

void notify_file_pressure() {
    if (below_low_watermark() && !g_reclaim_requested.exchange(true)) {
        g_reclaim_wait.wake_all();
    }
}

bool prepare_user_page() {
    const auto free = buddy::stats().free_pages;
    if (free >= g_wmark_low) {
        return true;
    }
    if (!g_reclaim_requested.exchange(true)) {
        g_reclaim_wait.wake_all();
    }
    if (free > g_wmark_min) {
        return true;
    }
    const auto reclaimed = reclaim_pages(MINIOS_MM_RECLAIM_BATCH_PAGES);
    g_direct_pages.fetch_add(reclaimed);
    if (buddy::stats().free_pages > g_wmark_min) {
        return true;
    }
    // 保留必要的内核页。当前缺页者自行退出，避免异步持有其他进程的裸指针。
    g_oom_kills.fetch_add(1);
    return false;
}

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
void test_pressure() {
    KASSERT(g_direct_pages.load() && g_oom_kills.load(), "expected direct reclaim + bounded OOM");
    lib::kprintf("[reclaim] direct swap: PASS (pages=%lu)\n", g_direct_pages.load());
    fs::page_cache::shrink_lru(0);
    auto* const file = fs::open("/mnt/reclaim", fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_RDWR_MODE |
                                                    fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
    constexpr char MINIOS_MM_RECLAIM_TEST_DATA[] = "dirty-page-readback";
    KASSERT(file && fs::write(file, MINIOS_MM_RECLAIM_TEST_DATA, sizeof(MINIOS_MM_RECLAIM_TEST_DATA)) ==
                        sizeof(MINIOS_MM_RECLAIM_TEST_DATA),
            "seed page");
    const auto before = g_background_pages.load();
    paddr_t head = 0;
    while (buddy::stats().free_pages >= g_wmark_low) {
        const auto page = buddy::alloc_page(false);
        KASSERT(page, "pressure reserve");
        *arch::direct_ptr<paddr_t>(page) = head;
        head = page;
    }
    // 一次真实缓存未命中触发工作线程。测试不直接调用回收器。
    auto* const probe = fs::page_cache::get_page(file->inode, 1, true);
    KASSERT(probe, "pressure probe");
    fs::page_cache::release_page(probe);
    for (usize round = 0; round < 100000 && g_background_pages.load() == before; ++round) {
        sched::yield();
    }
    KASSERT(g_background_pages.load() > before && fs::page_cache::stats().dirty_pages == 0,
            "worker did not write back page");
    while (head) {
        const auto page = head;
        head = *arch::direct_ptr<paddr_t>(page);
        buddy::free_page(page);
    }
    file->offset = 0;
    const auto misses = fs::page_cache::stats().misses;
    char buf[sizeof(MINIOS_MM_RECLAIM_TEST_DATA)]{};
    KASSERT(fs::read(file, buf, sizeof(buf)) == sizeof(buf) &&
                memcmp(buf, MINIOS_MM_RECLAIM_TEST_DATA, sizeof(buf)) == 0,
            "reclaim readback");
    KASSERT(fs::page_cache::stats().misses > misses, "reclaim expected backing read");
    fs::close(file);
    KASSERT(fs::unlink("/mnt/reclaim"), "reclaim cleanup");
    lib::kprintf("[reclaim] background dirty readback: PASS\n");
}
#endif

bool below_low_watermark() {
    return buddy::stats().free_pages < g_wmark_low;
}

u64 oom_badness(const sched::Task* task) {
    if (!task) {
        return 0;
    }
    // Immune: idle, PID 1 (init), kernel threads (mm == nullptr), Zombies, or
    // oom_score_adj == -1000
    if (task->is_idle || task->pid <= 1) {
        return 0;
    }
    if (!task->mm || task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
        return 0;
    }
    if (task->oom_killed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return 0;
    }
    if (task->oom_score_adj <= MINIOS_MM_OOM_IMMUNE_SCORE) {
        return 0;
    }

    u64 points = task->mm->rss_pages + task->mm->swap_pages;
    if (points == 0) {
        points = 1;  // Minimum score for any live user task
    }
    i64 adj = static_cast<i64>(points) + static_cast<i64>(task->oom_score_adj);
    return adj > 1 ? static_cast<u64>(adj) : 1ULL;
}

OomCandidate select_oom_victim() {
    OomCandidate best{};
    sched::for_each_task(
        [](sched::Task* t, void* ctx) {
            auto* b = static_cast<OomCandidate*>(ctx);
            u64 sc = oom_badness(t);
            if (sc > b->score) {
                b->task = t;
                b->pid = t->pid;
                b->score = sc;
            }
        },
        &best);
    return best;
}

bool oom_kill_victim(OomCandidate* out_victim) {
    OomCandidate victim = select_oom_victim();
    if (!victim.task) {
        return false;
    }
    victim.task->oom_killed.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    sched::wake_up_task(victim.task);
    g_oom_kills.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (out_victim) {
        *out_victim = victim;
    }
    return true;
}

void note_huge_alloc() {
    g_huge_allocs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}
void note_huge_split() {
    g_huge_splits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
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
    st.wmark_min = g_wmark_min;
    st.wmark_low = g_wmark_low;
    st.wmark_high = g_wmark_high;
    return st;
}

}  // namespace mm::vmscan
