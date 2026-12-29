#include <arch/address.hpp>
#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/slub.hpp>

namespace mm::slub {

namespace {

constexpr usize MINIOS_MM_SLUB_MAX_REQUEST_BYTES = MINIOS_MM_PAGE_SIZE_BYTES << MINIOS_MM_BUDDY_MAX_ORDER;
constexpr usize MINIOS_MM_SLUB_CLASS_COUNT = 8;
constexpr usize MINIOS_MM_SLUB_CLASS_SIZES[MINIOS_MM_SLUB_CLASS_COUNT] = {16, 32, 64, 128, 256, 512, 1024, 2048};

// KASAN-lite poisoning byte written on kfree() to catch use-after-free bugs
// early
constexpr u8 MINIOS_MM_SLUB_FREE_POISON = 0x6B;

struct FreeNode {
    FreeNode* next;
};

class SimpleSpinLock {
public:
    void lock() {
        while (this->flag_.exchange(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) != 0) {
            arch::cpu_relax();
        }
    }
    void unlock() { this->flag_.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER); }

private:
    lib::Atomic<u32> flag_{0};
};

// Per-CPU active slab fast-path state (analogous to Linux `struct
// kmem_cache_cpu`). Cache-line aligned to eliminate false sharing across SMP
// cores. Invariant: while `page` is bound to a CPU, `live_objects ==
// page->slab.inuse - free_count`.
struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) PerCpuSlab {
    Page* page = nullptr;
    FreeNode* freelist = nullptr;  // Owned exclusively by this CPU (IRQ-disabled, lock-free!)
    u16 free_count = 0;
};

// SLUB object cache for a single size class (analogous to Linux `struct
// kmem_cache`)
class KmemCache {
public:
    void init(usize obj_size) {
        this->obj_size_ = obj_size;
        this->partial_list_.init();
        for (usize i = 0; i < arch::MINIOS_ARCH_SMP_CPU_LIMIT; ++i) {
            this->cpu_slabs_[i].page = nullptr;
            this->cpu_slabs_[i].freelist = nullptr;
            this->cpu_slabs_[i].free_count = 0;
        }
    }

    usize obj_size() const { return this->obj_size_; }

    void* alloc() {
        arch::IrqGuard irq_guard;
        u64 cpu_idx = arch::current_cpu().cpu_index;
        PerCpuSlab& local = this->cpu_slabs_[cpu_idx];

        // 1. Lock-free Per-CPU fast path (zero cross-CPU atomics or locks!)
        if (local.freelist != nullptr) {
            FreeNode* obj = local.freelist;
            local.freelist = obj->next;
            --local.free_count;
            return obj;
        }

        // 2. Slow path: acquire cache lock to harvest remote frees or fetch a
        // new slab
        this->lock_.lock();

        if (local.page != nullptr) {
            // Check if other CPUs remotely freed objects back into our active
            // page
            if (local.page->slab.freelist != nullptr) {
                steal_remote_freelist_locked(local, local.page);
                this->lock_.unlock();
                FreeNode* obj = local.freelist;
                local.freelist = obj->next;
                --local.free_count;
                return obj;
            }
            // Active page is genuinely full (free_count == 0 and no remote
            // frees): detach it
            local.page = nullptr;
        }

        // Try taking a partially-free slab from the shared partial list
        if (!this->partial_list_.empty()) {
            lib::ListHead* node = this->partial_list_.pop_front();
            Page* p = lib::container_of(node, &Page::link);
            local.page = p;
            steal_remote_freelist_locked(local, p);
            this->lock_.unlock();
            FreeNode* obj = local.freelist;
            local.freelist = obj->next;
            --local.free_count;
            return obj;
        }

        this->lock_.unlock();

        // 3. Allocate a brand new 4 KiB slab page from Buddy
        Page* fresh = this->alloc_fresh_slab();
        if (!fresh) {
            return nullptr;
        }

        this->lock_.lock();
        local.page = fresh;
        steal_remote_freelist_locked(local, fresh);
        this->lock_.unlock();

        FreeNode* obj = local.freelist;
        local.freelist = obj->next;
        --local.free_count;
        return obj;
    }

    void free(Page* page, void* obj) {
        KASSERT(page->slab.cache == this, "SLUB free cache mismatch");

        // Poison payload bytes (after FreeNode header) to surface UAF quickly
        if (this->obj_size_ > sizeof(FreeNode)) {
            memset(static_cast<u8*>(obj) + sizeof(FreeNode), MINIOS_MM_SLUB_FREE_POISON,
                   this->obj_size_ - sizeof(FreeNode));
        }

        arch::IrqGuard irq_guard;
        u64 cpu_idx = arch::current_cpu().cpu_index;
        PerCpuSlab& local = this->cpu_slabs_[cpu_idx];

        // 1. Lock-free fast path: freeing into current CPU's own active slab
        if (local.page == page) {
            auto* node = static_cast<FreeNode*>(obj);
            node->next = local.freelist;
            local.freelist = node;
            ++local.free_count;
            return;
        }

        // 2. Remote/non-active slab free: push onto page's remote freelist
        // under cache lock
        this->lock_.lock();

        bool was_full = (page->slab.freelist == nullptr);
        auto* node = static_cast<FreeNode*>(obj);
        node->next = static_cast<FreeNode*>(page->slab.freelist);
        page->slab.freelist = node;
        KASSERT(page->slab.inuse > 0, "SLUB double-free detected (inuse == 0)");
        --page->slab.inuse;

        bool is_active_anywhere = false;
        for (usize i = 0; i < arch::MINIOS_ARCH_SMP_CPU_LIMIT; ++i) {
            if (this->cpu_slabs_[i].page == page) {
                is_active_anywhere = true;
                break;
            }
        }

        if (!is_active_anywhere) {
            if (page->slab.inuse == 0) {
                if (!was_full) {
                    page->link.unlink();
                }
                g_active_slabs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
                this->lock_.unlock();
                buddy::free_page(buddy::page_to_pa(page));
                return;
            }
            if (was_full) {
                this->partial_list_.push_front(&page->link);
            }
        }

        this->lock_.unlock();
    }

private:
    static void steal_remote_freelist_locked(PerCpuSlab& local, Page* page) {
        auto* head = static_cast<FreeNode*>(page->slab.freelist);
        page->slab.freelist = nullptr;
        u16 count = 0;
        for (FreeNode* cur = head; cur != nullptr; cur = cur->next) {
            ++count;
        }
        page->slab.inuse = static_cast<u16>(page->slab.inuse + count);
        local.freelist = head;
        local.free_count = count;
    }

    Page* alloc_fresh_slab() {
        paddr_t pa = buddy::alloc_page(/*zeroed=*/false);
        if (pa == 0) {
            return nullptr;
        }
        Page* page = buddy::pa_to_page(pa);
        page->flags |= MINIOS_MM_PAGE_SLAB_MASK;
        page->slab.cache = this;
        page->slab.inuse = 0;
        page->slab.capacity = static_cast<u16>(mm::MINIOS_MM_PAGE_SIZE_BYTES / this->obj_size_);
        page->link.init();

        u8* base = arch::direct_ptr<u8>(pa);
        FreeNode* head = nullptr;
        for (u16 i = page->slab.capacity; i > 0; --i) {
            auto* slot = reinterpret_cast<FreeNode*>(base + static_cast<usize>(i - 1) * this->obj_size_);
            slot->next = head;
            head = slot;
        }
        page->slab.freelist = head;
        g_active_slabs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        return page;
    }

    usize obj_size_ = 0;
    SimpleSpinLock lock_;
    lib::ListHead partial_list_;
    PerCpuSlab cpu_slabs_[arch::MINIOS_ARCH_SMP_CPU_LIMIT];

public:
    static inline lib::Atomic<u64> g_active_slabs{0};
};

KmemCache g_caches[MINIOS_MM_SLUB_CLASS_COUNT];
lib::Atomic<u64> g_total_allocs{0};
lib::Atomic<u64> g_total_frees{0};

usize size_to_class(usize size) {
    for (usize i = 0; i < MINIOS_MM_SLUB_CLASS_COUNT; ++i) {
        if (size <= MINIOS_MM_SLUB_CLASS_SIZES[i]) {
            return i;
        }
    }
    return MINIOS_MM_SLUB_CLASS_COUNT;
}

usize bytes_to_order(usize size) {
    const auto pages = 1 + ((size - 1) >> MINIOS_MM_PAGE_OFFSET_BITS);
    usize order = 0;
    while ((1ULL << order) < pages) {
        ++order;
    }
    return order;
}

}  // namespace

void init() {
    for (usize i = 0; i < MINIOS_MM_SLUB_CLASS_COUNT; ++i) {
        g_caches[i].init(MINIOS_MM_SLUB_CLASS_SIZES[i]);
    }
}

void* kmalloc(usize size) {
    // 在向上取整之前拒绝过大的请求，避免长度回绕导致错误地分配一页。
    if (size > MINIOS_MM_SLUB_MAX_REQUEST_BYTES) {
        return nullptr;
    }
    if (size == 0) {
        size = 1;
    }

    usize cls = size_to_class(size);
    void* ptr = nullptr;
    if (cls < MINIOS_MM_SLUB_CLASS_COUNT) {
        ptr = g_caches[cls].alloc();
    } else {
        usize order = bytes_to_order(size);
        ptr = arch::direct_ptr<void>(buddy::alloc_pages(order, /*zeroed=*/false));
    }

    if (ptr) {
        g_total_allocs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    return ptr;
}

void* kzalloc(usize size) {
    void* ptr = kmalloc(size);
    if (ptr) {
        memset(ptr, 0, size);
    }
    return ptr;
}

void kfree(void* ptr) {
    if (!ptr) {
        return;
    }

    paddr_t pa = arch::physical_address(ptr) & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
    Page* page = buddy::pa_to_page(pa);
    KASSERT(page != nullptr, "kfree: pointer outside physical RAM");

    if (page->is_slab()) {
        auto* cache = static_cast<KmemCache*>(page->slab.cache);
        cache->free(page, ptr);
    } else {
        KASSERT((arch::physical_address(ptr) & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL)) == 0,
                "kfree: large allocation pointer not page-aligned");
        buddy::free_pages(pa, page->order);
    }
    g_total_frees.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

SlubStats stats() {
    u64 allocs = g_total_allocs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    u64 frees = g_total_frees.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    return SlubStats{
        .active_slabs = KmemCache::g_active_slabs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
        .total_allocs = allocs,
        .total_frees = frees,
        .live_objects = allocs >= frees ? allocs - frees : 0,
    };
}

}  // namespace mm::slub

// ---------------------------------------------------------------------------
// Global Freestanding C++20 operator new / delete backed by SLUB + Buddy
// ---------------------------------------------------------------------------

namespace std {
enum class align_val_t : usize {};
}

void* operator new(usize size) {
    return mm::slub::kmalloc(size);
}

void* operator new[](usize size) {
    return mm::slub::kmalloc(size);
}

void* operator new(usize size, std::align_val_t align) {
    usize a = static_cast<usize>(align);
    return mm::slub::kmalloc(size < a ? a : size);
}

void* operator new[](usize size, std::align_val_t align) {
    usize a = static_cast<usize>(align);
    return mm::slub::kmalloc(size < a ? a : size);
}

void operator delete(void* ptr) noexcept {
    mm::slub::kfree(ptr);
}

void operator delete[](void* ptr) noexcept {
    mm::slub::kfree(ptr);
}

void operator delete(void* ptr, usize) noexcept {
    mm::slub::kfree(ptr);
}

void operator delete[](void* ptr, usize) noexcept {
    mm::slub::kfree(ptr);
}

void operator delete(void* ptr, std::align_val_t) noexcept {
    mm::slub::kfree(ptr);
}

void operator delete[](void* ptr, std::align_val_t) noexcept {
    mm::slub::kfree(ptr);
}

void operator delete(void* ptr, usize, std::align_val_t) noexcept {
    mm::slub::kfree(ptr);
}

void operator delete[](void* ptr, usize, std::align_val_t) noexcept {
    mm::slub::kfree(ptr);
}
