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
#include <proc/container.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace mm::slub {

namespace {

constexpr usize MINIOS_MM_SLUB_MAX_REQUEST_BYTES = MINIOS_MM_PAGE_SIZE_BYTES << MINIOS_MM_BUDDY_MAX_ORDER;
constexpr usize MINIOS_MM_SLUB_CLASS_SIZES[] = {16, 32, 64, 128, 256, 512, 1024, 2048};
constexpr usize MINIOS_MM_SLUB_CLASS_COUNT = sizeof(MINIOS_MM_SLUB_CLASS_SIZES) / sizeof(usize);

// 归还时覆盖链指针之后的载荷，便于调试过期引用。
constexpr u8 MINIOS_MM_SLUB_FREE_POISON = 0x6B;

struct FreeNode {
    FreeNode* next;
};

// 首个能容纳请求的尺寸类必须是最小可用类。空闲对象原地存放链指针。
// 按默认 new 的对齐检查每个步长，保证同页内后续对象也满足对齐要求。
consteval bool valid_size_classes() {
    usize previous = 0;
    for (const auto bytes : MINIOS_MM_SLUB_CLASS_SIZES) {
        if (bytes <= previous || bytes > MINIOS_MM_PAGE_SIZE_BYTES) {
            return false;
        }
        if (bytes < sizeof(FreeNode) || bytes % alignof(max_align_t) != 0) {
            return false;
        }
        previous = bytes;
    }
    return previous != 0;
}
static_assert(valid_size_classes(), "SLUB requires increasing, aligned object sizes that fit in one page");

// 统计量为整个 SLUB 模块所有，不属于某个尺寸类的对象。
lib::Atomic<u64> g_active_slabs{0};

// 本核持有活跃页的本地空闲链。远端释放只更新描述符，不能改动本链。
struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) PerCpuSlab {
    Page* page = nullptr;
    FreeNode* freelist = nullptr;
    u16 free_count = 0;

    void* take() {
        auto* const object = this->freelist;
        this->freelist = object->next;
        --this->free_count;
        return object;
    }

    void give_back(FreeNode* node) {
        node->next = this->freelist;
        this->freelist = node;
        ++this->free_count;
    }

    // 持缓存锁且本地链为空时转移整条链。活跃页上的存活数为 inuse - free_count。
    void attach_locked(Page& source) {
        this->page = &source;
        this->freelist = static_cast<FreeNode*>(source.slab.freelist);
        source.slab.freelist = nullptr;
        for (auto* node = this->freelist; node; node = node->next) {
            ++this->free_count;
        }
        source.slab.inuse = static_cast<u16>(source.slab.inuse + this->free_count);
    }
};

enum class ReleaseAction : u8 {
    MINIOS_MM_SLUB_KEEP_PAGE,
    MINIOS_MM_SLUB_RETURN_PAGE,
};

class KmemCache {
public:
    void init(usize obj_size, bool charged = false) {
        this->charged_ = charged;
        this->obj_size_ = obj_size;
        this->partial_list_.init();
        for (auto& local : this->cpu_slabs_) {
            local = {};
        }
    }

    void* alloc() {
        arch::IrqGuard irq_guard;
        auto& local = this->cpu_slabs_[arch::current_cpu().cpu_index];
        if (local.freelist) {
            return local.take();
        }

        {
            sync::SpinLockGuard guard(this->lock_);
            if (this->refill_locked(local)) {
                return local.take();
            }
        }

        // 向 Buddy 申请或归还整页时不能持有缓存锁，避免锁顺序反转。
        auto* const fresh = this->alloc_fresh_slab();
        if (!fresh) {
            return nullptr;
        }
        {
            sync::SpinLockGuard guard(this->lock_);
            local.attach_locked(*fresh);
        }
        return local.take();
    }

    // 记账缓存的末尾为归属指针保留空间，返回地址仍保持原尺寸类的对齐。
    void* alloc_charged(proc::Cgroup& group) {
        const auto reserved = group.charge_kernel(this->obj_size_);
        if (!reserved) {
            return nullptr;
        }
        auto* const object = this->alloc();
        if (!object) {
            group.release_kernel(this->obj_size_);
            return nullptr;
        }
        auto* const owner = &group;
        memcpy(static_cast<u8*>(object) + this->obj_size_ - sizeof(owner), &owner, sizeof(owner));
        return object;
    }

    void free(Page* page, void* obj) {
        if (this->charged_) {
            proc::Cgroup* owner = nullptr;
            memcpy(&owner, static_cast<u8*>(obj) + this->obj_size_ - sizeof(owner), sizeof(owner));
            owner->release_kernel(this->obj_size_);
        }
        KASSERT(page->slab.cache == this, "SLUB free cache mismatch");
        if (this->obj_size_ > sizeof(FreeNode)) {
            memset(static_cast<u8*>(obj) + sizeof(FreeNode), MINIOS_MM_SLUB_FREE_POISON,
                   this->obj_size_ - sizeof(FreeNode));
        }
        arch::IrqGuard irq_guard;
        auto& local = this->cpu_slabs_[arch::current_cpu().cpu_index];
        auto* const node = static_cast<FreeNode*>(obj);
        if (local.page == page) {
            local.give_back(node);
            return;
        }
        const auto action = this->release_remote(*page, node);
        if (action == ReleaseAction::MINIOS_MM_SLUB_RETURN_PAGE) {
            buddy::free_page(buddy::page_to_pa(page));
        }
    }

private:
    bool refill_locked(PerCpuSlab& local) {
        if (local.page && local.page->slab.freelist) {
            local.attach_locked(*local.page);
            return true;
        }
        // 本地和远端空闲链均耗尽，旧页转为满页。
        local.page = nullptr;
        auto* const link = this->partial_list_.pop_front();
        if (!link) {
            return false;
        }
        auto* const partial = lib::container_of(link, &Page::link);
        local.attach_locked(*partial);
        return true;
    }

    bool active_locked(const Page& page) const {
        for (const auto& local : this->cpu_slabs_) {
            if (local.page == &page) {
                return true;
            }
        }
        return false;
    }

    ReleaseAction release_remote(Page& page, FreeNode* node) {
        sync::SpinLockGuard guard(this->lock_);
        auto& slab = page.slab;
        KASSERT(slab.inuse > 0, "SLUB inuse underflow");
        const auto was_full = slab.freelist == nullptr;
        node->next = static_cast<FreeNode*>(slab.freelist);
        slab.freelist = node;
        --slab.inuse;
        if (this->active_locked(page)) {
            return ReleaseAction::MINIOS_MM_SLUB_KEEP_PAGE;
        }
        if (slab.inuse == 0) {
            if (!was_full) {
                page.link.unlink();
            }
            g_active_slabs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            return ReleaseAction::MINIOS_MM_SLUB_RETURN_PAGE;
        }
        if (was_full) {
            this->partial_list_.push_front(&page.link);
        }
        return ReleaseAction::MINIOS_MM_SLUB_KEEP_PAGE;
    }

    Page* alloc_fresh_slab() {
        const auto pa = buddy::alloc_page(false);
        if (pa == 0) {
            return nullptr;
        }
        auto* const page = buddy::pa_to_page(pa);
        page->flags |= MINIOS_MM_PAGE_SLAB_MASK;
        page->slab.cache = this;
        page->slab.inuse = 0;
        page->slab.capacity = static_cast<u16>(mm::MINIOS_MM_PAGE_SIZE_BYTES / this->obj_size_);
        page->link.init();

        auto* const base = arch::direct_ptr<u8>(pa);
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

    bool charged_ = false;
    usize obj_size_ = 0;
    sync::TicketSpinLock lock_;
    lib::ListHead partial_list_;
    PerCpuSlab cpu_slabs_[arch::MINIOS_ARCH_SMP_CPU_LIMIT];
};

KmemCache g_caches[MINIOS_MM_SLUB_CLASS_COUNT];
KmemCache g_charged_caches[MINIOS_MM_SLUB_CLASS_COUNT];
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
        g_charged_caches[i].init(MINIOS_MM_SLUB_CLASS_SIZES[i], true);
    }
}

void* kmalloc(usize size) {
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    if (auto* const task = sched::current()) {
        const auto reject = task->heap_fault.reject();
        if (reject) {
            return nullptr;
        }
    }
#endif
    // 在向上取整之前拒绝过大的请求，避免长度回绕导致错误地分配一页。
    if (size > MINIOS_MM_SLUB_MAX_REQUEST_BYTES) {
        return nullptr;
    }
    if (size == 0) {
        size = 1;
    }

    auto* const group = proc::container::allocation_group();
    const auto cls = size_to_class(group ? size + sizeof(group) : size);
    void* ptr = nullptr;
    if (cls < MINIOS_MM_SLUB_CLASS_COUNT) {
        if (group) {
            ptr = g_charged_caches[cls].alloc_charged(*group);
        } else {
            ptr = g_caches[cls].alloc();
        }
    } else {
        const auto order = bytes_to_order(size);
        ptr = arch::direct_ptr<void>(buddy::alloc_kernel_pages(order, false));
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

    const auto address = arch::physical_address(ptr);
    const auto pa = address & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
    auto* const page = buddy::pa_to_page(pa);
    KASSERT(page != nullptr, "kfree: pointer outside physical RAM");

    if (page->is_slab()) {
        auto* cache = static_cast<KmemCache*>(page->slab.cache);
        cache->free(page, ptr);
    } else {
        KASSERT(address == pa, "kfree: large allocation pointer not page-aligned");
        buddy::free_pages(pa, page->order);
    }
    g_total_frees.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

SlubStats stats() {
    u64 allocs = g_total_allocs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    u64 frees = g_total_frees.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    return SlubStats{
        .active_slabs = g_active_slabs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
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
