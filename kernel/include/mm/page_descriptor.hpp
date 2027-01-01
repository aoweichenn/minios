#pragma once
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/types.hpp>
#include <mm/page.hpp>
namespace proc {
struct Cgroup;
}
namespace mm {
struct HugeSubpool;
// 按位记录物理页用途。只有空闲块头带有 FREE 标志。
constexpr u8 MINIOS_MM_PAGE_FREE_MASK = 1U << 0;
constexpr u8 MINIOS_MM_PAGE_RESERVED_MASK = 1U << 1;
constexpr u8 MINIOS_MM_PAGE_SLAB_MASK = 1U << 2;
constexpr u8 MINIOS_MM_PAGE_DIRTY_MASK = 1U << 3;
constexpr u8 MINIOS_MM_PAGE_PINNED_MASK = 1U << 4;
constexpr u8 MINIOS_MM_PAGE_CACHE_MASK = 1U << 6;  // 文件缓存页，最后一个引用释放前保持不变。
constexpr u8 MINIOS_MM_PAGE_HUGE_MASK = 1U << 5;   // 2 MiB 大页的首页

constexpr u8 MINIOS_MM_PAGE_CHARGED_MASK = 1U << 7;  // 整块内核页持有费用归属。

// 只在 SLUB 页使用缓存字段。独立分配的内核页借用相同空间保存记账组。
struct SlabMetadata {
    u16 inuse = 0;
    u16 capacity = 0;
    KernelPageKind charge_kind = KernelPageKind::MINIOS_MM_KERNEL_PAGE_SLAB;
    void* freelist = nullptr;
    union {
        void* cache = nullptr;
        proc::Cgroup* owner;
    };
};

// Explicit 2 MiB pages reuse the slab storage. Only an unconsumed reservation
// has a virtual address. After first touch the charge follows the physical page.
struct HugeTlbMetadata {
    proc::Cgroup* reservation;
    proc::Cgroup* resident;
    union {
        vaddr_t address;
        bool accounted;
    };
};

// bank 由启动核一次写入。其余字段分别由 Buddy、引用计数和缓存锁管理。
struct Page {
    lib::ListHead link{};
    lib::Atomic<u32> refcount{0};
    u8 order = 0;
    u8 flags = 0;
    u16 bank = 0;  // 稀疏索引号占用原有填充，Page 总大小不变。
    union {
        SlabMetadata slab{};
        HugeTlbMetadata hugetlb;
        // Only the first tail descriptor of an explicit huge page uses
        // this member. The head is already full with cgroup metadata.
        HugeSubpool* subpool;
    };

    bool is_hugetlb() const {
        constexpr u8 MINIOS_MM_PAGE_HUGETLB_FLAGS = MINIOS_MM_PAGE_HUGE_MASK | MINIOS_MM_PAGE_PINNED_MASK;
        return (this->flags & MINIOS_MM_PAGE_HUGETLB_FLAGS) == MINIOS_MM_PAGE_HUGETLB_FLAGS;
    }
    bool is_free() const { return (this->flags & MINIOS_MM_PAGE_FREE_MASK) != 0; }
    bool is_reserved() const { return (this->flags & MINIOS_MM_PAGE_RESERVED_MASK) != 0; }
    bool is_slab() const { return (this->flags & MINIOS_MM_PAGE_SLAB_MASK) != 0; }
};

// RV64 每描述一个物理页消耗的字节数。布局改变时需明确评估元数据成本。
constexpr usize MINIOS_MM_PAGE_DESCRIPTOR_BYTES = 48;
static_assert(sizeof(Page) == MINIOS_MM_PAGE_DESCRIPTOR_BYTES);
}  // namespace mm
