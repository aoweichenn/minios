#pragma once

#include <lib/types.hpp>

namespace mm {
// Global cache pressure may be handled inline or by the reclaim worker.
// Explicit cgroup reclaim has its own counters regardless of the caller.
enum class ReclaimMode : u8 {
    MINIOS_MM_RECLAIM_DIRECT_MODE,
    MINIOS_MM_RECLAIM_BACKGROUND_MODE,
    MINIOS_MM_RECLAIM_PROACTIVE_MODE,
};

// A cache hit grants one second chance. System V locking overrides it.
enum class CacheLru : u8 {
    MINIOS_MM_CACHE_LRU_INACTIVE,
    MINIOS_MM_CACHE_LRU_ACTIVE,
    MINIOS_MM_CACHE_LRU_UNEVICTABLE,
};

// Fixed at allocation. The block head carries the category until final put.
enum class KernelPageKind : u8 {
    MINIOS_MM_KERNEL_PAGE_SLAB,
    MINIOS_MM_KERNEL_PAGE_STACK,
    MINIOS_MM_KERNEL_PAGE_TABLE,
    MINIOS_MM_KERNEL_PAGE_CACHE,
    MINIOS_MM_KERNEL_PAGE_SHMEM_CACHE,
    MINIOS_MM_KERNEL_PAGE_SHMEM_BACKING,
    MINIOS_MM_KERNEL_PAGE_SHMEM_HUGE,
};

// Subsets of an address space's RSS in base pages. File aliases are counted
// per translation, like the RSS charge. Explicit HugeTLB lives outside RSS.
struct MappedPages {
    u64 file_pages = 0;
    u64 shmem_pages = 0;
    u64 thp_pages = 0;

    [[nodiscard]] u64 cached() const { return this->file_pages + this->shmem_pages; }
};

constexpr usize MINIOS_MM_PAGE_OFFSET_BITS = 12;
constexpr usize MINIOS_MM_PAGE_SIZE_BYTES = 1ULL << MINIOS_MM_PAGE_OFFSET_BITS;  // 4 KiB
constexpr u64 MINIOS_MM_HUGETLB_POOL_LIMIT = 16;
}  // namespace mm
