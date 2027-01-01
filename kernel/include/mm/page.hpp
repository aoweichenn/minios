#pragma once

#include <lib/types.hpp>

namespace mm {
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

constexpr usize MINIOS_MM_PAGE_OFFSET_BITS = 12;
constexpr usize MINIOS_MM_PAGE_SIZE_BYTES = 1ULL << MINIOS_MM_PAGE_OFFSET_BITS;  // 4 KiB
constexpr u64 MINIOS_MM_HUGETLB_POOL_LIMIT = 16;
}  // namespace mm
