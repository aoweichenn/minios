#pragma once
#include <mm/layout.hpp>

namespace mm::detail {
enum class PlanError : u8 {
    MINIOS_MM_PLAN_BUILD_SUCCESS,
    MINIOS_MM_PLAN_INVALID_KERNEL,
    MINIOS_MM_PLAN_INVALID_RANGE,
    MINIOS_MM_PLAN_MISSING_STORAGE,
    MINIOS_MM_PLAN_NO_FREE_PAGES,
};

// storage[i] 描述 ram.ranges[i] 这段 RAM 的页描述符存放位置。按物理页向上取整。
struct PagePlan {
    MemoryMap available{};
    Range storage[MINIOS_MM_LAYOUT_RANGE_LIMIT]{};
    u64 metadata_bytes = 0;
};

/// 启动核独占。仅计算地址，不访问物理内存。失败时丢弃输出，输入布局始终不变。
/// 每段 RAM 需要一块连续的描述符空间。最多 O(n²)，不依赖堆和页表。
[[nodiscard]] PlanError plan_pages(const MemoryLayout& layout, paddr_t kernel_end, PagePlan& plan);
}  // namespace mm::detail
