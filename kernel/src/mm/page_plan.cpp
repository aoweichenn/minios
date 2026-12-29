#include <mm/detail/page_plan.hpp>
#include <mm/page.hpp>
#include <mm/page_descriptor.hpp>

namespace mm::detail {
namespace {
constexpr u64 MINIOS_MM_PLAN_PAGE_MASK = MINIOS_MM_PAGE_SIZE_BYTES - 1;

// 每个候选区间都已经按页对齐。只从首部划出空间，不会增加剩余区间的数量。
bool reserve_storage(MemoryMap& available, u64 bytes, Range& storage) {
    for (const auto range : available) {
        if (range.end - range.start < bytes) {
            continue;
        }
        storage = {range.start, range.start + bytes};
        return available.exclude(storage.start, storage.end);
    }
    return false;
}

bool valid_kernel(const MemoryMap& ram, paddr_t kernel_end) {
    if (ram.size() == 0 || (kernel_end & MINIOS_MM_PLAN_PAGE_MASK) != 0) {
        return false;
    }
    // 当前链接布局要求整个内核在第一段 RAM 中。
    const auto first = ram[0];
    return first.start < kernel_end && kernel_end <= first.end;
}

bool contains_candidates(const MemoryLayout& layout) {
    usize bank = 0;
    for (const auto range : layout.usable) {
        while (bank < layout.ram.size() && layout.ram[bank].end <= range.start) {
            ++bank;
        }
        if (bank == layout.ram.size()) {
            return false;
        }
        const auto ram = layout.ram[bank];
        if (range.start < ram.start || range.end > ram.end) {
            return false;
        }
    }
    return true;
}
}  // namespace

PlanError plan_pages(const MemoryLayout& layout, paddr_t kernel_end, PagePlan& plan) {
    if (!valid_kernel(layout.ram, kernel_end)) {
        return PlanError::MINIOS_MM_PLAN_INVALID_KERNEL;
    }
    if (!contains_candidates(layout)) {
        return PlanError::MINIOS_MM_PLAN_INVALID_RANGE;
    }
    plan = {};
    plan.available = layout.usable;
    const auto excluded = plan.available.exclude(layout.ram[0].start, kernel_end);
    if (!excluded) {
        return PlanError::MINIOS_MM_PLAN_INVALID_RANGE;
    }
    for (usize i = 0; i < layout.ram.size(); ++i) {
        const auto range = layout.ram[i];
        const auto count = (range.end - range.start) >> MINIOS_MM_PAGE_OFFSET_BITS;
        const auto bytes = (count * sizeof(Page) + MINIOS_MM_PLAN_PAGE_MASK) & ~MINIOS_MM_PLAN_PAGE_MASK;
        if (!reserve_storage(plan.available, bytes, plan.storage[i])) {
            return PlanError::MINIOS_MM_PLAN_MISSING_STORAGE;
        }
        plan.metadata_bytes += bytes;
    }
    if (plan.available.size() == 0) {
        return PlanError::MINIOS_MM_PLAN_NO_FREE_PAGES;
    }
    return PlanError::MINIOS_MM_PLAN_BUILD_SUCCESS;
}
}  // namespace mm::detail
