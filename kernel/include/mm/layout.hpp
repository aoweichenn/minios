#pragma once
#include <lib/types.hpp>

namespace mm {

// 开机时没有堆。上限约束分离的区间数，区间长度取决于硬件。
constexpr usize MINIOS_MM_LAYOUT_RANGE_LIMIT = 32;

struct Range {
    paddr_t start;
    paddr_t end;

    // 调用方先保证 start <= end，长度不包含右端点。
    [[nodiscard]] constexpr u64 size_bytes() const noexcept { return this->end - this->start; }
};

/// 启动核独占的有序、不重叠、不相邻的页对齐物理区间 [start, end)。
/// 操作均为 O(n)，不分配堆。无效区间或容量溢出时返回 false，保留原表。
class MemoryMap {
public:
    [[nodiscard]] bool add(paddr_t start, paddr_t end);
    [[nodiscard]] bool exclude(paddr_t start, paddr_t end);
    u64 size_bytes() const;

    // 下标必须小于 size()。所有视图只读，下一次增删后失效。
    usize size() const;
    const Range& operator[](usize index) const;
    const Range* begin() const;
    const Range* end() const;

private:
    bool insert_range(usize index, Range range);
    Range ranges_[MINIOS_MM_LAYOUT_RANGE_LIMIT]{};
    usize count_ = 0;
};

// ram 包含保留页，排除了物理空洞。usable 进一步扣除了固件与启动数据。
// 内核和页描述符由分配器单独保留，仍需要可用的内核映射。
struct MemoryLayout {
    MemoryMap ram{};
    MemoryMap usable{};
};

}  // namespace mm
