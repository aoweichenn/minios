#pragma once
#include <mm/detail/page_plan.hpp>
#include <mm/page_descriptor.hpp>

namespace mm::detail {
/// 真实 RAM 区间各持有一组连续描述符，按物理地址二分查找，空洞没有描述符。
/// 建表后索引不再改变，调用者负责同步单个 Page 的状态。构造不依赖内核堆。
class PageIndex {
public:
    void init(const MemoryMap& ram, const PagePlan& plan);
    Page* find(paddr_t pa) const;
    paddr_t address(const Page& page) const;
    bool has_managed_page(Range interval) const;

private:
    struct Bank {
        Range ram{};
        Page* pages = nullptr;
    };
    Bank banks_[MINIOS_MM_LAYOUT_RANGE_LIMIT]{};
    usize count_ = 0;
};
}  // namespace mm::detail
