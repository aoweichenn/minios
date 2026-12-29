#include <arch/address.hpp>
#include <lib/new.hpp>
#include <mm/detail/page_index.hpp>
#include <mm/page.hpp>

namespace mm::detail {
void PageIndex::init(const MemoryMap& ram, const PagePlan& plan) {
    this->count_ = ram.count;
    for (usize i = 0; i < ram.count; ++i) {
        auto& bank = this->banks_[i];
        bank.ram = ram.ranges[i];
        const auto count = (bank.ram.end - bank.ram.start) >> MINIOS_MM_PAGE_OFFSET_BITS;
        // 定位构造仅启动对象生命周期，存储已在计划阶段扣除。链表头含有自指针。
        auto* const storage = arch::direct_ptr<void>(plan.storage[i].start);
        bank.pages = new (storage) Page[count];
        for (usize index = 0; index < count; ++index) {
            bank.pages[index].bank = static_cast<u16>(i);
            bank.pages[index].flags = MINIOS_MM_PAGE_RESERVED_MASK;
        }
    }
}

Page* PageIndex::find(paddr_t pa) const {
    usize first = 0;
    auto end = this->count_;
    while (first < end) {
        const auto mid = first + (end - first) / 2;
        const auto& bank = this->banks_[mid];
        if (pa < bank.ram.start) {
            end = mid;
        } else if (pa >= bank.ram.end) {
            first = mid + 1;
        } else {
            const auto offset = (pa - bank.ram.start) >> MINIOS_MM_PAGE_OFFSET_BITS;
            return bank.pages + offset;
        }
    }
    return nullptr;
}

paddr_t PageIndex::address(const Page& page) const {
    const auto& bank = this->banks_[page.bank];
    const auto offset = static_cast<u64>(&page - bank.pages);
    return bank.ram.start + (offset << MINIOS_MM_PAGE_OFFSET_BITS);
}

bool PageIndex::has_managed_page(Range interval) const {
    // 物理空洞无须逐页扫描。只检查和实际 RAM 相交的保留段。
    for (usize i = 0; i < this->count_; ++i) {
        const auto& bank = this->banks_[i];
        const auto start = interval.start > bank.ram.start ? interval.start : bank.ram.start;
        const auto end = interval.end < bank.ram.end ? interval.end : bank.ram.end;
        for (auto pa = start; pa < end; pa += MINIOS_MM_PAGE_SIZE_BYTES) {
            const auto index = (pa - bank.ram.start) >> MINIOS_MM_PAGE_OFFSET_BITS;
            if (!bank.pages[index].is_reserved()) {
                return true;
            }
        }
    }
    return false;
}
}  // namespace mm::detail
