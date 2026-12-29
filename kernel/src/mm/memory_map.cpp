#include <mm/layout.hpp>
#include <mm/page.hpp>

namespace mm {
namespace {

bool valid_interval(paddr_t start, paddr_t end) {
    if (start >= end) {
        return false;
    }
    return ((start | end) & (MINIOS_MM_PAGE_SIZE_BYTES - 1)) == 0;
}

bool insert_range(MemoryMap& map, usize index, Range range) {
    if (map.count == MINIOS_MM_LAYOUT_RANGE_LIMIT) {
        return false;
    }
    // 右移必须从尾部开始，避免覆盖下一次要读取的元素。
    for (auto i = map.count; i > index; --i) {
        map.ranges[i] = map.ranges[i - 1];
    }
    map.ranges[index] = range;
    ++map.count;
    return true;
}

// 从第一个可能相邻的区间开始，合并连续的旧区间，返回第一个要保留的位置。
usize merge_overlaps(const MemoryMap& map, usize first, Range& merged) {
    auto last = first;
    while (last < map.count && map.ranges[last].start <= merged.end) {
        const auto range = map.ranges[last];
        if (range.start < merged.start) {
            merged.start = range.start;
        }
        if (range.end > merged.end) {
            merged.end = range.end;
        }
        ++last;
    }
    return last;
}

// 只留下落在删除区间两侧的部分。某一段可能分裂成左右两个新区间。
bool keep_outside(MemoryMap& kept, Range range, Range removed) {
    if (range.start < removed.start) {
        const auto left_end = range.end < removed.start ? range.end : removed.start;
        if (!kept.add(range.start, left_end)) {
            return false;
        }
    }
    if (range.end > removed.end) {
        const auto right_start = range.start > removed.end ? range.start : removed.end;
        if (!kept.add(right_start, range.end)) {
            return false;
        }
    }
    return true;
}

}  // namespace

bool MemoryMap::add(paddr_t start, paddr_t end) {
    if (!valid_interval(start, end)) {
        return false;
    }

    // exclude 按序追加分离的区间，直接写到末尾使整个排除操作保持线性。
    Range merged{start, end};
    if (this->count && this->ranges[this->count - 1].end < start) {
        return insert_range(*this, this->count, merged);
    }

    usize first = 0;
    while (first < this->count && this->ranges[first].end < start) {
        ++first;
    }
    const auto last = merge_overlaps(*this, first, merged);
    if (first == last) {
        return insert_range(*this, first, merged);
    }

    // 用合并结果替换 [first, last)，其余区间向左紧凑排列。
    this->ranges[first] = merged;
    const auto removed_count = last - first - 1;
    for (auto i = last; i < this->count; ++i) {
        this->ranges[i - removed_count] = this->ranges[i];
    }
    this->count -= removed_count;
    return true;
}

bool MemoryMap::exclude(paddr_t start, paddr_t end) {
    if (!valid_interval(start, end)) {
        return false;
    }

    // 拆分时可能超出容量。全部成功后再替换，失败时原表仍然有效。
    MemoryMap kept{};
    for (usize i = 0; i < this->count; ++i) {
        if (!keep_outside(kept, this->ranges[i], {start, end})) {
            return false;
        }
    }
    *this = kept;
    return true;
}

u64 MemoryMap::size_bytes() const {
    u64 total = 0;
    for (usize i = 0; i < this->count; ++i) {
        const auto range = this->ranges[i];
        total += range.end - range.start;
    }
    return total;
}

}  // namespace mm
