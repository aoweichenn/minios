#pragma once
#include <fs/detail/minifs_layout.hpp>
namespace fs::minifs {
constexpr bool valid_root(const ExtentHeader& root) {
    if (root.magic != MINIOS_FS_MINIFS_EXTENT_MAGIC || root.entries > MINIOS_FS_MINIFS_INLINE_EXTENTS) {
        return false;
    }
    if (root.depth == 0) {
        return true;
    }
    return root.depth == 1 && root.entries > 0;
}
constexpr bool valid_leaf(const ExtentHeader& leaf) {
    if (leaf.magic != MINIOS_FS_MINIFS_EXTENT_MAGIC || leaf.depth != 0) {
        return false;
    }
    return leaf.entries <= MINIOS_FS_MINIFS_LEAF_EXTENTS;
}
// 容量由数组类型推导。查找有序不重叠区间 O(log n)，未找到或计数非法返回 0。
// 只向尚未映射的逻辑块插入，最坏 O(n)，不持锁、不分配、不写盘。失败保持原数组。
template<usize Capacity>
constexpr u64 extent_array_lookup(const MiniExtent (&exts)[Capacity], u16 count, u32 logical_blk) {
    // Binary search over sorted non-overlapping extents
    if (count > Capacity) {
        return 0;
    }
    u32 lo = 0;
    u32 hi = count;
    while (lo < hi) {
        u32 mid = lo + (hi - lo) / 2;
        const MiniExtent& e = exts[mid];
        if (logical_blk < e.logical_blk) {
            hi = mid;
        } else if (logical_blk - e.logical_blk >= e.len) {
            lo = mid + 1;
        } else {
            return e.phys_blk + (logical_blk - e.logical_blk);
        }
    }
    return 0;
}

template<usize Capacity>
    requires(Capacity > 0 && Capacity <= UINT16_MAX)
constexpr bool insert_extent(MiniExtent (&exts)[Capacity], u16& entries, u32 logical_blk, u64 phys_blk, u64& merges) {
    if (entries > Capacity) {
        return false;
    }
    // Find sorted insertion position `pos` (first entry with logical_blk <
    // exts[pos].logical_blk)
    u16 pos = 0;
    while (pos < entries && exts[pos].logical_blk < logical_blk) {
        ++pos;
    }

    // 1. Coalesce with preceding contiguous extent (most common
    // sequential-write case!)
    if (pos > 0) {
        MiniExtent& prev = exts[pos - 1];
        const auto adjacent = logical_blk - prev.logical_blk == prev.len && phys_blk > prev.phys_blk;
        const auto continuous = adjacent && phys_blk - prev.phys_blk == prev.len;
        if (continuous && prev.len < MINIOS_FS_MINIFS_EXTENT_LENGTH_LIMIT) {
            ++prev.len;
            ++merges;
            return true;
        }
    }

    // 2. Coalesce with following contiguous extent (reverse sequential write)
    if (pos < entries) {
        MiniExtent& next = exts[pos];
        const auto adjacent = next.logical_blk - logical_blk == 1 && phys_blk < next.phys_blk;
        const auto continuous = adjacent && next.phys_blk - phys_blk == 1;
        if (continuous && next.len < MINIOS_FS_MINIFS_EXTENT_LENGTH_LIMIT) {
            next.logical_blk = logical_blk;
            next.phys_blk = phys_blk;
            ++next.len;
            ++merges;
            return true;
        }
    }

    // 3. Insert new extent if space available
    if (entries >= Capacity) {
        return false;
    }
    for (u16 i = entries; i > pos; --i) {
        exts[i] = exts[i - 1];
    }
    exts[pos] = MiniExtent{logical_blk, 1, 0, phys_blk};
    ++entries;
    return true;
}
}  // namespace fs::minifs
