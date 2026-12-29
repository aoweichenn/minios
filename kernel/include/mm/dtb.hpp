#pragma once

#include <lib/types.hpp>

namespace mm::dtb {

// 调用者传入页对齐的物理地址区间 [start, end)。
struct Range {
    paddr_t start;
    paddr_t end;
};

struct MemoryMap {
    static constexpr usize MINIOS_MM_DTB_RANGE_LIMIT = 32;
    Range ranges[MINIOS_MM_DTB_RANGE_LIMIT]{};
    usize count = 0;

    /// 启动核独占，O(n)，无堆分配。始终按起点排序，合并相邻或重叠区间。
    /// 输入为空、反向或结果超过容量时返回 false，原表保持不变。
    bool add(paddr_t start, paddr_t end);
    /// 排除指定区间，必要时拆分。并发、开销和失败约定与 add 相同。
    bool exclude(paddr_t start, paddr_t end);
};

struct SystemInfo {
    paddr_t ram_base = 0;
    paddr_t ram_end = 0;
    u64 ram_size = 0;  // 只统计实际 RAM，不含空洞。
    u32 cpu_count = 0;
    bool valid = false;
    MemoryMap usable{};  // 已扣除设备树及固件声明的保留区，尚未扣除内核和页描述符。
};

/// 启动核独占。调用者保证 OpenSBI 提供的完整 FDT 已映射且可读。
/// 单次遍历结构块，每次区间操作 O(n)。无堆分配，结果不保留指向 FDT 的指针。
/// 仅解析本课的内存、保留区和 CPU 信息。valid 为 false 时必须丢弃整个结果。
SystemInfo parse(paddr_t dtb_pa);

}  // namespace mm::dtb
