#pragma once

#include <lib/types.hpp>

namespace mm::dtb {

// 早期没有分配器，区间采用页对齐的 [start, end)。超过容量返回失败，禁止截断。
struct Range {
    paddr_t start;
    paddr_t end;
};

struct MemoryMap {
    static constexpr usize MINIOS_MM_DTB_RANGE_LIMIT = 32;
    Range ranges[MINIOS_MM_DTB_RANGE_LIMIT]{};
    usize count = 0;

    // 仅在启动核使用。O(n)，无堆分配。add 合并重叠或相邻区间，exclude 可拆分区间。
    bool add(paddr_t start, paddr_t end);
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

// 解析 OpenSBI 提供的 FDT。结果按值返回，未引用原始 blob。启动核独占，无动态分配。
// 格式错误、地址越界或区间过多时 valid 为 false，调用方必须停止初始化。
SystemInfo parse(paddr_t dtb_pa);

}  // namespace mm::dtb
