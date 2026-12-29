#pragma once
#include <lib/string.hpp>
namespace mm::vmscan::detail {
constexpr usize MINIOS_MM_RLE_RUN_LIMIT = UINT8_MAX;
constexpr usize MINIOS_MM_RLE_PAIR_BYTES = 2;

// 存储格式为非零重复次数和字节值。输入输出不可重叠。压缩失败返回 0，解压失败丢弃整个目标。
// 线性处理输入与输出，不使用锁和动态内存。
inline usize rle_compress(const u8* src, usize src_len, u8* dst, usize max_out) {
    usize out = 0;
    usize i = 0;
    while (i < src_len) {
        u8 val = src[i];
        usize run = 1;
        while (run < src_len - i && run < MINIOS_MM_RLE_RUN_LIMIT) {
            if (src[i + run] != val) {
                break;
            }
            ++run;
        }
        if (max_out - out < MINIOS_MM_RLE_PAIR_BYTES) {
            return 0;  // Incompressible -> fallback to raw swap frame
        }
        dst[out++] = static_cast<u8>(run);
        dst[out++] = val;
        i += run;
    }
    return out;
}
inline bool rle_decompress(const u8* src, usize src_len, u8* dst, usize dst_len) {
    usize out = 0;
    usize i = 0;
    if (src_len % MINIOS_MM_RLE_PAIR_BYTES != 0) {
        return false;
    }
    while (i < src_len) {
        usize run = src[i];
        u8 val = src[i + 1];
        i += MINIOS_MM_RLE_PAIR_BYTES;
        if (!run || run > dst_len - out) {
            return false;
        }
        memset(dst + out, val, run);
        out += run;
    }
    return out == dst_len;
}
}  // namespace mm::vmscan::detail
