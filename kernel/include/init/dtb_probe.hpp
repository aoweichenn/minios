#pragma once
#include <lib/endian.hpp>
#include <lib/string.hpp>
#include <lib/types.hpp>

namespace init {
constexpr u32 MINIOS_INIT_DTB_HEADER_MAGIC = 0xd00dfeedU;
// FDT 固定前缀包含 magic、totalsize、三个偏移量和 version，均为大端 u32。
constexpr usize MINIOS_INIT_DTB_PREFIX_WORDS = 6;
constexpr usize MINIOS_INIT_DTB_PREFIX_BYTES = MINIOS_INIT_DTB_PREFIX_WORDS * sizeof(u32);
constexpr usize MINIOS_INIT_DTB_MAGIC_INDEX = 0;
constexpr usize MINIOS_INIT_DTB_TOTAL_INDEX = 1;
constexpr usize MINIOS_INIT_DTB_VERSION_INDEX = 5;

struct DtbSummary {
    u32 magic;
    u32 size_bytes;
    u32 version;
    [[nodiscard]] constexpr bool valid_prefix() const {
        return this->magic == MINIOS_INIT_DTB_HEADER_MAGIC && this->size_bytes >= MINIOS_INIT_DTB_PREFIX_BYTES;
    }
};

// 调用者保证 data 指向至少 available 个可读字节。只读取固定前缀，无对齐要求。
// 成功只表示拿到了三个字段，不能证明整棵树有效。输入不足时保持输出不变。
// 只使用调用者的存储和一个局部数组，无分配、无锁、固定工作量。
[[nodiscard]] inline bool read_dtb_prefix(const void* data, usize available, DtbSummary& out) {
    if (!data || available < MINIOS_INIT_DTB_PREFIX_BYTES) {
        return false;
    }
    u32 words[MINIOS_INIT_DTB_PREFIX_WORDS];
    memcpy(words, data, sizeof(words));
    out = {lib::bswap32(words[MINIOS_INIT_DTB_MAGIC_INDEX]), lib::bswap32(words[MINIOS_INIT_DTB_TOTAL_INDEX]),
           lib::bswap32(words[MINIOS_INIT_DTB_VERSION_INDEX])};
    return true;
}
}  // namespace init
