#pragma once
#include <mm/layout.hpp>

namespace mm::dtb {

enum class ParseError : u8 {
    MINIOS_MM_DTB_PARSE_SUCCESS,
    MINIOS_MM_DTB_INVALID_ADDRESS,
    MINIOS_MM_DTB_INVALID_HEADER,
    MINIOS_MM_DTB_INVALID_RESERVATIONS,
    MINIOS_MM_DTB_INVALID_STRUCTURE,
    MINIOS_MM_DTB_INVALID_PROPERTY,
    MINIOS_MM_DTB_INVALID_CELLS,
    MINIOS_MM_DTB_INVALID_REG_LENGTH,
    MINIOS_MM_DTB_REGION_OUTSIDE_WINDOW,
    MINIOS_MM_DTB_TOO_MANY_RANGES,
    MINIOS_MM_DTB_NO_RAM,
    MINIOS_MM_DTB_NO_USABLE_RAM,
    MINIOS_MM_DTB_NO_CPU,
};

// 借用只读字节。内核由固件保证整棵树可读，宿主机传入实际缓冲区长度。
struct FirmwareBlob {
    const u8* data;
    u64 readable_bytes;
    paddr_t physical_base;
};

struct HeaderInfo {
    u32 magic = 0;
    u32 size_bytes = 0;
    u32 version = 0;
};

struct ParseResult {
    ParseError error = ParseError::MINIOS_MM_DTB_INVALID_HEADER;
    HeaderInfo header{};
    u32 cpu_count = 0;
    MemoryLayout memory{};
};

/// 单遍处理节点，区间操作每次 O(n)。无堆分配，无全局状态，不保留原始指针。
/// 仅成功时返回完整结果，失败只返回错误类别。支持 v17 的顺序块布局。
[[nodiscard]] ParseResult parse(FirmwareBlob source);

/// 返回静态诊断文本，调用方不释放。
const char* error_message(ParseError error);

}  // namespace mm::dtb
