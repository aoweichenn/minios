#pragma once

#include <lib/types.hpp>

namespace mm::dtb::detail {

// FDT 结构块的标记值由设备树规范第 5 章规定。
enum class Token : u32 {
    MINIOS_MM_DTB_BEGIN_NODE = 1,
    MINIOS_MM_DTB_END_NODE = 2,
    MINIOS_MM_DTB_PROPERTY_TOKEN = 3,
    MINIOS_MM_DTB_NOP_TOKEN = 4,
    MINIOS_MM_DTB_END_TOKEN = 9,
};

// 视图只借用固件内存。节点名和属性名包含结尾的零字节，属性值只包含有效数据。
struct Bytes {
    const u8* data = nullptr;
    u64 size = 0;
};

struct Property {
    Bytes name;
    Bytes value;
};

struct Blob {
    u64 size_bytes = 0;
    Bytes reservations;
    Bytes nodes;
    Bytes strings;
};

// 仅从已经验证的区间读取至多 8 个大端字节。reg 不要求按 u64 对齐。
u64 read_be(const u8* data, u64 size_bytes);

// 调用者保证头部及固件声明的 DTB 可读。先验证全局边界，再生成各块视图。
bool read_header(const u8* base, u64 limit_bytes, Blob& blob);

// 顺序消费结构块。调用者遇到失败必须停止遍历，不能使用不完整的结果。
bool read_token(Bytes& nodes, Token& token);
bool read_node_name(Bytes& nodes, Bytes& name);
bool read_property(Bytes& nodes, Bytes strings, Property& property);

}  // namespace mm::dtb::detail
