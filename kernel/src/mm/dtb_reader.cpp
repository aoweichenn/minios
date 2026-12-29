#include <mm/detail/dtb.hpp>

namespace mm::dtb::detail {
namespace {

// FDT v17 头部字段的偏移量均以整个 DTB 的起点为基准。
constexpr u32 MINIOS_MM_DTB_HEADER_MAGIC = 0xd00dfeedU;
constexpr u64 MINIOS_MM_DTB_HEADER_BYTES = 40;
constexpr u64 MINIOS_MM_DTB_VERSION_OFFSET = 20;
constexpr u64 MINIOS_MM_DTB_COMPATIBLE_OFFSET = 24;
constexpr u32 MINIOS_MM_DTB_SUPPORTED_VERSION = 17;
constexpr u64 MINIOS_MM_DTB_TOTAL_OFFSET = 4;
constexpr u64 MINIOS_MM_DTB_NODES_OFFSET = 8;
constexpr u64 MINIOS_MM_DTB_STRINGS_OFFSET = 12;
constexpr u64 MINIOS_MM_DTB_RESERVATIONS_OFFSET = 16;
constexpr u64 MINIOS_MM_DTB_STRINGS_SIZE_OFFSET = 32;
constexpr u64 MINIOS_MM_DTB_NODES_SIZE_OFFSET = 36;

constexpr u64 MINIOS_MM_DTB_CELL_BYTES = sizeof(u32);
constexpr u64 MINIOS_MM_DTB_ALIGNMENT_MASK = MINIOS_MM_DTB_CELL_BYTES - 1;
constexpr u64 MINIOS_MM_DTB_PROPERTY_HEADER_BYTES = sizeof(u32) * 2;

u32 read_cell(const u8* data) {
    return static_cast<u32>(read_be(data, MINIOS_MM_DTB_CELL_BYTES));
}

bool read_block(Bytes file, u64 offset, u64 size_bytes, Bytes& block) {
    if (offset > file.size) {
        return false;
    }
    if (size_bytes > file.size - offset) {
        return false;
    }
    block = {file.data + offset, size_bytes};
    return true;
}

// 外部字符串只在本块内找终止符，不能让 strlen 跨过块的边界。
bool read_name(Bytes block, u64 offset, Bytes& name) {
    if (offset >= block.size) {
        return false;
    }
    for (auto i = offset; i < block.size; ++i) {
        if (block.data[i] == 0) {
            name = {block.data + offset, i - offset + 1};
            return true;
        }
    }
    return false;
}

// 所有长度均来自 32 位字段或受其限制的节点名，提升到 64 位后再向上对齐。
bool advance(Bytes& nodes, u64 size_bytes) {
    const auto padded = (size_bytes + MINIOS_MM_DTB_ALIGNMENT_MASK) & ~MINIOS_MM_DTB_ALIGNMENT_MASK;
    if (padded > nodes.size) {
        return false;
    }
    nodes.data += padded;
    nodes.size -= padded;
    return true;
}

}  // namespace

u64 read_be(const u8* data, u64 size_bytes) {
    u64 value = 0;
    for (u64 i = 0; i < size_bytes; ++i) {
        value = (value << __CHAR_BIT__) | data[i];
    }
    return value;
}

bool read_header(const u8* base, u64 limit_bytes, Blob& blob) {
    if (limit_bytes < MINIOS_MM_DTB_HEADER_BYTES) {
        return false;
    }
    if (read_cell(base) != MINIOS_MM_DTB_HEADER_MAGIC) {
        return false;
    }
    const u64 total = read_cell(base + MINIOS_MM_DTB_TOTAL_OFFSET);
    if (total < MINIOS_MM_DTB_HEADER_BYTES || total > limit_bytes) {
        return false;
    }

    const auto version = read_cell(base + MINIOS_MM_DTB_VERSION_OFFSET);
    const auto compatible = read_cell(base + MINIOS_MM_DTB_COMPATIBLE_OFFSET);
    if (version < MINIOS_MM_DTB_SUPPORTED_VERSION || compatible > MINIOS_MM_DTB_SUPPORTED_VERSION) {
        return false;
    }
    const Bytes file{base, total};
    Blob candidate{};
    candidate.header = {MINIOS_MM_DTB_HEADER_MAGIC, static_cast<u32>(total), version};
    const auto nodes_offset = read_cell(base + MINIOS_MM_DTB_NODES_OFFSET);
    const auto nodes_size = read_cell(base + MINIOS_MM_DTB_NODES_SIZE_OFFSET);
    if (!read_block(file, nodes_offset, nodes_size, candidate.nodes)) {
        return false;
    }
    const auto strings_offset = read_cell(base + MINIOS_MM_DTB_STRINGS_OFFSET);
    const auto strings_size = read_cell(base + MINIOS_MM_DTB_STRINGS_SIZE_OFFSET);
    if (!read_block(file, strings_offset, strings_size, candidate.strings)) {
        return false;
    }
    // 本课支持 v17 顺序布局。禁止用后续块的字节补全保留表的结束项。
    if (nodes_offset > strings_offset) {
        return false;
    }
    if (nodes_size > strings_offset - nodes_offset) {
        return false;
    }
    const u64 reservations = read_cell(base + MINIOS_MM_DTB_RESERVATIONS_OFFSET);
    if (reservations < MINIOS_MM_DTB_HEADER_BYTES || reservations > nodes_offset) {
        return false;
    }
    if (reservations % sizeof(u64) != 0 || nodes_offset % MINIOS_MM_DTB_CELL_BYTES != 0) {
        return false;
    }
    candidate.reservations = {base + reservations, nodes_offset - reservations};
    blob = candidate;
    return true;
}

bool read_token(Bytes& nodes, Token& token) {
    if (nodes.size < MINIOS_MM_DTB_CELL_BYTES) {
        return false;
    }
    token = static_cast<Token>(read_cell(nodes.data));
    return advance(nodes, MINIOS_MM_DTB_CELL_BYTES);
}

bool read_node_name(Bytes& nodes, Bytes& name) {
    if (!read_name(nodes, 0, name)) {
        return false;
    }
    return advance(nodes, name.size);
}

bool read_property(Bytes& nodes, Bytes strings, Property& property) {
    if (nodes.size < MINIOS_MM_DTB_PROPERTY_HEADER_BYTES) {
        return false;
    }
    const auto length = read_cell(nodes.data);
    const auto name_offset = read_cell(nodes.data + MINIOS_MM_DTB_CELL_BYTES);
    if (!read_name(strings, name_offset, property.name)) {
        return false;
    }

    // 有效长度和步长分开，填充字节不能补全截断的属性值。
    const auto* value = nodes.data + MINIOS_MM_DTB_PROPERTY_HEADER_BYTES;
    if (!advance(nodes, MINIOS_MM_DTB_PROPERTY_HEADER_BYTES + length)) {
        return false;
    }
    property.value = {value, length};
    return true;
}

}  // namespace mm::dtb::detail
