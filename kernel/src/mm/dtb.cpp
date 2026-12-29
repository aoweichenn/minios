#include <arch/address.hpp>
#include <lib/string.hpp>
#include <mm/detail/dtb.hpp>
#include <mm/dtb.hpp>
#include <mm/page.hpp>

namespace mm::dtb {
namespace {

using detail::Bytes;
using detail::Property;
using detail::read_be;
using detail::Token;

// 只识别启动时需要的根节点分支和属性。
constexpr char MINIOS_MM_DTB_CPUS_NAME[] = "cpus";
constexpr char MINIOS_MM_DTB_MEMORY_NAME[] = "memory";
constexpr char MINIOS_MM_DTB_MEMORY_PREFIX[] = "memory@";
constexpr char MINIOS_MM_DTB_RESERVED_NAME[] = "reserved-memory";
constexpr char MINIOS_MM_DTB_ADDRESS_CELLS[] = "#address-cells";
constexpr char MINIOS_MM_DTB_SIZE_CELLS[] = "#size-cells";
constexpr char MINIOS_MM_DTB_REG_PROPERTY[] = "reg";
constexpr char MINIOS_MM_DTB_STATUS_PROPERTY[] = "status";
constexpr char MINIOS_MM_DTB_TYPE_PROPERTY[] = "device_type";
constexpr char MINIOS_MM_DTB_DISABLED_STATUS[] = "disabled";
constexpr char MINIOS_MM_DTB_CPU_TYPE[] = "cpu";

constexpr u64 MINIOS_MM_DTB_ROOT_DEPTH = 1;
constexpr u64 MINIOS_MM_DTB_CHILD_DEPTH = MINIOS_MM_DTB_ROOT_DEPTH + 1;
constexpr u64 MINIOS_MM_DTB_GRANDCHILD_DEPTH = MINIOS_MM_DTB_CHILD_DEPTH + 1;
constexpr u64 MINIOS_MM_DTB_RESERVATION_BYTES = sizeof(u64) * 2;
constexpr u64 MINIOS_MM_DTB_PAGE_MASK = MINIOS_MM_PAGE_SIZE_BYTES - 1;

enum class RegionKind {
    MINIOS_MM_DTB_RAM_REGION,
    MINIOS_MM_DTB_RESERVED_REGION,
};

// 路径只跟踪根节点下的分支，更深的设备不继承内存节点的 reg 语义。
enum class Branch {
    MINIOS_MM_DTB_OTHER_BRANCH,
    MINIOS_MM_DTB_MEMORY_BRANCH,
    MINIOS_MM_DTB_RESERVED_BRANCH,
    MINIOS_MM_DTB_CPUS_BRANCH,
};

struct NodePath {
    u64 depth = 0;
    Branch branch = Branch::MINIOS_MM_DTB_OTHER_BRANCH;

    bool defines_cells() const;
    bool is_region() const;
    bool is_cpu() const;
};

struct CellLayout {
    u64 address_bytes = sizeof(u64);
    u64 size_bytes = sizeof(u32);
};

struct PendingRegion {
    Bytes reg;
    bool disabled = false;
};

struct Tree {
    SystemInfo& info;
    MemoryMap reserved{};
    CellLayout cells{};
    NodePath path{};
    PendingRegion region{};
};

// 名称和字符串属性都要连同终止符精确匹配。只对已知的 C 字符串调用 strlen。
bool equals(Bytes text, const char* expected) {
    const auto size = strlen(expected) + 1;
    return text.size == size && memcmp(text.data, expected, size) == 0;
}

bool starts_with(Bytes name, const char* prefix) {
    const auto length = strlen(prefix);
    return name.size > length && memcmp(name.data, prefix, length) == 0;
}

Branch classify_branch(Bytes name) {
    if (equals(name, MINIOS_MM_DTB_MEMORY_NAME) || starts_with(name, MINIOS_MM_DTB_MEMORY_PREFIX)) {
        return Branch::MINIOS_MM_DTB_MEMORY_BRANCH;
    }
    if (equals(name, MINIOS_MM_DTB_RESERVED_NAME)) {
        return Branch::MINIOS_MM_DTB_RESERVED_BRANCH;
    }
    if (equals(name, MINIOS_MM_DTB_CPUS_NAME)) {
        return Branch::MINIOS_MM_DTB_CPUS_BRANCH;
    }
    return Branch::MINIOS_MM_DTB_OTHER_BRANCH;
}

bool NodePath::defines_cells() const {
    if (this->depth == MINIOS_MM_DTB_ROOT_DEPTH) {
        return true;
    }
    return this->depth == MINIOS_MM_DTB_CHILD_DEPTH && this->branch == Branch::MINIOS_MM_DTB_RESERVED_BRANCH;
}

bool NodePath::is_region() const {
    if (this->branch == Branch::MINIOS_MM_DTB_MEMORY_BRANCH) {
        return this->depth == MINIOS_MM_DTB_CHILD_DEPTH;
    }
    return this->depth == MINIOS_MM_DTB_GRANDCHILD_DEPTH && this->branch == Branch::MINIOS_MM_DTB_RESERVED_BRANCH;
}

bool NodePath::is_cpu() const {
    return this->depth == MINIOS_MM_DTB_GRANDCHILD_DEPTH && this->branch == Branch::MINIOS_MM_DTB_CPUS_BRANCH;
}

void begin_node(Tree& tree, Bytes name) {
    ++tree.path.depth;
    if (tree.path.depth == MINIOS_MM_DTB_CHILD_DEPTH) {
        tree.path.branch = classify_branch(name);
    }
    if (tree.path.is_region()) {
        tree.region = {};
    }
}

bool apply_cell_width(u64& width, Bytes value, bool at_root) {
    if (value.size != sizeof(u32)) {
        return false;
    }
    const auto bytes = read_be(value.data, value.size) * sizeof(u32);
    if (bytes != sizeof(u32) && bytes != sizeof(u64)) {
        return false;
    }
    // reserved-memory 必须沿用根节点的地址和长度格式。
    if (!at_root) {
        return bytes == width;
    }
    width = bytes;
    return true;
}

bool apply_cell_property(Tree& tree, const Property& property) {
    const bool at_root = tree.path.depth == MINIOS_MM_DTB_ROOT_DEPTH;
    if (equals(property.name, MINIOS_MM_DTB_ADDRESS_CELLS)) {
        return apply_cell_width(tree.cells.address_bytes, property.value, at_root);
    }
    if (equals(property.name, MINIOS_MM_DTB_SIZE_CELLS)) {
        return apply_cell_width(tree.cells.size_bytes, property.value, at_root);
    }
    return true;
}

void record_region_property(PendingRegion& region, const Property& property) {
    // status 可以出现在 reg 之后，离开节点时才决定是否接纳该段内存。
    if (equals(property.name, MINIOS_MM_DTB_REG_PROPERTY)) {
        region.reg = property.value;
    } else if (equals(property.name, MINIOS_MM_DTB_STATUS_PROPERTY)) {
        region.disabled = equals(property.value, MINIOS_MM_DTB_DISABLED_STATUS);
    }
}

bool describes_cpu(const Property& property) {
    return equals(property.name, MINIOS_MM_DTB_TYPE_PROPERTY) && equals(property.value, MINIOS_MM_DTB_CPU_TYPE);
}

bool apply_property(Tree& tree, const Property& property) {
    if (tree.path.defines_cells()) {
        return apply_cell_property(tree, property);
    }
    if (tree.path.is_region()) {
        record_region_property(tree.region, property);
        return true;
    }
    if (tree.path.is_cpu() && describes_cpu(property)) {
        ++tree.info.cpu_count;
    }
    return true;
}

paddr_t page_floor(paddr_t address) {
    return address & ~MINIOS_MM_DTB_PAGE_MASK;
}

paddr_t page_ceil(paddr_t address) {
    return page_floor(address + MINIOS_MM_DTB_PAGE_MASK);
}

// 可用 RAM 只收完整页，保留区必须覆盖所有相交的页。
bool add_region(Tree& tree, RegionKind kind, paddr_t base, u64 size_bytes) {
    if (size_bytes == 0) {
        return true;
    }
    if (base >= arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT) {
        return false;
    }
    if (size_bytes > arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT - base) {
        return false;
    }

    const auto end = base + size_bytes;
    if (kind == RegionKind::MINIOS_MM_DTB_RESERVED_REGION) {
        return tree.reserved.add(page_floor(base), page_ceil(end));
    }

    const auto start_page = page_ceil(base);
    const auto end_page = page_floor(end);
    if (start_page >= end_page) {
        return true;
    }
    return tree.info.usable.add(start_page, end_page);
}

bool commit_region(Tree& tree) {
    const auto& region = tree.region;
    if (region.disabled || !region.reg.data) {
        return true;
    }
    const auto stride = tree.cells.address_bytes + tree.cells.size_bytes;
    if (region.reg.size % stride != 0) {
        return false;
    }

    const bool reserved = tree.path.branch == Branch::MINIOS_MM_DTB_RESERVED_BRANCH;
    const auto kind = reserved ? RegionKind::MINIOS_MM_DTB_RESERVED_REGION : RegionKind::MINIOS_MM_DTB_RAM_REGION;
    for (u64 offset = 0; offset < region.reg.size; offset += stride) {
        const auto* data = region.reg.data + offset;
        const paddr_t base = read_be(data, tree.cells.address_bytes);
        const u64 size = read_be(data + tree.cells.address_bytes, tree.cells.size_bytes);
        if (!add_region(tree, kind, base, size)) {
            return false;
        }
    }
    return true;
}

bool end_node(Tree& tree) {
    if (tree.path.depth == 0) {
        return false;
    }
    if (tree.path.is_region()) {
        if (!commit_region(tree)) {
            return false;
        }
    }
    --tree.path.depth;
    return true;
}

// 结构块视图随读取向前移动，字符串块始终以原始起点为基准。
bool parse_nodes(Tree& tree, Bytes& nodes, Bytes strings) {
    bool seen_root = false;
    Token token{};
    while (detail::read_token(nodes, token)) {
        switch (token) {
            case Token::MINIOS_MM_DTB_BEGIN_NODE: {
                Bytes name;
                if (!detail::read_node_name(nodes, name)) {
                    return false;
                }
                if (tree.path.depth == 0) {
                    if (seen_root || !equals(name, "")) {
                        return false;
                    }
                    seen_root = true;
                }
                begin_node(tree, name);
                break;
            }
            case Token::MINIOS_MM_DTB_PROPERTY_TOKEN: {
                if (tree.path.depth == 0) {
                    return false;
                }
                Property property;
                if (!detail::read_property(nodes, strings, property)) {
                    return false;
                }
                if (!apply_property(tree, property)) {
                    return false;
                }
                break;
            }
            case Token::MINIOS_MM_DTB_END_NODE: {
                if (!end_node(tree)) {
                    return false;
                }
                break;
            }
            case Token::MINIOS_MM_DTB_NOP_TOKEN: {
                break;
            }
            case Token::MINIOS_MM_DTB_END_TOKEN: {
                return seen_root && tree.path.depth == 0;
            }
            default: {
                return false;
            }
        }
    }
    return false;
}

bool reserve_firmware_memory(Tree& tree, Bytes table) {
    // 独立保留表中的地址、长度固定为两个 64 位数，不受父节点的 cell 配置影响。
    for (u64 offset = 0; offset + MINIOS_MM_DTB_RESERVATION_BYTES <= table.size;
         offset += MINIOS_MM_DTB_RESERVATION_BYTES) {
        const auto* entry = table.data + offset;
        const paddr_t start = read_be(entry, sizeof(u64));
        const u64 size = read_be(entry + sizeof(u64), sizeof(u64));
        if (start == 0 && size == 0) {
            return true;
        }
        if (!add_region(tree, RegionKind::MINIOS_MM_DTB_RESERVED_REGION, start, size)) {
            return false;
        }
    }
    return false;
}

bool finish(Tree& tree) {
    auto& info = tree.info;
    auto& map = info.usable;
    if (map.count == 0) {
        return false;
    }

    // 先计算实际 RAM 容量。物理空洞不计入，固件占用的 RAM 仍计入。
    info.ram_base = map.ranges[0].start;
    info.ram_end = map.ranges[map.count - 1].end;
    for (usize i = 0; i < map.count; ++i) {
        info.ram_size += map.ranges[i].end - map.ranges[i].start;
    }
    for (usize i = 0; i < tree.reserved.count; ++i) {
        const auto range = tree.reserved.ranges[i];
        if (!map.exclude(range.start, range.end)) {
            return false;
        }
    }
    return map.count != 0 && info.cpu_count != 0;
}

}  // namespace

SystemInfo parse(paddr_t dtb_pa) {
    SystemInfo info{};
    if (dtb_pa == 0 || dtb_pa >= arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT) {
        return info;
    }

    detail::Blob blob;
    const auto* base = arch::direct_ptr<const u8>(dtb_pa);
    if (!detail::read_header(base, arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT - dtb_pa, blob)) {
        return info;
    }

    Tree tree{info};
    if (!add_region(tree, RegionKind::MINIOS_MM_DTB_RESERVED_REGION, dtb_pa, blob.size_bytes)) {
        return info;
    }
    if (!reserve_firmware_memory(tree, blob.reservations)) {
        return info;
    }
    if (!parse_nodes(tree, blob.nodes, blob.strings)) {
        return info;
    }
    info.valid = finish(tree);
    return info;
}

}  // namespace mm::dtb
