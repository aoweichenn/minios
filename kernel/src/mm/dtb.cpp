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

struct PendingCpu {
    bool processor = false;
    bool disabled = false;
    void record(const Property& property);
    [[nodiscard]] bool enabled() const { return this->processor && !this->disabled; }
};

struct Tree {
    ParseResult& result;
    MemoryMap reserved{};
    CellLayout cells{};
    NodePath path{};
    PendingRegion region{};
    PendingCpu cpu{};
    bool seen_root = false;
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
    } else if (tree.path.is_cpu()) {
        tree.cpu = {};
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

void PendingCpu::record(const Property& property) {
    if (equals(property.name, MINIOS_MM_DTB_TYPE_PROPERTY)) {
        this->processor = equals(property.value, MINIOS_MM_DTB_CPU_TYPE);
    } else if (equals(property.name, MINIOS_MM_DTB_STATUS_PROPERTY)) {
        this->disabled = equals(property.value, MINIOS_MM_DTB_DISABLED_STATUS);
    }
}

bool apply_property(Tree& tree, const Property& property) {
    if (tree.path.defines_cells()) {
        return apply_cell_property(tree, property);
    }
    if (tree.path.is_region()) {
        record_region_property(tree.region, property);
        return true;
    }
    if (tree.path.is_cpu()) {
        tree.cpu.record(property);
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
ParseError add_region(Tree& tree, RegionKind kind, paddr_t base, u64 size_bytes) {
    if (size_bytes == 0) {
        return ParseError::MINIOS_MM_DTB_PARSE_SUCCESS;
    }
    if (base >= arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT) {
        return ParseError::MINIOS_MM_DTB_REGION_OUTSIDE_WINDOW;
    }
    if (size_bytes > arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT - base) {
        return ParseError::MINIOS_MM_DTB_REGION_OUTSIDE_WINDOW;
    }

    const auto end = base + size_bytes;
    const bool reserved = kind == RegionKind::MINIOS_MM_DTB_RESERVED_REGION;
    const auto first = reserved ? page_floor(base) : page_ceil(base);
    const auto last = reserved ? page_ceil(end) : page_floor(end);
    if (first >= last) {
        return ParseError::MINIOS_MM_DTB_PARSE_SUCCESS;
    }
    auto& target = reserved ? tree.reserved : tree.result.memory.ram;
    const auto added = target.add(first, last);
    return added ? ParseError::MINIOS_MM_DTB_PARSE_SUCCESS : ParseError::MINIOS_MM_DTB_TOO_MANY_RANGES;
}

ParseError commit_region(Tree& tree) {
    const auto& region = tree.region;
    if (region.disabled || !region.reg.data) {
        return ParseError::MINIOS_MM_DTB_PARSE_SUCCESS;
    }
    const auto stride = tree.cells.address_bytes + tree.cells.size_bytes;
    if (region.reg.size == 0 || region.reg.size % stride != 0) {
        return ParseError::MINIOS_MM_DTB_INVALID_REG_LENGTH;
    }

    const bool reserved = tree.path.branch == Branch::MINIOS_MM_DTB_RESERVED_BRANCH;
    const auto kind = reserved ? RegionKind::MINIOS_MM_DTB_RESERVED_REGION : RegionKind::MINIOS_MM_DTB_RAM_REGION;
    for (u64 offset = 0; offset < region.reg.size; offset += stride) {
        const auto* data = region.reg.data + offset;
        const auto base = read_be(data, tree.cells.address_bytes);
        const auto size = read_be(data + tree.cells.address_bytes, tree.cells.size_bytes);
        const auto error = add_region(tree, kind, base, size);
        if (error != ParseError::MINIOS_MM_DTB_PARSE_SUCCESS) {
            return error;
        }
    }
    return ParseError::MINIOS_MM_DTB_PARSE_SUCCESS;
}

ParseError end_node(Tree& tree) {
    if (tree.path.depth == 0) {
        return ParseError::MINIOS_MM_DTB_INVALID_STRUCTURE;
    }
    auto error = ParseError::MINIOS_MM_DTB_PARSE_SUCCESS;
    if (tree.path.is_region()) {
        error = commit_region(tree);
    } else if (tree.path.is_cpu() && tree.cpu.enabled()) {
        // 到 END_NODE 才能确定 status 与 device_type，每个节点最多贡献一个 CPU。
        ++tree.result.cpu_count;
    }
    --tree.path.depth;
    return error;
}

ParseError enter_node(Tree& tree, Bytes& nodes) {
    Bytes name;
    if (!detail::read_node_name(nodes, name)) {
        return ParseError::MINIOS_MM_DTB_INVALID_STRUCTURE;
    }
    if (tree.path.depth == 0) {
        if (tree.seen_root || !equals(name, "")) {
            return ParseError::MINIOS_MM_DTB_INVALID_STRUCTURE;
        }
        tree.seen_root = true;
    }
    begin_node(tree, name);
    return ParseError::MINIOS_MM_DTB_PARSE_SUCCESS;
}

ParseError consume_property(Tree& tree, Bytes& nodes, Bytes strings) {
    if (tree.path.depth == 0) {
        return ParseError::MINIOS_MM_DTB_INVALID_STRUCTURE;
    }
    Property property;
    if (!detail::read_property(nodes, strings, property)) {
        return ParseError::MINIOS_MM_DTB_INVALID_PROPERTY;
    }
    const auto applied = apply_property(tree, property);
    return applied ? ParseError::MINIOS_MM_DTB_PARSE_SUCCESS : ParseError::MINIOS_MM_DTB_INVALID_CELLS;
}

ParseError parse_nodes(Tree& tree, Bytes nodes, Bytes strings) {
    Token token{};
    while (detail::read_token(nodes, token)) {
        auto error = ParseError::MINIOS_MM_DTB_PARSE_SUCCESS;
        switch (token) {
            case Token::MINIOS_MM_DTB_BEGIN_NODE: {
                error = enter_node(tree, nodes);
                break;
            }
            case Token::MINIOS_MM_DTB_PROPERTY_TOKEN: {
                error = consume_property(tree, nodes, strings);
                break;
            }
            case Token::MINIOS_MM_DTB_END_NODE: {
                error = end_node(tree);
                break;
            }
            case Token::MINIOS_MM_DTB_NOP_TOKEN: {
                continue;
            }
            case Token::MINIOS_MM_DTB_END_TOKEN: {
                if (!tree.seen_root || tree.path.depth != 0) {
                    return ParseError::MINIOS_MM_DTB_INVALID_STRUCTURE;
                }
                return ParseError::MINIOS_MM_DTB_PARSE_SUCCESS;
            }
            default: {
                return ParseError::MINIOS_MM_DTB_INVALID_STRUCTURE;
            }
        }
        if (error != ParseError::MINIOS_MM_DTB_PARSE_SUCCESS) {
            return error;
        }
    }
    return ParseError::MINIOS_MM_DTB_INVALID_STRUCTURE;
}

ParseError reserve_firmware_memory(Tree& tree, Bytes table) {
    // 独立保留表项固定使用两个 64 位字段，不继承根节点的 cell 数量。
    for (u64 offset = 0; offset + MINIOS_MM_DTB_RESERVATION_BYTES <= table.size;
         offset += MINIOS_MM_DTB_RESERVATION_BYTES) {
        const auto* entry = table.data + offset;
        const auto start = read_be(entry, sizeof(u64));
        const auto size = read_be(entry + sizeof(u64), sizeof(u64));
        if (start == 0 && size == 0) {
            return ParseError::MINIOS_MM_DTB_PARSE_SUCCESS;
        }
        const auto error = add_region(tree, RegionKind::MINIOS_MM_DTB_RESERVED_REGION, start, size);
        if (error != ParseError::MINIOS_MM_DTB_PARSE_SUCCESS) {
            return error;
        }
    }
    return ParseError::MINIOS_MM_DTB_INVALID_RESERVATIONS;
}

ParseError finish(Tree& tree) {
    auto& memory = tree.result.memory;
    if (memory.ram.size() == 0) {
        return ParseError::MINIOS_MM_DTB_NO_RAM;
    }
    if (tree.result.cpu_count == 0) {
        return ParseError::MINIOS_MM_DTB_NO_CPU;
    }
    memory.usable = memory.ram;
    for (const auto range : tree.reserved) {
        if (!memory.usable.exclude(range.start, range.end)) {
            return ParseError::MINIOS_MM_DTB_TOO_MANY_RANGES;
        }
    }
    if (memory.usable.size() == 0) {
        return ParseError::MINIOS_MM_DTB_NO_USABLE_RAM;
    }
    return ParseError::MINIOS_MM_DTB_PARSE_SUCCESS;
}

ParseError decode(FirmwareBlob source, ParseResult& result) {
    if (!source.data || source.physical_base == 0) {
        return ParseError::MINIOS_MM_DTB_INVALID_ADDRESS;
    }
    if (source.physical_base >= arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT) {
        return ParseError::MINIOS_MM_DTB_INVALID_ADDRESS;
    }
    const auto window = arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT - source.physical_base;
    const auto bound = source.readable_bytes < window ? source.readable_bytes : window;
    detail::Blob blob;
    if (!detail::read_header(source.data, bound, blob)) {
        return ParseError::MINIOS_MM_DTB_INVALID_HEADER;
    }
    result.header = blob.header;
    Tree tree{result};
    const auto reserve_blob =
        add_region(tree, RegionKind::MINIOS_MM_DTB_RESERVED_REGION, source.physical_base, blob.header.size_bytes);
    if (reserve_blob != ParseError::MINIOS_MM_DTB_PARSE_SUCCESS) {
        return reserve_blob;
    }
    const auto reservations = reserve_firmware_memory(tree, blob.reservations);
    if (reservations != ParseError::MINIOS_MM_DTB_PARSE_SUCCESS) {
        return reservations;
    }
    const auto nodes = parse_nodes(tree, blob.nodes, blob.strings);
    if (nodes != ParseError::MINIOS_MM_DTB_PARSE_SUCCESS) {
        return nodes;
    }
    return finish(tree);
}
}  // namespace

ParseResult parse(FirmwareBlob source) {
    ParseResult result{};
    const auto error = decode(source, result);
    if (error != ParseError::MINIOS_MM_DTB_PARSE_SUCCESS) {
        return {.error = error};
    }
    result.error = error;
    return result;
}

const char* error_message(ParseError error) {
    switch (error) {
        case ParseError::MINIOS_MM_DTB_PARSE_SUCCESS: {
            return "ok";
        }
        case ParseError::MINIOS_MM_DTB_INVALID_ADDRESS: {
            return "invalid DTB physical address";
        }
        case ParseError::MINIOS_MM_DTB_INVALID_HEADER: {
            return "invalid DTB header or block bounds";
        }
        case ParseError::MINIOS_MM_DTB_INVALID_RESERVATIONS: {
            return "missing reservation terminator";
        }
        case ParseError::MINIOS_MM_DTB_INVALID_STRUCTURE: {
            return "invalid node structure";
        }
        case ParseError::MINIOS_MM_DTB_INVALID_PROPERTY: {
            return "invalid property or name";
        }
        case ParseError::MINIOS_MM_DTB_INVALID_CELLS: {
            return "unsupported cell width";
        }
        case ParseError::MINIOS_MM_DTB_INVALID_REG_LENGTH: {
            return "invalid reg length";
        }
        case ParseError::MINIOS_MM_DTB_REGION_OUTSIDE_WINDOW: {
            return "RAM or reservation outside direct map";
        }
        case ParseError::MINIOS_MM_DTB_TOO_MANY_RANGES: {
            return "memory range capacity exceeded";
        }
        case ParseError::MINIOS_MM_DTB_NO_RAM: {
            return "no RAM found";
        }
        case ParseError::MINIOS_MM_DTB_NO_USABLE_RAM: {
            return "no usable RAM";
        }
        case ParseError::MINIOS_MM_DTB_NO_CPU: {
            return "no CPU found";
        }
    }
    return "unknown DTB error";
}
}  // namespace mm::dtb
