#include <arch/address.hpp>
#include <lib/string.hpp>
#include <mm/dtb.hpp>
#include <mm/page.hpp>

namespace mm::dtb {

bool MemoryMap::add(paddr_t start, paddr_t end) {
    if (start >= end) {
        return false;
    }
    // 依次追加互不相连的区间是 exclude 的常见路径，保持线性总成本。
    if (this->count && this->ranges[this->count - 1].end < start) {
        if (this->count == MINIOS_MM_DTB_RANGE_LIMIT) {
            return false;
        }
        this->ranges[this->count++] = {start, end};
        return true;
    }
    usize first = 0;
    while (first < this->count && this->ranges[first].end < start) {
        ++first;
    }
    auto last = first;
    while (last < this->count && this->ranges[last].start <= end) {
        const auto range = this->ranges[last++];
        if (range.start < start) {
            start = range.start;
        }
        if (range.end > end) {
            end = range.end;
        }
    }
    if (first == last) {
        if (this->count == MINIOS_MM_DTB_RANGE_LIMIT) {
            return false;
        }
        for (auto i = this->count; i > first; --i) {
            this->ranges[i] = this->ranges[i - 1];
        }
        ++this->count;
    } else {
        for (auto i = last; i < this->count; ++i) {
            this->ranges[first + 1 + i - last] = this->ranges[i];
        }
        this->count -= last - first - 1;
    }
    this->ranges[first] = {start, end};
    return true;
}

bool MemoryMap::exclude(paddr_t start, paddr_t end) {
    if (start >= end) {
        return false;
    }
    MemoryMap kept{};
    for (usize i = 0; i < this->count; ++i) {
        const auto range = this->ranges[i];
        if (range.start < start && !kept.add(range.start, range.end < start ? range.end : start)) {
            return false;
        }
        if (range.end > end && !kept.add(range.start > end ? range.start : end, range.end)) {
            return false;
        }
    }
    *this = kept;
    return true;
}

namespace {
constexpr u32 MINIOS_MM_DTB_HEADER_MAGIC = 0xd00dfeedU;
constexpr u64 MINIOS_MM_DTB_PAGE_MASK = MINIOS_MM_PAGE_SIZE_BYTES - 1;
constexpr char MINIOS_MM_DTB_DISABLED_STATUS[] = "disabled";

// FDT 的 reg 属性可能只有 4 字节对齐，不能通过 u64* 解引用。
u64 read_be(const u8* data, usize bytes) {
    u64 value = 0;
    for (usize i = 0; i < bytes; ++i) {
        value = (value << 8) | data[i];
    }
    return value;
}

bool add_region(MemoryMap& map, u64 base, u64 size, bool reserved) {
    if (size == 0) {
        return true;
    }
    if (base >= arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT || size > arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT - base) {
        return false;
    }
    const auto start = (base + (reserved ? 0 : MINIOS_MM_DTB_PAGE_MASK)) & ~MINIOS_MM_DTB_PAGE_MASK;
    const auto end = (base + size + (reserved ? MINIOS_MM_DTB_PAGE_MASK : 0)) & ~MINIOS_MM_DTB_PAGE_MASK;
    return start >= end || map.add(start, end);
}

bool terminated(const u8* text, const u8* end) {
    for (auto* p = text; p < end; ++p) {
        if (*p == 0) {
            return true;
        }
    }
    return false;
}

bool equals(const char* name, const char* expected) {
    const auto bytes = strlen(expected);
    return strlen(name) == bytes && memcmp(name, expected, bytes) == 0;
}

struct Tree {
    SystemInfo& info;
    MemoryMap reserved{};
    usize address_bytes = 8;
    usize size_bytes = 4;
    u32 depth = 0;
    bool cpus = false;
    bool memory = false;
    bool reservations = false;
    const u8* reg = nullptr;
    usize reg_bytes = 0;
    bool disabled = false;

    void begin_node(const char* name) {
        ++this->depth;
        if (this->depth == 2) {
            this->cpus = equals(name, "cpus");
            this->memory = (strlen(name) >= 7 && memcmp(name, "memory@", 7) == 0) || equals(name, "memory");
            this->reservations = equals(name, "reserved-memory");
        }
        if (this->in_region()) {
            this->reg = nullptr;
            this->disabled = false;
        }
    }

    bool in_region() const { return (this->depth == 2 && this->memory) || (this->depth == 3 && this->reservations); }

    bool end_node() {
        if (this->depth == 0) {
            return false;
        }
        if (this->in_region() && this->reg && !this->disabled) {
            const auto stride = this->address_bytes + this->size_bytes;
            if (this->reg_bytes % stride != 0) {
                return false;
            }
            auto& map = this->memory ? this->info.usable : this->reserved;
            for (usize i = 0; i < this->reg_bytes; i += stride) {
                const auto* data = this->reg + i;
                if (!add_region(map, read_be(data, this->address_bytes),
                                read_be(data + this->address_bytes, this->size_bytes), this->reservations)) {
                    return false;
                }
            }
        }
        --this->depth;
        return true;
    }

    bool property(const char* name, const u8* value, usize bytes) {
        const bool address = equals(name, "#address-cells");
        if ((this->depth == 1 || (this->depth == 2 && this->reservations)) &&
            (address || equals(name, "#size-cells"))) {
            if (bytes != 4) {
                return false;
            }
            const auto cells = read_be(value, 4);
            auto& width = address ? this->address_bytes : this->size_bytes;
            if ((cells != 1 && cells != 2) || (this->depth == 2 && width != cells * 4)) {
                return false;
            }
            width = cells * 4;
        } else if (this->in_region() && equals(name, "reg")) {
            this->reg = value;
            this->reg_bytes = bytes;
        } else if (this->in_region() && equals(name, "status")) {
            // status 的有效字节必须恰好覆盖完整字符串和终止符，不含对齐填充。
            this->disabled = bytes == sizeof(MINIOS_MM_DTB_DISABLED_STATUS) &&
                             memcmp(value, MINIOS_MM_DTB_DISABLED_STATUS, bytes) == 0;
        } else if (this->cpus && this->depth == 3 && equals(name, "device_type") && bytes == 4 &&
                   memcmp(value, "cpu", 4) == 0) {
            ++this->info.cpu_count;
        }
        return true;
    }

    bool finish() {
        auto& map = this->info.usable;
        if (this->depth != 0 || map.count == 0) {
            return false;
        }
        this->info.ram_base = map.ranges[0].start;
        this->info.ram_end = map.ranges[map.count - 1].end;
        for (usize i = 0; i < map.count; ++i) {
            this->info.ram_size += map.ranges[i].end - map.ranges[i].start;
        }
        for (usize i = 0; i < this->reserved.count; ++i) {
            const auto range = this->reserved.ranges[i];
            if (!map.exclude(range.start, range.end)) {
                return false;
            }
        }
        return map.count != 0 && this->info.cpu_count != 0;
    }
};

bool parse_nodes(Tree& tree, const u8* p, const u8* end, const u8* strings, usize strings_size) {
    while (p <= end && end - p >= 4) {
        const auto token = read_be(p, 4);
        p += 4;
        switch (token) {
            case 1: {
                if (!terminated(p, end)) {
                    return false;
                }
                const auto* name = reinterpret_cast<const char*>(p);
                const auto bytes = (strlen(name) + 4) & ~3ULL;
                if (bytes > static_cast<usize>(end - p)) {
                    return false;
                }
                tree.begin_node(name);
                p += bytes;
                break;
            }
            case 2: {
                if (!tree.end_node()) {
                    return false;
                }
                break;
            }
            case 3: {
                if (end - p < 8) {
                    return false;
                }
                const auto bytes = read_be(p, 4);
                const auto offset = read_be(p + 4, 4);
                p += 8;
                const auto padded = (bytes + 3) & ~3ULL;
                if (offset >= strings_size || !terminated(strings + offset, strings + strings_size) ||
                    padded > static_cast<usize>(end - p) ||
                    !tree.property(reinterpret_cast<const char*>(strings + offset), p, bytes)) {
                    return false;
                }
                p += padded;
                break;
            }
            case 4: {
                break;
            }
            case 9: {
                return tree.finish();
            }
            default: {
                return false;
            }
        }
    }
    return false;
}
}  // namespace

SystemInfo parse(paddr_t dtb_pa) {
    SystemInfo info{};
    if (!dtb_pa || dtb_pa > arch::MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT - 40) {
        return info;
    }
    const auto* base = arch::direct_ptr<const u8>(dtb_pa);
    const auto bytes = read_be(base + 4, 4);
    const auto nodes = read_be(base + 8, 4);
    const auto strings = read_be(base + 12, 4);
    auto reservations = read_be(base + 16, 4);
    const auto strings_size = read_be(base + 32, 4);
    const auto nodes_size = read_be(base + 36, 4);
    Tree tree{info};
    if (read_be(base, 4) != MINIOS_MM_DTB_HEADER_MAGIC || bytes < 40 || nodes + nodes_size > bytes ||
        strings + strings_size > bytes || !add_region(tree.reserved, dtb_pa, bytes, true)) {
        return info;
    }
    // FDT 头中的独立保留表以两个 64 位零结束。
    for (; reservations + 16 <= bytes; reservations += 16) {
        const auto start = read_be(base + reservations, 8);
        const auto size = read_be(base + reservations + 8, 8);
        if (start == 0 && size == 0) {
            info.valid = parse_nodes(tree, base + nodes, base + nodes + nodes_size, base + strings, strings_size);
            break;
        }
        if (!add_region(tree.reserved, start, size, true)) {
            break;
        }
    }
    return info;
}
}  // namespace mm::dtb
