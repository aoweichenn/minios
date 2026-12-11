#include <mm/dtb.hpp>

#include <lib/string.hpp>

namespace mm::dtb {

namespace {

constexpr u32 FDT_MAGIC = 0xd00dfeedU;
constexpr u32 FDT_BEGIN_NODE = 1U;
constexpr u32 FDT_END_NODE = 2U;
constexpr u32 FDT_PROP = 3U;
constexpr u32 FDT_NOP = 4U;
constexpr u32 FDT_END = 9U;

struct FdtHeader {
    u32 magic;
    u32 totalsize;
    u32 off_dt_struct;
    u32 off_dt_strings;
    u32 off_mem_rsvmap;
    u32 version;
    u32 last_comp_version;
    u32 boot_cpuid_phys;
    u32 size_dt_strings;
    u32 size_dt_struct;
};

inline u64 bswap64(u64 v) {
    u64 hi = bswap32(static_cast<u32>(v & 0xFFFFFFFFULL));
    u64 lo = bswap32(static_cast<u32>(v >> 32));
    return (hi << 32) | lo;
}

inline usize align4(usize n) { return (n + 3ULL) & ~3ULL; }

bool starts_with(const char *s, const char *prefix) {
    while (*prefix != '\0') {
        if (*s++ != *prefix++) {
            return false;
        }
    }
    return true;
}

bool str_eq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (*a++ != *b++) {
            return false;
        }
    }
    return *a == *b;
}

} // namespace

u64 blob_size(paddr_t dtb_pa) {
    if (dtb_pa == 0) {
        return 0;
    }
    const auto *hdr = reinterpret_cast<const FdtHeader *>(dtb_pa);
    if (bswap32(hdr->magic) != FDT_MAGIC) {
        return 0;
    }
    return bswap32(hdr->totalsize);
}

SystemInfo parse(paddr_t dtb_pa) {
    SystemInfo info{};
    if (dtb_pa == 0) {
        return info;
    }

    const auto *base = reinterpret_cast<const u8 *>(dtb_pa);
    const auto *hdr = reinterpret_cast<const FdtHeader *>(dtb_pa);
    if (bswap32(hdr->magic) != FDT_MAGIC) {
        return info;
    }

    info.valid = true;
    info.cpu_count = 0;

    const u8 *struct_ptr = base + bswap32(hdr->off_dt_struct);
    const u8 *struct_end = struct_ptr + bswap32(hdr->size_dt_struct);
    const char *strings =
        reinterpret_cast<const char *>(base + bswap32(hdr->off_dt_strings));

    int depth = 0;
    bool in_memory_node = false;
    bool in_cpus_node = false;
    bool in_cpu_child = false;
    bool found_memory = false;

    const u8 *p = struct_ptr;
    while (p + 4 <= struct_end) {
        u32 token = bswap32(*reinterpret_cast<const u32 *>(p));
        p += 4;

        if (token == FDT_BEGIN_NODE) {
            const char *name = reinterpret_cast<const char *>(p);
            usize name_len = strlen(name);
            p += align4(name_len + 1);
            ++depth;

            if (depth == 2 && starts_with(name, "memory")) {
                in_memory_node = true;
            } else if (depth == 2 && str_eq(name, "cpus")) {
                in_cpus_node = true;
            } else if (depth == 3 && in_cpus_node &&
                       starts_with(name, "cpu@")) {
                in_cpu_child = true;
            }
        } else if (token == FDT_END_NODE) {
            if (depth == 3 && in_cpu_child) {
                in_cpu_child = false;
            } else if (depth == 2) {
                in_memory_node = false;
                in_cpus_node = false;
            }
            --depth;
        } else if (token == FDT_PROP) {
            if (p + 8 > struct_end)
                break;
            u32 prop_len = bswap32(*reinterpret_cast<const u32 *>(p));
            u32 nameoff = bswap32(*reinterpret_cast<const u32 *>(p + 4));
            p += 8;

            const char *prop_name = strings + nameoff;
            const u8 *prop_val = p;
            p += align4(prop_len);

            if (in_memory_node && !found_memory && str_eq(prop_name, "reg") &&
                prop_len >= 16) {
                u64 reg_base =
                    bswap64(*reinterpret_cast<const u64 *>(prop_val));
                u64 reg_size =
                    bswap64(*reinterpret_cast<const u64 *>(prop_val + 8));
                if (reg_size > 0) {
                    info.ram_base = reg_base;
                    info.ram_size = reg_size;
                    found_memory = true;
                }
            } else if (in_cpu_child && str_eq(prop_name, "device_type") &&
                       str_eq(reinterpret_cast<const char *>(prop_val),
                              "cpu")) {
                ++info.cpu_count;
            }
        } else if (token == FDT_NOP) {
            continue;
        } else if (token == FDT_END) {
            break;
        } else {
            break;
        }
    }

    if (info.cpu_count == 0) {
        info.cpu_count = 1;
    }
    return info;
}

} // namespace mm::dtb
