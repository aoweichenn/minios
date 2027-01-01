#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <proc/userns.hpp>
#include <sched/credentials.hpp>
#include <sync/spinlock.hpp>

namespace proc::userns {

namespace {
constexpr i64 MINIOS_PROC_USERNS_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_USERNS_EINVAL_CODE = -22;

sync::IrqSpinLock g_map_write_lock;
constexpr u64 MINIOS_PROC_USERNS_FIRST_NAMESPACE_ID = 4026532000ULL;
lib::Atomic<u64> g_next_namespace_id{MINIOS_PROC_USERNS_FIRST_NAMESPACE_ID};

bool is_root(const UserNamespace* ns) {
    return ns == nullptr;
}

const IdMap* map_for(const UserNamespace* ns, MapKind kind) {
    if (!ns) {
        return nullptr;
    }
    return kind == MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND ? &ns->uid_map : &ns->gid_map;
}

IdMap* mutable_map_for(UserNamespace* ns, MapKind kind) {
    if (!ns) {
        return nullptr;
    }
    return kind == MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND ? &ns->uid_map : &ns->gid_map;
}

bool map_range_to_kernel(const UserNamespace* parent, MapKind kind, u32 outside, u32 count, u32& global) {
    if (!count || outside > UINT32_MAX - count) {
        return false;
    }
    if (is_root(parent)) {
        global = outside;
        return true;
    }
    const auto* const map = map_for(parent, kind);
    const auto entries = map->count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    for (u32 i = 0; i < entries; ++i) {
        const auto& extent = map->extents[i];
        if (outside < extent.inside) {
            continue;
        }
        const auto offset = outside - extent.inside;
        if (offset >= extent.count || count > extent.count - offset) {
            continue;
        }
        global = extent.outside + offset;
        return true;
    }
    return false;
}

bool ranges_overlap(u32 first, u32 count, u32 existing_first, u32 existing_count) {
    const auto first_end = static_cast<u64>(first) + count;
    const auto existing_end = static_cast<u64>(existing_first) + existing_count;
    return static_cast<u64>(first) < existing_end && static_cast<u64>(existing_first) < first_end;
}

bool is_digit_char(char c) {
    return c >= '0' && c <= '9';
}

bool is_space_char(char c) {
    return c == ' ' || c == '\t';
}

bool is_blank_char(char c) {
    return is_space_char(c) || c == '\r' || c == '\n';
}

bool is_line_space_char(char c) {
    return is_space_char(c) || c == '\r';
}

bool parse_u32(const char*& cursor, const char* end, u32& out) {
    while (cursor < end && is_space_char(*cursor)) {
        ++cursor;
    }
    if (cursor >= end) {
        return false;
    }
    if (!is_digit_char(*cursor)) {
        return false;
    }
    u64 value = 0;
    while (cursor < end && is_digit_char(*cursor)) {
        value = value * 10 + static_cast<u64>(*cursor - '0');
        if (value > UINT32_MAX) {
            return false;
        }
        ++cursor;
    }
    out = static_cast<u32>(value);
    return true;
}

bool skip_line_tail(const char*& cursor, const char* end) {
    while (cursor < end && is_line_space_char(*cursor)) {
        ++cursor;
    }
    if (cursor == end) {
        return true;
    }
    if (*cursor != '\n') {
        return false;
    }
    ++cursor;
    return true;
}

bool parse_map(const char* text, usize length, IdMap& map) {
    if (!text || !length) {
        return false;
    }
    if (length >= MINIOS_PROC_USERNS_MAP_WRITE_LIMIT) {
        return false;
    }
    char local[MINIOS_PROC_USERNS_MAP_WRITE_LIMIT]{};
    memcpy(local, text, length);
    const char* cursor = local;
    const char* const end = local + length;
    u32 count = 0;
    while (cursor < end) {
        if (count == MINIOS_PROC_USERNS_MAP_EXTENT_LIMIT) {
            return false;
        }
        IdExtent extent{};
        if (!parse_u32(cursor, end, extent.inside)) {
            return false;
        }
        if (!parse_u32(cursor, end, extent.outside)) {
            return false;
        }
        if (!parse_u32(cursor, end, extent.count)) {
            return false;
        }
        if (!skip_line_tail(cursor, end)) {
            return false;
        }
        if (!extent.count) {
            return false;
        }
        if (extent.inside == UINT32_MAX) {
            return false;
        }
        if (extent.outside == UINT32_MAX) {
            return false;
        }
        if (extent.inside > UINT32_MAX - extent.count || extent.outside > UINT32_MAX - extent.count) {
            return false;
        }
        for (u32 i = 0; i < count; ++i) {
            const auto& existing = map.extents[i];
            if (ranges_overlap(extent.inside, extent.count, existing.inside, existing.count)) {
                return false;
            }
            if (ranges_overlap(extent.outside, extent.count, existing.outside, existing.count)) {
                return false;
            }
        }
        map.extents[count++] = extent;
    }
    if (!count) {
        return false;
    }
    map.count.store(count, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return true;
}

bool writer_namespace_allowed(const UserNamespace* target, const UserNamespace* writer_ns) {
    if (is_root(target)) {
        return false;
    }
    return writer_ns == target || writer_ns == target->parent;
}

bool writer_maps_root(const IdMap& map) {
    const auto count = map.count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    for (u32 i = 0; i < count; ++i) {
        if (map.extents[i].outside == 0) {
            return true;
        }
    }
    return false;
}

bool single_own_mapping(const UserNamespace* target, const sched::Credentials& writer, MapKind kind, const IdMap& map) {
    if (map.count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) != 1) {
        return false;
    }
    const auto& extent = map.extents[0];
    if (extent.count != 1) {
        return false;
    }
    if (kind == MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND) {
        if (target->owner_uid != writer.euid) {
            return false;
        }
        u32 mapped = 0;
        if (!map_range_to_kernel(target->parent, kind, extent.outside, 1, mapped)) {
            return false;
        }
        return mapped == writer.euid;
    }
    if (target->owner_gid != writer.egid) {
        return false;
    }
    if (target->setgroups_allowed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return false;
    }
    u32 mapped = 0;
    if (!map_range_to_kernel(target->parent, kind, extent.outside, 1, mapped)) {
        return false;
    }
    return mapped == writer.egid;
}

i64 write_map(UserNamespace* target, const sched::Credentials& writer, MapKind kind, const char* text, usize length) {
    if (is_root(target)) {
        return MINIOS_PROC_USERNS_EPERM_CODE;
    }
    const auto* const writer_ns = writer.user_ns;
    if (!writer_namespace_allowed(target, writer_ns)) {
        return MINIOS_PROC_USERNS_EPERM_CODE;
    }
    if (!capable(writer, target, MINIOS_PROC_USERNS_CAP_SYS_ADMIN)) {
        return MINIOS_PROC_USERNS_EPERM_CODE;
    }
    sync::IrqLockGuard guard(g_map_write_lock);
    auto* const target_map = mutable_map_for(target, kind);
    if (target_map->count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) != 0) {
        return MINIOS_PROC_USERNS_EPERM_CODE;
    }
    IdMap parsed{};
    if (!parse_map(text, length, parsed)) {
        return MINIOS_PROC_USERNS_EINVAL_CODE;
    }
    const u64 setid_capability = kind == MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND ? MINIOS_PROC_USERNS_CAP_SETUID
                                                                                  : MINIOS_PROC_USERNS_CAP_SETGID;
    bool permitted = single_own_mapping(target, writer, kind, parsed);
    if (!permitted) {
        permitted = capable(writer, target->parent, setid_capability);
    }
    if (!permitted) {
        return MINIOS_PROC_USERNS_EPERM_CODE;
    }
    if (kind == MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND && writer_maps_root(parsed)) {
        if (writer_ns == target) {
            if (!target->parent_could_setfcap) {
                return MINIOS_PROC_USERNS_EPERM_CODE;
            }
        } else if (!capable(writer, target->parent, MINIOS_PROC_USERNS_CAP_SETFCAP)) {
            return MINIOS_PROC_USERNS_EPERM_CODE;
        }
    }
    const auto entry_count = parsed.count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    for (u32 i = 0; i < entry_count; ++i) {
        auto& extent = parsed.extents[i];
        u32 global = 0;
        if (!map_range_to_kernel(target->parent, kind, extent.outside, extent.count, global)) {
            return MINIOS_PROC_USERNS_EINVAL_CODE;
        }
        extent.outside = global;
    }
    for (u32 i = 0; i < entry_count; ++i) {
        target_map->extents[i] = parsed.extents[i];
    }
    target_map->count.store(entry_count, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return 0;
}

}  // namespace

UserNamespace* create(UserNamespace* parent, u32 owner_uid, u32 owner_gid, bool parent_could_setfcap,
                      u64 parent_memlock_bytes) {
    if (parent && parent->level >= 32) {
        return nullptr;
    }
    auto* const ns = new UserNamespace();
    if (!ns) {
        return nullptr;
    }
    ns->parent = parent;
    if (parent) {
        get(parent);
        ns->level = parent->level + 1;
        ns->setgroups_allowed.store(parent->setgroups_allowed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
                                    lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }
    ns->owner_uid = owner_uid;
    ns->owner_gid = owner_gid;
    ns->parent_memlock_bytes = parent_memlock_bytes;
    ns->parent_could_setfcap = parent_could_setfcap;
    ns->id = g_next_namespace_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    strncpy(ns->name, "user", sizeof(ns->name) - 1);
    return ns;
}

void get(UserNamespace* ns) {
    if (!ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

u64 id(const UserNamespace* ns) {
    return ns ? ns->id : MINIOS_PROC_USERNS_ROOT_ID;
}

void put(UserNamespace* ns) {
    if (!ns) {
        return;
    }
    const auto previous = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous != 1) {
        return;
    }
    auto* const parent = ns->parent;
    ns->parent = nullptr;
    delete ns;
    put(parent);
}

bool to_kernel(const UserNamespace* ns, u32 id, MapKind kind, u32& out) {
    if (is_root(ns)) {
        out = id;
        return true;
    }
    const auto* const map = map_for(ns, kind);
    const auto count = map->count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    for (u32 i = 0; i < count; ++i) {
        const auto& extent = map->extents[i];
        if (id < extent.inside) {
            continue;
        }
        const auto offset = id - extent.inside;
        if (offset >= extent.count) {
            continue;
        }
        out = extent.outside + offset;
        return true;
    }
    return false;
}

bool from_kernel(const UserNamespace* ns, u32 id, MapKind kind, u32& out) {
    if (is_root(ns)) {
        out = id;
        return true;
    }
    const auto* const map = map_for(ns, kind);
    const auto count = map->count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    for (u32 i = 0; i < count; ++i) {
        const auto& extent = map->extents[i];
        if (id < extent.outside) {
            continue;
        }
        const auto offset = id - extent.outside;
        if (offset >= extent.count) {
            continue;
        }
        out = extent.inside + offset;
        return true;
    }
    return false;
}

u32 from_kernel_or_overflow(const UserNamespace* ns, u32 id, MapKind kind) {
    u32 mapped = 0;
    if (from_kernel(ns, id, kind, mapped)) {
        return mapped;
    }
    return MINIOS_PROC_USERNS_OVERFLOW_ID;
}

usize format_id_map(const UserNamespace* ns, MapKind kind, char* out, usize capacity) {
    if (!out || !capacity) {
        return 0;
    }
    if (is_root(ns)) {
        return lib::ksnprintf(out, capacity, "         0          0 %u\n", MINIOS_PROC_USERNS_ROOT_MAP_LENGTH);
    }
    usize used = 0;
    auto append = [&](const char* format, const auto&... values) {
        if (used >= capacity) {
            return;
        }
        const auto written = lib::ksnprintf(out + used, capacity - used, format, values...);
        used += written;
        if (used >= capacity) {
            used = capacity - 1;
        }
    };
    const auto* const map = map_for(ns, kind);
    const auto count = map->count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    for (u32 i = 0; i < count; ++i) {
        const auto& extent = map->extents[i];
        u32 outside_parent = extent.outside;
        if (ns->parent) {
            (void)from_kernel(ns->parent, extent.outside, kind, outside_parent);
        }
        append("%10u %10u %10u\n", extent.inside, outside_parent, extent.count);
    }
    return used;
}

usize format_setgroups(const UserNamespace* ns, char* out, usize capacity) {
    bool allowed = true;
    if (ns) {
        allowed = ns->setgroups_allowed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    }
    return lib::ksnprintf(out, capacity, "%s\n", allowed ? "allow" : "deny");
}

bool setgroups_allowed(const UserNamespace* ns) {
    if (is_root(ns)) {
        return true;
    }
    const auto mapped = ns->gid_map.count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!mapped) {
        return false;
    }
    return ns->setgroups_allowed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

i64 write_uid_map(UserNamespace* target, const sched::Credentials& writer, const char* text, usize length) {
    return write_map(target, writer, MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, text, length);
}

i64 write_gid_map(UserNamespace* target, const sched::Credentials& writer, const char* text, usize length) {
    return write_map(target, writer, MapKind::MINIOS_PROC_USERNS_GID_MAP_KIND, text, length);
}

i64 write_setgroups(UserNamespace* target, const sched::Credentials& writer, const char* text, usize length) {
    if (is_root(target)) {
        return MINIOS_PROC_USERNS_EPERM_CODE;
    }
    if (!writer_namespace_allowed(target, writer.user_ns)) {
        return MINIOS_PROC_USERNS_EPERM_CODE;
    }
    if (!length || length >= 8) {
        return MINIOS_PROC_USERNS_EINVAL_CODE;
    }
    char local[8]{};
    memcpy(local, text, length);
    bool requested = false;
    if (strncmp(local, "deny", 4) == 0) {
        requested = false;
        for (usize i = 4; i < length; ++i) {
            if (!is_blank_char(local[i])) {
                return MINIOS_PROC_USERNS_EINVAL_CODE;
            }
        }
    } else if (strncmp(local, "allow", 5) == 0) {
        requested = true;
        for (usize i = 5; i < length; ++i) {
            if (!is_blank_char(local[i])) {
                return MINIOS_PROC_USERNS_EINVAL_CODE;
            }
        }
    } else {
        return MINIOS_PROC_USERNS_EINVAL_CODE;
    }
    sync::IrqLockGuard guard(g_map_write_lock);
    if (requested) {
        if (!target->setgroups_allowed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return MINIOS_PROC_USERNS_EPERM_CODE;
        }
    } else {
        const auto mapped = target->gid_map.count.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (mapped) {
            return MINIOS_PROC_USERNS_EPERM_CODE;
        }
        target->setgroups_allowed.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }
    return 0;
}

bool in_userns(const UserNamespace* ancestor, const UserNamespace* descendant) {
    if (!ancestor) {
        return true;
    }
    if (!descendant) {
        return false;
    }
    for (auto* cursor = descendant; cursor; cursor = cursor->parent) {
        if (cursor == ancestor) {
            return true;
        }
    }
    return false;
}

bool capable(const sched::Credentials& cred, const UserNamespace* target, u64 capability) {
    const auto* const current_ns = cred.user_ns;
    if (is_root(target)) {
        if (current_ns) {
            return false;
        }
        return (cred.cap_effective & capability) != 0;
    }
    if (!current_ns || current_ns == target) {
        return (cred.cap_effective & capability) != 0;
    }
    for (auto* cursor = target->parent; cursor; cursor = cursor->parent) {
        if (cursor == current_ns) {
            return (cred.cap_effective & capability) != 0;
        }
    }
    return false;
}

}  // namespace proc::userns
