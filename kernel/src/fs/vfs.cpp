#include <abi/path.hpp>
#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <bpf/minibpf.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/cowfs.hpp>
#include <fs/detail/hugetlbfs.hpp>
#include <fs/detail/posix_acl.hpp>
#include <fs/detail/whiteout.hpp>
#include <fs/detail/xattr.hpp>
#include <fs/epoll.hpp>
#include <fs/journal.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/sv39.hpp>
#include <proc/container.hpp>
#include <proc/syscall.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/rcu.hpp>

namespace fs::detail {
XattrSet::~XattrSet() {
    this->clear();
}

void XattrSet::clear() {
    for (u32 i = 0; i < this->count; ++i) {
        delete[] this->entries[i].name;
        delete[] this->entries[i].value;
    }
    delete[] this->entries;
    this->entries = nullptr;
    this->count = 0;
    this->capacity = 0;
}

void XattrSet::remove_entry(usize index) {
    if (index >= this->count) {
        return;
    }
    delete[] this->entries[index].name;
    delete[] this->entries[index].value;
    for (usize i = index + 1; i < this->count; ++i) {
        this->entries[i - 1] = this->entries[i];
    }
    --this->count;
    this->entries[this->count] = {};
}

PosixAcl::~PosixAcl() {
    this->clear();
}

void PosixAcl::clear() {
    delete[] this->entries;
    this->entries = nullptr;
    this->count = 0;
}

bool PosixAcl::allocate(usize count) {
    this->clear();
    if (!count || count > MINIOS_FS_POSIX_ACL_ENTRY_LIMIT) {
        return false;
    }
    auto* const entries = new PosixAclEntry[count]();
    if (!entries) {
        return false;
    }
    this->entries = entries;
    this->count = count;
    return true;
}
}  // namespace fs::detail

namespace fs {
using enum abi::PublishResult;

void inode_put_tree_ref(Inode* inode);
void queue_mount_for_release(Superblock* sb);

namespace {
constexpr u32 MINIOS_FS_DCACHE_RETIRED_COUNT = UINT32_MAX;
constexpr u64 MINIOS_FS_TIME_RELATIME_WINDOW_NS = 24ULL * 60ULL * 60ULL * 1'000'000'000ULL;
constexpr usize MINIOS_FS_PATH_SYMLINK_LIMIT = 40;

struct HeapBytes {
    u8* data = nullptr;
    usize size = 0;

    HeapBytes() = default;
    HeapBytes(const HeapBytes&) = delete;
    HeapBytes& operator=(const HeapBytes&) = delete;
    ~HeapBytes() { delete[] this->data; }

    [[nodiscard]] bool allocate(usize bytes) {
        delete[] this->data;
        this->data = nullptr;
        this->size = 0;
        if (!bytes) {
            return true;
        }
        this->data = new u8[bytes];
        if (!this->data) {
            return false;
        }
        this->size = bytes;
        return true;
    }
};

struct Credentials {
    u32 fsuid;
    u32 fsgid;
    u32 umask;
    const sched::Credentials* identity;
};

Credentials current_credentials() {
    const auto* const task = sched::current();
    if (!task || !task->process) {
        return {0, 0, MINIOS_FS_PERMISSION_UMASK_DEFAULT, nullptr};
    }
    const auto& process = *task->process;
    return {task->credentials.fsuid, task->credentials.fsgid,
            process.fs ? process.fs->umask : MINIOS_FS_PERMISSION_UMASK_DEFAULT, &task->credentials};
}

bool group_matches(const Credentials& credentials, u32 gid) {
    if (gid == credentials.fsgid) {
        return true;
    }
    if (!credentials.identity) {
        return false;
    }
    for (u32 i = 0; i < credentials.identity->group_count; ++i) {
        if (credentials.identity->groups[i] == gid) {
            return true;
        }
    }
    return false;
}

bool capability_allowed(const Credentials& credentials, u64 capability, const Inode& inode) {
    if (!credentials.identity) {
        return true;
    }
    if ((credentials.identity->cap_effective & capability) == 0) {
        return false;
    }
    const auto* const ns = credentials.identity->user_ns;
    if (!ns) {
        return true;
    }
    u32 mapped = 0;
    if (!proc::userns::from_kernel(ns, inode.uid, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, mapped)) {
        return false;
    }
    return proc::userns::from_kernel(ns, inode.gid, proc::userns::MapKind::MINIOS_PROC_USERNS_GID_MAP_KIND, mapped);
}

u16 xattr_load_u16(const u8* data) {
    return static_cast<u16>(static_cast<u16>(data[0]) | (static_cast<u16>(data[1]) << 8));
}

u32 xattr_load_u32(const u8* data) {
    return static_cast<u32>(data[0]) | (static_cast<u32>(data[1]) << 8) | (static_cast<u32>(data[2]) << 16) |
           (static_cast<u32>(data[3]) << 24);
}

void xattr_store_u16(u8* data, u16 value) {
    data[0] = static_cast<u8>(value & 0xFFU);
    data[1] = static_cast<u8>((value >> 8) & 0xFFU);
}

void xattr_store_u32(u8* data, u32 value) {
    data[0] = static_cast<u8>(value & 0xFFU);
    data[1] = static_cast<u8>((value >> 8) & 0xFFU);
    data[2] = static_cast<u8>((value >> 16) & 0xFFU);
    data[3] = static_cast<u8>((value >> 24) & 0xFFU);
}

bool xattr_is_acl_access(const char* name) {
    return strcmp(name, detail::MINIOS_FS_XATTR_NAME_ACL_ACCESS) == 0;
}

bool xattr_is_acl_default(const char* name) {
    return strcmp(name, detail::MINIOS_FS_XATTR_NAME_ACL_DEFAULT) == 0;
}

bool xattr_is_capability(const char* name) {
    return strcmp(name, detail::MINIOS_FS_XATTR_NAME_SECURITY_CAPABILITY) == 0;
}

bool xattr_starts_with(const char* name, const char* prefix) {
    return strncmp(name, prefix, strlen(prefix)) == 0;
}

u16 posix_acl_tag_rank(u16 tag, bool& valid) {
    valid = true;
    switch (tag) {
        case detail::MINIOS_FS_POSIX_ACL_TAG_USER_OBJ: {
            return detail::MINIOS_FS_POSIX_ACL_USER_OBJ_RANK;
        }
        case detail::MINIOS_FS_POSIX_ACL_TAG_USER: {
            return detail::MINIOS_FS_POSIX_ACL_USER_RANK;
        }
        case detail::MINIOS_FS_POSIX_ACL_TAG_GROUP_OBJ: {
            return detail::MINIOS_FS_POSIX_ACL_GROUP_OBJ_RANK;
        }
        case detail::MINIOS_FS_POSIX_ACL_TAG_GROUP: {
            return detail::MINIOS_FS_POSIX_ACL_GROUP_RANK;
        }
        case detail::MINIOS_FS_POSIX_ACL_TAG_MASK: {
            return detail::MINIOS_FS_POSIX_ACL_MASK_RANK;
        }
        case detail::MINIOS_FS_POSIX_ACL_TAG_OTHER: {
            return detail::MINIOS_FS_POSIX_ACL_OTHER_RANK;
        }
        default: {
            valid = false;
            return 0;
        }
    }
}

bool parse_posix_acl(const u8* data, usize length, detail::PosixAcl& out) {
    using namespace detail;
    out.clear();
    if (!data || length < MINIOS_FS_POSIX_ACL_XATTR_HEADER_BYTES) {
        return false;
    }
    if ((length - MINIOS_FS_POSIX_ACL_XATTR_HEADER_BYTES) % MINIOS_FS_POSIX_ACL_XATTR_ENTRY_BYTES != 0) {
        return false;
    }
    if (xattr_load_u32(data) != MINIOS_FS_POSIX_ACL_XATTR_VERSION) {
        return false;
    }
    const auto count = (length - MINIOS_FS_POSIX_ACL_XATTR_HEADER_BYTES) / MINIOS_FS_POSIX_ACL_XATTR_ENTRY_BYTES;
    if (!count || count > MINIOS_FS_POSIX_ACL_ENTRY_LIMIT) {
        return false;
    }
    if (!out.allocate(count)) {
        return false;
    }
    u16 previous_rank = 0;
    u32 previous_id = 0;
    bool have_mask = false;
    bool have_named = false;
    bool have_user_obj = false;
    bool have_group_obj = false;
    bool have_other = false;
    usize offset = MINIOS_FS_POSIX_ACL_XATTR_HEADER_BYTES;
    for (usize i = 0; i < count; ++i) {
        auto& entry = out.entries[i];
        entry.tag = xattr_load_u16(data + offset);
        entry.permission = xattr_load_u16(data + offset + 2);
        entry.id = xattr_load_u32(data + offset + 4);
        offset += MINIOS_FS_POSIX_ACL_XATTR_ENTRY_BYTES;
        if (entry.permission & ~MINIOS_FS_POSIX_ACL_PERMISSION_MASK) {
            return false;
        }
        bool tag_valid = true;
        const auto rank = posix_acl_tag_rank(entry.tag, tag_valid);
        if (!tag_valid || rank < previous_rank) {
            return false;
        }
        const auto named = entry.tag == MINIOS_FS_POSIX_ACL_TAG_USER || entry.tag == MINIOS_FS_POSIX_ACL_TAG_GROUP;
        if (named) {
            have_named = true;
            if (entry.id == MINIOS_FS_POSIX_ACL_UNDEFINED_ID) {
                return false;
            }
            if (rank == previous_rank && entry.id <= previous_id) {
                return false;
            }
            previous_id = entry.id;
        } else {
            if (entry.id != MINIOS_FS_POSIX_ACL_UNDEFINED_ID) {
                return false;
            }
            if (rank == previous_rank) {
                return false;
            }
            previous_id = 0;
        }
        previous_rank = rank;
        if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_USER_OBJ) {
            if (have_user_obj) {
                return false;
            }
            have_user_obj = true;
        } else if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_GROUP_OBJ) {
            if (have_group_obj) {
                return false;
            }
            have_group_obj = true;
        } else if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_MASK) {
            if (have_mask) {
                return false;
            }
            have_mask = true;
        } else if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_OTHER) {
            if (have_other) {
                return false;
            }
            have_other = true;
        }
    }
    if (!have_user_obj || !have_group_obj) {
        return false;
    }
    if (!have_other) {
        return false;
    }
    return !(have_named && !have_mask);
}

bool posix_acl_encoded_size(const detail::PosixAcl& acl, usize& length) {
    using namespace detail;
    if (!acl.count) {
        return false;
    }
    if (acl.count > MINIOS_FS_POSIX_ACL_ENTRY_LIMIT || !acl.entries) {
        return false;
    }
    const auto needed = MINIOS_FS_POSIX_ACL_XATTR_HEADER_BYTES + acl.count * MINIOS_FS_POSIX_ACL_XATTR_ENTRY_BYTES;
    if (needed > MINIOS_FS_POSIX_ACL_XATTR_MAX_BYTES) {
        return false;
    }
    length = needed;
    return true;
}

bool encode_posix_acl(const detail::PosixAcl& acl, u8* out, usize capacity, usize& length) {
    using namespace detail;
    usize needed = 0;
    if (!posix_acl_encoded_size(acl, needed)) {
        return false;
    }
    if (!out || capacity < needed) {
        return false;
    }
    xattr_store_u32(out, MINIOS_FS_POSIX_ACL_XATTR_VERSION);
    usize offset = MINIOS_FS_POSIX_ACL_XATTR_HEADER_BYTES;
    for (usize i = 0; i < acl.count; ++i) {
        xattr_store_u16(out + offset, acl.entries[i].tag);
        xattr_store_u16(out + offset + 2, acl.entries[i].permission);
        xattr_store_u32(out + offset + 4, acl.entries[i].id);
        offset += MINIOS_FS_POSIX_ACL_XATTR_ENTRY_BYTES;
    }
    length = needed;
    return true;
}

bool clone_posix_acl(const detail::PosixAcl& source, detail::PosixAcl& target) {
    if (!source.count || !source.entries) {
        return false;
    }
    if (!target.allocate(source.count)) {
        return false;
    }
    memcpy(target.entries, source.entries, source.count * sizeof(detail::PosixAclEntry));
    return true;
}

const proc::userns::UserNamespace* credentials_user_namespace(const Credentials& credentials) {
    return credentials.identity ? credentials.identity->user_ns : nullptr;
}

const proc::userns::UserNamespace* inode_user_namespace(const Inode& inode) {
    return inode.sb ? inode.sb->user_ns : nullptr;
}

bool map_acl_ids_to_kernel(detail::PosixAcl& acl, const Credentials& credentials, const Inode& inode) {
    using namespace detail;
    const auto* const caller_ns = credentials_user_namespace(credentials);
    const auto* const fs_ns = inode_user_namespace(inode);
    for (usize i = 0; i < acl.count; ++i) {
        auto& entry = acl.entries[i];
        if (entry.tag != MINIOS_FS_POSIX_ACL_TAG_USER && entry.tag != MINIOS_FS_POSIX_ACL_TAG_GROUP) {
            continue;
        }
        const auto kind = entry.tag == MINIOS_FS_POSIX_ACL_TAG_USER
                              ? proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND
                              : proc::userns::MapKind::MINIOS_PROC_USERNS_GID_MAP_KIND;
        u32 global = 0;
        u32 in_fs = 0;
        if (!proc::userns::to_kernel(caller_ns, entry.id, kind, global)) {
            return false;
        }
        if (!proc::userns::from_kernel(fs_ns, global, kind, in_fs)) {
            return false;
        }
        entry.id = global;
    }
    return true;
}

bool map_acl_ids_to_caller(detail::PosixAcl& acl, const Credentials& credentials) {
    using namespace detail;
    const auto* const caller_ns = credentials_user_namespace(credentials);
    for (usize i = 0; i < acl.count; ++i) {
        auto& entry = acl.entries[i];
        if (entry.tag != MINIOS_FS_POSIX_ACL_TAG_USER && entry.tag != MINIOS_FS_POSIX_ACL_TAG_GROUP) {
            continue;
        }
        const auto kind = entry.tag == MINIOS_FS_POSIX_ACL_TAG_USER
                              ? proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND
                              : proc::userns::MapKind::MINIOS_PROC_USERNS_GID_MAP_KIND;
        u32 visible = 0;
        entry.id = proc::userns::from_kernel(caller_ns, entry.id, kind, visible) ? visible : UINT32_MAX;
    }
    return true;
}

bool encode_file_capabilities(const detail::FileCapabilities& capabilities, u32 revision, u32 root_id, u8* out,
                              usize capacity, usize& length) {
    using namespace detail;
    usize needed = MINIOS_FS_FILECAP_V1_BYTES;
    if (revision == MINIOS_FS_FILECAP_REVISION_2) {
        needed = MINIOS_FS_FILECAP_V2_BYTES;
    } else if (revision == MINIOS_FS_FILECAP_REVISION_3) {
        needed = MINIOS_FS_FILECAP_V3_BYTES;
    } else if (revision != MINIOS_FS_FILECAP_REVISION_1) {
        return false;
    }
    if (!out || capacity < needed) {
        return false;
    }
    memset(out, 0, needed);
    const auto magic = revision | (capabilities.effective ? MINIOS_FS_FILECAP_EFFECTIVE_FLAG : 0U);
    xattr_store_u32(out, magic);
    xattr_store_u32(out + 4, static_cast<u32>(capabilities.permitted));
    xattr_store_u32(out + 8, static_cast<u32>(capabilities.inheritable));
    if (revision != MINIOS_FS_FILECAP_REVISION_1) {
        xattr_store_u32(out + 12, static_cast<u32>(capabilities.permitted >> 32));
        xattr_store_u32(out + 16, static_cast<u32>(capabilities.inheritable >> 32));
    }
    if (revision == MINIOS_FS_FILECAP_REVISION_3) {
        xattr_store_u32(out + 20, root_id);
    }
    length = needed;
    return true;
}

i64 prepare_file_capabilities_for_storage(const Inode& inode, const Credentials& credentials,
                                          const detail::FileCapabilities& capabilities, u8* out, usize capacity,
                                          usize& length) {
    using namespace detail;
    const auto invalid = static_cast<i64>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    if (capabilities.revision == MINIOS_FS_FILECAP_REVISION_1) {
        return encode_file_capabilities(capabilities, MINIOS_FS_FILECAP_REVISION_1, 0, out, capacity, length) ? 0
                                                                                                              : invalid;
    }
    const auto* const fs_ns = inode_user_namespace(inode);
    const auto* const caller_ns = credentials_user_namespace(credentials);
    if (capabilities.revision == MINIOS_FS_FILECAP_REVISION_2) {
        const auto allowed =
            !credentials.identity ||
            proc::userns::capable(*credentials.identity, fs_ns, proc::userns::MINIOS_PROC_USERNS_CAP_SETFCAP);
        if (allowed) {
            return encode_file_capabilities(capabilities, MINIOS_FS_FILECAP_REVISION_2, 0, out, capacity, length)
                       ? 0
                       : invalid;
        }
    }
    const auto raw_root = capabilities.revision == MINIOS_FS_FILECAP_REVISION_3 ? capabilities.root_id : 0;
    u32 root_global = 0;
    u32 fs_root = 0;
    if (!proc::userns::to_kernel(caller_ns, raw_root, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND,
                                 root_global)) {
        return invalid;
    }
    if (!proc::userns::from_kernel(fs_ns, root_global, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND,
                                   fs_root)) {
        return invalid;
    }
    return encode_file_capabilities(capabilities, MINIOS_FS_FILECAP_REVISION_3, fs_root, out, capacity, length)
               ? 0
               : invalid;
}

i64 format_user_file_capabilities(const Inode& inode, const Credentials& credentials,
                                  const detail::FileCapabilities& capabilities, u8* out, usize capacity,
                                  usize& length) {
    using namespace detail;
    const auto invalid = static_cast<i64>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    if (capabilities.revision == MINIOS_FS_FILECAP_REVISION_1) {
        return encode_file_capabilities(capabilities, MINIOS_FS_FILECAP_REVISION_1, 0, out, capacity, length) ? 0
                                                                                                              : invalid;
    }
    const auto* const fs_ns = inode_user_namespace(inode);
    const auto* const caller_ns = credentials_user_namespace(credentials);
    const auto raw_root = capabilities.revision == MINIOS_FS_FILECAP_REVISION_3 ? capabilities.root_id : 0;
    u32 root_global = 0;
    if (!proc::userns::to_kernel(fs_ns, raw_root, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND,
                                 root_global)) {
        return invalid;
    }
    u32 mapped = 0;
    if (proc::userns::from_kernel(caller_ns, root_global, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND,
                                  mapped) &&
        mapped != 0) {
        return encode_file_capabilities(capabilities, MINIOS_FS_FILECAP_REVISION_3, mapped, out, capacity, length)
                   ? 0
                   : invalid;
    }
    u32 current_root = 0;
    if (proc::userns::to_kernel(caller_ns, 0, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, current_root) &&
        root_global == current_root) {
        return encode_file_capabilities(capabilities, MINIOS_FS_FILECAP_REVISION_2, 0, out, capacity, length) ? 0
                                                                                                              : invalid;
    }
    return static_cast<i64>(FileError::MINIOS_FS_ERROR_OVERFLOW_CODE);
}

bool posix_acl_is_equivalent(const detail::PosixAcl& acl) {
    using namespace detail;
    for (usize i = 0; i < acl.count; ++i) {
        const auto tag = acl.entries[i].tag;
        if (tag == MINIOS_FS_POSIX_ACL_TAG_USER || tag == MINIOS_FS_POSIX_ACL_TAG_GROUP) {
            return false;
        }
        if (tag == MINIOS_FS_POSIX_ACL_TAG_MASK) {
            return false;
        }
    }
    return true;
}

u32 posix_acl_mode(const detail::PosixAcl& acl) {
    using namespace detail;
    u32 owner = 0;
    u32 group = 0;
    u32 mask = 0;
    u32 other = 0;
    bool have_mask = false;
    for (usize i = 0; i < acl.count; ++i) {
        const auto& entry = acl.entries[i];
        if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_USER_OBJ) {
            owner = entry.permission;
        } else if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_GROUP_OBJ) {
            group = entry.permission;
        } else if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_MASK) {
            mask = entry.permission;
            have_mask = true;
        } else if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_OTHER) {
            other = entry.permission;
        }
    }
    if (have_mask) {
        group = mask;
    }
    return (owner << MINIOS_FS_PERMISSION_OWNER_SHIFT) | (group << MINIOS_FS_PERMISSION_GROUP_SHIFT) |
           (other << MINIOS_FS_PERMISSION_OTHER_SHIFT);
}

const detail::PosixAclEntry* find_acl_entries(const detail::PosixAcl& acl, u16 tag) {
    for (usize i = 0; i < acl.count; ++i) {
        if (acl.entries[i].tag == tag) {
            return &acl.entries[i];
        }
    }
    return nullptr;
}

detail::PosixAclEntry* find_acl_entries_mutable(detail::PosixAcl& acl, u16 tag) {
    for (usize i = 0; i < acl.count; ++i) {
        if (acl.entries[i].tag == tag) {
            return &acl.entries[i];
        }
    }
    return nullptr;
}

const detail::XattrEntry* find_xattr_entry(const detail::XattrSet* set, const char* name, usize name_length = 0) {
    if (!set) {
        return nullptr;
    }
    if (!name_length) {
        name_length = strlen(name);
    }
    for (usize i = 0; i < set->count; ++i) {
        const auto& entry = set->entries[i];
        if (entry.name_len == name_length && strncmp(entry.name, name, name_length) == 0) {
            return &entry;
        }
    }
    return nullptr;
}

FileError xattr_set_put(detail::XattrSet& set, const char* name, const u8* value, usize value_length) {
    using enum FileError;
    using namespace detail;
    if (!name) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto name_length = strlen(name);
    if (!name_length || name_length > MINIOS_FS_XATTR_NAME_LIMIT) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (value_length > MINIOS_FS_XATTR_VALUE_LIMIT) {
        return MINIOS_FS_ERROR_ARGUMENT_TOO_LONG_CODE;
    }
    if (value_length && !value) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    usize index = set.count;
    for (usize i = 0; i < set.count; ++i) {
        if (set.entries[i].name_len == name_length && strncmp(set.entries[i].name, name, name_length) == 0) {
            index = i;
            break;
        }
    }
    if (index == set.count && set.count >= MINIOS_FS_XATTR_ENTRY_LIMIT) {
        return MINIOS_FS_ERROR_FULL_CODE;
    }
    usize total = name_length + value_length;
    for (usize i = 0; i < set.count; ++i) {
        if (i == index) {
            continue;
        }
        total += set.entries[i].name_len + set.entries[i].value_len;
        if (total > MINIOS_FS_XATTR_TOTAL_BYTES_LIMIT) {
            return MINIOS_FS_ERROR_FULL_CODE;
        }
    }
    if (total > MINIOS_FS_XATTR_TOTAL_BYTES_LIMIT) {
        return MINIOS_FS_ERROR_FULL_CODE;
    }
    char* new_name = nullptr;
    if (index == set.count) {
        new_name = new char[name_length + 1];
        if (!new_name) {
            return MINIOS_FS_ERROR_MEMORY_CODE;
        }
        memcpy(new_name, name, name_length);
        new_name[name_length] = '\0';
    }
    u8* new_value = nullptr;
    if (value_length) {
        new_value = new u8[value_length];
        if (!new_value) {
            delete[] new_name;
            return MINIOS_FS_ERROR_MEMORY_CODE;
        }
        memcpy(new_value, value, value_length);
    }
    if (index == set.count) {
        if (set.count == set.capacity) {
            usize next_capacity = set.capacity ? static_cast<usize>(set.capacity) * 2 : 4;
            if (next_capacity > MINIOS_FS_XATTR_ENTRY_LIMIT) {
                next_capacity = MINIOS_FS_XATTR_ENTRY_LIMIT;
            }
            auto* const entries = new XattrEntry[next_capacity]();
            if (!entries) {
                delete[] new_name;
                delete[] new_value;
                return MINIOS_FS_ERROR_MEMORY_CODE;
            }
            for (usize i = 0; i < set.count; ++i) {
                entries[i] = set.entries[i];
            }
            delete[] set.entries;
            set.entries = entries;
            set.capacity = static_cast<u32>(next_capacity);
        }
        auto& entry = set.entries[set.count];
        entry.name_len = static_cast<u32>(name_length);
        entry.value_len = static_cast<u32>(value_length);
        entry.name = new_name;
        entry.value = new_value;
        ++set.count;
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    auto& entry = set.entries[index];
    delete[] entry.value;
    entry.value = new_value;
    entry.value_len = static_cast<u32>(value_length);
    return MINIOS_FS_ERROR_NONE_CODE;
}

detail::XattrSet* clone_xattr_set(const detail::XattrSet* source) {
    auto* copy = new detail::XattrSet();
    if (!copy) {
        return nullptr;
    }
    if (!source) {
        return copy;
    }
    for (u32 i = 0; i < source->count; ++i) {
        const auto& entry = source->entries[i];
        const auto put = xattr_set_put(*copy, entry.name, entry.value, entry.value_len);
        if (put != FileError::MINIOS_FS_ERROR_NONE_CODE) {
            delete copy;
            return nullptr;
        }
    }
    return copy;
}

bool xattr_set_remove(detail::XattrSet& set, const char* name) {
    const auto name_length = strlen(name);
    for (usize i = 0; i < set.count; ++i) {
        if (set.entries[i].name_len == name_length && strncmp(set.entries[i].name, name, name_length) == 0) {
            set.remove_entry(i);
            return true;
        }
    }
    return false;
}

bool xattr_set_encoded_size(const detail::XattrSet* set, usize& length) {
    using namespace detail;
    length = 0;
    if (!set || !set->count) {
        return true;
    }
    if (set->count > MINIOS_FS_XATTR_ENTRY_LIMIT) {
        return false;
    }
    usize needed = MINIOS_FS_XATTR_DISK_HEADER_BYTES;
    usize total = 0;
    for (usize i = 0; i < set->count; ++i) {
        const auto& entry = set->entries[i];
        if (!entry.name || !entry.name_len) {
            return false;
        }
        if (entry.name_len > MINIOS_FS_XATTR_NAME_LIMIT) {
            return false;
        }
        if (entry.value_len > MINIOS_FS_XATTR_VALUE_LIMIT) {
            return false;
        }
        if (entry.value_len && !entry.value) {
            return false;
        }
        total += entry.name_len + entry.value_len;
        if (total > MINIOS_FS_XATTR_TOTAL_BYTES_LIMIT) {
            return false;
        }
        needed += MINIOS_FS_XATTR_DISK_ENTRY_BYTES + entry.name_len + entry.value_len;
        if (needed > MINIOS_FS_XATTR_MAX_ENCODED_BYTES) {
            return false;
        }
    }
    length = needed;
    return true;
}

bool encode_xattr_set(const detail::XattrSet* set, u8* out, usize capacity, usize& length) {
    using namespace detail;
    usize needed = 0;
    if (!xattr_set_encoded_size(set, needed)) {
        return false;
    }
    length = 0;
    if (!needed) {
        return true;
    }
    if (!out || capacity < needed) {
        return false;
    }
    XattrDiskHeader header{
        .magic = MINIOS_FS_XATTR_BLOCK_MAGIC,
        .version = MINIOS_FS_XATTR_BLOCK_VERSION,
        .count = set->count,
        .reserved = 0,
    };
    memcpy(out, &header, sizeof(header));
    usize offset = MINIOS_FS_XATTR_DISK_HEADER_BYTES;
    for (usize i = 0; i < set->count; ++i) {
        const auto& entry = set->entries[i];
        XattrDiskEntry disk_entry{
            .name_len = static_cast<u16>(entry.name_len),
            .reserved = 0,
            .value_len = entry.value_len,
        };
        memcpy(out + offset, &disk_entry, sizeof(disk_entry));
        offset += MINIOS_FS_XATTR_DISK_ENTRY_BYTES;
        memcpy(out + offset, entry.name, entry.name_len);
        offset += entry.name_len;
        if (entry.value_len) {
            memcpy(out + offset, entry.value, entry.value_len);
        }
        offset += entry.value_len;
    }
    length = needed;
    return true;
}

bool decode_xattr_set(const u8* data, usize length, detail::XattrSet& out) {
    using namespace detail;
    out.clear();
    if (!data || length < MINIOS_FS_XATTR_DISK_HEADER_BYTES) {
        return false;
    }
    XattrDiskHeader header{};
    memcpy(&header, data, sizeof(header));
    if (header.magic != MINIOS_FS_XATTR_BLOCK_MAGIC) {
        return false;
    }
    if (header.version != MINIOS_FS_XATTR_BLOCK_VERSION && header.version != MINIOS_FS_XATTR_BLOCK_LEGACY_VERSION) {
        return false;
    }
    if (!header.count || header.count > MINIOS_FS_XATTR_ENTRY_LIMIT) {
        return false;
    }
    usize offset = MINIOS_FS_XATTR_DISK_HEADER_BYTES;
    usize total = 0;
    char name[MINIOS_FS_XATTR_NAME_LIMIT + 1]{};
    for (u32 i = 0; i < header.count; ++i) {
        if (offset + MINIOS_FS_XATTR_DISK_ENTRY_BYTES > length) {
            return false;
        }
        u16 name_len = 0;
        u32 value_len = 0;
        if (header.version == MINIOS_FS_XATTR_BLOCK_LEGACY_VERSION) {
            u16 legacy_value_len = 0;
            memcpy(&name_len, data + offset, sizeof(name_len));
            memcpy(&legacy_value_len, data + offset + 2, sizeof(legacy_value_len));
            value_len = legacy_value_len;
        } else {
            XattrDiskEntry disk_entry{};
            memcpy(&disk_entry, data + offset, sizeof(disk_entry));
            name_len = disk_entry.name_len;
            value_len = disk_entry.value_len;
        }
        offset += MINIOS_FS_XATTR_DISK_ENTRY_BYTES;
        if (!name_len || name_len > MINIOS_FS_XATTR_NAME_LIMIT) {
            return false;
        }
        if (value_len > MINIOS_FS_XATTR_VALUE_LIMIT) {
            return false;
        }
        if (offset + name_len + value_len > length) {
            return false;
        }
        memcpy(name, data + offset, name_len);
        name[name_len] = '\0';
        if (find_xattr_entry(&out, name, name_len)) {
            return false;
        }
        total += name_len + value_len;
        if (total > MINIOS_FS_XATTR_TOTAL_BYTES_LIMIT) {
            return false;
        }
        const auto put = xattr_set_put(out, name, value_len ? data + offset + name_len : nullptr, value_len);
        if (put != FileError::MINIOS_FS_ERROR_NONE_CODE) {
            return false;
        }
        offset += name_len + value_len;
    }
    return offset <= length;
}

bool parse_file_capabilities(const u8* data, usize length, detail::FileCapabilities& out) {
    using namespace detail;
    out = {};
    if (!data || length < MINIOS_FS_FILECAP_V1_BYTES) {
        return false;
    }
    const auto magic = xattr_load_u32(data);
    const auto revision = magic & MINIOS_FS_FILECAP_REVISION_MASK;
    const auto flags = magic & MINIOS_FS_FILECAP_FLAGS_MASK;
    if (flags & ~MINIOS_FS_FILECAP_EFFECTIVE_FLAG) {
        return false;
    }
    u64 permitted = xattr_load_u32(data + 4);
    u64 inheritable = xattr_load_u32(data + 8);
    if (revision == MINIOS_FS_FILECAP_REVISION_1) {
        if (length != MINIOS_FS_FILECAP_V1_BYTES) {
            return false;
        }
    } else if (revision == MINIOS_FS_FILECAP_REVISION_2) {
        if (length != MINIOS_FS_FILECAP_V2_BYTES) {
            return false;
        }
        permitted |= static_cast<u64>(xattr_load_u32(data + 12)) << 32;
        inheritable |= static_cast<u64>(xattr_load_u32(data + 16)) << 32;
    } else if (revision == MINIOS_FS_FILECAP_REVISION_3) {
        if (length != MINIOS_FS_FILECAP_V3_BYTES) {
            return false;
        }
        permitted |= static_cast<u64>(xattr_load_u32(data + 12)) << 32;
        inheritable |= static_cast<u64>(xattr_load_u32(data + 16)) << 32;
        out.root_id = xattr_load_u32(data + 20);
    } else {
        return false;
    }
    out.present = true;
    out.effective = flags != 0;
    out.revision = revision;
    out.permitted = permitted;
    out.inheritable = inheritable;
    return true;
}

bool convert_capability_value(const proc::userns::UserNamespace* source_ns,
                              const proc::userns::UserNamespace* target_ns, const u8* data, usize length, u8* out,
                              usize capacity, usize& out_length) {
    using namespace detail;
    if (source_ns == target_ns) {
        if (!data || length > capacity) {
            return false;
        }
        if (length) {
            memcpy(out, data, length);
        }
        out_length = length;
        return true;
    }
    FileCapabilities capabilities;
    if (!parse_file_capabilities(data, length, capabilities)) {
        return false;
    }
    if (capabilities.revision == MINIOS_FS_FILECAP_REVISION_1) {
        if (length > capacity) {
            return false;
        }
        memcpy(out, data, length);
        out_length = length;
        return true;
    }
    const auto source_root =
        capabilities.revision == MINIOS_FS_FILECAP_REVISION_3 ? capabilities.root_id : static_cast<u32>(0);
    u32 global_root = 0;
    if (!proc::userns::to_kernel(source_ns, source_root, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND,
                                 global_root)) {
        return false;
    }
    u32 target_root = 0;
    if (!proc::userns::from_kernel(target_ns, global_root, proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND,
                                   target_root)) {
        return false;
    }
    return encode_file_capabilities(capabilities, MINIOS_FS_FILECAP_REVISION_3, target_root, out, capacity, out_length);
}

bool convert_xattr_set_namespace(detail::XattrSet& set, const proc::userns::UserNamespace* source_ns,
                                 const proc::userns::UserNamespace* target_ns, bool drop_unconvertible) {
    using namespace detail;
    usize index = 0;
    while (index < set.count) {
        auto& entry = set.entries[index];
        if (!xattr_is_capability(entry.name)) {
            ++index;
            continue;
        }
        u8 converted[MINIOS_FS_FILECAP_V3_BYTES]{};
        usize converted_length = 0;
        const auto ok = convert_capability_value(source_ns, target_ns, entry.value, entry.value_len, converted,
                                                 sizeof(converted), converted_length);
        if (ok) {
            if (converted_length > entry.value_len) {
                auto* const value = new u8[converted_length];
                if (!value) {
                    return false;
                }
                delete[] entry.value;
                entry.value = value;
            }
            entry.value_len = static_cast<u32>(converted_length);
            if (converted_length) {
                memcpy(entry.value, converted, converted_length);
            }
            ++index;
            continue;
        }
        if (!drop_unconvertible) {
            return false;
        }
        set.remove_entry(index);
    }
    return true;
}

bool commit_xattr_set_locked(Inode* inode, detail::XattrSet* candidate) {
    if (candidate && candidate->count == 0) {
        delete candidate;
        candidate = nullptr;
    }
    if (inode->iops && inode->iops->store_xattrs) {
        u8* block = nullptr;
        usize length = 0;
        if (candidate) {
            if (!xattr_set_encoded_size(candidate, length)) {
                delete candidate;
                return false;
            }
            block = new u8[length];
            if (!block || !encode_xattr_set(candidate, block, length, length)) {
                delete[] block;
                delete candidate;
                return false;
            }
        }
        const auto stored = inode->iops->store_xattrs(inode, length ? block : nullptr, length);
        delete[] block;
        if (!stored) {
            delete candidate;
            return false;
        }
    }
    auto* const previous = inode->xattrs;
    inode->xattrs = candidate;
    delete previous;
    return true;
}

bool read_acl_locked(const Inode& inode, bool default_acl, detail::PosixAcl& out) {
    const auto* const entry = find_xattr_entry(inode.xattrs, default_acl ? detail::MINIOS_FS_XATTR_NAME_ACL_DEFAULT
                                                                         : detail::MINIOS_FS_XATTR_NAME_ACL_ACCESS);
    if (!entry) {
        return false;
    }
    return parse_posix_acl(entry->value, entry->value_len, out);
}

bool acl_permission_allows(const detail::PosixAcl& acl, const Inode& inode, u32 permission_mask,
                           const Credentials& credentials, bool& decided) {
    using namespace detail;
    decided = false;
    const auto* const user_obj = find_acl_entries(acl, MINIOS_FS_POSIX_ACL_TAG_USER_OBJ);
    const auto* const group_obj = find_acl_entries(acl, MINIOS_FS_POSIX_ACL_TAG_GROUP_OBJ);
    const auto* const mask = find_acl_entries(acl, MINIOS_FS_POSIX_ACL_TAG_MASK);
    const auto* const other = find_acl_entries(acl, MINIOS_FS_POSIX_ACL_TAG_OTHER);
    if (!user_obj || !group_obj) {
        return false;
    }
    if (!other) {
        return false;
    }
    decided = true;
    u32 permitted = 0;
    if (inode.uid == credentials.fsuid) {
        permitted = user_obj->permission;
    } else {
        const PosixAclEntry* named_user = nullptr;
        for (usize i = 0; i < acl.count; ++i) {
            if (acl.entries[i].tag == MINIOS_FS_POSIX_ACL_TAG_USER && acl.entries[i].id == credentials.fsuid) {
                named_user = &acl.entries[i];
                break;
            }
        }
        if (named_user) {
            permitted = named_user->permission;
            if (mask) {
                permitted &= mask->permission;
            }
        } else {
            bool group_match = false;
            if (group_matches(credentials, inode.gid)) {
                group_match = true;
                permitted |= group_obj->permission;
            }
            for (usize i = 0; i < acl.count; ++i) {
                if (acl.entries[i].tag == MINIOS_FS_POSIX_ACL_TAG_GROUP &&
                    group_matches(credentials, acl.entries[i].id)) {
                    group_match = true;
                    permitted |= acl.entries[i].permission;
                }
            }
            if (group_match) {
                if (mask) {
                    permitted &= mask->permission;
                }
            } else {
                permitted = other->permission;
            }
        }
    }
    return (permitted & permission_mask) == permission_mask;
}

bool permission_bits_allowed(const Inode& inode, u32 permission_mask, const Credentials& credentials) {
    if (capability_allowed(credentials, sched::MINIOS_SCHED_CAPABILITY_DAC_OVERRIDE, inode)) {
        return true;
    }
    if (capability_allowed(credentials, sched::MINIOS_SCHED_CAPABILITY_DAC_READ_SEARCH, inode)) {
        if ((permission_mask & MINIOS_FS_PERMISSION_WRITE_MASK) == 0) {
            return true;
        }
    }
    {
        sync::IrqLockGuard guard(inode.xattr_lock);
        detail::PosixAcl acl;
        bool decided = false;
        if (read_acl_locked(inode, false, acl)) {
            const auto allowed = acl_permission_allows(acl, inode, permission_mask, credentials, decided);
            if (decided) {
                return allowed;
            }
        }
    }
    auto shift = MINIOS_FS_PERMISSION_OTHER_SHIFT;
    if (inode.uid == credentials.fsuid) {
        shift = MINIOS_FS_PERMISSION_OWNER_SHIFT;
    } else if (group_matches(credentials, inode.gid)) {
        shift = MINIOS_FS_PERMISSION_GROUP_SHIFT;
    }
    const auto bits = (inode.mode >> shift) & MINIOS_FS_PERMISSION_ACCESS_MASK;
    return (bits & permission_mask) == permission_mask;
}

bool parent_default_acl(Inode* dir, detail::PosixAcl& acl, bool& present) {
    present = false;
    if (!dir || dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return true;
    }
    sync::IrqLockGuard guard(dir->xattr_lock);
    present = read_acl_locked(*dir, true, acl);
    return true;
}

bool apply_inherited_acl(Inode* dir, Inode* child, u32 requested_mode, bool directory) {
    detail::PosixAcl parent_acl;
    bool present = false;
    if (!parent_default_acl(dir, parent_acl, present)) {
        return false;
    }
    if (!present) {
        return true;
    }
    using namespace detail;
    detail::PosixAcl child_acl;
    if (!clone_posix_acl(parent_acl, child_acl)) {
        return false;
    }
    const auto* const mask = find_acl_entries(child_acl, MINIOS_FS_POSIX_ACL_TAG_MASK);
    const auto owner_bits = (requested_mode >> MINIOS_FS_PERMISSION_OWNER_SHIFT) & MINIOS_FS_PERMISSION_ACCESS_MASK;
    const auto group_bits = (requested_mode >> MINIOS_FS_PERMISSION_GROUP_SHIFT) & MINIOS_FS_PERMISSION_ACCESS_MASK;
    const auto other_bits = requested_mode & MINIOS_FS_PERMISSION_ACCESS_MASK;
    for (usize i = 0; i < child_acl.count; ++i) {
        auto& entry = child_acl.entries[i];
        if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_USER_OBJ) {
            entry.permission &= static_cast<u16>(owner_bits);
        } else if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_MASK) {
            entry.permission &= static_cast<u16>(group_bits);
        } else if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_GROUP_OBJ) {
            if (!mask) {
                entry.permission &= static_cast<u16>(group_bits);
            }
        } else if (entry.tag == MINIOS_FS_POSIX_ACL_TAG_OTHER) {
            entry.permission &= static_cast<u16>(other_bits);
        }
    }
    const auto child_mode = posix_acl_mode(child_acl);
    sync::IrqLockGuard guard(child->xattr_lock);
    auto* const candidate = clone_xattr_set(child->xattrs);
    if (!candidate) {
        return false;
    }
    HeapBytes encoded;
    usize encoded_length = 0;
    (void)xattr_set_remove(*candidate, MINIOS_FS_XATTR_NAME_ACL_ACCESS);
    if (!posix_acl_is_equivalent(child_acl)) {
        if (!posix_acl_encoded_size(child_acl, encoded_length)) {
            delete candidate;
            return false;
        }
        if (!encoded.allocate(encoded_length) ||
            !encode_posix_acl(child_acl, encoded.data, encoded.size, encoded_length)) {
            delete candidate;
            return false;
        }
        const auto put = xattr_set_put(*candidate, MINIOS_FS_XATTR_NAME_ACL_ACCESS, encoded.data, encoded_length);
        if (put != FileError::MINIOS_FS_ERROR_NONE_CODE) {
            delete candidate;
            return false;
        }
    }
    if (directory) {
        if (!posix_acl_encoded_size(parent_acl, encoded_length)) {
            delete candidate;
            return false;
        }
        if (!encoded.allocate(encoded_length) ||
            !encode_posix_acl(parent_acl, encoded.data, encoded.size, encoded_length)) {
            delete candidate;
            return false;
        }
        const auto put = xattr_set_put(*candidate, MINIOS_FS_XATTR_NAME_ACL_DEFAULT, encoded.data, encoded_length);
        if (put != FileError::MINIOS_FS_ERROR_NONE_CODE) {
            delete candidate;
            return false;
        }
    }
    if (child->iops && child->iops->set_metadata) {
        if (!child->iops->set_metadata(child, child_mode, child->uid, child->gid)) {
            delete candidate;
            return false;
        }
    }
    if (!commit_xattr_set_locked(child, candidate)) {
        return false;
    }
    child->mode = child_mode;
    return true;
}

bool persist_mode(Inode* inode, u32 next_mode) {
    if (!inode->iops || !inode->iops->set_metadata) {
        return true;
    }
    return inode->iops->set_metadata(inode, next_mode, inode->uid, inode->gid);
}

bool clear_security_capability(Inode* inode) {
    sync::IrqLockGuard guard(inode->xattr_lock);
    if (!inode->xattrs) {
        return true;
    }
    const auto* const existing = find_xattr_entry(inode->xattrs, detail::MINIOS_FS_XATTR_NAME_SECURITY_CAPABILITY);
    if (!existing) {
        return true;
    }
    auto* const candidate = clone_xattr_set(inode->xattrs);
    if (!candidate) {
        return false;
    }
    (void)xattr_set_remove(*candidate, detail::MINIOS_FS_XATTR_NAME_SECURITY_CAPABILITY);
    return commit_xattr_set_locked(inode, candidate);
}

void remove_privileged_mode_bits(Inode* inode) {
    if (!inode || inode->type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return;
    }
    const auto credentials = current_credentials();
    const auto keep_setid = capability_allowed(credentials, sched::MINIOS_SCHED_CAPABILITY_BIT_FSETID, *inode);
    const auto has_setid = (inode->mode & (MINIOS_FS_PERMISSION_SETUID_MASK | MINIOS_FS_PERMISSION_SETGID_MASK)) != 0;
    if (has_setid && !keep_setid) {
        sync::IrqLockGuard guard(inode->xattr_lock);
        const auto next_mode = inode->mode & ~(MINIOS_FS_PERMISSION_SETUID_MASK | MINIOS_FS_PERMISSION_SETGID_MASK);
        if (persist_mode(inode, next_mode)) {
            inode->mode = next_mode;
            inode_touch_change(inode);
        }
    }
    (void)clear_security_capability(inode);
}

bool xattr_namespace_allows_set(const Inode& inode, const char* name, const Credentials& credentials) {
    using namespace detail;
    using enum FileError;
    if (xattr_is_acl_access(name) || xattr_is_acl_default(name)) {
        if (!capability_allowed(credentials, sched::MINIOS_SCHED_CAPABILITY_BIT_FOWNER, inode) &&
            inode.uid != credentials.fsuid) {
            return false;
        }
        return true;
    }
    if (xattr_is_capability(name)) {
        if (!capability_allowed(credentials, sched::MINIOS_SCHED_CAPABILITY_BIT_SETFCAP, inode)) {
            return false;
        }
        return inode.type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    }
    if (xattr_starts_with(name, MINIOS_FS_XATTR_PREFIX_USER)) {
        return true;
    }
    if (xattr_starts_with(name, MINIOS_FS_XATTR_PREFIX_TRUSTED)) {
        return capability_allowed(credentials, sched::MINIOS_SCHED_CAPABILITY_BIT_SYS_ADMIN, inode);
    }
    return false;
}

bool xattr_is_internal(const char* name) {
    if (!name) {
        return false;
    }
    return strcmp(name, detail::MINIOS_FS_XATTR_NAME_INTERNAL_VERITY) == 0;
}

bool xattr_name_supported(const char* name) {
    using namespace detail;
    if (xattr_is_acl_access(name) || xattr_is_acl_default(name)) {
        return true;
    }
    if (xattr_is_capability(name)) {
        return true;
    }
    return xattr_starts_with(name, MINIOS_FS_XATTR_PREFIX_USER) ||
           xattr_starts_with(name, MINIOS_FS_XATTR_PREFIX_TRUSTED);
}
}  // namespace

bool permission_allowed(const Inode& inode, u32 permission_mask) {
    if (inode.iops && inode.iops->allow_access) {
        if (inode.iops->allow_access(inode, permission_mask)) {
            return true;
        }
    }
    return permission_bits_allowed(inode, permission_mask, current_credentials());
}

bool access_allowed(const Inode& inode, u32 permission_mask) {
    return permission_allowed(inode, permission_mask);
}

u64 current_time_ns() {
    const auto now = arch::read_time() * MINIOS_FS_TIME_NS_PER_READ_TICK;
    return now ? now : 1;
}

void inode_touch_read(Inode* inode) {
    if (!inode) {
        return;
    }
    const auto flags = inode->sb ? inode->sb->mount_flags.load() : 0;
    if (flags & MINIOS_FS_MOUNT_NOATIME_FLAG) {
        return;
    }
    if (inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE && (flags & MINIOS_FS_MOUNT_NODIRATIME_FLAG)) {
        return;
    }
    const auto now = current_time_ns();
    if ((flags & MINIOS_FS_MOUNT_STRICTATIME_FLAG) == 0 && inode->atime_ns) {
        if (inode->atime_ns > inode->mtime_ns && inode->atime_ns > inode->ctime_ns) {
            if (now < inode->atime_ns || now - inode->atime_ns < MINIOS_FS_TIME_RELATIME_WINDOW_NS) {
                return;
            }
        }
    }
    inode->atime_ns = now;
    if (inode->iops && inode->iops->flush_atime) {
        inode->pending_atime_ns.store(now);
    }
}

void inode_flush_atime(Inode* inode) {
    if (!inode || !inode->pending_atime_ns.load()) {
        return;
    }
    if (inode->iops && inode->iops->flush_atime) {
        (void)inode->iops->flush_atime(inode);
    }
}

void inode_touch_write(Inode* inode) {
    if (!inode) {
        return;
    }
    const auto now = current_time_ns();
    inode->mtime_ns = now;
    inode->ctime_ns = now;
}

void inode_touch_change(Inode* inode) {
    if (inode) {
        inode->ctime_ns = current_time_ns();
    }
}

bool change_times(Inode* inode, u64 atime_ns, u64 mtime_ns) {
    if (!inode) {
        return false;
    }
    if (mount_readonly(*inode)) {
        return false;
    }
    if (inode->iops && inode->iops->set_times) {
        if (!inode->iops->set_times(inode, atime_ns, mtime_ns)) {
            return false;
        }
    }
    inode->atime_ns = atime_ns;
    inode->mtime_ns = mtime_ns;
    inode->ctime_ns = current_time_ns();
    return true;
}

Inode::~Inode() {
    delete[] this->verity_tree;
    delete[] this->verity_signature;
    delete this->xattrs;
}

bool change_mode(Inode* inode, u32 mode) {
    if (!inode) {
        return false;
    }
    if (mount_readonly(*inode)) {
        return false;
    }
    const auto credentials = current_credentials();
    if (!capability_allowed(credentials, sched::MINIOS_SCHED_CAPABILITY_BIT_FOWNER, *inode) &&
        inode->uid != credentials.fsuid) {
        return false;
    }
    const auto next_mode = mode & MINIOS_FS_PERMISSION_MODE_MASK;
    sync::IrqLockGuard guard(inode->xattr_lock);
    detail::PosixAcl acl;
    const auto has_acl = read_acl_locked(*inode, false, acl);
    detail::XattrSet* candidate = nullptr;
    if (has_acl) {
        using namespace detail;
        auto* const user_obj = find_acl_entries_mutable(acl, MINIOS_FS_POSIX_ACL_TAG_USER_OBJ);
        auto* const group_obj = find_acl_entries_mutable(acl, MINIOS_FS_POSIX_ACL_TAG_GROUP_OBJ);
        auto* const mask = find_acl_entries_mutable(acl, MINIOS_FS_POSIX_ACL_TAG_MASK);
        auto* const other = find_acl_entries_mutable(acl, MINIOS_FS_POSIX_ACL_TAG_OTHER);
        if (user_obj && group_obj) {
            if (!other) {
                return false;
            }
            user_obj->permission =
                static_cast<u16>((next_mode >> MINIOS_FS_PERMISSION_OWNER_SHIFT) & MINIOS_FS_PERMISSION_ACCESS_MASK);
            if (mask) {
                mask->permission = static_cast<u16>((next_mode >> MINIOS_FS_PERMISSION_GROUP_SHIFT) &
                                                    MINIOS_FS_PERMISSION_ACCESS_MASK);
            } else {
                group_obj->permission = static_cast<u16>((next_mode >> MINIOS_FS_PERMISSION_GROUP_SHIFT) &
                                                         MINIOS_FS_PERMISSION_ACCESS_MASK);
            }
            other->permission = static_cast<u16>(next_mode & MINIOS_FS_PERMISSION_ACCESS_MASK);
            HeapBytes encoded;
            usize encoded_length = 0;
            const auto encoded_ok = posix_acl_encoded_size(acl, encoded_length) && encoded.allocate(encoded_length) &&
                                    encode_posix_acl(acl, encoded.data, encoded.size, encoded_length);
            candidate = encoded_ok ? clone_xattr_set(inode->xattrs) : nullptr;
            if (!candidate) {
                return false;
            }
            const auto put = xattr_set_put(*candidate, MINIOS_FS_XATTR_NAME_ACL_ACCESS, encoded.data, encoded_length);
            if (put != FileError::MINIOS_FS_ERROR_NONE_CODE) {
                delete candidate;
                return false;
            }
        }
    }
    if (!persist_mode(inode, next_mode)) {
        delete candidate;
        return false;
    }
    if (candidate && !commit_xattr_set_locked(inode, candidate)) {
        (void)persist_mode(inode, inode->mode);
        return false;
    }
    inode->mode = next_mode;
    inode_touch_change(inode);
    return true;
}

bool change_owner(Inode* inode, u32 uid, u32 gid) {
    if (!inode) {
        return false;
    }
    if (mount_readonly(*inode)) {
        return false;
    }
    const auto credentials = current_credentials();
    if (!capability_allowed(credentials, sched::MINIOS_SCHED_CAPABILITY_BIT_CHOWN, *inode)) {
        if (uid != inode->uid || gid != inode->gid) {
            return false;
        }
    }
    auto next_mode = inode->mode;
    if (inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        next_mode &= ~(MINIOS_FS_PERMISSION_SETUID_MASK | MINIOS_FS_PERMISSION_SETGID_MASK);
    }
    if (inode->iops && inode->iops->set_metadata) {
        const auto stored = inode->iops->set_metadata(inode, next_mode, uid, gid);
        if (!stored) {
            return false;
        }
    }
    inode->mode = next_mode;
    inode->uid = uid;
    inode->gid = gid;
    if (inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        (void)clear_security_capability(inode);
    }
    inode_touch_change(inode);
    return true;
}

bool load_xattr_block(Inode* inode, const u8* data, usize length) {
    if (!inode) {
        return false;
    }
    if (!data || !length) {
        delete inode->xattrs;
        inode->xattrs = nullptr;
        return true;
    }
    auto* const loaded = new detail::XattrSet();
    if (!loaded) {
        return false;
    }
    if (!decode_xattr_set(data, length, *loaded)) {
        delete loaded;
        return false;
    }
    sync::IrqLockGuard guard(inode->xattr_lock);
    delete inode->xattrs;
    inode->xattrs = loaded;
    return true;
}

bool copy_inode_xattrs(Inode& source, Inode& target) {
    if (&source == &target) {
        return true;
    }
    detail::XattrSet* snapshot = nullptr;
    {
        sync::IrqLockGuard guard(source.xattr_lock);
        snapshot = clone_xattr_set(source.xattrs);
    }
    if (!snapshot) {
        return false;
    }
    lib::ScopedOwner<detail::XattrSet> snapshot_owner(snapshot);
    (void)xattr_set_remove(*snapshot, detail::MINIOS_FS_XATTR_NAME_INTERNAL_VERITY);
    if (!convert_xattr_set_namespace(*snapshot, inode_user_namespace(source), inode_user_namespace(target), true)) {
        return false;
    }
    detail::XattrSet* replacement = nullptr;
    if (snapshot->count) {
        replacement = clone_xattr_set(snapshot);
        if (!replacement) {
            return false;
        }
    }
    sync::IrqLockGuard guard(target.xattr_lock);
    delete target.xattrs;
    target.xattrs = replacement;
    return true;
}

bool replace_inode_xattrs(Inode& target, const u8* data, usize length, const proc::userns::UserNamespace* source_ns) {
    auto* replacement = new detail::XattrSet();
    if (!replacement) {
        return false;
    }
    if (data && length) {
        if (!decode_xattr_set(data, length, *replacement)) {
            delete replacement;
            return false;
        }
    }
    (void)xattr_set_remove(*replacement, detail::MINIOS_FS_XATTR_NAME_INTERNAL_VERITY);
    if (!convert_xattr_set_namespace(*replacement, source_ns, inode_user_namespace(target), false)) {
        delete replacement;
        return false;
    }
    sync::IrqLockGuard guard(target.xattr_lock);
    delete target.xattrs;
    target.xattrs = replacement->count ? replacement : nullptr;
    if (!replacement->count) {
        delete replacement;
    }
    return true;
}

bool set_internal_xattr(Inode* inode, const char* name, const void* value, usize size) {
    using enum FileError;
    using namespace detail;
    if (!inode || !name) {
        return false;
    }
    if (!name[0]) {
        return false;
    }
    if (size > MINIOS_FS_XATTR_VALUE_LIMIT) {
        return false;
    }
    if (size && !value) {
        return false;
    }
    sync::IrqLockGuard guard(inode->xattr_lock);
    auto* candidate = clone_xattr_set(inode->xattrs);
    if (!candidate) {
        return false;
    }
    const auto put = xattr_set_put(*candidate, name, static_cast<const u8*>(value), size);
    if (put != MINIOS_FS_ERROR_NONE_CODE) {
        delete candidate;
        return false;
    }
    if (!commit_xattr_set_locked(inode, candidate)) {
        return false;
    }
    inode_touch_change(inode);
    return true;
}

i64 get_internal_xattr(const Inode& inode, const char* name, void* out, usize capacity) {
    using enum FileError;
    if (!name || !name[0]) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    sync::IrqLockGuard guard(inode.xattr_lock);
    const auto* const entry = find_xattr_entry(inode.xattrs, name);
    if (!entry) {
        return static_cast<i64>(MINIOS_FS_ERROR_NO_DATA_CODE);
    }
    if (!capacity) {
        return static_cast<i64>(entry->value_len);
    }
    if (capacity < entry->value_len) {
        return static_cast<i64>(MINIOS_FS_ERROR_RANGE_CODE);
    }
    if (entry->value_len && !out) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (entry->value_len) {
        memcpy(out, entry->value, entry->value_len);
    }
    return static_cast<i64>(entry->value_len);
}

bool read_file_capabilities(Inode& inode, detail::FileCapabilities& out) {
    out = {};
    sync::IrqLockGuard guard(inode.xattr_lock);
    const auto* const entry = find_xattr_entry(inode.xattrs, detail::MINIOS_FS_XATTR_NAME_SECURITY_CAPABILITY);
    if (!entry) {
        return false;
    }
    return parse_file_capabilities(entry->value, entry->value_len, out);
}

i64 get_xattr(Inode& inode, const char* name, void* out, usize capacity) {
    using enum FileError;
    if (!name || !name[0]) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!xattr_name_supported(name)) {
        return static_cast<i64>(MINIOS_FS_ERROR_UNSUPPORTED_CODE);
    }
    const auto credentials = current_credentials();
    if (xattr_starts_with(name, detail::MINIOS_FS_XATTR_PREFIX_USER)) {
        if (inode.type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE &&
            inode.type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            return static_cast<i64>(MINIOS_FS_ERROR_NO_DATA_CODE);
        }
        if (!permission_allowed(inode, MINIOS_FS_PERMISSION_READ_MASK)) {
            return static_cast<i64>(MINIOS_FS_ERROR_ACCESS_CODE);
        }
    } else if (xattr_starts_with(name, detail::MINIOS_FS_XATTR_PREFIX_TRUSTED)) {
        if (!capability_allowed(credentials, sched::MINIOS_SCHED_CAPABILITY_BIT_SYS_ADMIN, inode)) {
            return static_cast<i64>(MINIOS_FS_ERROR_PERMISSION_CODE);
        }
    }
    sync::IrqLockGuard guard(inode.xattr_lock);
    const auto* const entry = find_xattr_entry(inode.xattrs, name);
    if (!entry) {
        return static_cast<i64>(MINIOS_FS_ERROR_NO_DATA_CODE);
    }
    if (xattr_is_capability(name)) {
        detail::FileCapabilities capabilities;
        if (!parse_file_capabilities(entry->value, entry->value_len, capabilities)) {
            return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        u8 encoded[detail::MINIOS_FS_FILECAP_V3_BYTES]{};
        usize encoded_length = 0;
        const auto formatted =
            format_user_file_capabilities(inode, credentials, capabilities, encoded, sizeof(encoded), encoded_length);
        if (formatted < 0) {
            return formatted;
        }
        if (!capacity) {
            return static_cast<i64>(encoded_length);
        }
        if (capacity < encoded_length) {
            return static_cast<i64>(MINIOS_FS_ERROR_RANGE_CODE);
        }
        if (!out) {
            return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        memcpy(out, encoded, encoded_length);
        return static_cast<i64>(encoded_length);
    }
    if (xattr_is_acl_access(name) || xattr_is_acl_default(name)) {
        detail::PosixAcl acl;
        if (!parse_posix_acl(entry->value, entry->value_len, acl)) {
            return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        (void)map_acl_ids_to_caller(acl, credentials);
        usize encoded_length = 0;
        if (!posix_acl_encoded_size(acl, encoded_length)) {
            return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        if (!capacity) {
            return static_cast<i64>(encoded_length);
        }
        if (capacity < encoded_length) {
            return static_cast<i64>(MINIOS_FS_ERROR_RANGE_CODE);
        }
        if (!out) {
            return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        HeapBytes encoded;
        if (!encoded.allocate(encoded_length) || !encode_posix_acl(acl, encoded.data, encoded.size, encoded_length)) {
            return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
        }
        memcpy(out, encoded.data, encoded_length);
        return static_cast<i64>(encoded_length);
    }
    if (!capacity) {
        return entry->value_len;
    }
    if (capacity < entry->value_len) {
        return static_cast<i64>(MINIOS_FS_ERROR_RANGE_CODE);
    }
    if (entry->value_len && !out) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (entry->value_len) {
        memcpy(out, entry->value, entry->value_len);
    }
    return entry->value_len;
}

i64 list_xattrs(Inode& inode, char* out, usize capacity) {
    using enum FileError;
    sync::IrqLockGuard guard(inode.xattr_lock);
    usize total = 0;
    if (inode.xattrs) {
        for (usize i = 0; i < inode.xattrs->count; ++i) {
            const auto& entry = inode.xattrs->entries[i];
            if (xattr_is_internal(entry.name)) {
                continue;
            }
            total += entry.name_len + 1;
        }
    }
    if (!capacity) {
        return static_cast<i64>(total);
    }
    if (capacity < total) {
        return static_cast<i64>(MINIOS_FS_ERROR_RANGE_CODE);
    }
    if (!total) {
        return 0;
    }
    if (!out) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    usize offset = 0;
    for (usize i = 0; i < inode.xattrs->count; ++i) {
        const auto& entry = inode.xattrs->entries[i];
        if (xattr_is_internal(entry.name)) {
            continue;
        }
        memcpy(out + offset, entry.name, entry.name_len);
        offset += entry.name_len;
        out[offset++] = '\0';
    }
    return static_cast<i64>(total);
}

i64 set_xattr(Inode* inode, const char* name, const void* value, usize size, u32 flags) {
    using enum FileError;
    using namespace detail;
    if (!inode) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (mount_readonly(*inode)) {
        return static_cast<i64>(MINIOS_FS_ERROR_READ_ONLY_CODE);
    }
    if (!name || !name[0]) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    const auto name_length = strlen(name);
    if (name_length > MINIOS_FS_XATTR_NAME_LIMIT) {
        return static_cast<i64>(MINIOS_FS_ERROR_ARGUMENT_TOO_LONG_CODE);
    }
    if (size > MINIOS_FS_XATTR_VALUE_LIMIT) {
        return static_cast<i64>(MINIOS_FS_ERROR_ARGUMENT_TOO_LONG_CODE);
    }
    if (size && !value) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (flags & ~(MINIOS_FS_XATTR_SET_CREATE_FLAG | MINIOS_FS_XATTR_SET_REPLACE_FLAG)) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (flags == (MINIOS_FS_XATTR_SET_CREATE_FLAG | MINIOS_FS_XATTR_SET_REPLACE_FLAG)) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!xattr_name_supported(name)) {
        return static_cast<i64>(MINIOS_FS_ERROR_UNSUPPORTED_CODE);
    }
    const auto credentials = current_credentials();
    const auto user_xattr = xattr_starts_with(name, MINIOS_FS_XATTR_PREFIX_USER);
    if (user_xattr) {
        if (inode->type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE &&
            inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            return static_cast<i64>(MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        if (!permission_allowed(*inode, MINIOS_FS_PERMISSION_WRITE_MASK)) {
            return static_cast<i64>(MINIOS_FS_ERROR_ACCESS_CODE);
        }
    }
    if (!user_xattr && !xattr_namespace_allows_set(*inode, name, credentials)) {
        return static_cast<i64>(MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    detail::PosixAcl parsed_acl;
    const auto acl_access = xattr_is_acl_access(name);
    const auto acl_default = xattr_is_acl_default(name);
    const auto acl_xattr = acl_access || acl_default;
    if (acl_xattr) {
        if (!parse_posix_acl(static_cast<const u8*>(value), size, parsed_acl)) {
            return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        if (!map_acl_ids_to_kernel(parsed_acl, credentials, *inode)) {
            return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
        }
    }
    if (acl_default && inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return static_cast<i64>(MINIOS_FS_ERROR_ACCESS_CODE);
    }
    u8 stored_capability[detail::MINIOS_FS_FILECAP_V3_BYTES]{};
    usize stored_capability_length = 0;
    const auto* stored_value = static_cast<const u8*>(value);
    auto stored_size = size;
    if (xattr_is_capability(name)) {
        detail::FileCapabilities capabilities;
        if (!parse_file_capabilities(static_cast<const u8*>(value), size, capabilities)) {
            return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto prepared = prepare_file_capabilities_for_storage(
            *inode, credentials, capabilities, stored_capability, sizeof(stored_capability), stored_capability_length);
        if (prepared < 0) {
            return prepared;
        }
        stored_value = stored_capability;
        stored_size = stored_capability_length;
    }
    sync::IrqLockGuard guard(inode->xattr_lock);
    const auto* const existing = find_xattr_entry(inode->xattrs, name);
    if ((flags & MINIOS_FS_XATTR_SET_CREATE_FLAG) && existing) {
        return static_cast<i64>(MINIOS_FS_ERROR_EXISTS_CODE);
    }
    if ((flags & MINIOS_FS_XATTR_SET_REPLACE_FLAG) && !existing) {
        return static_cast<i64>(MINIOS_FS_ERROR_NO_DATA_CODE);
    }
    auto* candidate = clone_xattr_set(inode->xattrs);
    if (!candidate) {
        return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
    }
    if (acl_xattr) {
        HeapBytes encoded;
        usize encoded_length = 0;
        const auto encoded_ok = posix_acl_encoded_size(parsed_acl, encoded_length) &&
                                encoded.allocate(encoded_length) &&
                                encode_posix_acl(parsed_acl, encoded.data, encoded.size, encoded_length);
        if (!encoded_ok) {
            delete candidate;
            return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
        }
        const auto equivalent = acl_access && posix_acl_is_equivalent(parsed_acl);
        if (equivalent) {
            (void)xattr_set_remove(*candidate, name);
        } else {
            const auto put = xattr_set_put(*candidate, name, encoded.data, encoded_length);
            if (put != MINIOS_FS_ERROR_NONE_CODE) {
                delete candidate;
                return static_cast<i64>(put);
            }
        }
        if (acl_access) {
            const auto next_mode = posix_acl_mode(parsed_acl);
            if (!persist_mode(inode, next_mode)) {
                delete candidate;
                return static_cast<i64>(MINIOS_FS_ERROR_IO_CODE);
            }
            if (!commit_xattr_set_locked(inode, candidate)) {
                (void)persist_mode(inode, inode->mode);
                return static_cast<i64>(MINIOS_FS_ERROR_IO_CODE);
            }
            inode->mode = next_mode;
            inode_touch_change(inode);
            return 0;
        }
        if (!commit_xattr_set_locked(inode, candidate)) {
            return static_cast<i64>(MINIOS_FS_ERROR_IO_CODE);
        }
        inode_touch_change(inode);
        return 0;
    }
    const auto put = xattr_set_put(*candidate, name, stored_value, stored_size);
    if (put != MINIOS_FS_ERROR_NONE_CODE) {
        delete candidate;
        return static_cast<i64>(put);
    }
    if (!commit_xattr_set_locked(inode, candidate)) {
        return static_cast<i64>(MINIOS_FS_ERROR_IO_CODE);
    }
    inode_touch_change(inode);
    return 0;
}

i64 remove_xattr(Inode* inode, const char* name) {
    using enum FileError;
    using namespace detail;
    if (!inode) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (mount_readonly(*inode)) {
        return static_cast<i64>(MINIOS_FS_ERROR_READ_ONLY_CODE);
    }
    if (!name || !name[0]) {
        return static_cast<i64>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!xattr_name_supported(name)) {
        return static_cast<i64>(MINIOS_FS_ERROR_UNSUPPORTED_CODE);
    }
    const auto credentials = current_credentials();
    if (xattr_starts_with(name, MINIOS_FS_XATTR_PREFIX_USER)) {
        if (inode->type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE &&
            inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            return static_cast<i64>(MINIOS_FS_ERROR_PERMISSION_CODE);
        }
        if (!permission_allowed(*inode, MINIOS_FS_PERMISSION_WRITE_MASK)) {
            return static_cast<i64>(MINIOS_FS_ERROR_ACCESS_CODE);
        }
    } else if (!xattr_namespace_allows_set(*inode, name, credentials)) {
        return static_cast<i64>(MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    sync::IrqLockGuard guard(inode->xattr_lock);
    const auto* const existing = find_xattr_entry(inode->xattrs, name);
    if (!existing) {
        return static_cast<i64>(MINIOS_FS_ERROR_NO_DATA_CODE);
    }
    auto* candidate = clone_xattr_set(inode->xattrs);
    if (!candidate) {
        return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
    }
    (void)xattr_set_remove(*candidate, name);
    if (!commit_xattr_set_locked(inode, candidate)) {
        return static_cast<i64>(MINIOS_FS_ERROR_IO_CODE);
    }
    inode_touch_change(inode);
    return 0;
}

u64 Superblock::lookup_version() const {
    auto version = this->namespace_version.load();
    if (this->external_version) {
        version += this->external_version->load();
    }
    // 任一层发布名字或切换快照后，旧的正、负目录项都必须重查。
    for (usize i = 0; i < this->lower_layer_count; ++i) {
        if (const auto* layer = this->lower_layers[i]) {
            version += layer->name_changes.load() + layer->namespace_version.load();
        }
    }
    if (!this->lower_layer_count && this->lower) {
        version += this->lower->name_changes.load() + this->lower->namespace_version.load();
    }
    if (this->upper && this->upper != this->lower) {
        version += this->upper->name_changes.load() + this->upper->namespace_version.load();
    }
    return version;
}

DentryRef::DentryRef(Dentry* entry) {
    if (!entry) {
        return;
    }
    auto pins = entry->pins.load();
    while (pins != MINIOS_FS_DCACHE_RETIRED_COUNT) {
        const auto held = entry->pins.compare_exchange_weak(pins, pins + 1);
        if (held) {
            this->entry_ = entry;
            return;
        }
    }
}

DentryRef& DentryRef::operator=(DentryRef other) {
    auto* const old = this->entry_;
    this->entry_ = other.entry_;
    other.entry_ = old;
    return *this;
}

DentryRef::~DentryRef() {
    if (this->entry_) {
        const auto transient = this->entry_->transient;
        const auto previous = this->entry_->pins.fetch_sub(1);
        if (transient && previous == 1) {
            inode_put_ref(this->entry_->inode.load());
            delete this->entry_;
        }
    }
}

constexpr u8 MINIOS_FS_MOUNT_PROPAGATION_PRIVATE = 0;
constexpr u8 MINIOS_FS_MOUNT_PROPAGATION_SHARED = 1;
constexpr u8 MINIOS_FS_MOUNT_PROPAGATION_SLAVE = 2;
constexpr u8 MINIOS_FS_MOUNT_PROPAGATION_UNBINDABLE = 3;
constexpr usize MINIOS_FS_VFS_PATH_TEXT_INLINE_BYTES = 512;
constexpr usize MINIOS_FS_MOUNT_PROPAGATION_LEVEL_LIMIT = 16;
constexpr usize MINIOS_FS_MOUNT_PROPAGATION_GROUP_LIMIT = 32;

struct MountPoint {
    u32 id = 0;
    u32 parent_id = 0;
    char path[abi::MINIOS_ABI_FILE_PATH_BYTES]{};
    char fs_root[abi::MINIOS_ABI_FILE_PATH_BYTES]{'/', '\0'};
    Superblock* sb = nullptr;
    Dentry* mountpoint_dentry = nullptr;
    Dentry* root = nullptr;
    u32 peer_group = 0;
    u32 master_group = 0;
    bool shared = false;
    bool unbindable = false;
    bool expired = false;
};

struct MountTable {
    sync::IrqSpinLock lock{};
    MountPoint entries[MINIOS_FS_VFS_MOUNT_LIMIT]{};
    usize count = 0;
    lib::ListHead registry_link{};
    bool registered = false;
};

class PathText {
public:
    PathText() {
        this->inline_buffer_[0] = '/';
        this->inline_buffer_[1] = '\0';
    }
    ~PathText() {
        if (this->buffer_ != this->inline_buffer_) {
            delete[] this->buffer_;
        }
    }
    PathText(const PathText&) = delete;
    PathText& operator=(const PathText&) = delete;
    void reset_root() {
        this->length_ = 1;
        this->buffer_[0] = '/';
        this->buffer_[1] = '\0';
    }
    [[nodiscard]] bool assign(const char* text) {
        const auto length = strlen(text);
        if (length >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
            return false;
        }
        if (!this->reserve(length + 1)) {
            return false;
        }
        memcpy(this->buffer_, text, length + 1);
        this->length_ = length;
        return true;
    }
    [[nodiscard]] bool assign_range(const char* text, usize length) {
        if (!text || length >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
            return false;
        }
        if (!this->reserve(length + 1)) {
            return false;
        }
        if (length) {
            memcpy(this->buffer_, text, length);
        }
        this->buffer_[length] = '\0';
        this->length_ = length;
        return true;
    }
    [[nodiscard]] bool from_parts(const char* base, const char* suffix) {
        if (!suffix || !suffix[0]) {
            return this->assign(base);
        }
        const auto base_length = strlen(base);
        const auto suffix_length = strlen(suffix);
        const auto root_base = base_length == 1 && base[0] == '/';
        const auto prefix_length = root_base ? 0 : base_length;
        const auto needed = prefix_length + suffix_length + 1;
        if (needed > abi::MINIOS_ABI_FILE_PATH_BYTES) {
            return false;
        }
        if (!this->reserve(needed)) {
            return false;
        }
        if (!root_base) {
            memcpy(this->buffer_, base, base_length);
        }
        memcpy(this->buffer_ + prefix_length, suffix, suffix_length + 1);
        this->length_ = prefix_length + suffix_length;
        return true;
    }
    [[nodiscard]] bool from_dentry(const Dentry* entry) {
        auto* const buffer = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
        if (!buffer) {
            return false;
        }
        lib::ScopedOwner<char> owner(buffer);
        if (!get_dentry_path(entry, buffer, abi::MINIOS_ABI_FILE_PATH_BYTES)) {
            return false;
        }
        return this->assign(buffer);
    }
    [[nodiscard]] bool append(const char* name) {
        const auto name_length = strlen(name);
        const auto separator = this->length_ > 1 ? 1 : 0;
        const auto needed = this->length_ + separator + name_length + 1;
        if (needed > abi::MINIOS_ABI_FILE_PATH_BYTES) {
            return false;
        }
        if (!this->reserve(needed)) {
            return false;
        }
        if (separator) {
            this->buffer_[this->length_] = '/';
            ++this->length_;
        }
        memcpy(this->buffer_ + this->length_, name, name_length + 1);
        this->length_ += name_length;
        return true;
    }
    void pop_component() {
        while (this->length_ > 1 && this->buffer_[this->length_ - 1] != '/') {
            --this->length_;
        }
        if (this->length_ > 1) {
            --this->length_;
        }
        this->buffer_[this->length_] = '\0';
    }
    const char* data() const { return this->buffer_; }
    usize length() const { return this->length_; }

private:
    [[nodiscard]] bool reserve(usize needed) {
        if (needed <= this->capacity_) {
            return true;
        }
        auto capacity = this->capacity_;
        while (capacity < needed) {
            capacity *= 2;
            if (capacity > abi::MINIOS_ABI_FILE_PATH_BYTES) {
                capacity = abi::MINIOS_ABI_FILE_PATH_BYTES;
            }
        }
        auto* const replacement = new char[capacity];
        if (!replacement) {
            return false;
        }
        memcpy(replacement, this->buffer_, this->length_ + 1);
        if (this->buffer_ != this->inline_buffer_) {
            delete[] this->buffer_;
        }
        this->buffer_ = replacement;
        this->capacity_ = capacity;
        return true;
    }

    char inline_buffer_[MINIOS_FS_VFS_PATH_TEXT_INLINE_BYTES]{};
    char* buffer_ = this->inline_buffer_;
    usize capacity_ = MINIOS_FS_VFS_PATH_TEXT_INLINE_BYTES;
    usize length_ = 1;
};

struct MountPropagationPaths {
    PathText parent;
    PathText target_fs;
    PathText source_fs;
};

DentryRef walk_path_tracked(const char* path, bool follow_final, bool allow_negative, FileError& error,
                            PathText& logical_path, MountIdentity* location = nullptr, DentryRef* source = nullptr);
DentryRef walk_path(const char* path, bool follow_final, bool allow_negative, FileError& error,
                    MountIdentity* location = nullptr, DentryRef* source = nullptr);

namespace {

// 路径遍历可以嵌套。同核读者只写本核缓存行，改名按固定顺序排空所有读者。
// 这里保护目录项的名称和拓扑，文件数据 I/O 使用 inode 自己的锁。
// 读区不得调度。读区内可能发起 RCU 回收，因此不能复用 RCU 的读者计数。
struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) PathSlot {
    sync::TicketSpinLock lock;
    usize depth = 0;
    bool writing = false;
};
PathSlot g_path_slots[arch::MINIOS_ARCH_SMP_CPU_LIMIT];
u64 g_rename_epoch = 0;  // 只在路径读写区内访问。

class PathRead {
public:
    PathRead() : enabled_(arch::irq_enabled()) {
        arch::disable_irq();
        auto& slot = g_path_slots[arch::current_cpu().cpu_index];
        if (!slot.depth) {
            slot.lock.lock();
        }
        ++slot.depth;
    }
    ~PathRead() {
        auto& slot = g_path_slots[arch::current_cpu().cpu_index];
        --slot.depth;
        if (!slot.depth) {
            slot.lock.unlock();
        }
        if (this->enabled_) {
            arch::enable_irq();
        }
    }
    PathRead(const PathRead&) = delete;
    PathRead& operator=(const PathRead&) = delete;

private:
    bool enabled_;
};

class PathWrite {
public:
    PathWrite() : enabled_(arch::irq_enabled()), nested_(false) {
        arch::disable_irq();
        auto& current = g_path_slots[arch::current_cpu().cpu_index];
        // 联合文件系统可能在改名回调内对后备文件系统执行嵌套改名，同一写者只累加深度。
        if (current.depth && current.writing) {
            this->nested_ = true;
            ++current.depth;
            return;
        }
        // overlay 写入路径可能已持有 inode 锁再进入路径查找。不能持有部分槽等待它退出。
        for (;;) {
            usize acquired = 0;
            for (auto& slot : g_path_slots) {
                const auto locked = slot.lock.try_lock();
                if (!locked) {
                    break;
                }
                ++acquired;
            }
            if (acquired == arch::MINIOS_ARCH_SMP_CPU_LIMIT) {
                break;
            }
            while (acquired) {
                --acquired;
                g_path_slots[acquired].lock.unlock();
            }
            arch::cpu_relax();
        }
        current.writing = true;
        ++current.depth;
    }
    ~PathWrite() {
        auto& current = g_path_slots[arch::current_cpu().cpu_index];
        --current.depth;
        if (!this->nested_) {
            current.writing = false;
            for (auto& slot : g_path_slots) {
                slot.lock.unlock();
            }
        }
        if (this->enabled_) {
            arch::enable_irq();
        }
    }
    PathWrite(const PathWrite&) = delete;
    PathWrite& operator=(const PathWrite&) = delete;

private:
    bool enabled_;
    bool nested_;
};

bool valid_path(const char* path) {
    if (!path || *path != '/') {
        return false;
    }
    for (usize i = 0; i < abi::MINIOS_ABI_FILE_PATH_BYTES; ++i) {
        if (path[i] == '\0') {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool normalize_mount_path(const char* path, PathText& normalized) {
    if (!valid_path(path)) {
        return false;
    }
    auto* const buffer = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
    if (!buffer) {
        return false;
    }
    lib::ScopedOwner<char> owner(buffer);
    if (!paths::normalize("/", path, buffer, abi::MINIOS_ABI_FILE_PATH_BYTES)) {
        return false;
    }
    return normalized.assign(buffer);
}

constexpr const char* MINIOS_FS_BOOT_MOUNT_PATHS[] = {"/proc",  "/dev",   "/tmp",     "/mnt",
                                                      "/lower", "/upper", "/overlay", "/cow"};
constexpr usize MINIOS_FS_DCACHE_HASH_BUCKETS = 128;

sync::IrqSpinLock g_dcache_lock;
lib::Atomic<Dentry*> g_dcache_buckets[MINIOS_FS_DCACHE_HASH_BUCKETS];
Dentry* g_root_dentry = nullptr;

MountTable g_root_mount_table{};
sync::IrqSpinLock g_mount_registry_lock;
lib::ListHead g_mount_tables;
lib::Atomic<u32> g_next_peer_group{1};

constexpr u32 MINIOS_FS_MOUNT_PIPE_ID = MINIOS_FS_MOUNT_NSFS_ID + 1;
constexpr u32 MINIOS_FS_MOUNT_SOCKET_ID = MINIOS_FS_MOUNT_PIPE_ID + 1;
constexpr u32 MINIOS_FS_MOUNT_PIDFD_ID = MINIOS_FS_MOUNT_SOCKET_ID + 1;
constexpr u32 MINIOS_FS_MOUNT_ANONYMOUS_ID = MINIOS_FS_MOUNT_PIDFD_ID + 1;
lib::Atomic<u32> g_next_mount_id{MINIOS_FS_MOUNT_ANONYMOUS_ID + 1};

// Reserve whole batches before namespace cloning or recursive binding.
// Do not recycle even a detached mount's number during this boot.
u32 reserve_mount_ids(usize count) {
    constexpr u32 MINIOS_FS_MOUNT_ID_END = static_cast<u32>(INT32_MAX) + 1;
    auto next = g_next_mount_id.load();
    while (count <= MINIOS_FS_MOUNT_ID_END - next) {
        if (g_next_mount_id.compare_exchange_weak(next, next + static_cast<u32>(count))) {
            return next;
        }
    }
    return 0;
}

MountTable* current_mount_table() {
    const auto* const task = sched::current();
    if (!task) {
        return &g_root_mount_table;
    }
    if (task->mnt_ns && task->mnt_ns->mount_table) {
        return task->mnt_ns->mount_table;
    }
    return &g_root_mount_table;
}

Dentry* current_root_dentry() {
    const auto* const task = sched::current();
    if (!task) {
        return g_root_dentry;
    }
    if (task->mnt_ns && task->mnt_ns->root) {
        return task->mnt_ns->root;
    }
    return g_root_dentry;
}

bool mount_entry_path_matches(const char* entry_path, const char* parent_path, const char* name) {
    const auto parent_length = strlen(parent_path);
    const auto name_length = strlen(name);
    if (parent_length == 1) {
        if (entry_path[0] != '/') {
            return false;
        }
        if (strlen(entry_path) != name_length + 1) {
            return false;
        }
        return strcmp(entry_path + 1, name) == 0;
    }
    const auto expected = parent_length + name_length + 1;
    if (strlen(entry_path) != expected) {
        return false;
    }
    if (strncmp(entry_path, parent_path, parent_length) != 0) {
        return false;
    }
    if (entry_path[parent_length] != '/') {
        return false;
    }
    return strcmp(entry_path + parent_length + 1, name) == 0;
}

lib::Atomic<u64> g_rcu_hits{0};
lib::Atomic<u64> g_ref_hits{0};
lib::Atomic<u64> g_misses{0};
lib::Atomic<u64> g_neg_hits{0};
lib::ListHead g_negatives;
lib::Atomic<u64> g_negative_entries{0};
lib::Atomic<u64> g_evictions{0};

FdTable* g_kernel_fdt = nullptr;

usize dcache_hash(const Dentry* parent, const char* name) {
    u64 h = reinterpret_cast<u64>(parent) ^ 0x9E3779B97F4A7C15ULL;
    while (*name) {
        h = (h * 131ULL) ^ static_cast<u8>(*name++);
    }
    return static_cast<usize>(h & (MINIOS_FS_DCACHE_HASH_BUCKETS - 1));
}

// Fast-path lock-free Dcache lookup using RCU + per-dentry SeqLock (analogous
// to Linux RCU-walk!)
DentryRef dcache_lookup_rcu(Dentry* parent, const char* name) {
    usize bucket = dcache_hash(parent, name);
    sync::rcu::ReadGuard rcu_guard;

    auto* const head = g_dcache_buckets[bucket].load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    for (auto* d = head; d; d = d->hash_next.load()) {
        u64 seq = d->d_seq.read_begin();
        bool match = (d->parent == parent && strcmp(d->name, name) == 0);
        if (d->d_seq.read_retry(seq)) {
            return nullptr;  // Contended: gracefully fall back to REF-walk!
        }
        if (match) {
            g_rcu_hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            if (d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == nullptr) {
                g_neg_hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
            return DentryRef(d);
        }
    }
    return nullptr;
}

DentryRef dcache_lookup_ref(Dentry* parent, const char* name) {
    usize bucket = dcache_hash(parent, name);
    sync::IrqLockGuard g(g_dcache_lock);
    auto* const head = g_dcache_buckets[bucket].load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    for (auto* d = head; d; d = d->hash_next.load()) {
        if (d->parent == parent && strcmp(d->name, name) == 0) {
            g_ref_hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            if (d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == nullptr) {
                g_neg_hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
            return DentryRef(d);
        }
    }
    return nullptr;
}

void dcache_insert(Dentry* d) {
    usize bucket = dcache_hash(d->parent, d->name);
    sync::IrqLockGuard g(g_dcache_lock);
    d->parent->pins.fetch_add(1);
    d->hash_next.store(g_dcache_buckets[bucket].load());
    g_dcache_buckets[bucket].store(d, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

// 先封住引用入口，再从桶中摘链。经过 RCU 宽限期后，慢读者也不再遍历旧的 next。
Dentry* retire_negative_locked() {
    for (auto* link = g_negatives.next; link != &g_negatives; link = link->next) {
        auto* const item = lib::container_of(link, &Dentry::negative_link);
        u32 expected = 0;
        const auto retired = item->pins.compare_exchange_strong(expected, MINIOS_FS_DCACHE_RETIRED_COUNT);
        if (!retired) {
            continue;
        }
        auto* slot = &g_dcache_buckets[dcache_hash(item->parent, item->name)];
        while (slot->load() != item) {
            slot = &slot->load()->hash_next;
        }
        slot->store(item->hash_next.load());
        // 摘链时归还父引用。宽限期结束时父目录可能已经随私有挂载释放。
        item->parent->pins.fetch_sub(1);
        link->unlink();
        g_negative_entries.fetch_sub(1);
        g_evictions.fetch_add(1);
        return item;
    }
    return nullptr;
}

// 调用者持有该名字，且已结束序列锁写入。上限不强制回收仍在使用中的名字。
void account_name(Dentry* name) {
    Dentry* victim = nullptr;
    {
        sync::IrqLockGuard guard(g_dcache_lock);
        if (!name->negative_link.empty()) {
            name->negative_link.unlink();
            g_negative_entries.fetch_sub(1);
        }
        if (!name->inode.load()) {
            g_negatives.push_back(&name->negative_link);
            g_negative_entries.fetch_add(1);
        }
        if (g_negative_entries.load() > MINIOS_FS_DCACHE_NEGATIVE_LIMIT) {
            victim = retire_negative_locked();
        }
    }
    if (victim) {
        sync::rcu::synchronize();
        delete victim;
    }
}

void publish_name(Dentry* name, Inode* inode) {
    {
        sync::SeqWriteGuard writer(name->d_seq);
        name->inode.store(inode);
    }
    if (name->owner_sb) {
        name->owner_sb->name_changes.fetch_add(1);
    }
    account_name(name);
}

struct MountAnchor {
    Dentry* root = nullptr;
    Dentry* parent = nullptr;
    u32 id = 0;
};

// Resolve mountpoint crossing at the given logical path in the caller's mount namespace.
Dentry* follow_mount_at(Dentry* d, const char* parent_path, const char* name, MountAnchor* anchor) {
    if (!d) {
        return nullptr;
    }
    auto* const table = current_mount_table();
    for (usize depth = 0; depth < MINIOS_FS_VFS_MOUNT_LIMIT; ++depth) {
        Dentry* mounted_root = nullptr;
        {
            sync::IrqLockGuard guard(table->lock);
            for (usize i = 0; i < table->count; ++i) {
                auto& entry = table->entries[i];
                if (entry.mountpoint_dentry != d) {
                    continue;
                }
                if (!entry.sb || !entry.root) {
                    continue;
                }
                if (entry.root == d) {
                    continue;
                }
                if (!mount_entry_path_matches(entry.path, parent_path, name)) {
                    continue;
                }
                entry.expired = false;
                mounted_root = entry.root;
                if (anchor) {
                    if (!anchor->parent) {
                        anchor->parent = entry.mountpoint_dentry->parent;
                    }
                    anchor->root = mounted_root;
                    anchor->id = entry.id;
                }
                break;
            }
        }
        if (!mounted_root) {
            break;
        }
        d = mounted_root;
    }
    return d;
}

DentryRef lookup_child(Dentry* parent, const char* name, bool allow_negative, FileError& error, const char* parent_path,
                       MountAnchor* anchor = nullptr) {
    if (!parent) {
        return nullptr;
    }
    {
        const auto* const directory = parent->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (directory && directory->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            if (!permission_allowed(*directory, MINIOS_FS_PERMISSION_EXECUTE_MASK)) {
                error = FileError::MINIOS_FS_ERROR_ACCESS_CODE;
                return nullptr;
            }
        }
    }

    // A path reader pins topology and names. Check the version
    // after reading the cached result, so a concurrent rollback forces retry.
    auto d = dcache_lookup_rcu(parent, name);
    if (d && d->owner_sb) {
        const auto version = d->namespace_version.load();
        const auto present = d->inode.load() != nullptr;
        if (!d->owner_sb->lookup_revalidate && version == d->owner_sb->lookup_version()) {
            if (!allow_negative && !present) {
                return nullptr;
            }
            return DentryRef(follow_mount_at(d.get(), parent_path, name, anchor));
        }
    }
    // 同一父目录下只允许一个发布者。先取父锁，再取子项锁。
    sync::IrqLockGuard directory(parent->lifetime_lock);
    auto* const dir = parent->inode.load();
    if (!dir || dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return nullptr;
    }
    // Recheck the bucket after taking the lock, even on a previous miss.
    d = dcache_lookup_ref(parent, name);
    const auto version = dir->sb ? dir->sb->lookup_version() : 0;
    bool refresh = !d;
    if (!refresh) {
        refresh = d->namespace_version.load() != version;
    }
    if (!refresh && dir->sb) {
        refresh = dir->sb->lookup_revalidate;
    }
    if (refresh) {
        if (!dir->iops || !dir->iops->lookup) {
            return nullptr;
        }
        g_misses.fetch_add(1);
        auto* const owner = proc::container::allocation_group();
        const auto shared = dir->sb && !dir->sb->private_mount;
        proc::container::AllocationScope allocation(shared ? nullptr : owner);
        Dentry* fresh = nullptr;
        if (!d) {
            fresh = new Dentry();
            if (!fresh) {
                error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
                return nullptr;
            }
        }
        lib::ScopedOwner<Dentry> pending(fresh);
        auto* const cached = d ? d->inode.load() : nullptr;
        const auto result = dir->iops->lookup(dir, name, cached);
        if (result.failed) {
            error = result.error;
            return nullptr;
        }
        if (d) {
            sync::IrqLockGuard guard(d->lifetime_lock);
            auto* const old = d->inode.exchange(result.inode);
            d->namespace_version.store(version);
            account_name(d.get());
            if (old && old != result.inode) {
                old->nlink = 0;
                inode_put_tree_ref(old);
            }
        } else {
            d = DentryRef(pending.release());
            memcpy(d->name, name, strlen(name) + 1);
            d->parent = parent;
            d->owner_sb = dir->sb;
            d->namespace_version.store(version);
            d->inode.store(result.inode);
            d->init_lists();
            dcache_insert(d.get());
            account_name(d.get());
        }
    }
    if (!allow_negative && !d->inode.load()) {
        return nullptr;
    }
    return DentryRef(follow_mount_at(d.get(), parent_path, name, anchor));
}

Dentry* path_root(const char*& path) {
    const auto* const task = sched::current();
    if (task && task->mnt_ns) {
        if (!task->backing_path_depth) {
            return task->mnt_ns->root;
        }
        if (task->backing_path_depth == 1 && task->mnt_ns->upper) {
            const auto length = strlen(MINIOS_FS_PRIVATE_UPPER_PATH);
            if (!strncmp(path, MINIOS_FS_PRIVATE_UPPER_PATH, length)) {
                if (!path[length] || path[length] == '/') {
                    path += length;
                    return task->mnt_ns->upper->root;
                }
            }
        }
    }
    return g_root_dentry;
}

// Split "/a/b/c" into parent directory Dentry ("/a/b") and final component name
// ("c"). Intermediate symbolic links are followed; the final component is not.
FileError resolve_parent(const char* path, DentryRef& out_parent, char out_name[abi::MINIOS_ABI_FILE_NAME_BYTES],
                         PathText& out_parent_path) {
    using enum FileError;
    if (!valid_path(path)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto* const end = path + strlen(path);
    const auto* cursor = end;
    while (cursor > path + 1 && cursor[-1] == '/') {
        --cursor;
    }
    if (cursor == path + 1) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    const auto* start = cursor;
    while (start > path && start[-1] != '/') {
        --start;
    }
    const auto length = static_cast<usize>(cursor - start);
    if (length == 0 || length > abi::MINIOS_ABI_FILE_NAME_LIMIT) {
        return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
    }
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    memcpy(name, start, length);
    name[length] = '\0';
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    char dir_path[abi::MINIOS_ABI_FILE_NAME_BYTES];
    const auto* const prefix_end = start;
    const auto prefix_length = static_cast<usize>(prefix_end - path);
    if (prefix_length == 0) {
        dir_path[0] = '/';
        dir_path[1] = '\0';
    } else {
        if (prefix_length >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
            return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
        }
        char* const heap_path = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
        if (!heap_path) {
            return MINIOS_FS_ERROR_MEMORY_CODE;
        }
        lib::ScopedOwner<char> guard(heap_path);
        memcpy(heap_path, path, prefix_length);
        heap_path[prefix_length] = '\0';
        FileError error = MINIOS_FS_ERROR_MISSING_CODE;
        auto parent = walk_path_tracked(heap_path, true, false, error, out_parent_path);
        if (!parent) {
            return error;
        }
        const auto* const directory = parent->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (!directory) {
            return MINIOS_FS_ERROR_MISSING_CODE;
        }
        if (directory->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
        }
        out_parent = parent;
        memcpy(out_name, name, length + 1);
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    FileError error = MINIOS_FS_ERROR_MISSING_CODE;
    auto parent = walk_path_tracked(dir_path, true, false, error, out_parent_path);
    if (!parent) {
        return error;
    }
    const auto* const directory = parent->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!directory) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (directory->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    out_parent = parent;
    memcpy(out_name, name, length + 1);
    return MINIOS_FS_ERROR_NONE_CODE;
}

bool has_inode_ops(const Inode* inode) {
    return inode && inode->iops;
}
bool has_file_ops(const File* file) {
    return file && file->fops;
}
}  // namespace

void superblock_retain_user(Superblock* sb) {
    if (sb) {
        sb->active_users.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    }
}

void superblock_release_user(Superblock* sb) {
    if (!sb) {
        return;
    }
    const auto previous = sb->active_users.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        queue_mount_for_release(sb);
    }
}

namespace {
// Reserve the low 32 bits of the ID space for anonymous pseudo-filesystems.
constexpr u64 MINIOS_FS_STATFS_FIRST_ID = static_cast<u64>(UINT32_MAX) + 1;
lib::Atomic<u64> g_next_filesystem_id{MINIOS_FS_STATFS_FIRST_ID};

u64 filesystem_id(Superblock& sb) {
    auto id = sb.filesystem_id.load();
    if (!id) {
        const auto fresh = g_next_filesystem_id.fetch_add(1);
        if (sb.filesystem_id.compare_exchange_strong(id, fresh)) {
            return fresh;
        }
    }
    return id;
}

u32 anonymous_magic(InodeType type) {
    constexpr u32 MINIOS_FS_STATFS_PIPE_MAGIC = 0x50495045;
    constexpr u32 MINIOS_FS_STATFS_SOCKET_MAGIC = 0x534f434b;
    constexpr u32 MINIOS_FS_STATFS_PIDFD_MAGIC = 0x50494446;
    constexpr u32 MINIOS_FS_STATFS_ANONYMOUS_MAGIC = 0x09041934;
    switch (type) {
        case InodeType::MINIOS_FS_INODE_PIPE_TYPE: {
            return MINIOS_FS_STATFS_PIPE_MAGIC;
        }
        case InodeType::MINIOS_FS_INODE_SOCKET_TYPE: {
            return MINIOS_FS_STATFS_SOCKET_MAGIC;
        }
        case InodeType::MINIOS_FS_INODE_PIDFD_TYPE: {
            return MINIOS_FS_STATFS_PIDFD_MAGIC;
        }
        default: {
            return MINIOS_FS_STATFS_ANONYMOUS_MAGIC;
        }
    }
}
}  // namespace

FileError filesystem_stats(const Inode& inode, FilesystemStats& out) {
    using enum FileError;
    out = {};
    out.usage.block_bytes = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    auto* const sb = inode.sb;
    if (!sb) {
        if (!inode.anonymous) {
            return MINIOS_FS_ERROR_NO_DEVICE_CODE;
        }
        out.magic = anonymous_magic(inode.type);
        out.id = out.magic;
        out.mount_flags = MINIOS_FS_MOUNT_STRICTATIME_FLAG;
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    if (!sb->magic) {
        return MINIOS_FS_ERROR_UNSUPPORTED_CODE;
    }
    out.magic = sb->magic;
    out.id = filesystem_id(*sb);
    out.mount_flags = sb->mount_flags.load();
    // Each overlay root holds its upper directory open. The immutable
    // chain leads to the filesystem that will accept new allocations.
    const auto* storage = sb;
    while (storage->upper) {
        storage = storage->upper;
    }
    if (storage->read_usage && !storage->read_usage(*storage, out.usage)) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

bool mount_readonly(const Inode& inode) {
    return inode.sb && (inode.sb->mount_flags.load() & MINIOS_FS_MOUNT_READONLY_FLAG) != 0;
}

bool mount_noexec(const Inode& inode) {
    return inode.sb && (inode.sb->mount_flags.load() & MINIOS_FS_MOUNT_NOEXEC_FLAG) != 0;
}

bool mount_nosuid(const Inode& inode) {
    return inode.sb && (inode.sb->mount_flags.load() & MINIOS_FS_MOUNT_NOSUID_FLAG) != 0;
}

bool mount_nosymfollow(const Inode& inode) {
    return inode.sb && (inode.sb->mount_flags.load() & MINIOS_FS_MOUNT_NOSYMFOLLOW_FLAG) != 0;
}

namespace {
void release_inode_ref(Inode* inode) {
    const auto previous = inode->refcount.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous != 1) {
        return;
    }
    if (inode->anonymous) {
        page_cache::discard_inode(inode);
        if (inode->iops && inode->iops->destroy) {
            inode->iops->destroy(inode);
        } else {
            delete inode;
        }
        return;
    }
    if (inode->nlink != 0) {
        return;
    }
    sync::rcu::synchronize();
    if (inode->iops && inode->iops->destroy) {
        inode->iops->destroy(inode);
    }
}
}  // namespace

void inode_get_ref(Inode* inode) {
    if (!inode) {
        return;
    }
    inode->refcount.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    superblock_retain_user(inode->sb);
}

// 目录树持有初始引用，每个打开文件额外持有一个。最后一次释放要等待 RCU 读者退出。
void inode_put_ref(Inode* inode) {
    if (!inode) {
        return;
    }
    auto* const sb = inode->sb;
    release_inode_ref(inode);
    superblock_release_user(sb);
}

// 目录树自身的初始引用不计入外部持有者。
void inode_put_tree_ref(Inode* inode) {
    if (!inode) {
        return;
    }
    release_inode_ref(inode);
}

void mark_mount_root(Dentry* dentry) {
    if (!dentry) {
        return;
    }
    dentry->mount_root = true;
    dentry->mount_root_permanent = true;
}

void pin_mount_root(Dentry* dentry) {
    if (!dentry) {
        return;
    }
    if (!dentry->mount_pin_count) {
        dentry->mount_root = true;
    }
    ++dentry->mount_pin_count;
}

void unpin_mount_root(Dentry* dentry) {
    if (!dentry || !dentry->mount_pin_count) {
        return;
    }
    --dentry->mount_pin_count;
    if (!dentry->mount_pin_count && !dentry->mount_root_permanent) {
        dentry->mount_root = false;
    }
}

namespace {
void mount_required(const char* path, Superblock* sb, const char* driver) {
    if (!sb) {
        KPANIC("Failed to mount %s (%s)", path, driver);
    }
    const auto mounted = mount(path, sb);
    if (!mounted) {
        KPANIC("Failed to mount %s (%s)", path, driver);
    }
}
}  // namespace

namespace {
// 卸载前没有外部持有者。哈希桶中旧 next 仍可能被 RCU 读者访问，暂借负缓存节点串起待释放项。
void retire_mount_names(Superblock* sb, lib::ListHead& retired) {
    sync::IrqLockGuard guard(g_dcache_lock);
    for (auto& bucket : g_dcache_buckets) {
        auto* slot = &bucket;
        while (auto* entry = slot->load()) {
            if (entry->owner_sb != sb) {
                slot = &entry->hash_next;
                continue;
            }
            slot->store(entry->hash_next.load());
            entry->parent->pins.fetch_sub(1);
            if (!entry->negative_link.empty()) {
                entry->negative_link.unlink();
                g_negative_entries.fetch_sub(1);
            }
            retired.push_back(&entry->negative_link);
        }
    }
}

void release_private_tree(Superblock* sb) {
    lib::ListHead retired;
    retire_mount_names(sb, retired);
    sync::rcu::synchronize();
    retired.push_back(&sb->root->negative_link);
    while (!retired.empty()) {
        auto* const link = retired.pop_front();
        auto* const entry = lib::container_of(link, &Dentry::negative_link);
        auto* const inode = entry->inode.load();
        if (inode) {
            // 私有视图的正目录项常驻缓存，每个硬链接只撤销一次。
            --inode->nlink;
            if (!inode->nlink) {
                inode_put_tree_ref(inode);
            }
        }
        delete entry;
    }
    if (sb->destroy_fs_priv) {
        sb->destroy_fs_priv(sb);
        sb->destroy_fs_priv = nullptr;
        sb->fs_priv = nullptr;
    }
    proc::userns::put(sb->user_ns);
    sb->user_ns = nullptr;
    delete sb;
}

sync::IrqSpinLock g_detached_mount_lock;
lib::ListHead g_detached_mounts;
}  // namespace

void queue_mount_for_release(Superblock* sb) {
    if (!sb || !sb->mount_release) {
        return;
    }
    if (sb->private_mount) {
        return;
    }
    if (sb->mount_refs.load() != 0) {
        return;
    }
    if (sb->active_users.load() != 0) {
        return;
    }
    const auto was_queued = sb->release_queued.exchange(true);
    if (was_queued) {
        return;
    }
    sync::IrqLockGuard guard(g_detached_mount_lock);
    g_detached_mounts.push_back(&sb->release_link);
}

void reap_detached_mounts() {
    for (;;) {
        Superblock* sb = nullptr;
        {
            sync::IrqLockGuard guard(g_detached_mount_lock);
            if (g_detached_mounts.empty()) {
                break;
            }
            auto* const link = g_detached_mounts.pop_front();
            sb = lib::container_of(link, &Superblock::release_link);
        }
        release_private_tree(sb);
    }
}

void release_private_mount(Dentry* view, Superblock* upper) {
    if (view) {
        // 先关闭联合 inode 私有的后备句柄，再释放上层的目录树。
        release_private_tree(view->inode.load()->sb);
    }
    if (upper) {
        release_private_tree(upper);
    }
}

Dentry* root_dentry() {
    return g_root_dentry;
}
FdTable& kernel_fd_table() {
    return *g_kernel_fdt;
}

DcacheStats dcache_stats() {
    return DcacheStats{
        .negative_entries = g_negative_entries.load(),
        .evictions = g_evictions.load(),
        .rcu_hits = g_rcu_hits.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
        .ref_hits = g_ref_hits.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
        .misses = g_misses.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
        .negative_hits = g_neg_hits.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
    };
}

namespace {
void retain_mount_sb(Superblock* sb) {
    if (sb) {
        sb->mount_refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

bool drop_mount_sb(Superblock* sb) {
    if (!sb) {
        return false;
    }
    const auto previous = sb->mount_refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    return previous == 1 && sb->mount_release && !sb->private_mount;
}

bool mount_table_has_path_locked(const MountTable& table, const char* path) {
    for (usize i = 0; i < table.count; ++i) {
        if (strcmp(table.entries[i].path, path) == 0) {
            return true;
        }
    }
    return false;
}

bool mount_path_is_descendant(const char* path, const char* ancestor) {
    const auto length = strlen(ancestor);
    if (!length || strncmp(path, ancestor, length)) {
        return false;
    }
    return path[length] == '/';
}

bool mount_path_matches_subtree(const char* path, const char* target) {
    if (strcmp(path, target) == 0) {
        return true;
    }
    return mount_path_is_descendant(path, target);
}

bool mount_path_suffix(const char* path, const char* base, const char*& suffix) {
    if (!path || !base) {
        return false;
    }
    if (strcmp(path, base) == 0) {
        suffix = path + strlen(path);
        return true;
    }
    if (strcmp(base, "/") == 0) {
        if (path[0] != '/') {
            return false;
        }
        suffix = path;
        return true;
    }
    const auto length = strlen(base);
    if (strncmp(path, base, length) != 0) {
        return false;
    }
    if (path[length] != '/') {
        return false;
    }
    suffix = path + length;
    return true;
}

bool mount_resolve_fs_path(const char* mount_path, const char* mount_fs_root, const char* target_path, PathText& out) {
    const char* suffix = nullptr;
    if (!mount_path_suffix(target_path, mount_path, suffix)) {
        return false;
    }
    return out.from_parts(mount_fs_root, suffix);
}

bool can_manage_mounts(sched::Task* task, proc::MountNamespace* mount_namespace) {
    if (!task || !task->process) {
        return false;
    }
    const auto* const owner = mount_namespace ? mount_namespace->user_ns : nullptr;
    return proc::userns::capable(task->credentials, owner, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
}

void register_mount_table_locked(MountTable* table) {
    if (table->registered) {
        return;
    }
    table->registry_link.init();
    g_mount_tables.push_back(&table->registry_link);
    table->registered = true;
}

void unregister_mount_table(MountTable* table) {
    if (!table) {
        return;
    }
    sync::IrqLockGuard guard(g_mount_registry_lock);
    if (table->registered) {
        table->registry_link.unlink();
        table->registry_link.init();
        table->registered = false;
    }
}

struct RemovedMountInfo {
    u32 peer_group = 0;
};

class RemovedMountBatch {
public:
    RemovedMountBatch() = default;
    RemovedMountBatch(const RemovedMountBatch&) = delete;
    RemovedMountBatch& operator=(const RemovedMountBatch&) = delete;
    usize count() const { return this->count_; }
    const RemovedMountInfo& operator[](usize index) const { return this->items_[index]; }
    [[nodiscard]] bool add(const MountPoint& entry) {
        if (!entry.shared && entry.master_group == 0) {
            return true;
        }
        if (!entry.peer_group) {
            return true;
        }
        if (this->count_ >= MINIOS_FS_VFS_MOUNT_LIMIT) {
            return false;
        }
        this->items_[this->count_++].peer_group = entry.peer_group;
        return true;
    }

private:
    RemovedMountInfo items_[MINIOS_FS_VFS_MOUNT_LIMIT]{};
    usize count_ = 0;
};

void clear_mount_point(MountPoint& entry) {
    entry.id = 0;
    entry.parent_id = 0;
    entry.path[0] = '\0';
    memset(entry.fs_root, 0, sizeof(entry.fs_root));
    entry.fs_root[0] = '/';
    entry.sb = nullptr;
    entry.mountpoint_dentry = nullptr;
    entry.root = nullptr;
    entry.peer_group = 0;
    entry.master_group = 0;
    entry.shared = false;
    entry.unbindable = false;
    entry.expired = false;
}

void release_mount_point(MountPoint& entry, Superblock** released, usize& released_count) {
    auto* const sb = entry.sb;
    if (!entry.root || !entry.sb) {
        entry.root = nullptr;
    } else if (entry.root != entry.sb->root) {
        unpin_mount_root(entry.root);
    }
    clear_mount_point(entry);
    if (drop_mount_sb(sb) && released_count < MINIOS_FS_VFS_MOUNT_LIMIT) {
        released[released_count++] = sb;
    }
}

u32 allocate_peer_group();
MountPoint* find_containing_mount_locked(MountTable& table, const char* path);

bool add_mount_entry_locked(MountTable& table, const char* path, const char* fs_root, Superblock* sb, Dentry* root,
                            Dentry* mountpoint_dentry, bool shared, u32 peer_group, u32 master_group,
                            bool unbindable = false, u32 reserved_id = 0) {
    if (!sb || !root) {
        return false;
    }
    if (!mountpoint_dentry || !valid_path(fs_root)) {
        return false;
    }
    if (table.count >= MINIOS_FS_VFS_MOUNT_LIMIT) {
        return false;
    }
    if (strlen(path) >= abi::MINIOS_ABI_FILE_PATH_BYTES || strlen(fs_root) >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return false;
    }
    const auto id = reserved_id ? reserved_id : reserve_mount_ids(1);
    if (!id) {
        return false;
    }
    const auto* const parent = find_containing_mount_locked(table, path);
    auto& entry = table.entries[table.count];
    entry.id = id;
    entry.parent_id = parent ? parent->id : id;
    strncpy(entry.path, path, sizeof(entry.path) - 1);
    entry.path[sizeof(entry.path) - 1] = '\0';
    strncpy(entry.fs_root, fs_root, sizeof(entry.fs_root) - 1);
    entry.fs_root[sizeof(entry.fs_root) - 1] = '\0';
    entry.sb = sb;
    entry.root = root;
    entry.mountpoint_dentry = mountpoint_dentry;
    entry.peer_group = peer_group ? peer_group : allocate_peer_group();
    entry.master_group = master_group;
    entry.shared = shared;
    entry.unbindable = unbindable;
    entry.expired = false;
    if (root != sb->root) {
        pin_mount_root(root);
    }
    retain_mount_sb(sb);
    ++table.count;
    return true;
}

usize find_exact_mount_locked(const MountTable& table, const char* path) {
    for (usize i = table.count; i > 0; --i) {
        if (strcmp(table.entries[i - 1].path, path) == 0) {
            return i - 1;
        }
    }
    return MINIOS_FS_VFS_MOUNT_LIMIT;
}

MountPoint* find_containing_mount_locked(MountTable& table, const char* path) {
    MountPoint* best = nullptr;
    usize best_length = 0;
    for (usize i = 0; i < table.count; ++i) {
        auto& entry = table.entries[i];
        if (!entry.sb || !entry.root) {
            continue;
        }
        const auto matches =
            strcmp(entry.path, "/") == 0 || strcmp(entry.path, path) == 0 || mount_path_is_descendant(path, entry.path);
        if (!matches) {
            continue;
        }
        const auto length = strlen(entry.path);
        if (!best || length >= best_length) {
            best = &entry;
            best_length = length;
        }
    }
    return best;
}

bool mount_path_in_subtree(const char* path, const char* base) {
    if (strcmp(base, "/") == 0) {
        return true;
    }
    if (strcmp(path, base) == 0) {
        return true;
    }
    return mount_path_is_descendant(path, base);
}

u32 allocate_peer_group() {
    for (;;) {
        const auto group = g_next_peer_group.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        if (group != 0) {
            return group;
        }
    }
}

struct MountPropagationSnapshot {
    u32 peer_group = 0;
    u32 master_group = 0;
    bool shared = false;
    bool unbindable = false;
    Superblock* sb = nullptr;
    Dentry* root = nullptr;
};

bool capture_parent_propagation_locked(MountTable& table, const char* target_path, MountPropagationSnapshot& snapshot,
                                       PathText& parent_path, PathText& target_fs) {
    parent_path.reset_root();
    target_fs.reset_root();
    auto* const parent = find_containing_mount_locked(table, target_path);
    if (!parent) {
        return true;
    }
    snapshot.peer_group = parent->peer_group;
    snapshot.master_group = parent->master_group;
    snapshot.shared = parent->shared;
    snapshot.unbindable = parent->unbindable;
    snapshot.sb = parent->sb;
    snapshot.root = parent->root;
    if (!parent_path.assign(parent->path)) {
        return false;
    }
    return mount_resolve_fs_path(parent->path, parent->fs_root, target_path, target_fs);
}

void prepare_new_mount_propagation(const MountPropagationSnapshot& parent, bool& shared, u32& peer_group,
                                   u32& master_group, bool& unbindable) {
    shared = parent.shared;
    peer_group = allocate_peer_group();
    master_group = 0;
    unbindable = false;
}

void prepare_bind_mount_propagation(const MountPropagationSnapshot& source, const MountPropagationSnapshot& parent,
                                    bool& shared, u32& peer_group, u32& master_group, bool& unbindable) {
    unbindable = false;
    if (parent.shared) {
        shared = true;
        if (source.shared && source.peer_group) {
            peer_group = source.peer_group;
        } else {
            peer_group = allocate_peer_group();
        }
        master_group = source.master_group;
        return;
    }
    shared = source.shared;
    master_group = source.master_group;
    if (source.shared && source.peer_group) {
        peer_group = source.peer_group;
    } else {
        peer_group = allocate_peer_group();
    }
}

bool map_propagated_path(const MountPoint& receiver, const char* target_fs, PathText& out) {
    const char* suffix = nullptr;
    if (!mount_path_suffix(target_fs, receiver.fs_root, suffix)) {
        return false;
    }
    return out.from_parts(receiver.path, suffix);
}

void add_propagated_mount_locked(MountTable& table, const MountPoint& receiver, const char* target_fs,
                                 const char* child_fs_root, Superblock* child_sb, Dentry* child_root,
                                 Dentry* child_mountpoint, bool child_shared, u32 child_group, u32 child_master) {
    PathText destination;
    if (!map_propagated_path(receiver, target_fs, destination)) {
        return;
    }
    auto* const mountpoint = strcmp(destination.data(), receiver.path) == 0 ? receiver.root : child_mountpoint;
    (void)add_mount_entry_locked(table, destination.data(), child_fs_root, child_sb, child_root, mountpoint,
                                 child_shared, child_group, child_master);
}

struct PropagationGroupSet {
    u32 groups[MINIOS_FS_MOUNT_PROPAGATION_GROUP_LIMIT]{};
    usize count = 0;

    bool contains(u32 group) const {
        for (usize i = 0; i < this->count; ++i) {
            if (this->groups[i] == group) {
                return true;
            }
        }
        return false;
    }
    bool add(u32 group) {
        if (!group || this->contains(group)) {
            return true;
        }
        if (this->count >= MINIOS_FS_MOUNT_PROPAGATION_GROUP_LIMIT) {
            return false;
        }
        this->groups[this->count++] = group;
        return true;
    }
};

struct PropagationLevel {
    u32 source_group = 0;
    u32 child_group = 0;
    u32 child_master = 0;
};

void discover_propagation_slave_levels_locked(u32 source_group, u32 source_child_group, Superblock* sb,
                                              PropagationLevel* levels, usize& level_count,
                                              PropagationGroupSet& visited) {
    for (auto* link = g_mount_tables.next; link != &g_mount_tables; link = link->next) {
        auto* const table = lib::container_of(link, &MountTable::registry_link);
        if (!table->registered) {
            continue;
        }
        sync::IrqLockGuard guard(table->lock);
        const auto count = table->count;
        for (usize i = 0; i < count; ++i) {
            const auto& entry = table->entries[i];
            if (entry.master_group != source_group || entry.sb != sb) {
                continue;
            }
            if (visited.contains(entry.peer_group)) {
                continue;
            }
            if (visited.count >= MINIOS_FS_MOUNT_PROPAGATION_GROUP_LIMIT) {
                return;
            }
            if (level_count >= MINIOS_FS_MOUNT_PROPAGATION_LEVEL_LIMIT) {
                return;
            }
            visited.groups[visited.count++] = entry.peer_group;
            levels[level_count].source_group = entry.peer_group;
            levels[level_count].child_group = allocate_peer_group();
            levels[level_count].child_master = source_child_group;
            ++level_count;
        }
    }
}

void propagate_new_mount(MountTable* origin, const char* parent_path, const char* target_fs, Superblock* child_sb,
                         Dentry* child_root, const char* child_fs_root, Dentry* child_mountpoint,
                         const MountPropagationSnapshot& parent, bool child_shared, u32 child_group, u32 child_master) {
    if (!parent.shared || !parent.peer_group) {
        return;
    }
    if (!parent.sb) {
        return;
    }
    sync::IrqLockGuard registry(g_mount_registry_lock);
    for (auto* link = g_mount_tables.next; link != &g_mount_tables; link = link->next) {
        auto* const table = lib::container_of(link, &MountTable::registry_link);
        if (!table->registered) {
            continue;
        }
        sync::IrqLockGuard guard(table->lock);
        const auto count = table->count;
        for (usize i = 0; i < count; ++i) {
            const auto& entry = table->entries[i];
            if (!entry.shared) {
                continue;
            }
            if (entry.peer_group != parent.peer_group || entry.sb != parent.sb) {
                continue;
            }
            if (table == origin && strcmp(entry.path, parent_path) == 0) {
                continue;
            }
            add_propagated_mount_locked(*table, entry, target_fs, child_fs_root, child_sb, child_root, child_mountpoint,
                                        child_shared, child_group, child_master);
        }
    }
    PropagationLevel levels[MINIOS_FS_MOUNT_PROPAGATION_LEVEL_LIMIT]{};
    usize level_count = 0;
    PropagationGroupSet visited;
    (void)visited.add(parent.peer_group);
    discover_propagation_slave_levels_locked(parent.peer_group, child_group, parent.sb, levels, level_count, visited);
    for (usize level_index = 0; level_index < level_count; ++level_index) {
        const auto level = levels[level_index];
        for (auto* link = g_mount_tables.next; link != &g_mount_tables; link = link->next) {
            auto* const table = lib::container_of(link, &MountTable::registry_link);
            if (!table->registered) {
                continue;
            }
            sync::IrqLockGuard guard(table->lock);
            const auto count = table->count;
            for (usize i = 0; i < count; ++i) {
                const auto& entry = table->entries[i];
                if (entry.peer_group != level.source_group || entry.sb != parent.sb) {
                    continue;
                }
                add_propagated_mount_locked(*table, entry, target_fs, child_fs_root, child_sb, child_root,
                                            child_mountpoint, entry.shared, level.child_group, level.child_master);
            }
        }
        discover_propagation_slave_levels_locked(level.source_group, level.child_group, parent.sb, levels, level_count,
                                                 visited);
    }
}

void remove_propagated_groups_locked(u32 root_group) {
    if (!root_group) {
        return;
    }
    PropagationGroupSet queue;
    queue.add(root_group);
    usize head = 0;
    while (head < queue.count) {
        const auto group = queue.groups[head++];
        for (auto* link = g_mount_tables.next; link != &g_mount_tables; link = link->next) {
            auto* const table = lib::container_of(link, &MountTable::registry_link);
            if (!table->registered) {
                continue;
            }
            Superblock* released[MINIOS_FS_VFS_MOUNT_LIMIT]{};
            usize released_count = 0;
            {
                sync::IrqLockGuard guard(table->lock);
                for (usize i = 0; i < table->count;) {
                    auto& entry = table->entries[i];
                    bool remove = entry.peer_group == group;
                    if (entry.master_group == group) {
                        (void)queue.add(entry.peer_group);
                        remove = true;
                    }
                    if (!remove) {
                        ++i;
                        continue;
                    }
                    release_mount_point(entry, released, released_count);
                    for (usize j = i + 1; j < table->count; ++j) {
                        memcpy(&table->entries[j - 1], &table->entries[j], sizeof(MountPoint));
                    }
                    --table->count;
                    clear_mount_point(table->entries[table->count]);
                }
            }
            for (usize i = 0; i < released_count; ++i) {
                queue_mount_for_release(released[i]);
            }
        }
    }
}

void propagate_unmount(const RemovedMountInfo& info) {
    if (!info.peer_group) {
        return;
    }
    sync::IrqLockGuard registry(g_mount_registry_lock);
    remove_propagated_groups_locked(info.peer_group);
}

void remember_propagation_group(u32 group, u32* groups, usize& count) {
    if (!group) {
        return;
    }
    for (usize i = 0; i < count; ++i) {
        if (groups[i] == group) {
            return;
        }
    }
    if (count < MINIOS_FS_VFS_MOUNT_LIMIT) {
        groups[count++] = group;
    }
}

void cleanup_dead_master_groups_locked(const u32* old_groups, usize old_count) {
    if (!old_count) {
        return;
    }
    bool alive[MINIOS_FS_VFS_MOUNT_LIMIT]{};
    for (auto* link = g_mount_tables.next; link != &g_mount_tables; link = link->next) {
        auto* const table = lib::container_of(link, &MountTable::registry_link);
        if (!table->registered) {
            continue;
        }
        sync::IrqLockGuard guard(table->lock);
        for (usize i = 0; i < table->count; ++i) {
            const auto& entry = table->entries[i];
            if (!entry.shared) {
                continue;
            }
            for (usize g = 0; g < old_count; ++g) {
                if (entry.peer_group == old_groups[g]) {
                    alive[g] = true;
                }
            }
        }
    }
    for (auto* link = g_mount_tables.next; link != &g_mount_tables; link = link->next) {
        auto* const table = lib::container_of(link, &MountTable::registry_link);
        if (!table->registered) {
            continue;
        }
        sync::IrqLockGuard guard(table->lock);
        for (usize i = 0; i < table->count; ++i) {
            auto& entry = table->entries[i];
            if (!entry.master_group) {
                continue;
            }
            for (usize g = 0; g < old_count; ++g) {
                if (!alive[g] && entry.master_group == old_groups[g]) {
                    entry.master_group = 0;
                    break;
                }
            }
        }
    }
}

void apply_propagation_change(MountPoint& entry, u8 requested, u32* old_groups, usize& old_group_count) {
    if (requested == MINIOS_FS_MOUNT_PROPAGATION_SHARED) {
        if (entry.shared) {
            entry.unbindable = false;
            return;
        }
        entry.unbindable = false;
        entry.shared = true;
        entry.peer_group = allocate_peer_group();
        return;
    }
    if (requested == MINIOS_FS_MOUNT_PROPAGATION_SLAVE) {
        if (!entry.shared) {
            return;
        }
        const auto old_group = entry.peer_group;
        remember_propagation_group(old_group, old_groups, old_group_count);
        entry.shared = false;
        entry.peer_group = allocate_peer_group();
        if (!entry.master_group) {
            entry.master_group = old_group;
        }
        entry.unbindable = false;
        return;
    }
    if (requested == MINIOS_FS_MOUNT_PROPAGATION_UNBINDABLE) {
        if (entry.unbindable) {
            return;
        }
        if (entry.shared) {
            remember_propagation_group(entry.peer_group, old_groups, old_group_count);
        }
        entry.shared = false;
        entry.master_group = 0;
        entry.unbindable = true;
        entry.peer_group = allocate_peer_group();
        return;
    }
    if (!entry.shared && !entry.unbindable) {
        if (!entry.master_group) {
            return;
        }
    }
    if (entry.shared) {
        remember_propagation_group(entry.peer_group, old_groups, old_group_count);
    }
    entry.shared = false;
    entry.master_group = 0;
    entry.unbindable = false;
    entry.peer_group = allocate_peer_group();
}

FileError resolve_existing_mount_path(const char* path, PathText& canonical, bool follow_final = true) {
    using enum FileError;
    if (!normalize_mount_path(path, canonical)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    {
        auto* const table = current_mount_table();
        sync::IrqLockGuard guard(table->lock);
        if (find_exact_mount_locked(*table, canonical.data()) != MINIOS_FS_VFS_MOUNT_LIMIT) {
            return MINIOS_FS_ERROR_NONE_CODE;
        }
    }
    FileError failure = MINIOS_FS_ERROR_MISSING_CODE;
    auto dentry = path_lookup(path, false, &failure, follow_final);
    if (!dentry) {
        return failure;
    }
    if (!follow_final) {
        const auto* const inode = dentry->inode.load();
        if (inode && inode->type == InodeType::MINIOS_FS_INODE_SYMLINK_TYPE) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
    }
    PathText resolved;
    if (!resolved.from_dentry(dentry.get())) {
        return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
    }
    return canonical.assign(resolved.data()) ? MINIOS_FS_ERROR_NONE_CODE : MINIOS_FS_ERROR_MEMORY_CODE;
}

FileError change_mount_propagation(const char* target, u64 flags) {
    using enum FileError;
    const auto shared = (flags & MINIOS_FS_MOUNT_SHARED_FLAG) != 0;
    const auto private_mount = (flags & MINIOS_FS_MOUNT_PRIVATE_FLAG) != 0;
    const auto slave = (flags & MINIOS_FS_MOUNT_SLAVE_FLAG) != 0;
    const auto unbindable = (flags & MINIOS_FS_MOUNT_UNBINDABLE_FLAG) != 0;
    const auto recursive = (flags & MINIOS_FS_MOUNT_REC_FLAG) != 0;
    const auto type_count = static_cast<u32>(shared) + static_cast<u32>(private_mount) + static_cast<u32>(slave) +
                            static_cast<u32>(unbindable);
    if (type_count != 1) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto allowed = MINIOS_FS_MOUNT_SHARED_FLAG | MINIOS_FS_MOUNT_PRIVATE_FLAG | MINIOS_FS_MOUNT_SLAVE_FLAG |
                         MINIOS_FS_MOUNT_UNBINDABLE_FLAG | MINIOS_FS_MOUNT_REC_FLAG;
    if ((flags & ~allowed) != 0) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    u8 requested = MINIOS_FS_MOUNT_PROPAGATION_PRIVATE;
    if (shared) {
        requested = MINIOS_FS_MOUNT_PROPAGATION_SHARED;
    } else if (slave) {
        requested = MINIOS_FS_MOUNT_PROPAGATION_SLAVE;
    } else if (unbindable) {
        requested = MINIOS_FS_MOUNT_PROPAGATION_UNBINDABLE;
    }
    PathWrite paths;
    PathText canonical;
    const auto resolved = resolve_existing_mount_path(target, canonical);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    auto* const table = current_mount_table();
    u32 old_groups[MINIOS_FS_VFS_MOUNT_LIMIT]{};
    usize old_group_count = 0;
    {
        sync::IrqLockGuard registry(g_mount_registry_lock);
        {
            sync::IrqLockGuard guard(table->lock);
            const auto index = find_exact_mount_locked(*table, canonical.data());
            if (index == MINIOS_FS_VFS_MOUNT_LIMIT) {
                return MINIOS_FS_ERROR_INVALID_CODE;
            }
            if (!recursive) {
                apply_propagation_change(table->entries[index], requested, old_groups, old_group_count);
            } else {
                for (usize i = 0; i < table->count; ++i) {
                    auto& entry = table->entries[i];
                    if (mount_path_in_subtree(entry.path, canonical.data())) {
                        apply_propagation_change(entry, requested, old_groups, old_group_count);
                    }
                }
            }
        }
        cleanup_dead_master_groups_locked(old_groups, old_group_count);
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError bind_mount(const char* source, const char* target, u64 flags) {
    using enum FileError;
    const auto recursive = (flags & MINIOS_FS_MOUNT_REC_FLAG) != 0;
    const auto allowed = MINIOS_FS_MOUNT_BIND_FLAG | MINIOS_FS_MOUNT_REC_FLAG;
    if ((flags & ~allowed) != 0) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (!source || !source[0]) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (!valid_path(source)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    PathWrite paths;
    PathText source_base;
    if (!normalize_mount_path(source, source_base)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    FileError failure = MINIOS_FS_ERROR_MISSING_CODE;
    auto source_dentry = path_lookup(source, false, &failure, true);
    if (!source_dentry) {
        return failure;
    }
    auto target_dentry = path_lookup(target, false, &failure, true);
    if (!target_dentry) {
        return failure;
    }
    const auto* const source_inode = source_dentry->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    const auto* const target_inode = target_dentry->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!source_inode) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (!target_inode) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    const auto source_is_dir = source_inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    const auto target_is_dir = target_inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    if (source_is_dir && !target_is_dir) {
        return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (!source_is_dir && target_is_dir) {
        return MINIOS_FS_ERROR_DIRECTORY_CODE;
    }
    if (!source_is_dir && source_inode->type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (recursive && !source_is_dir) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    PathText target_path;
    if (!target_path.from_dentry(target_dentry.get())) {
        return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
    }
    if (source_dentry.get() == target_dentry.get()) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    if (mount_path_matches_subtree(target_path.data(), source_base.data())) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    auto* const sb = source_inode->sb;
    if (!sb) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    auto* const table = current_mount_table();
    MountPropagationSnapshot parent;
    auto* const propagation_paths = new MountPropagationPaths();
    lib::ScopedOwner<MountPropagationPaths> paths_owner(propagation_paths);
    if (!propagation_paths) {
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    auto& parent_path = propagation_paths->parent;
    auto& target_fs = propagation_paths->target_fs;
    auto& source_fs = propagation_paths->source_fs;
    MountPropagationSnapshot source_props;
    bool shared = false;
    bool unbindable = false;
    u32 peer_group = 0;
    u32 master_group = 0;
    char* const mapped_path = recursive ? new char[abi::MINIOS_ABI_FILE_PATH_BYTES] : nullptr;
    lib::ScopedOwner<char> mapped_owner(mapped_path);
    if (recursive && !mapped_path) {
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    {
        sync::IrqLockGuard guard(table->lock);
        if (!capture_parent_propagation_locked(*table, target_path.data(), parent, parent_path, target_fs)) {
            return MINIOS_FS_ERROR_MEMORY_CODE;
        }
        auto* const containing = find_containing_mount_locked(*table, source_base.data());
        if (containing) {
            if (containing->unbindable) {
                return MINIOS_FS_ERROR_INVALID_CODE;
            }
            source_props.peer_group = containing->peer_group;
            source_props.master_group = containing->master_group;
            source_props.shared = containing->shared;
            source_props.unbindable = containing->unbindable;
            source_props.sb = containing->sb;
            source_props.root = containing->root;
            if (!mount_resolve_fs_path(containing->path, containing->fs_root, source_base.data(), source_fs)) {
                return MINIOS_FS_ERROR_MEMORY_CODE;
            }
        } else {
            source_fs.reset_root();
        }
        prepare_bind_mount_propagation(source_props, parent, shared, peer_group, master_group, unbindable);
        usize needed = 1;
        if (recursive) {
            const auto source_length = source_base.length();
            const auto target_length = target_path.length();
            for (usize i = 0; i < table->count; ++i) {
                const auto& entry = table->entries[i];
                if (!mount_path_is_descendant(entry.path, source_base.data())) {
                    continue;
                }
                const auto suffix_length = strlen(entry.path) - source_length;
                if (target_length + suffix_length >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
                    return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
                }
                memcpy(mapped_path, target_path.data(), target_length);
                memcpy(mapped_path + target_length, entry.path + source_length, suffix_length + 1);
                ++needed;
            }
            if (table->count + needed > MINIOS_FS_VFS_MOUNT_LIMIT) {
                return MINIOS_FS_ERROR_FULL_CODE;
            }
        }
        if (table->count >= MINIOS_FS_VFS_MOUNT_LIMIT) {
            return MINIOS_FS_ERROR_FULL_CODE;
        }
        auto id = reserve_mount_ids(needed);
        if (!id) {
            return MINIOS_FS_ERROR_FULL_CODE;
        }
        const auto original_count = table->count;
        if (!add_mount_entry_locked(*table, target_path.data(), source_fs.data(), sb, source_dentry.get(),
                                    target_dentry.get(), shared, peer_group, master_group, unbindable, id)) {
            return MINIOS_FS_ERROR_BUSY_CODE;
        }
        if (recursive) {
            const auto source_length = source_base.length();
            const auto target_length = target_path.length();
            for (usize i = 0; i < original_count; ++i) {
                const auto& entry = table->entries[i];
                if (!mount_path_is_descendant(entry.path, source_base.data())) {
                    continue;
                }
                const auto suffix_length = strlen(entry.path) - source_length;
                memcpy(mapped_path, target_path.data(), target_length);
                memcpy(mapped_path + target_length, entry.path + source_length, suffix_length + 1);
                const auto copy_group = entry.shared ? entry.peer_group : allocate_peer_group();
                ++id;
                (void)add_mount_entry_locked(*table, mapped_path, entry.fs_root, entry.sb, entry.root,
                                             entry.mountpoint_dentry, entry.shared, copy_group, entry.master_group,
                                             entry.unbindable, id);
            }
        }
    }
    if (parent.shared) {
        propagate_new_mount(table, parent_path.data(), target_fs.data(), sb, source_dentry.get(), source_fs.data(),
                            target_dentry.get(), parent, shared, peer_group, master_group);
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError move_mount(const char* source, const char* target, u64 flags) {
    using enum FileError;
    if ((flags & ~MINIOS_FS_MOUNT_MOVE_FLAG) != 0) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (!source || !source[0]) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (!valid_path(source)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    PathWrite paths;
    PathText source_path;
    const auto resolved_source = resolve_existing_mount_path(source, source_path);
    if (resolved_source != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved_source;
    }
    PathText target_path;
    if (!normalize_mount_path(target, target_path)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (strcmp(source_path.data(), "/") == 0) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    if (strcmp(source_path.data(), target_path.data()) == 0) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    if (mount_path_is_descendant(target_path.data(), source_path.data())) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (strcmp(target_path.data(), "/") == 0) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    FileError failure = MINIOS_FS_ERROR_MISSING_CODE;
    auto target_dentry = path_lookup(target, false, &failure, true);
    if (!target_dentry) {
        return failure;
    }
    const auto* const target_inode = target_dentry->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!target_inode) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (target_inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (target_dentry->mount_root) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    PathText target_resolved;
    if (!target_resolved.from_dentry(target_dentry.get())) {
        return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
    }
    if (!target_path.assign(target_resolved.data())) {
        return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
    }
    auto* const table = current_mount_table();
    char* const mapped_path = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
    lib::ScopedOwner<char> mapped_owner(mapped_path);
    if (!mapped_path) {
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    sync::IrqLockGuard guard(table->lock);
    const auto source_index = find_exact_mount_locked(*table, source_path.data());
    if (source_index == MINIOS_FS_VFS_MOUNT_LIMIT) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto source_length = source_path.length();
    const auto target_length = target_path.length();
    for (usize i = 0; i < table->count; ++i) {
        const auto& entry = table->entries[i];
        if (!mount_path_matches_subtree(entry.path, source_path.data())) {
            continue;
        }
        const auto is_source_root = strcmp(entry.path, source_path.data()) == 0;
        const auto suffix_length = strlen(entry.path) - source_length;
        if (target_length + suffix_length >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
            return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
        }
        memcpy(mapped_path, target_path.data(), target_length);
        memcpy(mapped_path + target_length, entry.path + source_length, suffix_length + 1);
        for (usize j = 0; j < table->count; ++j) {
            if (mount_path_matches_subtree(table->entries[j].path, source_path.data())) {
                continue;
            }
            if (strcmp(table->entries[j].path, mapped_path) == 0) {
                return MINIOS_FS_ERROR_BUSY_CODE;
            }
        }
        if (is_source_root && mount_table_has_path_locked(*table, target_path.data())) {
            return MINIOS_FS_ERROR_BUSY_CODE;
        }
    }
    const auto* const new_parent = find_containing_mount_locked(*table, target_path.data());
    if (!new_parent) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    table->entries[source_index].parent_id = new_parent->id;
    for (usize i = 0; i < table->count; ++i) {
        auto& entry = table->entries[i];
        if (!mount_path_matches_subtree(entry.path, source_path.data())) {
            continue;
        }
        const auto is_source_root = strcmp(entry.path, source_path.data()) == 0;
        const auto suffix_length = strlen(entry.path) - source_length;
        memcpy(mapped_path, target_path.data(), target_length);
        memcpy(mapped_path + target_length, entry.path + source_length, suffix_length + 1);
        strncpy(entry.path, mapped_path, sizeof(entry.path) - 1);
        entry.path[sizeof(entry.path) - 1] = '\0';
        if (!is_source_root) {
            continue;
        }
        entry.mountpoint_dentry = target_dentry.get();
        if (entry.root && entry.sb) {
            if (entry.root == entry.sb->root) {
                entry.root->parent = target_dentry->parent;
            }
        }
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

constexpr char MINIOS_FS_MOUNT_TMPFS_TYPE[] = "tmpfs";
constexpr char MINIOS_FS_MOUNT_RAMFS_TYPE[] = "ramfs";
constexpr char MINIOS_FS_MOUNT_OVERLAY_TYPE[] = "overlay";
constexpr char MINIOS_FS_MOUNT_CGROUP2_TYPE[] = "cgroup2";
constexpr char MINIOS_FS_MOUNT_CGROUP2_NSDELEGATE_KEY[] = "nsdelegate";
constexpr char MINIOS_FS_MOUNT_CGROUP2_LOCAL_EVENTS_KEY[] = "memory_localevents";
constexpr char MINIOS_FS_MOUNT_CGROUP2_RECURSIVE_PROTECTION_KEY[] = "memory_recursiveprot";
constexpr char MINIOS_FS_MOUNT_CGROUP2_LOCAL_PIDS_KEY[] = "pids_localevents";
constexpr char MINIOS_FS_MOUNT_CGROUP2_HUGETLB_KEY[] = "memory_hugetlb_accounting";
constexpr char MINIOS_FS_MOUNT_OVERLAY_LOWER_KEY[] = "lowerdir";
constexpr char MINIOS_FS_MOUNT_OVERLAY_LOWER_ADD_KEY[] = "lowerdir+";
constexpr char MINIOS_FS_MOUNT_OVERLAY_DATA_ADD_KEY[] = "datadir+";
constexpr char MINIOS_FS_MOUNT_OVERLAY_DEFAULT_PERMISSIONS_KEY[] = "default_permissions";
constexpr char MINIOS_FS_MOUNT_OVERLAY_UPPER_KEY[] = "upperdir";
constexpr char MINIOS_FS_MOUNT_OVERLAY_WORK_KEY[] = "workdir";
constexpr char MINIOS_FS_MOUNT_OVERLAY_USERXATTR_KEY[] = "userxattr";
constexpr char MINIOS_FS_MOUNT_OVERLAY_VERITY_KEY[] = "verity";
constexpr char MINIOS_FS_MOUNT_OVERLAY_INDEX_KEY[] = "index";
constexpr char MINIOS_FS_MOUNT_OVERLAY_NFS_EXPORT_KEY[] = "nfs_export";
constexpr char MINIOS_FS_MOUNT_OVERLAY_UUID_KEY[] = "uuid";
constexpr char MINIOS_FS_MOUNT_OVERLAY_XINO_KEY[] = "xino";
constexpr char MINIOS_FS_MOUNT_OVERLAY_VOLATILE_KEY[] = "volatile";

FileError parse_cgroup2_mount_options(const char* data, u32& options);

FileError remount_mount(const char* target, const char* fs_type, u64 flags, const char* data) {
    using enum FileError;
    const auto stored_flags = flags & MINIOS_FS_MOUNT_STORED_MASK;
    const auto allowed = MINIOS_FS_MOUNT_STORED_MASK | MINIOS_FS_MOUNT_REMOUNT_FLAG;
    if ((flags & ~allowed) != 0) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (fs_type && fs_type[0] && strcmp(fs_type, detail::MINIOS_FS_HUGETLB_MOUNT_TYPE)) {
        if (strcmp(fs_type, MINIOS_FS_MOUNT_TMPFS_TYPE) != 0) {
            if (strcmp(fs_type, MINIOS_FS_MOUNT_RAMFS_TYPE) != 0) {
                if (strcmp(fs_type, MINIOS_FS_MOUNT_OVERLAY_TYPE) != 0) {
                    if (strcmp(fs_type, MINIOS_FS_MOUNT_CGROUP2_TYPE) != 0) {
                        return MINIOS_FS_ERROR_INVALID_CODE;
                    }
                }
            }
        }
    }
    PathWrite paths;
    PathText target_path;
    const auto resolved = resolve_existing_mount_path(target, target_path);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    auto* const table = current_mount_table();
    sync::IrqLockGuard guard(table->lock);
    const auto index = find_exact_mount_locked(*table, target_path.data());
    if (index == MINIOS_FS_VFS_MOUNT_LIMIT) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    auto* const sb = table->entries[index].sb;
    const auto is_cgroup2 = (!fs_type || !fs_type[0] || strcmp(fs_type, MINIOS_FS_MOUNT_CGROUP2_TYPE) == 0) && sb &&
                            strcmp(sb->fs_type, MINIOS_FS_MOUNT_CGROUP2_TYPE) == 0;
    if (is_cgroup2) {
        u32 options = 0;
        if (parse_cgroup2_mount_options(data, options) != MINIOS_FS_ERROR_NONE_CODE) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        auto* const task = sched::current();
        if (proc::container::task_cgroup_namespace(task) == proc::container::root_cgroup_namespace()) {
            proc::container::set_cgroup_mount_flags(options);
        }
    }
    if (sb) {
        sb->mount_flags.store(stored_flags);
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError resolve_new_mount_target(const char* target, PathText& target_path, DentryRef& mp) {
    using enum FileError;
    FileError failure = MINIOS_FS_ERROR_MISSING_CODE;
    mp = path_lookup(target, false, &failure, true);
    if (!mp) {
        return failure;
    }
    const auto* const directory = mp->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!directory) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (directory->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (!target_path.from_dentry(mp.get())) {
        return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError lookup_mount_directory(const char* path, DentryRef& directory) {
    using enum FileError;
    FileError failure = MINIOS_FS_ERROR_MISSING_CODE;
    directory = path_lookup(path, false, &failure, true);
    if (!directory) {
        return failure;
    }
    auto* const inode = directory->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!inode) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError mount_attach_superblock(PathText& target_path, DentryRef& mp, Superblock* sb, u64 stored_flags) {
    using enum FileError;
    auto* const table = current_mount_table();
    auto* const propagation_paths = new MountPropagationPaths();
    lib::ScopedOwner<MountPropagationPaths> paths_owner(propagation_paths);
    if (!propagation_paths) {
        release_private_tree(sb);
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    MountPropagationSnapshot parent;
    bool shared = false;
    bool unbindable = false;
    u32 peer_group = 0;
    u32 master_group = 0;
    auto& parent_path = propagation_paths->parent;
    auto& target_fs = propagation_paths->target_fs;
    auto result = MINIOS_FS_ERROR_NONE_CODE;
    {
        sync::IrqLockGuard guard(table->lock);
        if (table->count >= MINIOS_FS_VFS_MOUNT_LIMIT) {
            result = MINIOS_FS_ERROR_FULL_CODE;
        } else if (!capture_parent_propagation_locked(*table, target_path.data(), parent, parent_path, target_fs)) {
            result = MINIOS_FS_ERROR_MEMORY_CODE;
        } else {
            prepare_new_mount_propagation(parent, shared, peer_group, master_group, unbindable);
        }
    }
    if (result != MINIOS_FS_ERROR_NONE_CODE) {
        release_private_tree(sb);
        return result;
    }
    sb->mount_flags.store(stored_flags);
    mark_mount_root(sb->root);
    sb->root->parent = mp->parent;
    bool added = false;
    {
        sync::IrqLockGuard guard(table->lock);
        added = add_mount_entry_locked(*table, target_path.data(), "/", sb, sb->root, mp.get(), shared, peer_group,
                                       master_group, unbindable);
    }
    if (!added) {
        release_private_tree(sb);
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    if (parent.shared) {
        propagate_new_mount(table, parent_path.data(), target_fs.data(), sb, sb->root, "/", mp.get(), parent, shared,
                            peer_group, master_group);
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

bool overlay_option_key(const char* token, usize length, const char* key) {
    return strlen(key) == length && strncmp(token, key, length) == 0;
}

struct OverlayMountOptions {
    PathText lower[MINIOS_FS_OVERLAY_LOWER_LIMIT];
    usize lower_count = 0;
    usize data_lower_start = MINIOS_FS_OVERLAY_LOWER_LIMIT;
    PathText upper;
    PathText work;
    bool userxattr = false;
    bool metacopy = false;
    bool metacopy_explicit = false;
    bool index = false;
    bool index_explicit = false;
    bool nfs_export = false;
    bool nfs_export_explicit = false;
    bool mount_volatile = false;
    bool default_permissions = false;
    bool redirect_explicit = false;
    bool verity_explicit = false;
    OverlayRedirectMode redirect = OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_OFF;
    OverlayVerityMode verity = OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF;
    OverlayUuidMode uuid = OverlayUuidMode::MINIOS_FS_OVERLAY_UUID_AUTO;
    OverlayXinoMode xino = OverlayXinoMode::MINIOS_FS_OVERLAY_XINO_AUTO;
};

constexpr char MINIOS_FS_VFS_OVERLAY_WORK_DIR_NAME[] = "work";
constexpr char MINIOS_FS_VFS_OVERLAY_INCOMPAT_DIR_NAME[] = "incompat";
constexpr char MINIOS_FS_VFS_OVERLAY_INDEX_DIR_NAME[] = "index";

bool overlay_workdir_entry_allowed(const OverlayMountOptions& options, const char* name) {
    return options.index && strcmp(name, MINIOS_FS_VFS_OVERLAY_INDEX_DIR_NAME) == 0;
}

// 递归清除 workdir/work 下遗留的临时项。非空 incompat 表示不兼容特性，
// 必须拒绝挂载；其余对象清理后再由 overlay 创建新的工作目录。
bool cleanup_overlay_work_path(const char* path, usize level, bool incompat) {
    using enum FileError;
    FileError failure{};
    auto* const inode = lookup_inode(path, &failure, false);
    if (!inode) {
        return failure == MINIOS_FS_ERROR_MISSING_CODE;
    }
    const auto is_directory = inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    inode_put_ref(inode);
    if (!is_directory) {
        return unlink_path(path, false) == MINIOS_FS_ERROR_NONE_CODE;
    }
    DirEntryInfo entry{};
    for (;;) {
        const auto count = readdir(path, &entry, 1, 0);
        if (count < 0) {
            return false;
        }
        if (!count) {
            break;
        }
        if (incompat) {
            return false;
        }
        PathText child;
        if (!child.assign(path) || !child.append(entry.name)) {
            return false;
        }
        const bool child_incompat = level == 0 && strcmp(entry.name, MINIOS_FS_VFS_OVERLAY_INCOMPAT_DIR_NAME) == 0;
        if (!cleanup_overlay_work_path(child.data(), level + 1, child_incompat)) {
            return false;
        }
    }
    return unlink_path(path, true) == MINIOS_FS_ERROR_NONE_CODE;
}

bool overlay_bool_value(const char* value, usize length, bool& enabled) {
    if (length == 2 && strncmp(value, "on", length) == 0) {
        enabled = true;
        return true;
    }
    if (length == 3 && strncmp(value, "off", length) == 0) {
        enabled = false;
        return true;
    }
    if (length == 1 && value[0] == '1') {
        enabled = true;
        return true;
    }
    if (length == 1 && value[0] == '0') {
        enabled = false;
        return true;
    }
    if (length == 3 && strncmp(value, "yes", length) == 0) {
        enabled = true;
        return true;
    }
    if (length == 2 && strncmp(value, "no", length) == 0) {
        enabled = false;
        return true;
    }
    return false;
}

bool overlay_redirect_value(const char* value, usize length, OverlayRedirectMode& mode) {
    if (length == 2 && strncmp(value, "on", length) == 0) {
        mode = OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_ON;
        return true;
    }
    if (length == 3 && strncmp(value, "off", length) == 0) {
        mode = OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_OFF;
        return true;
    }
    if (length == 6 && strncmp(value, "follow", length) == 0) {
        mode = OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_FOLLOW;
        return true;
    }
    if (length == 8 && strncmp(value, "nofollow", length) == 0) {
        mode = OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_NOFOLLOW;
        return true;
    }
    if (length == 10 && strncmp(value, "followdata", length) == 0) {
        mode = OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_FOLLOW_DATA;
        return true;
    }
    bool bool_mode = false;
    if (!overlay_bool_value(value, length, bool_mode)) {
        return false;
    }
    mode = bool_mode ? OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_ON
                     : OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_OFF;
    return true;
}

bool overlay_verity_value(const char* value, usize length, OverlayVerityMode& mode) {
    if (length == 3 && strncmp(value, "off", length) == 0) {
        mode = OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF;
        return true;
    }
    if (length == 2 && strncmp(value, "on", length) == 0) {
        mode = OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_ON;
        return true;
    }
    if (length == 7 && strncmp(value, "require", length) == 0) {
        mode = OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_REQUIRE;
        return true;
    }
    return false;
}

bool overlay_uuid_value(const char* value, usize length, OverlayUuidMode& mode) {
    if (length == 3 && strncmp(value, "off", length) == 0) {
        mode = OverlayUuidMode::MINIOS_FS_OVERLAY_UUID_OFF;
        return true;
    }
    if (length == 4 && strncmp(value, "null", length) == 0) {
        mode = OverlayUuidMode::MINIOS_FS_OVERLAY_UUID_NULL;
        return true;
    }
    if (length == 4 && strncmp(value, "auto", length) == 0) {
        mode = OverlayUuidMode::MINIOS_FS_OVERLAY_UUID_AUTO;
        return true;
    }
    if (length == 2 && strncmp(value, "on", length) == 0) {
        mode = OverlayUuidMode::MINIOS_FS_OVERLAY_UUID_ON;
        return true;
    }
    return false;
}

bool overlay_xino_value(const char* value, usize length, OverlayXinoMode& mode) {
    if (length == 3 && strncmp(value, "off", length) == 0) {
        mode = OverlayXinoMode::MINIOS_FS_OVERLAY_XINO_OFF;
        return true;
    }
    if (length == 4 && strncmp(value, "auto", length) == 0) {
        mode = OverlayXinoMode::MINIOS_FS_OVERLAY_XINO_AUTO;
        return true;
    }
    if (length == 2 && strncmp(value, "on", length) == 0) {
        mode = OverlayXinoMode::MINIOS_FS_OVERLAY_XINO_ON;
        return true;
    }
    return false;
}

bool assign_overlay_path(PathText& target, const char* value, usize length, bool& present) {
    if (present) {
        return false;
    }
    if (!length) {
        return false;
    }
    if (length >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return false;
    }
    if (value[0] != '/') {
        return false;
    }
    if (!target.assign_range(value, length)) {
        return false;
    }
    if (!valid_path(target.data())) {
        return false;
    }
    present = true;
    return true;
}

bool append_overlay_lower(OverlayMountOptions& options, const char* value, usize length) {
    if (!length) {
        return false;
    }
    usize start = 0;
    bool data_only = false;
    for (usize i = 0; i <= length; ++i) {
        if (i != length && value[i] != ':') {
            continue;
        }
        if (i == start) {
            return false;
        }
        if (options.lower_count >= MINIOS_FS_OVERLAY_LOWER_LIMIT) {
            return false;
        }
        auto present = false;
        auto& target = options.lower[options.lower_count];
        if (!assign_overlay_path(target, value + start, i - start, present) || !present) {
            return false;
        }
        ++options.lower_count;
        if (data_only && options.data_lower_start == MINIOS_FS_OVERLAY_LOWER_LIMIT) {
            options.data_lower_start = options.lower_count - 1;
        }
        if (i == length) {
            break;
        }
        if (i + 1 < length && value[i + 1] == ':') {
            data_only = true;
            if (options.data_lower_start == MINIOS_FS_OVERLAY_LOWER_LIMIT) {
                options.data_lower_start = options.lower_count;
            }
            ++i;
        } else if (data_only) {
            return false;
        }
        start = i + 1;
    }
    if (options.lower_count == 0) {
        return false;
    }
    if (options.data_lower_start == 0) {
        return false;
    }
    return true;
}

bool append_overlay_single_layer(OverlayMountOptions& options, const char* value, usize length, bool data_only) {
    if (!length || options.lower_count >= MINIOS_FS_OVERLAY_LOWER_LIMIT) {
        return false;
    }
    if (data_only && options.lower_count == 0) {
        return false;
    }
    auto present = false;
    auto& target = options.lower[options.lower_count];
    if (!assign_overlay_path(target, value, length, present) || !present) {
        return false;
    }
    if (data_only && options.data_lower_start == MINIOS_FS_OVERLAY_LOWER_LIMIT) {
        options.data_lower_start = options.lower_count;
    }
    ++options.lower_count;
    return true;
}

bool parse_overlay_options(const char* data, OverlayMountOptions& options) {
    if (!data || !data[0]) {
        return false;
    }
    bool have_lower = false;
    bool have_upper = false;
    bool have_work = false;
    bool have_userxattr = false;
    bool have_metacopy = false;
    bool have_index = false;
    bool have_nfs_export = false;
    bool have_mount_volatile = false;
    bool have_default_permissions = false;
    bool have_lower_plus = false;
    bool have_datadir_plus = false;
    bool have_uuid = false;
    bool have_xino = false;
    bool have_redirect = false;
    bool have_verity = false;
    const char* cursor = data;
    while (*cursor) {
        const char* end = cursor;
        while (*end && *end != ',') {
            ++end;
        }
        const char* equals = cursor;
        while (equals < end && *equals != '=') {
            ++equals;
        }
        const auto MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH = static_cast<usize>(equals - cursor);
        if (overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, MINIOS_FS_MOUNT_OVERLAY_USERXATTR_KEY) &&
            equals == end) {
            if (have_userxattr) {
                return false;
            }
            options.userxattr = true;
            have_userxattr = true;
        } else if (equals < end && overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, "metacopy")) {
            if (have_metacopy) {
                return false;
            }
            if (!overlay_bool_value(equals + 1, static_cast<usize>(end - equals - 1), options.metacopy)) {
                return false;
            }
            options.metacopy_explicit = true;
            have_metacopy = true;
        } else if (equals < end &&
                   overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, MINIOS_FS_MOUNT_OVERLAY_INDEX_KEY)) {
            if (have_index) {
                return false;
            }
            if (!overlay_bool_value(equals + 1, static_cast<usize>(end - equals - 1), options.index)) {
                return false;
            }
            options.index_explicit = true;
            have_index = true;
        } else if (equals < end && overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH,
                                                      MINIOS_FS_MOUNT_OVERLAY_NFS_EXPORT_KEY)) {
            if (have_nfs_export) {
                return false;
            }
            if (!overlay_bool_value(equals + 1, static_cast<usize>(end - equals - 1), options.nfs_export)) {
                return false;
            }
            options.nfs_export_explicit = true;
            have_nfs_export = true;
        } else if (equals < end && overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, "redirect_dir")) {
            if (have_redirect) {
                return false;
            }
            if (!overlay_redirect_value(equals + 1, static_cast<usize>(end - equals - 1), options.redirect)) {
                return false;
            }
            options.redirect_explicit = true;
            have_redirect = true;
        } else if (equals < end && overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH,
                                                      MINIOS_FS_MOUNT_OVERLAY_VERITY_KEY)) {
            if (have_verity) {
                return false;
            }
            if (!overlay_verity_value(equals + 1, static_cast<usize>(end - equals - 1), options.verity)) {
                return false;
            }
            options.verity_explicit = true;
            have_verity = true;
        } else if (equals == end && overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH,
                                                       MINIOS_FS_MOUNT_OVERLAY_VOLATILE_KEY)) {
            if (have_mount_volatile) {
                return false;
            }
            options.mount_volatile = true;
            have_mount_volatile = true;
        } else if (equals == end && overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH,
                                                       MINIOS_FS_MOUNT_OVERLAY_DEFAULT_PERMISSIONS_KEY)) {
            if (have_default_permissions) {
                return false;
            }
            options.default_permissions = true;
            have_default_permissions = true;
        } else if (equals < end && overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH,
                                                      MINIOS_FS_MOUNT_OVERLAY_LOWER_ADD_KEY)) {
            if (have_lower) {
                return false;
            }
            if (options.data_lower_start < options.lower_count) {
                return false;
            }
            if (!append_overlay_single_layer(options, equals + 1, static_cast<usize>(end - equals - 1), false)) {
                return false;
            }
            have_lower_plus = true;
        } else if (equals < end && overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH,
                                                      MINIOS_FS_MOUNT_OVERLAY_DATA_ADD_KEY)) {
            if (have_lower) {
                return false;
            }
            if (!append_overlay_single_layer(options, equals + 1, static_cast<usize>(end - equals - 1), true)) {
                return false;
            }
            have_datadir_plus = true;
        } else if (equals < end &&
                   overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, MINIOS_FS_MOUNT_OVERLAY_UUID_KEY)) {
            if (have_uuid) {
                return false;
            }
            if (!overlay_uuid_value(equals + 1, static_cast<usize>(end - equals - 1), options.uuid)) {
                return false;
            }
            have_uuid = true;
        } else if (equals < end &&
                   overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, MINIOS_FS_MOUNT_OVERLAY_XINO_KEY)) {
            if (have_xino) {
                return false;
            }
            if (!overlay_xino_value(equals + 1, static_cast<usize>(end - equals - 1), options.xino)) {
                return false;
            }
            have_xino = true;
        } else if (equals < end &&
                   overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, MINIOS_FS_MOUNT_OVERLAY_LOWER_KEY)) {
            if (have_lower) {
                return false;
            }
            if (have_lower_plus || have_datadir_plus) {
                options.lower_count = 0;
                options.data_lower_start = MINIOS_FS_OVERLAY_LOWER_LIMIT;
                have_lower_plus = false;
                have_datadir_plus = false;
            }
            if (!append_overlay_lower(options, equals + 1, static_cast<usize>(end - equals - 1))) {
                return false;
            }
            have_lower = true;
        } else if (equals < end &&
                   overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, MINIOS_FS_MOUNT_OVERLAY_UPPER_KEY)) {
            if (!assign_overlay_path(options.upper, equals + 1, static_cast<usize>(end - equals - 1), have_upper)) {
                return false;
            }
        } else if (equals < end &&
                   overlay_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, MINIOS_FS_MOUNT_OVERLAY_WORK_KEY)) {
            if (!assign_overlay_path(options.work, equals + 1, static_cast<usize>(end - equals - 1), have_work)) {
                return false;
            }
        } else {
            return false;
        }
        cursor = end;
        if (*cursor == ',') {
            ++cursor;
            if (!*cursor) {
                return false;
            }
        }
    }
    if (options.lower_count == 0 || !have_upper) {
        return false;
    }
    if (!have_work) {
        return false;
    }
    const auto has_data_only = options.data_lower_start < options.lower_count;
    if (options.verity != OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF && options.metacopy_explicit) {
        if (!options.metacopy) {
            return false;
        }
    }
    if (options.verity != OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF && !options.metacopy) {
        if (options.metacopy_explicit) {
            return false;
        }
        options.metacopy = true;
    }
    if (has_data_only) {
        if (!options.metacopy) {
            return false;
        }
        if (!options.redirect_explicit) {
            options.redirect = OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_FOLLOW_DATA;
        }
        if (options.redirect == OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_OFF ||
            options.redirect == OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_NOFOLLOW) {
            return false;
        }
    } else {
        if (options.verity != OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF && !options.metacopy) {
            options.metacopy = true;
        }
        if (options.metacopy && options.redirect != OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_ON) {
            if (options.metacopy_explicit && options.redirect_explicit) {
                return false;
            }
            if (options.verity != OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF && options.redirect_explicit) {
                return false;
            }
            if (options.redirect_explicit) {
                return false;
            }
            options.redirect = OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_ON;
        }
    }
    if (options.verity != OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF && options.redirect_explicit) {
        if (options.redirect != OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_ON) {
            return false;
        }
    }
    if (options.nfs_export && !options.index) {
        if (options.nfs_export_explicit && options.index_explicit) {
            return false;
        }
        if (options.index_explicit) {
            options.nfs_export = false;
        } else {
            options.index = true;
        }
    }
    if (options.nfs_export && options.metacopy) {
        if (options.nfs_export_explicit && options.metacopy_explicit) {
            return false;
        }
        if (options.metacopy_explicit || options.verity != OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF) {
            options.nfs_export = false;
        } else {
            options.metacopy = false;
        }
    }
    if (options.redirect == OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_FOLLOW_DATA && !has_data_only) {
        return false;
    }
    if (options.metacopy && options.redirect != OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_ON) {
        if (!has_data_only) {
            return false;
        }
        if (options.redirect != OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_FOLLOW_DATA &&
            options.redirect != OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_FOLLOW) {
            return false;
        }
    }
    if (options.userxattr) {
        if (options.metacopy && options.metacopy_explicit) {
            return false;
        }
        if (options.redirect != OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_OFF &&
            options.redirect != OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_FOLLOW_DATA) {
            return false;
        }
        if (options.verity != OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF) {
            return false;
        }
    }
    if (has_data_only && !options.metacopy) {
        return false;
    }
    return true;
}

bool tmpfs_option_key(const char* token, usize length, const char* key) {
    return strlen(key) == length && strncmp(token, key, length) == 0;
}

bool parse_unsigned_token(const char* text, usize length, u32 base, u32 maximum, u32& out) {
    if (!text || !length) {
        return false;
    }
    u64 value = 0;
    for (usize i = 0; i < length; ++i) {
        const char ch = text[i];
        if (ch < '0' || ch > '9') {
            return false;
        }
        const auto digit = static_cast<u32>(ch - '0');
        if (digit >= base) {
            return false;
        }
        value = value * base + digit;
        if (value > maximum) {
            return false;
        }
    }
    out = static_cast<u32>(value);
    return true;
}

constexpr u64 MINIOS_FS_TMPFS_SIZE_KIB_SHIFT = 10;
constexpr u64 MINIOS_FS_TMPFS_SIZE_MIB_SHIFT = 20;
constexpr u64 MINIOS_FS_TMPFS_SIZE_GIB_SHIFT = 30;
constexpr u64 MINIOS_FS_TMPFS_SIZE_TIB_SHIFT = 40;
constexpr u64 MINIOS_FS_TMPFS_SIZE_PIB_SHIFT = 50;
constexpr u64 MINIOS_FS_TMPFS_SIZE_EIB_SHIFT = 60;
constexpr u64 MINIOS_FS_TMPFS_SIZE_PERCENT_DIVISOR = 100;
constexpr u32 MINIOS_FS_TMPFS_SIZE_DECIMAL_BASE = 10;
constexpr u32 MINIOS_FS_TMPFS_SIZE_OCTAL_BASE = 8;
constexpr u32 MINIOS_FS_TMPFS_SIZE_HEX_BASE = 16;

bool tmpfs_size_digit(char ch, u32 base, u32& digit) {
    u32 value = 0;
    if (ch >= '0' && ch <= '9') {
        value = static_cast<u32>(ch - '0');
    } else if (ch >= 'a' && ch <= 'f') {
        value = static_cast<u32>(ch - 'a') + MINIOS_FS_TMPFS_SIZE_DECIMAL_BASE;
    } else if (ch >= 'A' && ch <= 'F') {
        value = static_cast<u32>(ch - 'A') + MINIOS_FS_TMPFS_SIZE_DECIMAL_BASE;
    } else {
        return false;
    }
    if (value >= base) {
        return false;
    }
    digit = value;
    return true;
}

u64 tmpfs_size_suffix_shift(char ch) {
    if (ch == 'k' || ch == 'K') {
        return MINIOS_FS_TMPFS_SIZE_KIB_SHIFT;
    }
    if (ch == 'm' || ch == 'M') {
        return MINIOS_FS_TMPFS_SIZE_MIB_SHIFT;
    }
    if (ch == 'g' || ch == 'G') {
        return MINIOS_FS_TMPFS_SIZE_GIB_SHIFT;
    }
    if (ch == 't' || ch == 'T') {
        return MINIOS_FS_TMPFS_SIZE_TIB_SHIFT;
    }
    if (ch == 'p' || ch == 'P') {
        return MINIOS_FS_TMPFS_SIZE_PIB_SHIFT;
    }
    if (ch == 'e' || ch == 'E') {
        return MINIOS_FS_TMPFS_SIZE_EIB_SHIFT;
    }
    return 0;
}

bool parse_tmpfs_number(const char* text, usize length, u64& value, bool& percent) {
    if (!text || !length) {
        return false;
    }
    usize cursor = 0;
    auto base = MINIOS_FS_TMPFS_SIZE_DECIMAL_BASE;
    if (length > 1 && text[0] == '0') {
        if (text[1] == 'x' || text[1] == 'X') {
            base = MINIOS_FS_TMPFS_SIZE_HEX_BASE;
            cursor = 2;
        } else {
            base = MINIOS_FS_TMPFS_SIZE_OCTAL_BASE;
        }
    }
    u64 parsed = 0;
    bool any_digit = false;
    while (cursor < length) {
        u32 digit = 0;
        if (!tmpfs_size_digit(text[cursor], base, digit)) {
            break;
        }
        if (parsed > (UINT64_MAX - digit) / base) {
            return false;
        }
        parsed = parsed * base + digit;
        any_digit = true;
        ++cursor;
    }
    if (!any_digit) {
        return false;
    }
    if (cursor < length) {
        const auto shift = tmpfs_size_suffix_shift(text[cursor]);
        if (shift > 0) {
            if (parsed > (UINT64_MAX >> shift)) {
                return false;
            }
            parsed <<= shift;
            ++cursor;
        }
    }
    percent = false;
    if (cursor < length && text[cursor] == '%') {
        percent = true;
        ++cursor;
    }
    if (cursor != length) {
        return false;
    }
    value = parsed;
    return true;
}

bool parse_tmpfs_size(const char* text, usize length, u64& out_pages) {
    u64 value = 0;
    bool percent = false;
    if (!parse_tmpfs_number(text, length, value, percent)) {
        return false;
    }
    if (!percent) {
        auto pages = value / mm::MINIOS_MM_PAGE_SIZE_BYTES;
        if (value % mm::MINIOS_MM_PAGE_SIZE_BYTES != 0) {
            ++pages;
        }
        out_pages = pages;
        return true;
    }
    const auto total_pages = mm::buddy::stats().managed_pages;
    const auto whole = value / MINIOS_FS_TMPFS_SIZE_PERCENT_DIVISOR;
    const auto remainder = value % MINIOS_FS_TMPFS_SIZE_PERCENT_DIVISOR;
    if (total_pages != 0 && whole > UINT64_MAX / total_pages) {
        return false;
    }
    if (remainder != 0 && total_pages > UINT64_MAX / remainder) {
        return false;
    }
    auto pages = whole * total_pages;
    const auto scaled = remainder * total_pages;
    const auto extra = scaled / MINIOS_FS_TMPFS_SIZE_PERCENT_DIVISOR;
    const auto fraction = scaled % MINIOS_FS_TMPFS_SIZE_PERCENT_DIVISOR;
    if (pages > UINT64_MAX - extra) {
        return false;
    }
    pages += extra;
    if (fraction != 0) {
        if (pages == UINT64_MAX) {
            return false;
        }
        ++pages;
    }
    out_pages = pages;
    return true;
}
bool parse_tmpfs_node(const char* text, usize length) {
    if (!text || !length) {
        return false;
    }
    u32 value = 0;
    for (usize i = 0; i < length; ++i) {
        if (text[i] < '0' || text[i] > '9') {
            return false;
        }
        value = value * MINIOS_FS_TMPFS_SIZE_DECIMAL_BASE + static_cast<u32>(text[i] - '0');
        if (value > 0) {
            return false;
        }
    }
    return true;
}

bool parse_tmpfs_node_list(const char* text, usize length) {
    if (!text || !length) {
        return false;
    }
    usize cursor = 0;
    while (cursor < length) {
        usize end = cursor;
        while (end < length && text[end] != ',') {
            ++end;
        }
        if (end == cursor) {
            return false;
        }
        const auto* const item = text + cursor;
        const auto item_length = end - cursor;
        usize dash = 0;
        while (dash < item_length && item[dash] != '-') {
            ++dash;
        }
        if (dash == item_length) {
            if (!parse_tmpfs_node(item, item_length)) {
                return false;
            }
        } else {
            const auto first_length = dash;
            const auto second_length = item_length - dash - 1;
            if (!parse_tmpfs_node(item, first_length) || !parse_tmpfs_node(item + dash + 1, second_length)) {
                return false;
            }
        }
        cursor = end;
        if (cursor < length) {
            ++cursor;
        }
    }
    return true;
}

bool parse_tmpfs_huge_policy(const char* value, usize length, TmpfsHugePolicy& policy) {
    if (tmpfs_option_key(value, length, "never")) {
        policy = TmpfsHugePolicy::MINIOS_FS_TMPFS_HUGE_NEVER;
        return true;
    }
    if (tmpfs_option_key(value, length, "always")) {
        policy = TmpfsHugePolicy::MINIOS_FS_TMPFS_HUGE_ALWAYS;
        return true;
    }
    if (tmpfs_option_key(value, length, "within_size")) {
        policy = TmpfsHugePolicy::MINIOS_FS_TMPFS_HUGE_WITHIN_SIZE;
        return true;
    }
    if (tmpfs_option_key(value, length, "advise")) {
        policy = TmpfsHugePolicy::MINIOS_FS_TMPFS_HUGE_ADVISE;
        return true;
    }
    return false;
}

bool parse_tmpfs_mpol_policy(const char* value, usize length, TmpfsMpolPolicy& policy) {
    if (tmpfs_option_key(value, length, "default")) {
        policy = TmpfsMpolPolicy::MINIOS_FS_TMPFS_MPOL_DEFAULT;
        return true;
    }
    if (tmpfs_option_key(value, length, "local")) {
        policy = TmpfsMpolPolicy::MINIOS_FS_TMPFS_MPOL_LOCAL;
        return true;
    }
    if (tmpfs_option_key(value, length, "interleave")) {
        policy = TmpfsMpolPolicy::MINIOS_FS_TMPFS_MPOL_INTERLEAVE;
        return true;
    }
    constexpr usize MINIOS_FS_TMPFS_MPOL_PREFER_PREFIX_LENGTH = 7;
    constexpr usize MINIOS_FS_TMPFS_MPOL_BIND_PREFIX_LENGTH = 5;
    constexpr usize MINIOS_FS_TMPFS_MPOL_INTERLEAVE_PREFIX_LENGTH = 11;
    if (length > MINIOS_FS_TMPFS_MPOL_PREFER_PREFIX_LENGTH &&
        memcmp(value, "prefer:", MINIOS_FS_TMPFS_MPOL_PREFER_PREFIX_LENGTH) == 0) {
        if (!parse_tmpfs_node(value + MINIOS_FS_TMPFS_MPOL_PREFER_PREFIX_LENGTH,
                              length - MINIOS_FS_TMPFS_MPOL_PREFER_PREFIX_LENGTH)) {
            return false;
        }
        policy = TmpfsMpolPolicy::MINIOS_FS_TMPFS_MPOL_PREFER;
        return true;
    }
    if (length > MINIOS_FS_TMPFS_MPOL_BIND_PREFIX_LENGTH &&
        memcmp(value, "bind:", MINIOS_FS_TMPFS_MPOL_BIND_PREFIX_LENGTH) == 0) {
        if (!parse_tmpfs_node_list(value + MINIOS_FS_TMPFS_MPOL_BIND_PREFIX_LENGTH,
                                   length - MINIOS_FS_TMPFS_MPOL_BIND_PREFIX_LENGTH)) {
            return false;
        }
        policy = TmpfsMpolPolicy::MINIOS_FS_TMPFS_MPOL_BIND;
        return true;
    }
    if (length > MINIOS_FS_TMPFS_MPOL_INTERLEAVE_PREFIX_LENGTH &&
        memcmp(value, "interleave:", MINIOS_FS_TMPFS_MPOL_INTERLEAVE_PREFIX_LENGTH) == 0) {
        if (!parse_tmpfs_node_list(value + MINIOS_FS_TMPFS_MPOL_INTERLEAVE_PREFIX_LENGTH,
                                   length - MINIOS_FS_TMPFS_MPOL_INTERLEAVE_PREFIX_LENGTH)) {
            return false;
        }
        policy = TmpfsMpolPolicy::MINIOS_FS_TMPFS_MPOL_INTERLEAVE;
        return true;
    }
    return false;
}

bool parse_hugetlb_option(const char* key, usize key_bytes, const char* value, usize length, u64 persistent,
                          TmpfsMountConfig& config) {
    constexpr char MINIOS_FS_HUGETLB_PAGE_SIZE_KEY[] = "pagesize";
    constexpr char MINIOS_FS_HUGETLB_MAX_SIZE_KEY[] = "size";
    constexpr char MINIOS_FS_HUGETLB_MIN_SIZE_KEY[] = "min_size";
    constexpr auto MINIOS_FS_HUGETLB_BLOCK_BYTES = mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
    u64 parsed = 0;
    bool percent = false;
    if (!parse_tmpfs_number(value, length, parsed, percent)) {
        return false;
    }
    if (tmpfs_option_key(key, key_bytes, MINIOS_FS_HUGETLB_PAGE_SIZE_KEY)) {
        return !percent && parsed == MINIOS_FS_HUGETLB_BLOCK_BYTES;
    }
    auto pages = parsed / MINIOS_FS_HUGETLB_BLOCK_BYTES;
    if (percent) {
        if (persistent && parsed > UINT64_MAX / persistent) {
            return false;
        }
        pages = parsed * persistent / MINIOS_FS_TMPFS_SIZE_PERCENT_DIVISOR;
        if (pages > UINT64_MAX / MINIOS_FS_HUGETLB_BLOCK_BYTES) {
            return false;
        }
    }
    if (tmpfs_option_key(key, key_bytes, MINIOS_FS_HUGETLB_MAX_SIZE_KEY)) {
        config.max_huge_pages = pages;
        return true;
    }
    if (tmpfs_option_key(key, key_bytes, MINIOS_FS_HUGETLB_MIN_SIZE_KEY)) {
        config.min_huge_pages = pages;
        return true;
    }
    return false;
}

bool parse_tmpfs_mount_options(const char* data, TmpfsMountConfig& config, bool allow_uid_gid) {
    if (!data || !data[0]) {
        return true;
    }
    const auto hugetlb = !strcmp(config.fs_type, detail::MINIOS_FS_HUGETLB_MOUNT_TYPE);
    const auto persistent = hugetlb ? mm::buddy::hugetlb_pool().persistent : 0;
    const char* cursor = data;
    while (*cursor) {
        const char* end = cursor;
        while (*end && *end != ',') {
            ++end;
        }
        const char* equals = cursor;
        while (equals < end && *equals != '=') {
            ++equals;
        }
        const auto token_length = static_cast<usize>(end - cursor);
        if (equals == end) {
            if (hugetlb) {
                return false;
            }
            if (tmpfs_option_key(cursor, token_length, "noswap")) {
                if (!allow_uid_gid) {
                    return false;
                }
                config.noswap = true;
                cursor = end;
                if (*cursor == ',') {
                    ++cursor;
                    if (!*cursor) {
                        return false;
                    }
                }
                continue;
            }
            return false;
        }
        if (equals == cursor) {
            return false;
        }
        const auto MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH = static_cast<usize>(equals - cursor);
        const auto value = equals + 1;
        const auto value_length = static_cast<usize>(end - value);
        if (tmpfs_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, "mode")) {
            u32 mode = 0;
            if (!parse_unsigned_token(value, value_length, 8, 07777U, mode)) {
                return false;
            }
            config.mode = mode;
        } else if (tmpfs_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, "uid")) {
            if (!allow_uid_gid) {
                return false;
            }
            u32 uid = 0;
            if (!parse_unsigned_token(value, value_length, 10, UINT32_MAX, uid)) {
                return false;
            }
            config.uid = uid;
            config.has_uid = true;
        } else if (tmpfs_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, "gid")) {
            if (!allow_uid_gid) {
                return false;
            }
            u32 gid = 0;
            if (!parse_unsigned_token(value, value_length, 10, UINT32_MAX, gid)) {
                return false;
            }
            config.gid = gid;
            config.has_gid = true;
        } else if (tmpfs_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, "nr_inodes")) {
            if (!allow_uid_gid) {
                return false;
            }
            u64 inodes = 0;
            bool percent = false;
            if (!parse_tmpfs_number(value, value_length, inodes, percent) || percent) {
                return false;
            }
            if (inodes > UINT32_MAX) {
                return false;
            }
            config.max_inodes = static_cast<u32>(inodes);
        } else if (hugetlb) {
            if (!parse_hugetlb_option(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, value, value_length, persistent,
                                      config)) {
                return false;
            }
        } else if (tmpfs_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, "nr_blocks")) {
            if (!allow_uid_gid) {
                return false;
            }
            u64 blocks = 0;
            bool percent = false;
            if (!parse_tmpfs_number(value, value_length, blocks, percent) || percent) {
                return false;
            }
            config.max_pages = blocks;
        } else if (tmpfs_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, "size")) {
            if (!allow_uid_gid) {
                return false;
            }
            u64 pages = 0;
            if (!parse_tmpfs_size(value, value_length, pages)) {
                return false;
            }
            config.max_pages = pages;
        } else if (tmpfs_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, "huge")) {
            if (!allow_uid_gid || !parse_tmpfs_huge_policy(value, value_length, config.huge_policy)) {
                return false;
            }
        } else if (tmpfs_option_key(cursor, MINIOS_FS_CGROUP2_OPTION_KEY_LENGTH, "mpol")) {
            if (!allow_uid_gid || !parse_tmpfs_mpol_policy(value, value_length, config.mpol_policy)) {
                return false;
            }
        } else {
            return false;
        }
        cursor = end;
        if (*cursor == ',') {
            ++cursor;
            if (!*cursor) {
                return false;
            }
        }
    }
    return config.min_huge_pages == UINT64_MAX || config.min_huge_pages <= config.max_huge_pages;
}

FileError mount_new_tmpfs(const char* target, const char* fs_type, u64 flags, const char* data) {
    using enum FileError;
    const auto stored_flags = flags & MINIOS_FS_MOUNT_STORED_MASK;
    const auto allowed = MINIOS_FS_MOUNT_STORED_MASK;
    if ((flags & ~allowed) != 0) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    TmpfsMountConfig config{};
    const auto is_tmpfs = fs_type && strcmp(fs_type, MINIOS_FS_MOUNT_TMPFS_TYPE) == 0;
    const auto is_ramfs = fs_type && strcmp(fs_type, MINIOS_FS_MOUNT_RAMFS_TYPE) == 0;
    const auto is_hugetlb = fs_type && !strcmp(fs_type, detail::MINIOS_FS_HUGETLB_MOUNT_TYPE);
    if (!is_tmpfs && !is_ramfs && !is_hugetlb) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (is_hugetlb) {
        const auto* const task = sched::current();
        if (!task || !task->process) {
            return MINIOS_FS_ERROR_PERMISSION_CODE;
        }
        if (!proc::userns::capable(task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN)) {
            return MINIOS_FS_ERROR_PERMISSION_CODE;
        }
    }
    config.fs_type = fs_type;
    if (!parse_tmpfs_mount_options(data, config, !is_ramfs)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    PathWrite paths;
    PathText target_path;
    DentryRef mp;
    auto resolved = resolve_new_mount_target(target, target_path, mp);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    auto* const current_task = sched::current();
    auto* const owner = current_task && current_task->process ? current_task->credentials.user_ns : nullptr;
    auto* const sb = create_tmpfs(owner, &config);
    if (!sb) {
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    return mount_attach_superblock(target_path, mp, sb, stored_flags);
}

FileError mount_new_overlay(const char* target, u64 flags, const char* data) {
    using enum FileError;
    const auto stored_flags = flags & MINIOS_FS_MOUNT_STORED_MASK;
    const auto allowed = MINIOS_FS_MOUNT_STORED_MASK;
    if ((flags & ~allowed) != 0) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    auto* const options = new OverlayMountOptions();
    lib::ScopedOwner<OverlayMountOptions> options_owner(options);
    if (!options || !parse_overlay_options(data, *options)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto& upper = options->upper;
    const auto& work = options->work;
    PathWrite paths;
    PathText target_path;
    DentryRef mp;
    auto resolved = resolve_new_mount_target(target, target_path, mp);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    DentryRef lower_directories[MINIOS_FS_OVERLAY_LOWER_LIMIT];
    DentryRef upper_directory;
    DentryRef work_directory;
    for (usize i = 0; i < options->lower_count; ++i) {
        resolved = lookup_mount_directory(options->lower[i].data(), lower_directories[i]);
        if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
            return resolved;
        }
    }
    resolved = lookup_mount_directory(upper.data(), upper_directory);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    resolved = lookup_mount_directory(work.data(), work_directory);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    auto* const upper_inode = upper_directory->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    auto* const work_inode = work_directory->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!upper_inode) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (!work_inode) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (upper_inode->sb != work_inode->sb) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (upper_inode == work_inode) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const char* lower_paths[MINIOS_FS_OVERLAY_LOWER_LIMIT]{};
    for (usize i = 0; i < options->lower_count; ++i) {
        auto* const lower_inode = lower_directories[i]->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (!lower_inode) {
            return MINIOS_FS_ERROR_MISSING_CODE;
        }
        if (lower_inode == upper_inode) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        if (lower_inode == work_inode) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        lower_paths[i] = options->lower[i].data();
    }
    if (!work_inode->iops || !work_inode->iops->readdir) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (options->mount_volatile) {
        u64 cursor = 0;
        if (!page_cache::sample_superblock_writeback_error(*upper_inode->sb, cursor)) {
            return MINIOS_FS_ERROR_IO_CODE;
        }
    }
    bool workdir_available = true;
    usize work_skip = 0;
    DirEntryInfo work_entry{};
    for (;;) {
        const auto count = work_inode->iops->readdir(work_inode, &work_entry, 1, work_skip);
        if (count < 0) {
            return MINIOS_FS_ERROR_BUSY_CODE;
        }
        if (!count) {
            break;
        }
        if (strcmp(work_entry.name, MINIOS_FS_VFS_OVERLAY_WORK_DIR_NAME) == 0) {
            PathText work_tree;
            if (!work_tree.assign(work.data()) || !work_tree.append(MINIOS_FS_VFS_OVERLAY_WORK_DIR_NAME)) {
                return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
            }
            if (!cleanup_overlay_work_path(work_tree.data(), 0, false)) {
                return MINIOS_FS_ERROR_INVALID_CODE;
            }
            continue;
        }
        if (!overlay_workdir_entry_allowed(*options, work_entry.name)) {
            workdir_available = false;
            break;
        }
        ++work_skip;
    }
    if (!workdir_available) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    auto* const current_task = sched::current();
    auto* const owner = current_task && current_task->process ? current_task->credentials.user_ns : nullptr;
    OverlayCreateOptions create_options{};
    create_options.userxattr = options->userxattr;
    create_options.metacopy = options->metacopy;
    create_options.index = options->index;
    create_options.nfs_export = options->nfs_export;
    create_options.redirect = options->redirect;
    create_options.verity = options->verity;
    create_options.uuid = options->uuid;
    create_options.xino = options->xino;
    create_options.mount_volatile = options->mount_volatile;
    create_options.default_permissions = options->default_permissions;
    create_options.data_lower_start = options->data_lower_start;
    auto* const sb = create_overlayfs(lower_paths, options->lower_count, upper.data(), nullptr, owner, create_options,
                                      work.data(), target_path.data());
    if (!sb) {
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    return mount_attach_superblock(target_path, mp, sb, stored_flags);
}

struct CgroupMountOption {
    const char* key;
    u32 flag;
};
constexpr CgroupMountOption MINIOS_FS_MOUNT_CGROUP2_OPTION_TABLE[] = {
    {MINIOS_FS_MOUNT_CGROUP2_NSDELEGATE_KEY, proc::MINIOS_PROC_CONTAINER_MOUNT_NSDELEGATE_FLAG},
    {MINIOS_FS_MOUNT_CGROUP2_LOCAL_EVENTS_KEY, proc::MINIOS_PROC_CONTAINER_MOUNT_MEMORY_LOCALEVENTS_FLAG},
    {MINIOS_FS_MOUNT_CGROUP2_RECURSIVE_PROTECTION_KEY, proc::MINIOS_PROC_CONTAINER_MOUNT_MEMORY_RECURSIVEPROT_FLAG},
    {MINIOS_FS_MOUNT_CGROUP2_LOCAL_PIDS_KEY, proc::MINIOS_PROC_CONTAINER_MOUNT_PIDS_LOCALEVENTS_FLAG},
    {MINIOS_FS_MOUNT_CGROUP2_HUGETLB_KEY, proc::MINIOS_PROC_CONTAINER_MOUNT_MEMORY_HUGETLB_FLAG},
};

FileError parse_cgroup2_mount_options(const char* data, u32& options) {
    using enum FileError;
    options = 0;
    if (!data || !data[0]) {
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    const char* cursor = data;
    while (*cursor) {
        const char* start = cursor;
        while (*cursor && *cursor != ',') {
            ++cursor;
        }
        const auto length = static_cast<usize>(cursor - start);
        u32 flag = 0;
        for (const auto& option : MINIOS_FS_MOUNT_CGROUP2_OPTION_TABLE) {
            if (length == strlen(option.key) && memcmp(start, option.key, length) == 0) {
                flag = option.flag;
                break;
            }
        }
        if (!flag) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        options |= flag;
        if (*cursor == ',') {
            ++cursor;
        }
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError mount_new_cgroupfs(const char* target, u64 flags, const char* data) {
    using enum FileError;
    u32 options = 0;
    if (parse_cgroup2_mount_options(data, options) != MINIOS_FS_ERROR_NONE_CODE) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto stored_flags = flags & MINIOS_FS_MOUNT_STORED_MASK;
    const auto allowed = MINIOS_FS_MOUNT_STORED_MASK;
    if ((flags & ~allowed) != 0) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    PathWrite paths;
    PathText target_path;
    DentryRef mp;
    auto resolved = resolve_new_mount_target(target, target_path, mp);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    auto* const task = sched::current();
    if (!task || !task->process) {
        return MINIOS_FS_ERROR_PERMISSION_CODE;
    }
    auto* const cgroup_ns = proc::container::task_cgroup_namespace(task);
    const auto* const cgroup_owner = cgroup_ns ? cgroup_ns->user_ns : nullptr;
    const auto allowed_mount =
        proc::userns::capable(task->credentials, cgroup_owner, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
    if (!allowed_mount) {
        return MINIOS_FS_ERROR_PERMISSION_CODE;
    }
    auto* const view_root = cgroup_ns && cgroup_ns->root ? cgroup_ns->root : proc::container::root_cgroup();
    auto* const owner = task->credentials.user_ns;
    auto* const sb = create_cgroupfs(view_root, owner);
    if (!sb) {
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    const auto result = mount_attach_superblock(target_path, mp, sb, stored_flags);
    if (result == MINIOS_FS_ERROR_NONE_CODE && cgroup_ns == proc::container::root_cgroup_namespace()) {
        proc::container::set_cgroup_mount_flags(options);
    }
    return result;
}

struct CwdMountSearch {
    const MountTable* table = nullptr;
    const char* target = nullptr;
    bool busy = false;
};

void find_cwd_mount_user(sched::Task* task, void* raw) {
    auto& search = *static_cast<CwdMountSearch*>(raw);
    if (!task || search.busy) {
        return;
    }
    if (task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
        return;
    }
    const auto* const process = task->process;
    if (!process) {
        return;
    }
    const auto* const table =
        task->mnt_ns && task->mnt_ns->mount_table ? task->mnt_ns->mount_table : &g_root_mount_table;
    if (table != search.table) {
        return;
    }
    if (mount_path_in_subtree(process->fs->cwd, search.target)) {
        search.busy = true;
    }
}

bool mount_in_use_by_cwd(const MountTable* table, const char* target) {
    CwdMountSearch search{table, target, false};
    sched::for_each_task(find_cwd_mount_user, &search);
    return search.busy;
}

}  // namespace

FileError unmount_filesystem(const char* target, u32 flags) {
    using enum FileError;
    if (!target || !valid_path(target)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto expire = (flags & MINIOS_FS_UMOUNT_EXPIRE_FLAG) != 0;
    if (expire && (flags & (MINIOS_FS_UMOUNT_FORCE_FLAG | MINIOS_FS_UMOUNT_DETACH_FLAG)) != 0) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto allowed = MINIOS_FS_UMOUNT_FORCE_FLAG | MINIOS_FS_UMOUNT_DETACH_FLAG | MINIOS_FS_UMOUNT_EXPIRE_FLAG |
                         MINIOS_FS_UMOUNT_NOFOLLOW_FLAG;
    if ((flags & ~allowed) != 0) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto detach = (flags & MINIOS_FS_UMOUNT_DETACH_FLAG) != 0;
    const auto nofollow = (flags & MINIOS_FS_UMOUNT_NOFOLLOW_FLAG) != 0;
    auto* const task = sched::current();
    auto* const active_ns = task && task->mnt_ns ? task->mnt_ns : proc::container::root_mnt_namespace();
    if (!can_manage_mounts(task, active_ns)) {
        return MINIOS_FS_ERROR_PERMISSION_CODE;
    }
    PathWrite paths;
    PathText canonical;
    const auto resolved = resolve_existing_mount_path(target, canonical, !nofollow);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    auto* const table = current_mount_table();
    const auto cwd_busy = !detach && mount_in_use_by_cwd(table, canonical.data());
    Superblock* released[MINIOS_FS_VFS_MOUNT_LIMIT]{};
    usize released_count = 0;
    RemovedMountBatch removed;
    {
        sync::IrqLockGuard guard(table->lock);
        const auto index = find_exact_mount_locked(*table, canonical.data());
        if (index == MINIOS_FS_VFS_MOUNT_LIMIT) {
            return MINIOS_FS_ERROR_INVALID_CODE;
        }
        if (strcmp(table->entries[index].path, "/") == 0) {
            return MINIOS_FS_ERROR_BUSY_CODE;
        }
        if (!detach) {
            bool busy = cwd_busy;
            for (usize i = 0; i < table->count; ++i) {
                if (i == index) {
                    continue;
                }
                if (mount_path_is_descendant(table->entries[i].path, canonical.data())) {
                    busy = true;
                    break;
                }
            }
            if (table->entries[index].sb->active_users.load() != 0) {
                busy = true;
            }
            if (busy) {
                table->entries[index].expired = false;
                return MINIOS_FS_ERROR_BUSY_CODE;
            }
            if (expire && !table->entries[index].expired) {
                table->entries[index].expired = true;
                return MINIOS_FS_ERROR_AGAIN_CODE;
            }
            if (!removed.add(table->entries[index])) {
                return MINIOS_FS_ERROR_MEMORY_CODE;
            }
            release_mount_point(table->entries[index], released, released_count);
            for (usize i = index + 1; i < table->count; ++i) {
                memcpy(&table->entries[i - 1], &table->entries[i], sizeof(MountPoint));
            }
            --table->count;
            clear_mount_point(table->entries[table->count]);
        } else {
            for (usize i = 0; i < table->count; ++i) {
                if (i != index && !mount_path_is_descendant(table->entries[i].path, canonical.data())) {
                    continue;
                }
                if (!removed.add(table->entries[i])) {
                    return MINIOS_FS_ERROR_MEMORY_CODE;
                }
            }
            const auto previous_count = table->count;
            usize kept = 0;
            for (usize i = 0; i < previous_count; ++i) {
                if (i != index && !mount_path_is_descendant(table->entries[i].path, canonical.data())) {
                    if (kept != i) {
                        memcpy(&table->entries[kept], &table->entries[i], sizeof(MountPoint));
                    }
                    ++kept;
                    continue;
                }
                release_mount_point(table->entries[i], released, released_count);
            }
            for (usize i = kept; i < previous_count; ++i) {
                clear_mount_point(table->entries[i]);
            }
            table->count = kept;
        }
    }
    for (usize i = 0; i < removed.count(); ++i) {
        propagate_unmount(removed[i]);
    }
    for (usize i = 0; i < released_count; ++i) {
        queue_mount_for_release(released[i]);
    }
    reap_detached_mounts();
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError mount_filesystem(const char* source, const char* target, const char* fs_type, u64 flags, const char* data) {
    using enum FileError;
    reap_detached_mounts();
    if (!target || !valid_path(target)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    auto* const task = sched::current();
    auto* const active_ns = task && task->mnt_ns ? task->mnt_ns : proc::container::root_mnt_namespace();
    if (!can_manage_mounts(task, active_ns)) {
        return MINIOS_FS_ERROR_PERMISSION_CODE;
    }
    if ((flags & MINIOS_FS_MOUNT_BIND_FLAG) != 0) {
        return bind_mount(source, target, flags);
    }
    if ((flags & MINIOS_FS_MOUNT_MOVE_FLAG) != 0) {
        return move_mount(source, target, flags);
    }
    const auto propagation_flags = MINIOS_FS_MOUNT_SHARED_FLAG | MINIOS_FS_MOUNT_PRIVATE_FLAG |
                                   MINIOS_FS_MOUNT_SLAVE_FLAG | MINIOS_FS_MOUNT_UNBINDABLE_FLAG;
    if ((flags & propagation_flags) != 0) {
        return change_mount_propagation(target, flags);
    }
    if ((flags & MINIOS_FS_MOUNT_REMOUNT_FLAG) != 0) {
        return remount_mount(target, fs_type, flags, data);
    }
    if (fs_type && strcmp(fs_type, MINIOS_FS_MOUNT_OVERLAY_TYPE) == 0) {
        return mount_new_overlay(target, flags, data);
    }
    if (fs_type && strcmp(fs_type, MINIOS_FS_MOUNT_CGROUP2_TYPE) == 0) {
        return mount_new_cgroupfs(target, flags, data);
    }
    return mount_new_tmpfs(target, fs_type, flags, data);
}

MountTable* clone_mount_table(MountTable* source) {
    auto* const from = source ? source : &g_root_mount_table;
    lib::ScopedOwner<MountTable> table(new MountTable());
    if (!table) {
        return nullptr;
    }
    sync::IrqLockGuard registry(g_mount_registry_lock);
    {
        sync::IrqLockGuard guard(from->lock);
        const auto first = reserve_mount_ids(from->count);
        if (!first) {
            return nullptr;
        }
        table->count = from->count;
        for (usize i = 0; i < from->count; ++i) {
            memcpy(&table->entries[i], &from->entries[i], sizeof(MountPoint));
            auto& copy = table->entries[i];
            copy.id = first + static_cast<u32>(i);
            copy.parent_id = copy.id;
            for (usize j = 0; j < from->count; ++j) {
                if (from->entries[j].id == from->entries[i].parent_id) {
                    copy.parent_id = first + static_cast<u32>(j);
                    break;
                }
            }
            if (!table->entries[i].shared) {
                table->entries[i].peer_group = allocate_peer_group();
            }
            retain_mount_sb(table->entries[i].sb);
            if (table->entries[i].root && table->entries[i].root != table->entries[i].sb->root) {
                pin_mount_root(table->entries[i].root);
            }
        }
    }
    register_mount_table_locked(table.get());
    return table.release();
}

MountTable* create_private_mount_table(Dentry* root) {
    if (!root) {
        return nullptr;
    }
    const auto* const inode = root->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    auto* const sb = inode ? inode->sb : nullptr;
    if (!sb) {
        return nullptr;
    }
    lib::ScopedOwner<MountTable> table(new MountTable());
    if (!table) {
        return nullptr;
    }
    const auto id = reserve_mount_ids(1);
    if (!id) {
        return nullptr;
    }
    table->entries[0].id = id;
    table->entries[0].parent_id = id;
    strncpy(table->entries[0].path, "/", sizeof(table->entries[0].path) - 1);
    strncpy(table->entries[0].fs_root, "/", sizeof(table->entries[0].fs_root) - 1);
    table->entries[0].sb = sb;
    table->entries[0].root = root;
    table->entries[0].mountpoint_dentry = root;
    table->entries[0].peer_group = allocate_peer_group();
    table->entries[0].master_group = 0;
    table->entries[0].shared = false;
    table->entries[0].unbindable = false;
    table->entries[0].expired = false;
    table->count = 1;
    retain_mount_sb(sb);
    sync::IrqLockGuard registry(g_mount_registry_lock);
    register_mount_table_locked(table.get());
    return table.release();
}

void destroy_mount_table(MountTable* table) {
    if (!table) {
        return;
    }
    unregister_mount_table(table);
    Superblock* released[MINIOS_FS_VFS_MOUNT_LIMIT]{};
    usize released_count = 0;
    for (usize i = 0; i < table->count; ++i) {
        release_mount_point(table->entries[i], released, released_count);
    }
    table->count = 0;
    delete table;
    for (usize i = 0; i < released_count; ++i) {
        queue_mount_for_release(released[i]);
    }
}

u32 namespace_mount_count(const proc::MountNamespace& ns) {
    auto& table = ns.mount_table ? *ns.mount_table : g_root_mount_table;
    sync::IrqLockGuard guard(table.lock);
    return table.count ? static_cast<u32>(table.count - 1) : 0;
}

bool list_mount_ids(const proc::MountNamespace& ns, u64 parent, u64 cursor, bool reverse, MountIdList& out) {
    auto& table = ns.mount_table ? *ns.mount_table : g_root_mount_table;
    sync::IrqLockGuard guard(table.lock);
    out.count = 0;
    const auto all = parent == UINT64_MAX;
    bool selected[MINIOS_FS_VFS_MOUNT_LIMIT]{};
    if (!all) {
        u32 queue[MINIOS_FS_VFS_MOUNT_LIMIT]{};
        usize count = 0;
        for (usize i = 0; i < table.count; ++i) {
            if (MINIOS_FS_MOUNT_UNIQUE_BASE + table.entries[i].id == parent) {
                queue[count++] = table.entries[i].id;
                break;
            }
        }
        if (!count) {
            return false;
        }
        // A move can place an older mount below a newer one. Traverse
        // parent links independently of table order and path spellings.
        for (usize head = 0; head < count; ++head) {
            for (usize i = 0; i < table.count; ++i) {
                const auto& entry = table.entries[i];
                if (selected[i]) {
                    continue;
                }
                if (entry.parent_id == queue[head] && entry.id != queue[0]) {
                    selected[i] = true;
                    queue[count++] = entry.id;
                }
            }
        }
    }
    // IDs increase on insertion; removal compacts without reordering,
    // and moves leave the table slots intact.
    for (usize i = 0; i < table.count; ++i) {
        const auto index = reverse ? table.count - i - 1 : i;
        if (!all && !selected[index]) {
            continue;
        }
        const auto id = MINIOS_FS_MOUNT_UNIQUE_BASE + table.entries[index].id;
        if (cursor && (reverse ? id >= cursor : id <= cursor)) {
            continue;
        }
        out.ids[out.count++] = id;
    }
    return true;
}

namespace {
void mount_options(const Superblock& sb, char* buffer, usize capacity) {
    constexpr char MINIOS_FS_MOUNT_OPTIONS_STRING[] = "%s";
    constexpr char MINIOS_FS_MOUNT_OPTIONS_NEXT[] = ",%s";
    buffer[0] = 0;
    if (sb.mount_options) {
        lib::ksnprintf(buffer, capacity, MINIOS_FS_MOUNT_OPTIONS_STRING, sb.mount_options);
        return;
    }
    if (strcmp(sb.fs_type, MINIOS_FS_MOUNT_CGROUP2_TYPE)) {
        return;
    }
    const auto flags = proc::container::cgroup_mount_flags();
    usize used = 0;
    for (const auto& option : MINIOS_FS_MOUNT_CGROUP2_OPTION_TABLE) {
        if ((flags & option.flag) && used < capacity) {
            const auto added =
                used ? lib::ksnprintf(buffer + used, capacity - used, MINIOS_FS_MOUNT_OPTIONS_NEXT, option.key)
                     : lib::ksnprintf(buffer, capacity, MINIOS_FS_MOUNT_OPTIONS_STRING, option.key);
            used += added;
        }
    }
}

void copy_mount_text(const MountPoint& entry, MountText& text) {
    constexpr char MINIOS_FS_MOUNT_PROCFS_BACKEND[] = "procfs";
    constexpr char MINIOS_FS_MOUNT_PROCFS_TYPE[] = "proc";
    constexpr char MINIOS_FS_MOUNT_OVERLAY_BACKEND[] = "overlayfs";
    const auto* type = entry.sb->fs_type;
    if (!strcmp(type, MINIOS_FS_MOUNT_PROCFS_BACKEND)) {
        type = MINIOS_FS_MOUNT_PROCFS_TYPE;
    } else if (!strcmp(type, MINIOS_FS_MOUNT_OVERLAY_BACKEND)) {
        type = MINIOS_FS_MOUNT_OVERLAY_TYPE;
    }
    memcpy(text.type, type, strlen(type) + 1);
    memcpy(text.root, entry.fs_root, strlen(entry.fs_root) + 1);
    memcpy(text.point, entry.path, strlen(entry.path) + 1);
    mount_options(*entry.sb, text.options, sizeof(text.options));
}
}  // namespace

bool mount_details(const proc::MountNamespace& ns, u64 unique_id, MountDetails& out, MountText* text) {
    auto& table = ns.mount_table ? *ns.mount_table : g_root_mount_table;
    sync::IrqLockGuard guard(table.lock);
    for (usize i = 0; i < table.count; ++i) {
        const auto& entry = table.entries[i];
        if (MINIOS_FS_MOUNT_UNIQUE_BASE + entry.id != unique_id) {
            continue;
        }
        out = {.id = entry.id,
               .parent_id = entry.parent_id,
               .magic = entry.sb->magic,
               .device_minor = entry.sb->device_minor,
               .flags = entry.sb->mount_flags.load()};
        if (entry.shared) {
            out.propagation |= MINIOS_FS_MOUNT_SHARED_FLAG;
            out.peer_group = entry.peer_group;
        }
        if (entry.master_group) {
            out.propagation |= MINIOS_FS_MOUNT_SLAVE_FLAG;
            out.master_group = entry.master_group;
            for (usize j = 0; j < table.count; ++j) {
                const auto& source = table.entries[j];
                if (source.shared && source.peer_group == entry.master_group) {
                    out.propagate_from = entry.master_group;
                    break;
                }
            }
        }
        if (entry.unbindable) {
            out.propagation |= MINIOS_FS_MOUNT_UNBINDABLE_FLAG;
        }
        if (!out.propagation) {
            out.propagation = MINIOS_FS_MOUNT_PRIVATE_FLAG;
        }
        if (text) {
            copy_mount_text(entry, *text);
        }
        return true;
    }
    return false;
}

usize list_namespace_mounts(const proc::MountNamespace* ns, char* buf, usize cap, bool detailed) {
    if (!buf || !cap) {
        return 0;
    }
    auto* const table = ns && ns->mount_table ? ns->mount_table : &g_root_mount_table;
    usize pos = 0;
    sync::IrqLockGuard guard(table->lock);
    for (usize i = 0; i < table->count && pos < cap; ++i) {
        const auto& entry = table->entries[i];
        if (!entry.sb) {
            continue;
        }
        if (!detailed) {
            const auto written = lib::ksnprintf(buf + pos, cap - pos, "%s on %s\n", entry.sb->fs_type, entry.path);
            pos += written < cap - pos ? written : cap - pos - 1;
            continue;
        }
        const auto readonly = (entry.sb->mount_flags.load() & MINIOS_FS_MOUNT_READONLY_FLAG) != 0;
        const auto* const options = readonly ? "ro" : "rw";
        constexpr char MINIOS_FS_MOUNT_INFO_FORMAT[] = "%u %u 0:%u %s %s %s - %s none %s";
        const auto written =
            lib::ksnprintf(buf + pos, cap - pos, MINIOS_FS_MOUNT_INFO_FORMAT, entry.id, entry.parent_id,
                           entry.sb->device_minor, entry.fs_root, entry.path, options, entry.sb->fs_type, options);
        pos += written < cap - pos ? written : cap - pos - 1;
        char filesystem_options[MINIOS_FS_MOUNT_OPTIONS_BYTES]{};
        mount_options(*entry.sb, filesystem_options, sizeof(filesystem_options));
        if (filesystem_options[0]) {
            constexpr char MINIOS_FS_MOUNT_INFO_OPTIONS_FORMAT[] = ",%s";
            const auto added =
                lib::ksnprintf(buf + pos, cap - pos, MINIOS_FS_MOUNT_INFO_OPTIONS_FORMAT, filesystem_options);
            pos += added < cap - pos ? added : cap - pos - 1;
        }
        if (pos + 1 < cap) {
            buf[pos++] = '\n';
            buf[pos] = '\0';
        }
    }
    return pos;
}

usize list_mounts(char* buf, usize cap) {
    const auto* const task = sched::current();
    return list_namespace_mounts(task ? task->mnt_ns : nullptr, buf, cap, false);
}

bool mount(const char* mountpoint, Superblock* sb) {
    PathWrite paths;
    if (!mountpoint || !sb) {
        return false;
    }
    if (!sb->root) {
        return false;
    }
    if (sb->root->mount_root) {
        return false;
    }
    auto* const table = current_mount_table();
    if (strcmp(mountpoint, "/") == 0) {
        if (g_root_dentry) {
            return false;
        }
        sync::IrqLockGuard guard(table->lock);
        mark_mount_root(sb->root);
        if (!add_mount_entry_locked(*table, "/", "/", sb, sb->root, sb->root, false, 0, 0)) {
            return false;
        }
        g_root_dentry = sb->root;
        return true;
    }
    const auto mp = path_lookup(mountpoint, /*allow_negative=*/false);
    if (!mp || mp->mount_root) {
        return false;
    }
    sync::IrqLockGuard guard(mp->lifetime_lock);
    const auto* const dir = mp->inode.load();
    if (!dir || dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return false;
    }
    {
        sync::IrqLockGuard table_guard(table->lock);
        if (mount_table_has_path_locked(*table, mountpoint)) {
            return false;
        }
        mark_mount_root(sb->root);
        sb->root->parent = mp->parent;
        if (!add_mount_entry_locked(*table, mountpoint, "/", sb, sb->root, mp.get(), false, 0, 0)) {
            return false;
        }
    }
    return true;
}

namespace {
Inode* pin_entry(const DentryRef& entry);

void free_path_text(char* text) {
    delete[] text;
}

DentryRef terminal_link(Inode* target, bool terminal, FileError& error) {
    lib::ScopedOwner<Inode, inode_put_ref> owned(target);
    if (!terminal || target->type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        error = FileError::MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
        return nullptr;
    }
    auto* const entry = new Dentry();
    if (!entry) {
        error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    entry->transient = true;
    entry->owner_sb = target->sb;
    entry->inode.store(owned.release());
    return DentryRef(entry);
}
}  // namespace

DentryRef walk_path_tracked(const char* path, bool follow_final, bool allow_negative, FileError& error,
                            PathText& logical_path, MountIdentity* location, DentryRef* source) {
    using enum FileError;
    error = MINIOS_FS_ERROR_MISSING_CODE;
    if (!valid_path(path) || !g_root_dentry) {
        error = valid_path(path) ? MINIOS_FS_ERROR_MISSING_CODE : MINIOS_FS_ERROR_INVALID_CODE;
        return nullptr;
    }
    auto* const root = path_root(path);
    DentryRef cur(root);
    if (!cur) {
        return nullptr;
    }
    logical_path.reset_root();
    MountAnchor anchors[MINIOS_FS_VFS_MOUNT_LIMIT]{};
    usize anchor_count = 0;
    // Bind aliases may share a dentry. Keep the identity of the actual
    // crossing, including after '..' or an absolute symlink resets the walk.
    const auto remember_mount = [&] {
        if (!location) {
            return;
        }
        auto* mount_root = root;
        if (anchor_count) {
            const auto& top = anchors[anchor_count - 1];
            location->id = top.id;
            mount_root = top.root;
        } else {
            auto* const table = current_mount_table();
            sync::IrqLockGuard guard(table->lock);
            location->id = table->count ? table->entries[0].id : 0;
        }
        const auto* const root_inode = mount_root->inode.load();
        location->root_ino = root_inode ? root_inode->ino : UINT64_MAX;
    };
    const char* remaining = path;
    char* owned = nullptr;
    usize symlinks = 0;
    for (;;) {
        while (*remaining == '/') {
            ++remaining;
        }
        if (*remaining == '\0') {
            delete[] owned;
            remember_mount();
            return cur;
        }
        const char* slash = remaining;
        while (*slash != '\0' && *slash != '/') {
            ++slash;
        }
        const auto len = static_cast<usize>(slash - remaining);
        if (len > abi::MINIOS_ABI_FILE_NAME_LIMIT) {
            error = MINIOS_FS_ERROR_NAME_LENGTH_CODE;
            delete[] owned;
            return nullptr;
        }
        char comp[abi::MINIOS_ABI_FILE_NAME_BYTES];
        memcpy(comp, remaining, len);
        comp[len] = '\0';
        const char* next = slash;
        while (*next == '/') {
            ++next;
        }
        const auto last = *next == '\0';
        const auto trailing = slash != next;
        if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
            if (strcmp(comp, "..") == 0) {
                if (cur.get() != root) {
                    if (anchor_count && anchors[anchor_count - 1].root == cur.get()) {
                        cur = DentryRef(anchors[anchor_count - 1].parent);
                        --anchor_count;
                    } else if (cur->parent) {
                        cur = DentryRef(cur->parent);
                    }
                    logical_path.pop_component();
                }
            }
            if (last) {
                if (trailing) {
                    const auto* const node = cur->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
                    if (!node || node->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
                        error = node ? MINIOS_FS_ERROR_NOT_DIRECTORY_CODE : MINIOS_FS_ERROR_MISSING_CODE;
                        delete[] owned;
                        return nullptr;
                    }
                }
                delete[] owned;
                remember_mount();
                return cur;
            }
            remaining = next;
            continue;
        }
        const auto allow_negative_here = allow_negative && last && !trailing;
        MountAnchor anchor{};
        auto child = lookup_child(cur.get(), comp, allow_negative_here, error, logical_path.data(), &anchor);
        if (!child) {
            delete[] owned;
            return nullptr;
        }
        // Revalidation can replace a dynamic link while another CPU walks
        // it. Use the same pinned inode for the type check and resolution.
        const auto dynamic = child->owner_sb && child->owner_sb->lookup_revalidate;
        lib::ScopedOwner<Inode, inode_put_ref> pin(dynamic ? pin_entry(child) : nullptr);
        auto* const node = dynamic ? pin.get() : child->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (!node) {
            if (last && !trailing) {
                delete[] owned;
                remember_mount();
                return child;
            }
            error = MINIOS_FS_ERROR_MISSING_CODE;
            delete[] owned;
            return nullptr;
        }
        const auto follow_this =
            node->type == InodeType::MINIOS_FS_INODE_SYMLINK_TYPE && (!last || trailing || follow_final);
        if (follow_this) {
            if (mount_nosymfollow(*node)) {
                error = MINIOS_FS_ERROR_LOOP_CODE;
                delete[] owned;
                return nullptr;
            }
            if (symlinks == MINIOS_FS_PATH_SYMLINK_LIMIT) {
                error = MINIOS_FS_ERROR_LOOP_CODE;
                delete[] owned;
                return nullptr;
            }
            ++symlinks;
            auto* const target = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
            if (!target) {
                error = MINIOS_FS_ERROR_MEMORY_CODE;
                delete[] owned;
                return nullptr;
            }
            lib::ScopedOwner<char, free_path_text> target_owner(target);
            if (!node->iops || !node->iops->readlink) {
                error = MINIOS_FS_ERROR_UNSUPPORTED_CODE;
                delete[] owned;
                return nullptr;
            }
            LinkTarget direct{};
            constexpr usize MINIOS_FS_VFS_LINK_TARGET_LIMIT = abi::MINIOS_ABI_FILE_PATH_BYTES - 1;
            const auto target_len =
                node->iops->resolve_link
                    ? node->iops->resolve_link(*node, target, MINIOS_FS_VFS_LINK_TARGET_LIMIT, direct)
                    : node->iops->readlink(node, target, MINIOS_FS_VFS_LINK_TARGET_LIMIT);
            if (direct.inode) {
                delete[] owned;
                if (location) {
                    *location = direct.mount;
                }
                if (source) {
                    *source = direct.path;
                }
                return terminal_link(direct.inode, last && !trailing, error);
            }
            if (target_len <= 0 || static_cast<usize>(target_len) >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
                error = target_len < 0 ? static_cast<FileError>(target_len) : MINIOS_FS_ERROR_MISSING_CODE;
                delete[] owned;
                return nullptr;
            }
            const char* const rest = slash;
            const auto rest_bytes = strlen(rest);
            const auto target_bytes = static_cast<usize>(target_len);
            if (target_bytes + rest_bytes + 1 > abi::MINIOS_ABI_FILE_PATH_BYTES) {
                error = MINIOS_FS_ERROR_NAME_LENGTH_CODE;
                delete[] owned;
                return nullptr;
            }
            auto* const combined = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
            if (!combined) {
                error = MINIOS_FS_ERROR_MEMORY_CODE;
                delete[] owned;
                return nullptr;
            }
            memcpy(combined, target, target_bytes);
            memcpy(combined + target_bytes, rest, rest_bytes + 1);
            if (target[0] == '/') {
                cur = DentryRef(root);
                logical_path.reset_root();
                anchor_count = 0;
            }
            delete[] owned;
            owned = combined;
            remaining = combined;
            continue;
        }
        cur = child;
        if (!logical_path.append(comp)) {
            error = MINIOS_FS_ERROR_NAME_LENGTH_CODE;
            delete[] owned;
            return nullptr;
        }
        if (anchor.root) {
            if (anchor_count == MINIOS_FS_VFS_MOUNT_LIMIT) {
                error = MINIOS_FS_ERROR_LOOP_CODE;
                delete[] owned;
                return nullptr;
            }
            anchors[anchor_count] = anchor;
            ++anchor_count;
        }
        if (last) {
            if (trailing && node->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
                error = MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
                delete[] owned;
                return nullptr;
            }
            delete[] owned;
            remember_mount();
            return cur;
        }
        if (node->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            error = MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
            delete[] owned;
            return nullptr;
        }
        remaining = next;
    }
}

DentryRef walk_path(const char* path, bool follow_final, bool allow_negative, FileError& error, MountIdentity* location,
                    DentryRef* source) {
    PathText ignored;
    return walk_path_tracked(path, follow_final, allow_negative, error, ignored, location, source);
}

DentryRef path_lookup(const char* path, bool allow_negative, FileError* failure, bool follow_final) {
    PathRead paths;
    FileError error{};
    auto result = walk_path(path, follow_final, allow_negative, error);
    if (!result && failure) {
        *failure = error;
    }
    return result;
}

namespace {
Inode* pin_entry(const DentryRef& entry) {
    if (!entry) {
        return nullptr;
    }
    sync::IrqLockGuard guard(entry->lifetime_lock);
    auto* const inode = entry->inode.load();
    inode_get_ref(inode);
    return inode;
}
}  // namespace

Inode* lookup_inode(const char* path, FileError* failure, bool follow_final, MountIdentity* location) {
    PathRead paths;
    FileError error{};
    const auto entry = walk_path(path, follow_final, false, error, location);
    auto* const inode = pin_entry(entry);
    if (!inode && failure) {
        *failure = entry ? FileError::MINIOS_FS_ERROR_MISSING_CODE : error;
    }
    return inode;
}

File* create_anon_file(InodeType type, const FileOps* fops, void* priv) {
    lib::ScopedOwner<Inode> ino(new Inode());
    if (!ino) {
        return nullptr;
    }
    ino->type = type;
    ino->anonymous = true;
    ino->nlink = 0;
    ino->fops = fops;
    ino->init_lists();

    auto* f = new File();
    if (!f) {
        return nullptr;
    }
    f->inode = ino.release();
    switch (type) {
        case InodeType::MINIOS_FS_INODE_PIPE_TYPE: {
            f->mount.id = MINIOS_FS_MOUNT_PIPE_ID;
            break;
        }
        case InodeType::MINIOS_FS_INODE_SOCKET_TYPE: {
            f->mount.id = MINIOS_FS_MOUNT_SOCKET_ID;
            break;
        }
        case InodeType::MINIOS_FS_INODE_PIDFD_TYPE: {
            f->mount.id = MINIOS_FS_MOUNT_PIDFD_ID;
            break;
        }
        default: {
            f->mount.id = MINIOS_FS_MOUNT_ANONYMOUS_ID;
            break;
        }
    }
    f->flags = MINIOS_FS_OPEN_RDWR_MODE;
    f->fops = fops;
    f->priv = priv;
    f->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return f;
}

void file_get(File* f) {
    if (f) {
        f->refcount.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    }
}

void file_put(File* f) {
    if (!f) {
        return;
    }
    const auto previous = f->refcount.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        if (f->watchers.load()) {
            epoll_detach(*f);
        }
        if (f->fops && f->fops->close) {
            f->fops->close(f);
        }
        delete[] f->directory.entries;
        inode_flush_atime(f->inode);
        inode_put_ref(f->inode);
        delete f;
    }
}

namespace {
bool can_open(const Inode& inode, u32 mode, bool truncate) {
    if (inode.type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return mode == MINIOS_FS_OPEN_RDONLY_MODE && !truncate;
    }
    if (truncate) {
        return inode.iops && inode.iops->truncate;
    }
    return true;
}
// Creation requires the caller to hold the parent lock before the child lock.
Inode* acquire_open_inode(Dentry* d, u32 flags, u32 mode, bool& truncate, Inode* stage, FileError& error,
                          u32 create_mode) {
    const auto create = (flags & MINIOS_FS_OPEN_CREATE_MASK) != 0;
    sync::IrqLockGuard guard(d->lifetime_lock);
    auto* ino = d->inode.load();
    if (ino && create) {
        if (flags & MINIOS_FS_OPEN_EXCLUSIVE_MASK) {
            error = FileError::MINIOS_FS_ERROR_EXISTS_CODE;
            return nullptr;
        }
    }
    if (!ino) {
        if (!create || !d->parent) {
            return nullptr;
        }
        if (d->parent == d) {
            return nullptr;
        }
        auto* const dir = d->parent->inode.load();
        if (!dir) {
            error = FileError::MINIOS_FS_ERROR_READ_ONLY_CODE;
            return nullptr;
        }
        if (mount_readonly(*dir)) {
            error = FileError::MINIOS_FS_ERROR_READ_ONLY_CODE;
            return nullptr;
        }
        if (!has_inode_ops(dir) || !dir->iops->create) {
            error = FileError::MINIOS_FS_ERROR_READ_ONLY_CODE;
            return nullptr;
        }
        const auto allowed =
            permission_allowed(*dir, MINIOS_FS_PERMISSION_WRITE_MASK | MINIOS_FS_PERMISSION_EXECUTE_MASK);
        if (!allowed) {
            error = FileError::MINIOS_FS_ERROR_ACCESS_CODE;
            return nullptr;
        }
        error = FileError::MINIOS_FS_ERROR_IO_CODE;
        const auto credentials = current_credentials();
        detail::PosixAcl default_acl;
        bool has_default_acl = false;
        (void)parent_default_acl(dir, default_acl, has_default_acl);
        const auto requested_mode = create_mode & MINIOS_FS_PERMISSION_MODE_MASK;
        const auto permitted_mode = has_default_acl ? requested_mode : requested_mode & ~credentials.umask;
        const InodeAttributes attributes{.mode = permitted_mode, .uid = credentials.fsuid, .gid = credentials.fsgid};
        ino = dir->iops->create(dir, d->name, stage, error, attributes);
        if (!ino) {
            return nullptr;
        }
        ino->uid = attributes.uid;
        ino->gid = attributes.gid;
        ino->mode = attributes.mode;
        if (has_default_acl) {
            (void)apply_inherited_acl(dir, ino, requested_mode, false);
        }
        inode_touch_write(ino);
        // 新建普通文件已在创建事务中设置长度。再次截断会产生第二个独立提交点。
        truncate = false;
        publish_name(d, ino);
        inode_touch_write(d->parent ? d->parent->inode.load() : nullptr);
    }
    const auto directory = ino->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    if ((flags & MINIOS_FS_OPEN_DIRECTORY_MASK) && !directory) {
        error = FileError::MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
        return nullptr;
    }
    if (directory && create) {
        error = FileError::MINIOS_FS_ERROR_DIRECTORY_CODE;
        return nullptr;
    }
    if (ino->type == InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
        error = FileError::MINIOS_FS_ERROR_NO_ADDRESS_CODE;
        return nullptr;
    }
    if (!can_open(*ino, mode, truncate)) {
        error = directory ? FileError::MINIOS_FS_ERROR_DIRECTORY_CODE : FileError::MINIOS_FS_ERROR_READ_ONLY_CODE;
        return nullptr;
    }
    if (mount_readonly(*ino)) {
        if (mode != MINIOS_FS_OPEN_RDONLY_MODE || truncate) {
            error = FileError::MINIOS_FS_ERROR_READ_ONLY_CODE;
            return nullptr;
        }
    }
    auto required = 0U;
    if (mode != MINIOS_FS_OPEN_WRONLY_MODE) {
        required |= MINIOS_FS_PERMISSION_READ_MASK;
    }
    if (mode != MINIOS_FS_OPEN_RDONLY_MODE || truncate) {
        required |= MINIOS_FS_PERMISSION_WRITE_MASK;
    }
    if (required && !permission_allowed(*ino, required)) {
        error = FileError::MINIOS_FS_ERROR_ACCESS_CODE;
        return nullptr;
    }
    inode_get_ref(ino);
    return ino;
}
}  // namespace

// Overlay roots pin their upper for the mount lifetime. A volatile overlay
// supplies its own error-only sync hook and must not flush the upper.
static Superblock* sync_target(const Inode& inode) {
    auto* sb = inode.sb;
    while (sb && sb->upper && !sb->sync_fs) {
        sb = sb->upper;
    }
    return sb;
}

static void sample_syncfs_error(File& file) {
    const auto* const sb = sync_target(*file.inode);
    u64 cursor = 0;
    if (sb && page_cache::sample_superblock_writeback_error(*sb, cursor)) {
        // Preserve errors generated by creation or truncation itself.
        file.syncfs_cursor = cursor < file.writeback_cursor ? cursor : file.writeback_cursor;
    }
}

static File* open_file(const char* path, u32 flags, Inode* stage, FileError& error, OpenPolicy policy,
                       u32 create_mode) {
    PathRead paths;
    error = FileError::MINIOS_FS_ERROR_INVALID_CODE;
    constexpr u32 MINIOS_FS_OPEN_ACCESS_MASK = MINIOS_FS_OPEN_WRONLY_MODE | MINIOS_FS_OPEN_RDWR_MODE;
    const auto mode = flags & MINIOS_FS_OPEN_ACCESS_MASK;
    auto truncate = (flags & MINIOS_FS_OPEN_TRUNCATE_MASK) != 0;
    if (mode == MINIOS_FS_OPEN_ACCESS_MASK) {
        return nullptr;
    }
    if (truncate && mode == MINIOS_FS_OPEN_RDONLY_MODE) {
        if (policy == OpenPolicy::MINIOS_FS_OPEN_NATIVE_POLICY) {
            return nullptr;
        }
    }
    const auto create = (flags & MINIOS_FS_OPEN_CREATE_MASK) != 0;
    if (create && (flags & MINIOS_FS_OPEN_DIRECTORY_MASK)) {
        return nullptr;
    }
    MountIdentity mount{};
    DentryRef source;
    const auto d = walk_path(path, true, create, error, &mount, &source);
    if (!d) {
        return nullptr;
    }
    lib::ScopedOwner<File> f(new File());
    if (!f) {
        error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    // 本次创建或截断本身也可能提交后写回失败，游标须在后端操作前采样。
    f->writeback_cursor = page_cache::writeback_cursor();
    Inode* ino = nullptr;
    const auto has_parent = d->parent && d->parent != d;
    const auto can_create = has_parent && !d->mount_root;
    if (create && can_create) {
        sync::IrqLockGuard parent(d->parent->lifetime_lock);
        ino = acquire_open_inode(d.get(), flags, mode, truncate, stage, error, create_mode);
    } else {
        ino = acquire_open_inode(d.get(), flags, mode, truncate, stage, error, create_mode);
    }
    if (!ino) {
        return nullptr;
    }
    if (truncate) {
        bool resized = false;
        {
            sync::IrqLockGuard mutation(ino->mutation_lock);
            resized = ino->iops->truncate(ino, 0);
        }
        if (!resized) {
            error = FileError::MINIOS_FS_ERROR_IO_CODE;
            inode_put_ref(ino);
            return nullptr;
        }
        inode_touch_write(ino);
    }
    error = FileError::MINIOS_FS_ERROR_NONE_CODE;
    // The transient dentry fixed the inode even if the original name was
    // unlinked or replaced. Keep that name for future path rendering only.
    f->dentry = source ? source : d;
    f->mount = mount;
    f->inode = ino;
    sample_syncfs_error(*f);
    // O_APPEND selects EOF for each write under the backend lock, never for reads.
    f->offset = 0;
    f->flags = flags;
    f->fops = ino->fops ? ino->fops : &MINIOS_FS_CACHE_FILE_OPS;
    f->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    if (f->fops->open) {
        const auto opened = f->fops->open(f.get());
        if (opened) {
            error = static_cast<FileError>(opened);
            inode_put_ref(ino);
            f->inode = nullptr;
            return nullptr;
        }
    }
    return f.release();
}

File* open_checked(const char* path, u32 flags, FileError& error, OpenPolicy policy, u32 create_mode) {
    return open_file(path, flags, nullptr, error, policy, create_mode);
}

File* open(const char* path, u32 flags) {
    FileError error{};
    return open_checked(path, flags, error);
}

namespace {
constexpr usize MINIOS_FS_EXPORT_HANDLE_MAX_BYTES = 128;
constexpr usize MINIOS_FS_EXPORT_HEADER_BYTES = 8;
constexpr i32 MINIOS_FS_EXPORT_FILEID_INVALID = 255;
constexpr u32 MINIOS_FS_EXPORT_O_CLOEXEC = 0x80000U;
constexpr u32 MINIOS_FS_EXPORT_O_DIRECTORY = 0x10000U;
constexpr u32 MINIOS_FS_EXPORT_O_NOFOLLOW = 0x20000U;
constexpr u32 MINIOS_FS_EXPORT_ACCESS_MASK = 3U;
constexpr i64 MINIOS_FS_EXPORT_ERR_EFAULT = -14;
constexpr i64 MINIOS_FS_EXPORT_ERR_EINVAL = -22;
constexpr i64 MINIOS_FS_EXPORT_ERR_EOVERFLOW = -75;
constexpr i64 MINIOS_FS_EXPORT_ERR_ENOTSUP = -95;
constexpr i64 MINIOS_FS_EXPORT_ERR_EISDIR = -21;
constexpr i64 MINIOS_FS_EXPORT_ERR_EACCES = -13;
constexpr i64 MINIOS_FS_EXPORT_ERR_EROFS = -30;
constexpr i64 MINIOS_FS_EXPORT_ERR_ENOMEM = -12;
struct FileHandleHeader {
    u32 bytes;
    i32 type;
};
static_assert(sizeof(FileHandleHeader) == MINIOS_FS_EXPORT_HEADER_BYTES);

}  // namespace

i64 encode_handle_to_user(Inode& inode, const MountIdentity& mount, bool unique, u64 handle_user, u64 mount_id_user) {
    if (!handle_user || !mount_id_user) {
        return MINIOS_FS_EXPORT_ERR_EFAULT;
    }
    const auto* const ops = inode.sb ? inode.sb->export_ops : nullptr;
    if (!ops || !ops->encode) {
        return MINIOS_FS_EXPORT_ERR_ENOTSUP;
    }
    u8 data[MINIOS_FS_EXPORT_HANDLE_MAX_BYTES]{};
    usize length = 0;
    i32 type = 0;
    if (!ops->encode(inode, data, sizeof(data), length, type) || length > sizeof(data)) {
        return MINIOS_FS_EXPORT_ERR_ENOTSUP;
    }
    FileHandleHeader header{};
    if (!proc::syscall::copy_from_user(&header, handle_user, sizeof(header))) {
        return MINIOS_FS_EXPORT_ERR_EFAULT;
    }
    const auto write_mount_id = [&] {
        if (unique) {
            const auto id = mount.unique_id();
            return proc::syscall::copy_to_user(mount_id_user, &id, sizeof(id));
        }
        return proc::syscall::copy_to_user(mount_id_user, &mount.id, sizeof(mount.id));
    };
    if (header.bytes < length) {
        const FileHandleHeader overflow{static_cast<u32>(length), MINIOS_FS_EXPORT_FILEID_INVALID};
        if (!proc::syscall::copy_to_user(handle_user, &overflow, sizeof(overflow))) {
            return MINIOS_FS_EXPORT_ERR_EFAULT;
        }
        if (!write_mount_id()) {
            return MINIOS_FS_EXPORT_ERR_EFAULT;
        }
        return MINIOS_FS_EXPORT_ERR_EOVERFLOW;
    }
    const FileHandleHeader result{static_cast<u32>(length), type};
    if (!proc::syscall::copy_to_user(handle_user, &result, sizeof(result))) {
        return MINIOS_FS_EXPORT_ERR_EFAULT;
    }
    if (!proc::syscall::copy_to_user(handle_user + sizeof(result), data, length)) {
        return MINIOS_FS_EXPORT_ERR_EFAULT;
    }
    if (!write_mount_id()) {
        return MINIOS_FS_EXPORT_ERR_EFAULT;
    }
    return 0;
}

i64 name_to_handle_at_path(const char* path, bool follow, u64 handle_user, u64 mount_id_user, bool unique) {
    if (!path || !valid_path(path)) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!handle_user || !mount_id_user) {
        return MINIOS_FS_EXPORT_ERR_EFAULT;
    }
    FileError lookup_error = FileError::MINIOS_FS_ERROR_NONE_CODE;
    MountIdentity mount{};
    lib::ScopedOwner<Inode, inode_put_ref> inode(lookup_inode(path, &lookup_error, follow, &mount));
    if (!inode) {
        return static_cast<i64>(lookup_error);
    }
    return encode_handle_to_user(*inode, mount, unique, handle_user, mount_id_user);
}

i64 name_to_handle_at_file(File& file, u64 handle_user, u64 mount_id_user, bool unique) {
    if (!file.inode) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!handle_user || !mount_id_user) {
        return MINIOS_FS_EXPORT_ERR_EFAULT;
    }
    if (!file.mount.id) {
        return MINIOS_FS_EXPORT_ERR_ENOTSUP;
    }
    return encode_handle_to_user(*file.inode, file.mount, unique, handle_user, mount_id_user);
}

i64 open_by_handle_at_file(File* mount_file, u64 handle_user, u32 flags, bool& close_exec, File*& out) {
    out = nullptr;
    close_exec = false;
    if (!mount_file || !mount_file->inode) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (!handle_user) {
        return MINIOS_FS_EXPORT_ERR_EFAULT;
    }
    FileHandleHeader header{};
    if (!proc::syscall::copy_from_user(&header, handle_user, sizeof(header))) {
        return MINIOS_FS_EXPORT_ERR_EFAULT;
    }
    if (!header.bytes || header.bytes > MINIOS_FS_EXPORT_HANDLE_MAX_BYTES) {
        return MINIOS_FS_EXPORT_ERR_EINVAL;
    }
    u8 data[MINIOS_FS_EXPORT_HANDLE_MAX_BYTES]{};
    if (!proc::syscall::copy_from_user(data, handle_user + sizeof(header), header.bytes)) {
        return MINIOS_FS_EXPORT_ERR_EFAULT;
    }
    const auto access = flags & MINIOS_FS_EXPORT_ACCESS_MASK;
    if (access == MINIOS_FS_EXPORT_ACCESS_MASK) {
        return MINIOS_FS_EXPORT_ERR_EINVAL;
    }
    const auto allowed = MINIOS_FS_EXPORT_ACCESS_MASK | MINIOS_FS_EXPORT_O_CLOEXEC | MINIOS_FS_EXPORT_O_DIRECTORY |
                         MINIOS_FS_EXPORT_O_NOFOLLOW;
    if ((flags & ~allowed) != 0) {
        return MINIOS_FS_EXPORT_ERR_EINVAL;
    }
    close_exec = (flags & MINIOS_FS_EXPORT_O_CLOEXEC) != 0;
    auto* const sb = mount_file->inode->sb;
    const auto* const ops = sb ? sb->export_ops : nullptr;
    if (!ops || !ops->decode) {
        return MINIOS_FS_EXPORT_ERR_ENOTSUP;
    }
    Inode* opened_inode = nullptr;
    const auto decoded = ops->decode(*sb, header.type, data, header.bytes, opened_inode);
    if (decoded < 0) {
        return decoded;
    }
    if (!opened_inode) {
        return MINIOS_FS_EXPORT_ERR_EINVAL;
    }
    lib::ScopedOwner<Inode, inode_put_ref> inode(opened_inode);
    if (inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        if (access != MINIOS_FS_OPEN_RDONLY_MODE) {
            return MINIOS_FS_EXPORT_ERR_EISDIR;
        }
    }
    if (inode->type == InodeType::MINIOS_FS_INODE_SYMLINK_TYPE) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_LOOP_CODE);
    }
    if (inode->type == InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_NO_ADDRESS_CODE);
    }
    if (mount_readonly(*inode) && access != MINIOS_FS_OPEN_RDONLY_MODE) {
        return MINIOS_FS_EXPORT_ERR_EROFS;
    }
    u32 required = 0;
    if (access != MINIOS_FS_OPEN_WRONLY_MODE) {
        required |= MINIOS_FS_PERMISSION_READ_MASK;
    }
    if (access != MINIOS_FS_OPEN_RDONLY_MODE) {
        required |= MINIOS_FS_PERMISSION_WRITE_MASK;
    }
    if (required && !permission_allowed(*inode, required)) {
        return MINIOS_FS_EXPORT_ERR_EACCES;
    }
    lib::ScopedOwner<File> file(new File());
    if (!file) {
        return MINIOS_FS_EXPORT_ERR_ENOMEM;
    }
    auto* const target_inode = inode.release();
    file->writeback_cursor = page_cache::writeback_cursor();
    file->inode = target_inode;
    file->mount = mount_file->mount;
    sample_syncfs_error(*file);
    file->flags = access;
    if (flags & MINIOS_FS_EXPORT_O_DIRECTORY) {
        file->flags |= MINIOS_FS_OPEN_DIRECTORY_MASK;
    }
    file->fops = target_inode->fops ? target_inode->fops : &MINIOS_FS_CACHE_FILE_OPS;
    file->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    if (file->fops->open) {
        const auto opened = file->fops->open(file.get());
        if (opened) {
            inode_put_ref(file->inode);
            file->inode = nullptr;
            return opened;
        }
    }
    out = file.release();
    return 0;
}

File* create_from_stage(const char* path, Inode* stage) {
    if (!stage || stage->sb) {
        return nullptr;
    }
    if (stage->nlink || stage->refcount.load() != 1) {
        return nullptr;
    }
    constexpr u32 MINIOS_FS_COPY_CREATE_FLAGS =
        MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_EXCLUSIVE_MASK | MINIOS_FS_OPEN_RDWR_MODE;
    FileError error{};
    return open_file(path, MINIOS_FS_COPY_CREATE_FLAGS, stage, error, OpenPolicy::MINIOS_FS_OPEN_NATIVE_POLICY,
                     MINIOS_FS_MODE_CREATE_DEFAULT);
}

isize read(File* file, void* buf, usize len) {
    if (!has_file_ops(file) || !file->fops->read) {
        return -1;
    }
    if (file->flags & MINIOS_FS_OPEN_WRONLY_MODE) {
        return -1;
    }
    if (file->inode && file->inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return -1;
    }
    u64 t0 = arch::read_time();
    isize r = file->fops->read(file, buf, len);
    if (r > 0) {
        inode_touch_read(file->inode);
    }
    bpf::trace_event(bpf::TracePoint::MINIOS_BPF_TRACE_VFS_READ_ID, arch::read_time() - t0);
    return r;
}

FileError allocate_range(Inode& inode, RangeOperation operation, u64 start, u64 end) {
    using enum FileError;
    if (start >= end) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (end > INT64_MAX || end > inode.max_bytes) {
        return MINIOS_FS_ERROR_TOO_LARGE_CODE;
    }
    if (!inode.iops || !inode.iops->allocate_range) {
        return MINIOS_FS_ERROR_UNSUPPORTED_CODE;
    }
    sync::IrqLockGuard mutation(inode.mutation_lock);
    if (mount_readonly(inode)) {
        return MINIOS_FS_ERROR_READ_ONLY_CODE;
    }
    if (inode.verity_active) {
        return MINIOS_FS_ERROR_PERMISSION_CODE;
    }
    const auto size = inode.size;
    const auto result = inode.iops->allocate_range(inode, operation, start, end);
    if (result == MINIOS_FS_ERROR_NONE_CODE) {
        if (operation == RangeOperation::MINIOS_FS_RANGE_PUNCH_HOLE || inode.size != size) {
            remove_privileged_mode_bits(&inode);
        }
        inode_touch_change(&inode);
    }
    return result;
}

static isize write_chunk(File* file, const void* buf, usize len) {
    if (!has_file_ops(file) || !file->fops->write) {
        return -1;
    }
    if (!(file->flags & (MINIOS_FS_OPEN_WRONLY_MODE | MINIOS_FS_OPEN_RDWR_MODE))) {
        return -1;
    }
    if (file->inode && file->inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return -1;
    }
    if (file->inode && mount_readonly(*file->inode)) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_READ_ONLY_CODE);
    }
    const auto written = file->fops->write(file, buf, len);
    if (written > 0) {
        inode_touch_write(file->inode);
        remove_privileged_mode_bits(file->inode);
    }
    return written;
}

isize write(File* file, const void* buf, usize len) {
    if (!file || !file->inode) {
        return -1;
    }
    if (file->inode->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        sync::IrqLockGuard mutation(file->inode->mutation_lock);
        return write_chunk(file, buf, len);
    }
    return write_chunk(file, buf, len);
}

FileWriter::FileWriter(File& file, WritePlacement placement) : file_(file) {
    if (file.inode && file.inode->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        this->position_irq_ = file.position_lock.lock_irqsave();
        this->mutation_irq_ = file.inode->mutation_lock.lock_irqsave();
        file.placement = placement;
        this->locked_ = true;
    }
}

FileWriter::~FileWriter() {
    if (this->locked_) {
        this->file_.placement = WritePlacement::MINIOS_FS_WRITE_PLACEMENT_DEFAULT;
        this->file_.inode->mutation_lock.unlock_irqrestore(this->mutation_irq_);
        this->file_.position_lock.unlock_irqrestore(this->position_irq_);
    }
}

isize FileWriter::write(const void* data, usize bytes) {
    return write_chunk(&this->file_, data, bytes);
}

bool fsync(File* file) {
    if (file && file->inode) {
        inode_flush_atime(file->inode);
    }
    if (!has_file_ops(file) || !file->fops->sync) {
        return true;
    }
    return file->fops->sync(file->inode, file->writeback_cursor);
}

FileError syncfs(File& file) {
    if (!file.inode) {
        return FileError::MINIOS_FS_ERROR_INVALID_CODE;
    }
    auto* const target = sync_target(*file.inode);
    if (!target) {
        return FileError::MINIOS_FS_ERROR_NONE_CODE;
    }
    if (target->upper && target->sync_fs) {
        return target->sync_fs(target, true) ? FileError::MINIOS_FS_ERROR_NONE_CODE
                                             : FileError::MINIOS_FS_ERROR_IO_CODE;
    }
    return page_cache::sync_superblock(*target, file.syncfs_cursor);
}

void close(File* file) {
    file_put(file);
}

bool mkdir(const char* path) {
    return mkdir_mode(path, MINIOS_FS_MODE_DIRECTORY_CREATE_DEFAULT);
}

FileError make_directory(const char* path, u32 mode) {
    using enum FileError;
    PathRead paths;
    DentryRef parent;
    PathText parent_path;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    const auto resolved = resolve_parent(path, parent, name, parent_path);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }

    FileError error = MINIOS_FS_ERROR_MISSING_CODE;
    const auto entry = lookup_child(parent.get(), name, true, error, parent_path.data());
    if (!entry) {
        return error;
    }
    if (entry->mount_root || entry->parent != parent) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    sync::IrqLockGuard directory(parent->lifetime_lock);
    sync::IrqLockGuard guard(entry->lifetime_lock);
    auto* const dir = parent->inode.load();
    if (dir && mount_readonly(*dir)) {
        return MINIOS_FS_ERROR_READ_ONLY_CODE;
    }
    if (!has_inode_ops(dir) || !dir->iops->mkdir) {
        return MINIOS_FS_ERROR_READ_ONLY_CODE;
    }
    const auto allowed = permission_allowed(*dir, MINIOS_FS_PERMISSION_WRITE_MASK | MINIOS_FS_PERMISSION_EXECUTE_MASK);
    if (!allowed) {
        return MINIOS_FS_ERROR_ACCESS_CODE;
    }
    if (entry->inode.load()) {
        return MINIOS_FS_ERROR_EXISTS_CODE;
    }
    const auto credentials = current_credentials();
    detail::PosixAcl default_acl;
    bool has_default_acl = false;
    (void)parent_default_acl(dir, default_acl, has_default_acl);
    const auto requested_mode = mode & MINIOS_FS_PERMISSION_MODE_MASK;
    const auto permitted_mode = has_default_acl ? requested_mode : requested_mode & ~credentials.umask;
    const InodeAttributes attributes{.mode = permitted_mode, .uid = credentials.fsuid, .gid = credentials.fsgid};
    FileError create_error = MINIOS_FS_ERROR_MEMORY_CODE;
    auto* const created = dir->iops->mkdir(dir, name, attributes, create_error);
    if (!created) {
        return create_error;
    }
    created->uid = attributes.uid;
    created->gid = attributes.gid;
    created->mode = attributes.mode;
    if (has_default_acl) {
        (void)apply_inherited_acl(dir, created, requested_mode, true);
    }
    inode_touch_write(created);
    publish_name(entry.get(), created);
    inode_touch_write(dir);
    return MINIOS_FS_ERROR_NONE_CODE;
}

bool mkdir_mode(const char* path, u32 mode) {
    return make_directory(path, mode) == FileError::MINIOS_FS_ERROR_NONE_CODE;
}

namespace {
Inode* pin_file(Inode& inode) {
    if (inode.iops && inode.iops->pin_backing) {
        return inode.iops->pin_backing(&inode);
    }
    inode_get_ref(&inode);
    return &inode;
}

// 当另一条路径直接位于本视图的上层时，还要比较即将创建的名字。
bool separate_write_name(const DentryRef& view, const DentryRef& other) {
    if (!view->owner_sb || !other->owner_sb) {
        return true;
    }
    if (view->owner_sb->upper != other->owner_sb) {
        return true;
    }
    lib::ScopedOwner<Inode, inode_put_ref> parent(pin_entry(DentryRef(view->parent)));
    if (!parent || !parent->iops) {
        return false;
    }
    if (!parent->iops->separate_write_name) {
        return false;
    }
    return parent->iops->separate_write_name(parent.get(), view->name, *other.get());
}

FileError unlink_entry(const char* path, bool require_directory, bool require_nondirectory, const Inode* expected) {
    using enum FileError;
    PathRead paths;
    DentryRef parent;
    PathText parent_path;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    const auto resolved = resolve_parent(path, parent, name, parent_path);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    FileError lookup_error = MINIOS_FS_ERROR_MISSING_CODE;
    const auto target_d = lookup_child(parent.get(), name, false, lookup_error, parent_path.data());
    if (!target_d) {
        return lookup_error;
    }
    if (target_d->mount_root) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    if (target_d->parent != parent || target_d == parent.get()) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    sync::IrqLockGuard directory(parent->lifetime_lock);
    auto* const dir = parent->inode.load();
    if (!dir) {
        return MINIOS_FS_ERROR_READ_ONLY_CODE;
    }
    if (mount_readonly(*dir)) {
        return MINIOS_FS_ERROR_READ_ONLY_CODE;
    }
    if (!dir->iops || !dir->iops->unlink) {
        return MINIOS_FS_ERROR_READ_ONLY_CODE;
    }
    const auto allowed = permission_allowed(*dir, MINIOS_FS_PERMISSION_WRITE_MASK | MINIOS_FS_PERMISSION_EXECUTE_MASK);
    if (!allowed) {
        return MINIOS_FS_ERROR_ACCESS_CODE;
    }

    Inode* target = nullptr;
    bool last_link = false;
    {
        // 与 open 取引用互斥。后端在自己的目录锁内确认名字、目标和空目录条件。
        sync::IrqLockGuard guard(target_d->lifetime_lock);
        target = target_d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (!target || target->sb != dir->sb) {
            return MINIOS_FS_ERROR_MISSING_CODE;
        }
        if (expected && expected != target) {
            return MINIOS_FS_ERROR_MISSING_CODE;
        }
        const auto directory = target->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
        const auto path_length = strlen(path);
        bool trailing_slash = false;
        if (path_length) {
            trailing_slash = path[path_length - 1] == '/';
        }
        if (trailing_slash && !directory) {
            return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
        }
        if (require_directory && !directory) {
            return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
        }
        if (require_nondirectory && directory) {
            return MINIOS_FS_ERROR_DIRECTORY_CODE;
        }
        sync::IrqLockGuard links(target->links_lock);
        const auto removed = dir->iops->unlink(dir, name, target);
        if (!removed) {
            return directory ? MINIOS_FS_ERROR_NOT_EMPTY_CODE : MINIOS_FS_ERROR_IO_CODE;
        }
        publish_name(target_d.get(), nullptr);
        last_link = target->nlink == 0;
        inode_touch_change(target);
        if (!last_link) {
            inode_touch_write(dir);
        }
    }
    if (last_link) {
        inode_put_tree_ref(target);
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

bool unlink_name(const char* path, const Inode* expected) {
    return unlink_entry(path, false, false, expected) == FileError::MINIOS_FS_ERROR_NONE_CODE;
}

}  // namespace

namespace {
using enum FileError;

bool below(const Dentry* node, const Dentry* ancestor) {
    while (node) {
        if (node == ancestor) {
            return true;
        }
        if (node == node->parent) {
            break;
        }
        node = node->parent;
    }
    return false;
}

FileError rename_endpoint(const char* path, DentryRef& entry) {
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    DentryRef parent;
    PathText parent_path;
    const auto resolved = resolve_parent(path, parent, name, parent_path);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    FileError error = MINIOS_FS_ERROR_MISSING_CODE;
    entry = lookup_child(parent.get(), name, true, error, parent_path.data());
    if (!entry) {
        return error;
    }
    if (entry->mount_root || entry->parent != parent) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError validate_rename(const RenameEntry& from, const RenameEntry& to, bool no_replace, const Inode* expected) {
    if (!from.inode) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (expected && from.inode != expected) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (!from.directory || !to.directory) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (from.directory->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE ||
        to.directory->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (from.directory->sb != to.directory->sb) {
        return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
    }
    if (!to.inode) {
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    if (no_replace) {
        return MINIOS_FS_ERROR_EXISTS_CODE;
    }
    if (expected && from.inode == to.inode) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto src_dir = from.inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    const auto dst_dir = to.inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    if (src_dir != dst_dir) {
        return src_dir ? MINIOS_FS_ERROR_NOT_DIRECTORY_CODE : MINIOS_FS_ERROR_DIRECTORY_CODE;
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

void remove_hash_locked(Dentry& entry) {
    auto* slot = &g_dcache_buckets[dcache_hash(entry.parent, entry.name)];
    while (slot->load() != &entry) {
        slot = &slot->load()->hash_next;
    }
    slot->store(entry.hash_next.load());
}

void insert_hash_locked(Dentry& entry) {
    auto& head = g_dcache_buckets[dcache_hash(entry.parent, entry.name)];
    entry.hash_next.store(head.load());
    head.store(&entry);
}

// 两个父目录的子项数不变。移动源目录项本身，子树、已打开文件和挂载根的父链仍然有效。
void exchange_names(Dentry& from, Dentry& to) {
    sync::IrqLockGuard guard(g_dcache_lock);
    remove_hash_locked(from);
    remove_hash_locked(to);
    auto* const original = from.parent;
    from.parent = to.parent;
    to.parent = original;
    char saved[abi::MINIOS_ABI_FILE_NAME_BYTES];
    memcpy(saved, from.name, sizeof(saved));
    memcpy(from.name, to.name, sizeof(from.name));
    memcpy(to.name, saved, sizeof(to.name));
    insert_hash_locked(from);
    insert_hash_locked(to);
}

FileError move_names(Dentry& source, Dentry& destination, bool no_replace, const Inode* expected, bool trailing) {
    const RenameEntry from{source.parent->inode.load(), source.name, source.inode.load()};
    const RenameEntry to{destination.parent->inode.load(), destination.name, destination.inode.load()};
    const auto validation = validate_rename(from, to, no_replace, expected);
    if (validation != MINIOS_FS_ERROR_NONE_CODE) {
        return validation;
    }
    if (!permission_allowed(*from.directory, MINIOS_FS_PERMISSION_WRITE_MASK | MINIOS_FS_PERMISSION_EXECUTE_MASK)) {
        return MINIOS_FS_ERROR_ACCESS_CODE;
    }
    if (!permission_allowed(*to.directory, MINIOS_FS_PERMISSION_WRITE_MASK | MINIOS_FS_PERMISSION_EXECUTE_MASK)) {
        return MINIOS_FS_ERROR_ACCESS_CODE;
    }
    if (trailing && from.inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (from.inode == to.inode) {
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    if (below(destination.parent, &source)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (below(source.parent, &destination)) {
        return MINIOS_FS_ERROR_NOT_EMPTY_CODE;
    }
    if (mount_readonly(*from.directory) || mount_readonly(*to.directory)) {
        return MINIOS_FS_ERROR_READ_ONLY_CODE;
    }
    if (!has_inode_ops(from.directory) || !from.directory->iops->rename) {
        return MINIOS_FS_ERROR_UNSUPPORTED_CODE;
    }
    const auto moved = from.directory->iops->rename(from, to);
    if (moved != MINIOS_FS_ERROR_NONE_CODE) {
        return moved;
    }
    exchange_names(source, destination);
    ++g_rename_epoch;
    publish_name(&destination, nullptr);
    if (to.inode && !to.inode->nlink) {
        inode_put_tree_ref(to.inode);
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}
}  // namespace

FileError rename(const char* source, const char* destination, bool no_replace, const Inode* expected) {
    for (;;) {
        DentryRef from;
        DentryRef to;
        u64 epoch;
        {
            PathRead paths;
            epoch = g_rename_epoch;
            const auto first = rename_endpoint(source, from);
            if (first != MINIOS_FS_ERROR_NONE_CODE) {
                return first;
            }
            if (!from->inode.load()) {
                return MINIOS_FS_ERROR_MISSING_CODE;
            }
            const auto second = rename_endpoint(destination, to);
            if (second != MINIOS_FS_ERROR_NONE_CODE) {
                return second;
            }
            if (from->owner_sb != to->owner_sb) {
                return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
            }
        }
        // 慢路径解析可以递归进入 overlay。只在复查和提交时独占路径，改名竞争后重走父链。
        PathWrite writer;
        if (epoch != g_rename_epoch) {
            continue;
        }
        const auto trailing = source[strlen(source) - 1] == '/' || destination[strlen(destination) - 1] == '/';
        return move_names(*from.get(), *to.get(), no_replace, expected, trailing);
    }
}

abi::RenameResult rename_matching(const char* source, const char* destination, const Inode& expected) {
    using enum abi::RenameResult;
    const auto result = rename(source, destination, false, &expected);
    if (result == MINIOS_FS_ERROR_NONE_CODE) {
        return MINIOS_ABI_RENAME_COMPLETE_RESULT;
    }
    if (result == MINIOS_FS_ERROR_CROSS_DEVICE_CODE || result == MINIOS_FS_ERROR_UNSUPPORTED_CODE) {
        return MINIOS_ABI_RENAME_COPY_RESULT;
    }
    return MINIOS_ABI_RENAME_FAILED_RESULT;
}

void detail::discard_rename_marker(Dentry& marker) {
    KASSERT(g_path_slots[arch::current_cpu().cpu_index].writing, "whiteout removal outside rename");
    auto* const dir = marker.parent->inode.load();
    auto* const inode = marker.inode.load();
    KASSERT(dir && tmpfs::supports_whiteouts(*dir), "unprepared whiteout parent");
    KASSERT(inode && inode->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE, "unprepared whiteout");
    {
        sync::IrqLockGuard links(inode->links_lock);
        const auto removed = dir->iops->unlink(dir, marker.name, inode);
        KASSERT(removed, "pinned tmpfs marker disappeared during exclusive rename");
        publish_name(&marker, nullptr);
        inode_touch_change(inode);
    }
    if (!inode->nlink) {
        inode_put_tree_ref(inode);
    }
}

bool unlink(const char* path) {
    return unlink_name(path, nullptr);
}

FileError unlink_path(const char* path, bool directory, const Inode* expected) {
    if (directory) {
        return unlink_entry(path, true, false, expected);
    }
    return unlink_entry(path, false, true, expected);
}

bool unlink_matching(const char* path, const Inode& expected) {
    return unlink_name(path, &expected);
}

bool same_file(Inode& left, Inode& right) {
    if (&left == &right) {
        return true;
    }
    lib::ScopedOwner<Inode, inode_put_ref> first(pin_file(left));
    lib::ScopedOwner<Inode, inode_put_ref> second(pin_file(right));
    if (!first || !second) {
        return true;
    }
    return first->sb == second->sb && first->ino == second->ino;
}

u64 file_size(Inode& inode) {
    lib::ScopedOwner<Inode, inode_put_ref> backing(pin_file(inode));
    sync::IrqLockGuard io(backing->io_lock);
    return backing->size;
}

bool distinct_targets(const char* first, const char* second) {
    PathRead paths;
    const auto left = path_lookup(first, true);
    if (!left) {
        return false;
    }
    const auto right = path_lookup(second, true);
    if (!right || left == right.get()) {
        return false;
    }
    lib::ScopedOwner<Inode, inode_put_ref> a(pin_entry(left));
    lib::ScopedOwner<Inode, inode_put_ref> b(pin_entry(right));
    if (a && b) {
        return !same_file(*a, *b);
    }
    const auto separate = separate_write_name(left, right);
    if (!separate) {
        return false;
    }
    return separate_write_name(right, left);
}

abi::PublishResult copy_to_path(File* source, const char* path, bool append) {
    if (!source || !source->inode) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    if (source->inode->type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    FileError error{};
    lib::ScopedOwner<File, close> destination(open_checked(path, MINIOS_FS_OPEN_RDWR_MODE, error));
    if (destination) {
        return replace_contents(source, destination.get(), append);
    }
    if (error != FileError::MINIOS_FS_ERROR_MISSING_CODE) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    // 先完成所有源读取。目录项和新内容一起提交，避免设备故障时依赖第二笔删除事务。
    lib::ScopedOwner<File, close> stage(open_temporary());
    if (!stage) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    const auto staged = replace_contents(source, stage.get());
    if (staged != MINIOS_ABI_FILE_PUBLISH_COMPLETE) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    lib::ScopedOwner<File, close> created(create_from_stage(path, stage->inode));
    if (created) {
        const auto synced = fsync(created.get());
        return synced ? MINIOS_ABI_FILE_PUBLISH_COMPLETE : MINIOS_ABI_FILE_SYNC_PENDING;
    }
    if (!append) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    // 两个追加者同时看见空名字，独占创建只允许一个成功。
    lib::ScopedOwner<File, close> existing(open(path, MINIOS_FS_OPEN_RDWR_MODE));
    return replace_contents(source, existing.get(), true);
}

FileError create_symlink(const char* target, const char* path) {
    using enum FileError;
    if (!target) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto target_length = strlen(target);
    if (!target_length || target_length >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    PathRead paths;
    DentryRef parent;
    PathText parent_path;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    const auto resolved = resolve_parent(path, parent, name, parent_path);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    FileError error = MINIOS_FS_ERROR_MISSING_CODE;
    const auto entry = lookup_child(parent.get(), name, true, error, parent_path.data());
    if (!entry) {
        return error;
    }
    if (entry->mount_root || entry->parent != parent) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    sync::IrqLockGuard directory(parent->lifetime_lock);
    sync::IrqLockGuard guard(entry->lifetime_lock);
    auto* const dir = parent->inode.load();
    if (dir && mount_readonly(*dir)) {
        return MINIOS_FS_ERROR_READ_ONLY_CODE;
    }
    if (!has_inode_ops(dir) || !dir->iops->symlink) {
        return MINIOS_FS_ERROR_UNSUPPORTED_CODE;
    }
    const auto allowed = permission_allowed(*dir, MINIOS_FS_PERMISSION_WRITE_MASK | MINIOS_FS_PERMISSION_EXECUTE_MASK);
    if (!allowed) {
        return MINIOS_FS_ERROR_ACCESS_CODE;
    }
    if (entry->inode.load()) {
        return MINIOS_FS_ERROR_EXISTS_CODE;
    }
    FileError symlink_error = MINIOS_FS_ERROR_MEMORY_CODE;
    auto* const created = dir->iops->symlink(dir, name, target, symlink_error);
    if (!created) {
        return symlink_error;
    }
    const auto credentials = current_credentials();
    created->type = InodeType::MINIOS_FS_INODE_SYMLINK_TYPE;
    created->uid = credentials.fsuid;
    created->gid = credentials.fsgid;
    created->mode = MINIOS_FS_MODE_SYMLINK_DEFAULT;
    created->nlink = 1;
    created->size = strlen(target);
    inode_touch_write(created);
    publish_name(entry.get(), created);
    inode_touch_write(dir);
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError create_socket_node(const char* path, Inode*& out) {
    using enum FileError;
    out = nullptr;
    if (!path) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    PathRead paths;
    DentryRef parent;
    PathText parent_path;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    const auto resolved = resolve_parent(path, parent, name, parent_path);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    FileError error = MINIOS_FS_ERROR_MISSING_CODE;
    const auto entry = lookup_child(parent.get(), name, true, error, parent_path.data());
    if (!entry) {
        return error;
    }
    if (entry->mount_root || entry->parent != parent) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    sync::IrqLockGuard directory(parent->lifetime_lock);
    sync::IrqLockGuard guard(entry->lifetime_lock);
    auto* const dir = parent->inode.load();
    if (dir && mount_readonly(*dir)) {
        return MINIOS_FS_ERROR_READ_ONLY_CODE;
    }
    if (!has_inode_ops(dir) || !dir->iops->create_socket) {
        return MINIOS_FS_ERROR_UNSUPPORTED_CODE;
    }
    const auto allowed = permission_allowed(*dir, MINIOS_FS_PERMISSION_WRITE_MASK | MINIOS_FS_PERMISSION_EXECUTE_MASK);
    if (!allowed) {
        return MINIOS_FS_ERROR_ACCESS_CODE;
    }
    if (entry->inode.load()) {
        return MINIOS_FS_ERROR_EXISTS_CODE;
    }
    const auto credentials = current_credentials();
    const auto requested_mode = MINIOS_FS_MODE_SOCKET_DEFAULT & MINIOS_FS_PERMISSION_MODE_MASK;
    const auto permitted_mode = requested_mode & ~credentials.umask;
    const InodeAttributes attributes{.mode = permitted_mode, .uid = credentials.fsuid, .gid = credentials.fsgid};
    FileError socket_error = MINIOS_FS_ERROR_MEMORY_CODE;
    auto* const created = dir->iops->create_socket(dir, name, attributes, socket_error);
    if (!created) {
        return socket_error;
    }
    created->uid = attributes.uid;
    created->gid = attributes.gid;
    created->mode = attributes.mode;
    inode_touch_write(created);
    publish_name(entry.get(), created);
    inode_touch_write(dir);
    inode_get_ref(created);
    out = created;
    return MINIOS_FS_ERROR_NONE_CODE;
}

bool symlink(const char* target, const char* path) {
    return create_symlink(target, path) == FileError::MINIOS_FS_ERROR_NONE_CODE;
}

isize readlink(const char* path, char* out, usize capacity) {
    using enum FileError;
    if (!out || !capacity) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (capacity > abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    PathRead paths;
    const auto entry = path_lookup(path, false, nullptr, false);
    if (!entry) {
        return static_cast<isize>(MINIOS_FS_ERROR_MISSING_CODE);
    }
    lib::ScopedOwner<Inode, inode_put_ref> pinned(pin_entry(entry));
    if (!pinned) {
        return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
    }
    if (pinned->type != InodeType::MINIOS_FS_INODE_SYMLINK_TYPE) {
        if (!pinned->iops || !pinned->iops->readlink) {
            return static_cast<isize>(MINIOS_FS_ERROR_INVALID_CODE);
        }
    } else if (!pinned->iops || !pinned->iops->readlink) {
        return static_cast<isize>(MINIOS_FS_ERROR_UNSUPPORTED_CODE);
    }
    return pinned->iops->readlink(pinned.get(), out, capacity);
}

bool get_dentry_path(const Dentry* entry, char* out, usize capacity, u32 preferred_id) {
    if (!entry || !out) {
        return false;
    }
    if (capacity < 2 || capacity > abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return false;
    }
    PathRead paths;
    usize position = capacity;
    out[--position] = '\0';
    auto* cursor = entry;
    const auto* const root = current_root_dentry();
    const MountPoint* preferred = nullptr;
    if (preferred_id) {
        auto* const table = current_mount_table();
        sync::IrqLockGuard guard(table->lock);
        for (usize i = 0; i < table->count; ++i) {
            if (table->entries[i].id == preferred_id) {
                // PathRead excludes table topology changes for this walk.
                preferred = &table->entries[i];
                break;
            }
        }
    }
    for (;;) {
        if (cursor == root) {
            break;
        }
        if (cursor->mount_root && (!preferred || preferred->root == cursor)) {
            bool matched = false;
            auto* const table = current_mount_table();
            sync::IrqLockGuard guard(table->lock);
            for (usize i = 0; i < table->count; ++i) {
                const auto& mount_point = table->entries[i];
                if (preferred && preferred != &mount_point) {
                    continue;
                }
                if (!mount_point.sb) {
                    continue;
                }
                if (mount_point.root != cursor) {
                    continue;
                }
                const auto length = strlen(mount_point.path);
                if (length + 1 > position) {
                    return false;
                }
                for (usize j = length; j > 0; --j) {
                    out[--position] = mount_point.path[j - 1];
                }
                matched = true;
                break;
            }
            if (matched) {
                break;
            }
        }
        const auto length = strlen(cursor->name);
        if (length + 1 > position) {
            return false;
        }
        for (usize i = length; i > 0; --i) {
            out[--position] = cursor->name[i - 1];
        }
        out[--position] = '/';
        cursor = cursor->parent;
        if (!cursor) {
            return false;
        }
    }
    if (position == capacity - 1) {
        if (capacity < 2) {
            return false;
        }
        out[0] = '/';
        out[1] = '\0';
        return true;
    }
    const auto length = capacity - position;
    memmove(out, out + position, length);
    return true;
}

FileError create_link(const char* old_path, const char* new_path, bool follow) {
    using enum FileError;
    if (!valid_path(old_path) || !valid_path(new_path)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    PathRead paths;
    FileError source_error = MINIOS_FS_ERROR_MISSING_CODE;
    lib::ScopedOwner<Inode, inode_put_ref> source(lookup_inode(old_path, &source_error, follow));
    auto* const target = source.get();
    if (!target) {
        return source_error;
    }
    const auto special = target->type == InodeType::MINIOS_FS_INODE_SYMLINK_TYPE ||
                         target->type == InodeType::MINIOS_FS_INODE_SOCKET_TYPE;
    if (target->type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE && !special) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    DentryRef parent;
    PathText parent_path;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    const auto length = strlen(new_path);
    if (!length || new_path[length - 1] == '/') {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    const auto resolved = resolve_parent(new_path, parent, name, parent_path);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    FileError error = MINIOS_FS_ERROR_MISSING_CODE;
    const auto entry = lookup_child(parent.get(), name, true, error, parent_path.data());
    if (!entry) {
        return error;
    }
    if (entry->mount_root || entry->parent != parent) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    sync::IrqLockGuard directory(parent->lifetime_lock);
    sync::IrqLockGuard guard(entry->lifetime_lock);
    auto* const dir = parent->inode.load();
    if (dir && mount_readonly(*dir)) {
        return MINIOS_FS_ERROR_READ_ONLY_CODE;
    }
    if (!has_inode_ops(dir) || !dir->iops->link) {
        return MINIOS_FS_ERROR_UNSUPPORTED_CODE;
    }
    const auto allowed = permission_allowed(*dir, MINIOS_FS_PERMISSION_WRITE_MASK | MINIOS_FS_PERMISSION_EXECUTE_MASK);
    if (!allowed) {
        return MINIOS_FS_ERROR_ACCESS_CODE;
    }
    if (target->sb != dir->sb) {
        return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
    }
    if (entry->inode.load()) {
        return MINIOS_FS_ERROR_EXISTS_CODE;
    }
    sync::IrqLockGuard links(target->links_lock);
    if (!target->nlink || target->nlink == UINT32_MAX) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    const auto linked = dir->iops->link(dir, name, target);
    if (!linked) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    publish_name(entry.get(), target);
    inode_touch_change(target);
    inode_touch_write(dir);
    return MINIOS_FS_ERROR_NONE_CODE;
}

bool link(const char* old_path, const char* new_path, bool follow) {
    return create_link(old_path, new_path, follow) == FileError::MINIOS_FS_ERROR_NONE_CODE;
}

i64 seek(File* file, i64 offset, i32 whence) {
    if (!file || !file->inode) {
        return -1;
    }
    sync::IrqLockGuard guard(file->position_lock);
    if (file->inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        if (whence || offset < 0) {
            return -1;
        }
        if (!offset) {
            delete[] file->directory.entries;
            file->directory = {};
        }
        file->offset = static_cast<u64>(offset);
        return offset;
    }
    if (file->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return -1;
    }
    u64 base = 0;
    if (whence == 1) {
        base = file->offset;
    } else if (whence == 2) {
        base = file_size(*file->inode);
    } else if (whence != 0) {
        return -1;
    }
    i64 next{};
    if (base > INT64_MAX) {
        return -1;
    }
    const auto overflow = __builtin_add_overflow(static_cast<i64>(base), offset, &next);
    if (overflow || next < 0) {
        return -1;
    }
    file->offset = static_cast<u64>(next);
    return next;
}

FileError snapshot_directory(File& file) {
    PathRead paths;
    if (file.directory.entries) {
        return FileError::MINIOS_FS_ERROR_NONE_CODE;
    }
    auto* const dir = file.inode;
    if (!dir || !file.dentry) {
        return FileError::MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return FileError::MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (!dir->iops || !dir->iops->readdir) {
        return FileError::MINIOS_FS_ERROR_IO_CODE;
    }
    // 每次从头枚举，只有一次完整枚举成功才发布。VFS 增删同一目录也持有此锁。
    sync::IrqLockGuard directory(file.dentry->lifetime_lock);
    constexpr usize MINIOS_FS_DIRECTORY_INITIAL_ENTRIES = 16;
    for (auto capacity = MINIOS_FS_DIRECTORY_INITIAL_ENTRIES; capacity <= INTPTR_MAX / sizeof(DirEntryInfo);
         capacity *= 2) {
        auto* const entries = new DirEntryInfo[capacity];
        if (!entries) {
            return FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        }
        const auto count = dir->iops->readdir(dir, entries, capacity, 0);
        if (count == static_cast<isize>(FileError::MINIOS_FS_ERROR_MEMORY_CODE) ||
            count == static_cast<isize>(FileError::MINIOS_FS_ERROR_AGAIN_CODE)) {
            delete[] entries;
            return static_cast<FileError>(count);
        }
        if (count < 0 || static_cast<usize>(count) > capacity) {
            delete[] entries;
            return FileError::MINIOS_FS_ERROR_IO_CODE;
        }
        if (static_cast<usize>(count) < capacity) {
            file.directory = {entries, static_cast<usize>(count)};
            inode_touch_read(dir);
            return FileError::MINIOS_FS_ERROR_NONE_CODE;
        }
        delete[] entries;
    }
    return FileError::MINIOS_FS_ERROR_MEMORY_CODE;
}

isize readdir(const char* path, DirEntryInfo* out, usize max_entries, usize skip) {
    PathRead paths;
    if (!out || !max_entries) {
        return -1;
    }
    const auto d = path_lookup(path, /*allow_negative=*/false);
    if (!d) {
        return -1;
    }
    sync::IrqLockGuard guard(d->lifetime_lock);
    Inode* dir = d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!dir || dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return -1;
    }
    if (!dir->iops || !dir->iops->readdir) {
        return -1;
    }
    const auto count = dir->iops->readdir(dir, out, max_entries, skip);
    return count;
}

// ---------------------------------------------------------------------------
// VFS initialization
// ---------------------------------------------------------------------------

void init() {
    g_kernel_fdt = new FdTable();
    KASSERT(g_kernel_fdt, "kernel fd table");
    for (usize i = 0; i < MINIOS_FS_DCACHE_HASH_BUCKETS; ++i) {
        g_dcache_buckets[i].store(nullptr);
    }
    g_root_mount_table.count = 0;
    {
        sync::IrqLockGuard registry(g_mount_registry_lock);
        register_mount_table_locked(&g_root_mount_table);
    }
    page_cache::init();

    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf(
        "[vfs] Initializing 4-Layer VFS + Page Cache + Filesystems (Phase "
        "6)\n");
    lib::kprintf("------------------------------------------------------------\n");

    mount_required("/", create_tmpfs(), "tmpfs");
    for (const auto* path : MINIOS_FS_BOOT_MOUNT_PATHS) {
        const auto created = mkdir(path);
        if (!created) {
            KPANIC("Cannot create mount point %s", path);
        }
    }
    mount_required("/proc", create_procfs(), "procfs");
    mount_required("/dev", create_devfs(), "devfs");

    const auto disk_ready = drivers::virtio_blk::init();
    KASSERT(disk_ready, "VirtIO block negotiation failed");
    mount_required("/mnt", create_minifs(/*format_if_needed=*/true), "minifs");
    mount_required("/overlay", create_overlayfs("/lower", "/upper"), "overlayfs");
    mount_required("/cow", cowfs::create_cowfs(), "cowfs");

    lib::kprintf(
        "[vfs] Mounted: / (tmpfs), /proc (procfs), /dev (devfs), /mnt (minifs+WAL), "
        "/overlay (overlayfs), /cow (cowfs)\n");
}

}  // namespace fs
