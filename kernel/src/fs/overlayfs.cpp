#include <drivers/random.hpp>
#include <fs/detail/whiteout.hpp>
#include <fs/page_cache.hpp>
#include <fs/verity.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace fs {
using enum abi::PublishResult;

namespace {
constexpr char MINIOS_FS_OVERLAY_WHITEOUT_PREFIX[] = ".wh.";
constexpr char MINIOS_FS_OVERLAY_OPAQUE_USER_XATTR[] = "user.overlay.opaque";
constexpr char MINIOS_FS_OVERLAY_OPAQUE_TRUSTED_XATTR[] = "trusted.overlay.opaque";
constexpr char MINIOS_FS_OVERLAY_REDIRECT_USER_XATTR[] = "user.overlay.redirect";
constexpr char MINIOS_FS_OVERLAY_REDIRECT_TRUSTED_XATTR[] = "trusted.overlay.redirect";
constexpr char MINIOS_FS_OVERLAY_METACOPY_USER_XATTR[] = "user.overlay.metacopy";
constexpr char MINIOS_FS_OVERLAY_METACOPY_TRUSTED_XATTR[] = "trusted.overlay.metacopy";
constexpr char MINIOS_FS_OVERLAY_ORIGIN_USER_XATTR[] = "user.overlay.origin";
constexpr char MINIOS_FS_OVERLAY_ORIGIN_TRUSTED_XATTR[] = "trusted.overlay.origin";
constexpr char MINIOS_FS_OVERLAY_UPPER_USER_XATTR[] = "user.overlay.upper";
constexpr char MINIOS_FS_OVERLAY_UPPER_TRUSTED_XATTR[] = "trusted.overlay.upper";
constexpr char MINIOS_FS_OVERLAY_INDEX_DIR_NAME[] = "index";
constexpr char MINIOS_FS_OVERLAY_UUID_USER_XATTR[] = "user.overlay.uuid";
constexpr char MINIOS_FS_OVERLAY_UUID_TRUSTED_XATTR[] = "trusted.overlay.uuid";
constexpr char MINIOS_FS_OVERLAY_IMPURE_USER_XATTR[] = "user.overlay.impure";
constexpr char MINIOS_FS_OVERLAY_IMPURE_TRUSTED_XATTR[] = "trusted.overlay.impure";
constexpr char MINIOS_FS_OVERLAY_IMPURE_MARKER[] = "y";
constexpr char MINIOS_FS_OVERLAY_WORK_DIR_NAME[] = "work";
constexpr char MINIOS_FS_OVERLAY_VOLATILE_MARKER_REL[] = "work/incompat/volatile/dirty";
constexpr i32 MINIOS_FS_OVERLAY_EXPORT_HANDLE_TYPE = 248;
constexpr usize MINIOS_FS_OVERLAY_EXPORT_HANDLE_BYTES = 36;
constexpr i64 MINIOS_FS_OVERLAY_EXPORT_ESTALE = -116;
constexpr i64 MINIOS_FS_OVERLAY_EXPORT_ENOTSUP = -95;
constexpr i64 MINIOS_FS_OVERLAY_EXPORT_ENOMEM = -12;
constexpr i64 MINIOS_FS_OVERLAY_EXPORT_EIO = -5;
constexpr char MINIOS_FS_OVERLAY_HEX_DIGITS[] = "0123456789abcdef";
constexpr u8 MINIOS_FS_OVERLAY_HANDLE_VERSION = 0;
constexpr u8 MINIOS_FS_OVERLAY_HANDLE_MAGIC = 0xfb;
constexpr u8 MINIOS_FS_OVERLAY_HANDLE_UPPER_FLAG = 1U << 2;
constexpr usize MINIOS_FS_OVERLAY_UUID_BYTES = 16;
constexpr usize MINIOS_FS_OVERLAY_UUID_HALF_BYTES = 8;
constexpr usize MINIOS_FS_OVERLAY_HANDLE_BYTES = 32;
constexpr usize MINIOS_FS_OVERLAY_HANDLE_UUID_OFFSET = 8;
constexpr usize MINIOS_FS_OVERLAY_HANDLE_INODE_OFFSET = 24;
constexpr usize MINIOS_FS_OVERLAY_HANDLE_SEARCH_DEPTH = 32;
constexpr char MINIOS_FS_OVERLAY_EXPORT_HANDLE_MARKER[] = "OVF1";
constexpr usize MINIOS_FS_OVERLAY_EXPORT_HANDLE_MARKER_BYTES = 4;
constexpr usize MINIOS_FS_OVERLAY_EXPORT_MARKER_OFFSET = MINIOS_FS_OVERLAY_HANDLE_BYTES;
static_assert(MINIOS_FS_OVERLAY_EXPORT_MARKER_OFFSET + MINIOS_FS_OVERLAY_EXPORT_HANDLE_MARKER_BYTES ==
              MINIOS_FS_OVERLAY_EXPORT_HANDLE_BYTES);
constexpr usize MINIOS_FS_OVERLAY_XINO_TOTAL_BITS = 64;
constexpr usize MINIOS_FS_OVERLAY_XINO_EXTRA_BITS = 2;
constexpr usize MINIOS_FS_OVERLAY_INDEX_NAME_BYTES = MINIOS_FS_OVERLAY_HANDLE_BYTES * 2;
constexpr u8 MINIOS_FS_OVERLAY_METACOPY_VERSION = 0;
constexpr u8 MINIOS_FS_OVERLAY_METACOPY_DIGEST_NONE = 0;
constexpr usize MINIOS_FS_OVERLAY_METACOPY_HEADER_BYTES = 4;
constexpr usize MINIOS_FS_OVERLAY_METACOPY_MAX_BYTES = 68;
constexpr usize MINIOS_FS_OVERLAY_METACOPY_DIGEST_OFFSET = 4;
constexpr u8 MINIOS_FS_OVERLAY_METACOPY_DIGEST_SHA256 = 1;
constexpr u8 MINIOS_FS_OVERLAY_METACOPY_DIGEST_SHA512 = 2;
constexpr usize MINIOS_FS_OVERLAY_METACOPY_SHA256_BYTES = 32;
constexpr usize MINIOS_FS_OVERLAY_METACOPY_SHA512_BYTES = 64;
constexpr char MINIOS_FS_OVERLAY_OPAQUE_ENABLED_VALUE = 'y';
constexpr usize MINIOS_FS_OVERLAY_OPAQUE_VALUE_BYTES = 2;
constexpr char MINIOS_FS_OVERLAY_XATTR_PREFIX_USER[] = "user.overlay.";
constexpr char MINIOS_FS_OVERLAY_XATTR_PREFIX_TRUSTED[] = "trusted.overlay.";
constexpr u32 MINIOS_FS_OVERLAY_CREATE_FLAGS =
    MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_EXCLUSIVE_MASK | MINIOS_FS_OPEN_RDWR_MODE;
constexpr usize MINIOS_FS_OVERLAY_BATCH_ENTRIES = 32;

// 上下层路径相对宿主根。只在后端解析期间切换当前任务的解析起点，嵌套调用按层恢复。
class BackingPaths {
public:
    BackingPaths() {
        if (this->task_) {
            ++this->task_->backing_path_depth;
        }
    }
    ~BackingPaths() {
        if (this->task_) {
            --this->task_->backing_path_depth;
        }
    }
    BackingPaths(const BackingPaths&) = delete;
    BackingPaths& operator=(const BackingPaths&) = delete;

private:
    sched::Task* task_ = sched::current();
};

void free_path(char* path) {
    delete[] path;
}
using Path = lib::ScopedOwner<char, free_path>;
using Handle = lib::ScopedOwner<File, close>;

char* empty_path() {
    auto* const path = new char[1];
    if (path) {
        path[0] = '\0';
    }
    return path;
}

char* append_path(const char* base, const char* suffix) {
    if (!base || !suffix) {
        return nullptr;
    }
    const auto base_length = strlen(base);
    const auto suffix_length = strlen(suffix);
    const auto separator = base_length && (suffix_length == 0 || suffix[0] != '/') ? 1 : 0;
    if (base_length > abi::MINIOS_ABI_FILE_PATH_BYTES - 1) {
        return nullptr;
    }
    if (suffix_length > abi::MINIOS_ABI_FILE_PATH_BYTES - 1 - base_length - separator) {
        return nullptr;
    }
    const auto bytes = base_length + separator + suffix_length + 1;
    auto* const path = new char[bytes];
    if (!path) {
        return nullptr;
    }
    memcpy(path, base, base_length);
    if (separator) {
        path[base_length] = '/';
    }
    memcpy(path + base_length + separator, suffix, suffix_length + 1);
    return path;
}

char* join_data_path(const char* base, const char* rel) {
    if (!base || !rel) {
        return nullptr;
    }
    if (rel[0] == '/') {
        const auto bytes = strlen(rel) + 1;
        auto* const path = new char[bytes];
        if (path) {
            memcpy(path, rel, bytes);
        }
        return path;
    }
    const auto base_length = strlen(base);
    const auto rel_length = strlen(rel);
    if (base_length > abi::MINIOS_ABI_FILE_PATH_BYTES - 2) {
        return nullptr;
    }
    if (rel_length > abi::MINIOS_ABI_FILE_PATH_BYTES - 2 - base_length) {
        return nullptr;
    }
    auto* const path = new char[base_length + 1 + rel_length + 1];
    if (!path) {
        return nullptr;
    }
    memcpy(path, base, base_length);
    path[base_length] = '/';
    memcpy(path + base_length + 1, rel, rel_length + 1);
    return path;
}

bool valid_redirect_path(const char* value) {
    if (!value || !value[0]) {
        return false;
    }
    const auto length = strlen(value);
    if (length >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return false;
    }
    usize offset = value[0] == '/' ? 1 : 0;
    if (offset == length) {
        return false;
    }
    while (offset < length) {
        const auto start = offset;
        while (offset < length && value[offset] != '/') {
            ++offset;
        }
        const auto component = offset - start;
        if (!component) {
            return false;
        }
        if (component == 1 && value[start] == '.') {
            return false;
        }
        if (component == 2) {
            if (value[start] == '.' && value[start + 1] == '.') {
                return false;
            }
        }
        if (offset < length) {
            ++offset;
        }
    }
    return true;
}

char* join(const char* base, const char* name, const char* prefix = "") {
    const auto parent = strlen(base);
    const auto extra = strlen(prefix);
    const auto length = strlen(name);
    if (extra + length > abi::MINIOS_ABI_FILE_NAME_LIMIT) {
        return nullptr;
    }
    const auto bytes = parent + 1 + extra + length + 1;  // 分隔符和结尾零字节。
    if (bytes > abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return nullptr;
    }
    auto* const path = new char[bytes];
    if (!path) {
        return nullptr;
    }
    memcpy(path, base, parent);
    path[parent] = '/';
    memcpy(path + parent + 1, prefix, extra);
    memcpy(path + parent + 1 + extra, name, length + 1);
    return path;
}

struct OverlayConfig {
    OverlayCreateOptions options{};
    usize lower_count = 0;
    usize normal_lower_count = 0;
    char* lower_roots[MINIOS_FS_OVERLAY_LOWER_LIMIT]{};
    char* index_root = nullptr;
    char* upper_root = nullptr;
    Superblock* upper_sb = nullptr;
    Inode* upper_directory = nullptr;  // Pinned by the overlay root's backing file.
    lib::Atomic<bool> impure{false};
    u64 volatile_writeback_cursor = 0;
    char* mount_path = nullptr;
    u8 uuid_value[MINIOS_FS_OVERLAY_UUID_BYTES]{};
    usize lower_fsids[MINIOS_FS_OVERLAY_LOWER_LIMIT]{};
    usize fs_count = 1;
    bool same_fs = true;
    usize xino_bits = 0;
    usize xino_shift = 0;
    lib::Atomic<u64> next_ino{1};

    OverlayConfig() = default;
    ~OverlayConfig() {
        for (usize i = 0; i < this->lower_count; ++i) {
            delete[] this->lower_roots[i];
        }
        delete[] this->index_root;
        delete[] this->upper_root;
        delete[] this->mount_path;
    }
    OverlayConfig(const OverlayConfig&) = delete;
    OverlayConfig& operator=(const OverlayConfig&) = delete;
};

struct OverlayNode {
    Path upper;
    Path rel;
    Path data_rel;
    char* lowers[MINIOS_FS_OVERLAY_LOWER_LIMIT]{};
    usize lower_count = 0;
    OverlayConfig* config = nullptr;
    File* backing = nullptr;
    File* data_backing = nullptr;
    usize source_fsid = 0;
    u8 source_layer = 0;
    bool copied = false;
    bool metacopy = false;
    OverlayNode(char* up, char* relative, char* data_relative, char* const* low_paths, usize count,
                OverlayConfig* overlay_config)
            : upper(up), rel(relative), data_rel(data_relative), lower_count(count), config(overlay_config) {
        for (usize i = 0; i < count && i < MINIOS_FS_OVERLAY_LOWER_LIMIT; ++i) {
            this->lowers[i] = low_paths[i];
        }
    }
    ~OverlayNode() {
        for (usize i = 0; i < this->lower_count; ++i) {
            delete[] this->lowers[i];
        }
        close(this->data_backing);
        close(this->backing);
    }
    OverlayNode(const OverlayNode&) = delete;
    OverlayNode& operator=(const OverlayNode&) = delete;
};

OverlayNode& node_of(Inode* inode) {
    return *static_cast<OverlayNode*>(inode->fs_priv);
}

u32 load_handle_u32(const u8* data) {
    return static_cast<u32>(data[0]) | (static_cast<u32>(data[1]) << 8) | (static_cast<u32>(data[2]) << 16) |
           (static_cast<u32>(data[3]) << 24);
}

u64 load_handle_u64(const u8* data) {
    return static_cast<u64>(load_handle_u32(data)) | (static_cast<u64>(load_handle_u32(data + 4)) << 32);
}

usize visible_lower_count(const OverlayNode& node) {
    if (!node.config) {
        return node.lower_count;
    }
    const auto count = node.config->normal_lower_count;
    return count < node.lower_count ? count : node.lower_count;
}

const char* overlay_xattr_name(const OverlayConfig* config, const char* user_name, const char* trusted_name) {
    return config && config->options.userxattr ? user_name : trusted_name;
}

const char* overlay_xattr_name(const OverlayNode& node, const char* user_name, const char* trusted_name) {
    return overlay_xattr_name(node.config, user_name, trusted_name);
}

i64 get_config_xattr(const OverlayConfig& config, Inode& inode, const char* user_name, const char* trusted_name,
                     void* out, usize capacity) {
    return get_xattr(inode, overlay_xattr_name(&config, user_name, trusted_name), out, capacity);
}

bool set_config_xattr(const OverlayConfig& config, Inode& inode, const char* user_name, const char* trusted_name,
                      const void* value, usize size) {
    const auto result = set_xattr(&inode, overlay_xattr_name(&config, user_name, trusted_name), value, size, 0);
    return result == 0;
}

i64 get_overlay_xattr(const OverlayNode& node, Inode& inode, const char* user_name, const char* trusted_name, void* out,
                      usize capacity) {
    return get_xattr(inode, overlay_xattr_name(node, user_name, trusted_name), out, capacity);
}

bool set_overlay_xattr(const OverlayNode& node, Inode& inode, const char* user_name, const char* trusted_name,
                       const void* value, usize size) {
    const auto result = set_xattr(&inode, overlay_xattr_name(node, user_name, trusted_name), value, size, 0);
    return result == 0;
}

bool remove_overlay_xattr(const OverlayNode& node, Inode& inode, const char* user_name, const char* trusted_name) {
    const auto result = remove_xattr(&inode, overlay_xattr_name(node, user_name, trusted_name));
    return result == 0 || result == static_cast<i64>(FileError::MINIOS_FS_ERROR_NO_DATA_CODE);
}

bool is_internal_overlay_xattr(const char* name) {
    return strncmp(name, MINIOS_FS_OVERLAY_XATTR_PREFIX_USER, strlen(MINIOS_FS_OVERLAY_XATTR_PREFIX_USER)) == 0 ||
           strncmp(name, MINIOS_FS_OVERLAY_XATTR_PREFIX_TRUSTED, strlen(MINIOS_FS_OVERLAY_XATTR_PREFIX_TRUSTED)) == 0;
}

void strip_internal_overlay_xattrs(Inode& inode) {
    sync::IrqLockGuard guard(inode.xattr_lock);
    if (!inode.xattrs) {
        return;
    }
    usize index = 0;
    while (index < inode.xattrs->count) {
        if (is_internal_overlay_xattr(inode.xattrs->entries[index].name)) {
            inode.xattrs->remove_entry(index);
            continue;
        }
        ++index;
    }
}

bool probe(const char* path, bool& present);
bool prepare_parent(char* path);

void encode_overlay_handle(const OverlayConfig& config, const Inode& inode, bool upper,
                           u8 (&out)[MINIOS_FS_OVERLAY_HANDLE_BYTES], u8 layer = 0) {
    out[0] = MINIOS_FS_OVERLAY_HANDLE_VERSION;
    out[1] = MINIOS_FS_OVERLAY_HANDLE_MAGIC;
    out[2] = upper ? MINIOS_FS_OVERLAY_HANDLE_UPPER_FLAG : 0;
    out[3] = upper ? 0 : layer;
    out[4] = static_cast<u8>(inode.type);
    out[5] = 0;
    out[6] = 0;
    out[7] = 0;
    memcpy(out + MINIOS_FS_OVERLAY_HANDLE_UUID_OFFSET, config.uuid_value, MINIOS_FS_OVERLAY_UUID_BYTES);
    for (usize i = 0; i < MINIOS_FS_OVERLAY_UUID_HALF_BYTES; ++i) {
        out[MINIOS_FS_OVERLAY_HANDLE_INODE_OFFSET + i] = static_cast<u8>(inode.ino >> (i * 8));
    }
}

void encode_overlay_handle_hex(const u8* handle, char (&out)[MINIOS_FS_OVERLAY_INDEX_NAME_BYTES + 1]) {
    for (usize i = 0; i < MINIOS_FS_OVERLAY_HANDLE_BYTES; ++i) {
        out[i * 2] = MINIOS_FS_OVERLAY_HEX_DIGITS[handle[i] >> 4];
        out[i * 2 + 1] = MINIOS_FS_OVERLAY_HEX_DIGITS[handle[i] & 0x0f];
    }
    out[MINIOS_FS_OVERLAY_INDEX_NAME_BYTES] = '\0';
}

char* overlay_index_entry_path(const OverlayConfig& config, const u8* handle) {
    if (!config.index_root) {
        return nullptr;
    }
    char name[MINIOS_FS_OVERLAY_INDEX_NAME_BYTES + 1]{};
    encode_overlay_handle_hex(handle, name);
    return append_path(config.index_root, name);
}

bool match_or_set_handle_xattr(const OverlayConfig& config, Inode& inode, const char* user_name,
                               const char* trusted_name, const u8 (&handle)[MINIOS_FS_OVERLAY_HANDLE_BYTES]) {
    u8 current[MINIOS_FS_OVERLAY_HANDLE_BYTES]{};
    const auto length = get_config_xattr(config, inode, user_name, trusted_name, current, sizeof(current));
    if (length < 0) {
        if (length != static_cast<i64>(FileError::MINIOS_FS_ERROR_NO_DATA_CODE)) {
            return false;
        }
        return set_config_xattr(config, inode, user_name, trusted_name, handle, sizeof(handle));
    }
    if (length != static_cast<i64>(MINIOS_FS_OVERLAY_HANDLE_BYTES)) {
        return false;
    }
    return memcmp(current, handle, sizeof(handle)) == 0;
}

bool special_entry(InodeType type) {
    return type == InodeType::MINIOS_FS_INODE_SYMLINK_TYPE || type == InodeType::MINIOS_FS_INODE_SOCKET_TYPE;
}

bool should_create_index_entry(const OverlayConfig& config, const Inode& lower) {
    if (!config.options.index || !config.options.nfs_export) {
        return false;
    }
    const auto ordinary = lower.type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE ||
                          lower.type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    return ordinary || special_entry(lower.type);
}

bool mark_upper_impure(OverlayConfig& config) {
    if (config.impure.load()) {
        return true;
    }
    const auto* const name =
        overlay_xattr_name(&config, MINIOS_FS_OVERLAY_IMPURE_USER_XATTR, MINIOS_FS_OVERLAY_IMPURE_TRUSTED_XATTR);
    const auto result = set_xattr(config.upper_directory, name, MINIOS_FS_OVERLAY_IMPURE_MARKER,
                                  sizeof(MINIOS_FS_OVERLAY_IMPURE_MARKER) - 1, 0);
    if (!result) {
        config.impure.store(true);
        return true;
    }
    // Ordinary writers may lack permission to update trusted attributes.
    // Do not grant a capability or turn an optional marker into a write ban.
    using enum FileError;
    const auto denied = result == static_cast<i64>(MINIOS_FS_ERROR_PERMISSION_CODE) ||
                        result == static_cast<i64>(MINIOS_FS_ERROR_ACCESS_CODE);
    return denied || result == static_cast<i64>(MINIOS_FS_ERROR_UNSUPPORTED_CODE);
}

bool create_upper_index_entry(const OverlayNode& node, Inode& upper, const Inode& lower) {
    if (!node.config) {
        return true;
    }
    if (!mark_upper_impure(*node.config)) {
        return false;
    }
    if (!node.config->options.index) {
        return true;
    }
    u8 lower_handle[MINIOS_FS_OVERLAY_HANDLE_BYTES]{};
    encode_overlay_handle(*node.config, lower, false, lower_handle, node.source_layer);
    if (!match_or_set_handle_xattr(*node.config, upper, MINIOS_FS_OVERLAY_ORIGIN_USER_XATTR,
                                   MINIOS_FS_OVERLAY_ORIGIN_TRUSTED_XATTR, lower_handle)) {
        return false;
    }
    if (!should_create_index_entry(*node.config, lower)) {
        return true;
    }
    Path index_path(overlay_index_entry_path(*node.config, lower_handle));
    if (!index_path) {
        return false;
    }
    bool exists = false;
    if (!probe(index_path.get(), exists)) {
        return false;
    }
    if (exists) {
        if (lower.type == InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
            lib::ScopedOwner<Inode, inode_put_ref> entry(lookup_inode(index_path.get(), nullptr, false));
            return entry.get() == &upper;
        }
        return true;
    }
    if (lower.type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        if (!mkdir(index_path.get())) {
            return false;
        }
        FileError error{};
        lib::ScopedOwner<Inode, inode_put_ref> index_dir(lookup_inode(index_path.get(), &error));
        if (!index_dir || index_dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            return false;
        }
        u8 upper_handle[MINIOS_FS_OVERLAY_HANDLE_BYTES]{};
        encode_overlay_handle(*node.config, upper, true, upper_handle);
        if (!set_config_xattr(*node.config, *index_dir, MINIOS_FS_OVERLAY_UPPER_USER_XATTR,
                              MINIOS_FS_OVERLAY_UPPER_TRUSTED_XATTR, upper_handle, sizeof(upper_handle))) {
            (void)unlink(index_path.get());
            return false;
        }
        return true;
    }
    return create_link(node.upper.get(), index_path.get(), false) == FileError::MINIOS_FS_ERROR_NONE_CODE;
}

bool create_overlay_uuid(OverlayConfig& config, Inode& upper_root, const char* name) {
    constexpr usize MINIOS_FS_OVERLAY_UUID_VERSION_OFFSET = 6;
    constexpr usize MINIOS_FS_OVERLAY_UUID_VARIANT_OFFSET = 8;
    constexpr u8 MINIOS_FS_OVERLAY_UUID_VERSION_MASK = 0x0F;
    constexpr u8 MINIOS_FS_OVERLAY_UUID_VERSION_FOUR = 0x40;
    constexpr u8 MINIOS_FS_OVERLAY_UUID_VARIANT_MASK = 0x3F;
    constexpr u8 MINIOS_FS_OVERLAY_UUID_VARIANT_RFC = 0x80;
    auto& value = config.uuid_value;
    if (!drivers::random::fill(value, sizeof(value))) {
        return false;
    }
    auto& version = value[MINIOS_FS_OVERLAY_UUID_VERSION_OFFSET];
    auto& variant = value[MINIOS_FS_OVERLAY_UUID_VARIANT_OFFSET];
    version = (version & MINIOS_FS_OVERLAY_UUID_VERSION_MASK) | MINIOS_FS_OVERLAY_UUID_VERSION_FOUR;
    variant = (variant & MINIOS_FS_OVERLAY_UUID_VARIANT_MASK) | MINIOS_FS_OVERLAY_UUID_VARIANT_RFC;
    const auto result = set_xattr(&upper_root, name, value, sizeof(value), detail::MINIOS_FS_XATTR_SET_CREATE_FLAG);
    if (result == static_cast<i64>(FileError::MINIOS_FS_ERROR_EXISTS_CODE)) {
        return get_xattr(upper_root, name, value, sizeof(value)) == static_cast<i64>(sizeof(value));
    }
    return !result;
}

const char* setup_overlay_uuid_mount(OverlayConfig& config, Inode& upper_root) {
    using enum OverlayUuidMode;
    static constexpr char MINIOS_FS_OVERLAY_UUID_OFF_OPTION[] = "uuid=off";
    static constexpr char MINIOS_FS_OVERLAY_UUID_NULL_OPTION[] = "uuid=null";
    static constexpr char MINIOS_FS_OVERLAY_UUID_ON_OPTION[] = "uuid=on";
    const auto requested = config.options.uuid;
    if (requested == MINIOS_FS_OVERLAY_UUID_OFF && config.same_fs) {
        return MINIOS_FS_OVERLAY_UUID_OFF_OPTION;
    }
    config.options.uuid = MINIOS_FS_OVERLAY_UUID_NULL;
    if (requested == MINIOS_FS_OVERLAY_UUID_OFF || requested == MINIOS_FS_OVERLAY_UUID_NULL) {
        return MINIOS_FS_OVERLAY_UUID_NULL_OPTION;
    }
    const auto* const name =
        overlay_xattr_name(&config, MINIOS_FS_OVERLAY_UUID_USER_XATTR, MINIOS_FS_OVERLAY_UUID_TRUSTED_XATTR);
    auto& value = config.uuid_value;
    const auto length = get_xattr(upper_root, name, value, sizeof(value));
    if (length == static_cast<i64>(sizeof(value))) {
        config.options.uuid = MINIOS_FS_OVERLAY_UUID_ON;
        return MINIOS_FS_OVERLAY_UUID_ON_OPTION;
    }
    constexpr auto MINIOS_FS_OVERLAY_UUID_MISSING_ERROR = static_cast<i64>(FileError::MINIOS_FS_ERROR_NO_DATA_CODE);
    memset(value, 0, sizeof(value));
    if (length != MINIOS_FS_OVERLAY_UUID_MISSING_ERROR) {
        return MINIOS_FS_OVERLAY_UUID_NULL_OPTION;
    }
    if (requested == MINIOS_FS_OVERLAY_UUID_AUTO) {
        const auto impure = get_config_xattr(config, upper_root, MINIOS_FS_OVERLAY_IMPURE_USER_XATTR,
                                             MINIOS_FS_OVERLAY_IMPURE_TRUSTED_XATTR, nullptr, 0);
        if (impure && impure != MINIOS_FS_OVERLAY_UUID_MISSING_ERROR) {
            config.impure.store(impure > 0);
            return MINIOS_FS_OVERLAY_UUID_NULL_OPTION;
        }
    }
    if (!create_overlay_uuid(config, upper_root, name)) {
        memset(value, 0, sizeof(value));
        return MINIOS_FS_OVERLAY_UUID_NULL_OPTION;
    }
    config.options.uuid = MINIOS_FS_OVERLAY_UUID_ON;
    return MINIOS_FS_OVERLAY_UUID_ON_OPTION;
}

bool setup_overlay_work_mount(const OverlayConfig& config, const char* work_path) {
    if (!work_path) {
        return !config.options.mount_volatile;
    }
    Path work_root(append_path(work_path, MINIOS_FS_OVERLAY_WORK_DIR_NAME));
    if (!work_root) {
        return false;
    }
    bool exists = false;
    if (!probe(work_root.get(), exists)) {
        return false;
    }
    if (!exists) {
        if (!mkdir(work_root.get())) {
            return false;
        }
    } else {
        FileError error{};
        auto* const inode = lookup_inode(work_root.get(), &error, false);
        if (!inode) {
            return false;
        }
        const auto is_directory = inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
        inode_put_ref(inode);
        if (!is_directory) {
            return false;
        }
    }
    if (!config.options.mount_volatile) {
        return true;
    }
    Path marker_path(append_path(work_path, MINIOS_FS_OVERLAY_VOLATILE_MARKER_REL));
    if (!marker_path) {
        return false;
    }
    if (!probe(marker_path.get(), exists)) {
        return false;
    }
    if (exists) {
        return false;
    }
    if (!prepare_parent(marker_path.get())) {
        return false;
    }
    Handle marker(open(marker_path.get(), MINIOS_FS_OVERLAY_CREATE_FLAGS));
    return marker.get() != nullptr;
}

u64 allocate_overlay_inode(OverlayConfig& config) {
    auto value = config.next_ino.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER) + 1;
    if (!value) {
        value = config.next_ino.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER) + 1;
    }
    return value;
}

u64 map_overlay_inode(OverlayConfig* config, u64 ino, usize fsid, InodeType type) {
    if (!config) {
        return ino;
    }
    if (config->same_fs) {
        return ino;
    }
    const bool directory = type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    if (config->xino_bits) {
        if ((ino >> config->xino_shift) == 0) {
            return ino | (static_cast<u64>(fsid) << (config->xino_shift + 1));
        }
        if (!directory) {
            return ino;
        }
        const auto low_mask = (~0ULL) >> config->xino_bits;
        const auto allocated = allocate_overlay_inode(*config);
        return (allocated & low_mask) | (1ULL << config->xino_shift);
    }
    if (!directory) {
        return ino;
    }
    return allocate_overlay_inode(*config);
}

bool setup_overlay_index_mount(OverlayConfig& config, Inode& upper_root, const char* lower_path,
                               const char* work_path) {
    if (!config.options.index) {
        return true;
    }
    if (!work_path || !lower_path) {
        return false;
    }
    Path index_root(append_path(work_path, MINIOS_FS_OVERLAY_INDEX_DIR_NAME));
    if (!index_root) {
        return false;
    }
    bool exists = false;
    if (!probe(index_root.get(), exists)) {
        return false;
    }
    if (!exists) {
        if (!mkdir(index_root.get())) {
            return false;
        }
    }
    FileError error{};
    lib::ScopedOwner<Inode, inode_put_ref> index_dir(lookup_inode(index_root.get(), &error));
    if (!index_dir || index_dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return false;
    }
    const auto bytes = strlen(index_root.get()) + 1;
    auto* const root_copy = new char[bytes];
    if (!root_copy) {
        return false;
    }
    memcpy(root_copy, index_root.get(), bytes);
    config.index_root = root_copy;
    u8 upper_handle[MINIOS_FS_OVERLAY_HANDLE_BYTES]{};
    encode_overlay_handle(config, upper_root, true, upper_handle);
    if (!match_or_set_handle_xattr(config, *index_dir, MINIOS_FS_OVERLAY_UPPER_USER_XATTR,
                                   MINIOS_FS_OVERLAY_UPPER_TRUSTED_XATTR, upper_handle)) {
        return false;
    }
    lib::ScopedOwner<Inode, inode_put_ref> lower_root(lookup_inode(lower_path, &error));
    if (!lower_root || lower_root->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return false;
    }
    u8 lower_handle[MINIOS_FS_OVERLAY_HANDLE_BYTES]{};
    encode_overlay_handle(config, *lower_root, false, lower_handle);
    return match_or_set_handle_xattr(config, upper_root, MINIOS_FS_OVERLAY_ORIGIN_USER_XATTR,
                                     MINIOS_FS_OVERLAY_ORIGIN_TRUSTED_XATTR, lower_handle);
}

bool read_overlay_redirect(const OverlayNode& node, Inode& inode, char* out, usize capacity) {
    const auto length = get_overlay_xattr(node, inode, MINIOS_FS_OVERLAY_REDIRECT_USER_XATTR,
                                          MINIOS_FS_OVERLAY_REDIRECT_TRUSTED_XATTR, out, capacity);
    if (length <= 0 || static_cast<usize>(length) >= capacity) {
        return false;
    }
    out[length] = '\0';
    return valid_redirect_path(out);
}

bool directory_opaque(const OverlayNode& node) {
    if (!node.copied) {
        return false;
    }
    if (!node.backing) {
        return false;
    }
    if (!node.backing->inode) {
        return false;
    }
    char value[MINIOS_FS_OVERLAY_OPAQUE_VALUE_BYTES]{};
    const auto length = get_overlay_xattr(node, *node.backing->inode, MINIOS_FS_OVERLAY_OPAQUE_USER_XATTR,
                                          MINIOS_FS_OVERLAY_OPAQUE_TRUSTED_XATTR, value, sizeof(value));
    return length >= 1 && value[0] == MINIOS_FS_OVERLAY_OPAQUE_ENABLED_VALUE;
}

void free_lower_paths(char* const* paths, usize count) {
    for (usize i = 0; i < count; ++i) {
        delete[] paths[i];
    }
}

bool join_lower_paths(const OverlayNode& parent, const char* name, char* (&out)[MINIOS_FS_OVERLAY_LOWER_LIMIT]) {
    for (usize i = 0; i < parent.lower_count; ++i) {
        out[i] = join(parent.lowers[i], name);
        if (!out[i]) {
            free_lower_paths(out, i);
            for (usize j = 0; j < i; ++j) {
                out[j] = nullptr;
            }
            return false;
        }
    }
    return true;
}

void adopt_backing_metadata(Inode& inode, const Inode& backing) {
    inode.mode = backing.mode;
    inode.uid = backing.uid;
    inode.gid = backing.gid;
    inode.atime_ns = backing.atime_ns;
    inode.mtime_ns = backing.mtime_ns;
    inode.ctime_ns = backing.ctime_ns;
}

bool persist_backing_metadata(Inode& backing, u32 mode, u32 uid, u32 gid) {
    if (backing.iops && backing.iops->set_metadata) {
        if (!backing.iops->set_metadata(&backing, mode, uid, gid)) {
            return false;
        }
    }
    backing.mode = mode;
    backing.uid = uid;
    backing.gid = gid;
    return true;
}

bool persist_backing_times(Inode& backing, u64 atime_ns, u64 mtime_ns) {
    if (backing.iops && backing.iops->set_times) {
        if (!backing.iops->set_times(&backing, atime_ns, mtime_ns)) {
            return false;
        }
    }
    backing.atime_ns = atime_ns;
    backing.mtime_ns = mtime_ns;
    return true;
}

bool copy_backing_state(Inode& source, Inode& target) {
    if (!persist_backing_metadata(target, source.mode, source.uid, source.gid)) {
        return false;
    }
    if (!persist_backing_times(target, source.atime_ns, source.mtime_ns)) {
        return false;
    }
    target.ctime_ns = source.ctime_ns;
    return copy_inode_xattrs(source, target);
}

bool copy_backing_attributes(const Inode& source, Inode& target) {
    if (!persist_backing_metadata(target, source.mode, source.uid, source.gid)) {
        return false;
    }
    if (!persist_backing_times(target, source.atime_ns, source.mtime_ns)) {
        return false;
    }
    target.ctime_ns = source.ctime_ns;
    return true;
}

File* wrap_upper_inode(Inode* inode) {
    if (!inode) {
        return nullptr;
    }
    inode_get_ref(inode);
    auto* file = new File();
    if (!file) {
        inode_put_ref(inode);
        return nullptr;
    }
    file->inode = inode;
    file->flags = MINIOS_FS_OPEN_RDONLY_MODE;
    file->fops = inode->fops ? inode->fops : &MINIOS_FS_CACHE_FILE_OPS;
    file->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return file;
}

// 接管 lookup_inode 返回的引用。
File* wrap_owned_inode(Inode* inode) {
    if (!inode) {
        return nullptr;
    }
    auto* file = new File();
    if (!file) {
        inode_put_ref(inode);
        return nullptr;
    }
    file->inode = inode;
    file->flags = MINIOS_FS_OPEN_RDONLY_MODE;
    file->fops = inode->fops ? inode->fops : &MINIOS_FS_CACHE_FILE_OPS;
    file->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return file;
}

// Pin the node itself without following symlinks or opening a socket as data.
File* open_backing_entry(const char* path, u32 mode, FileError& error) {
    error = FileError::MINIOS_FS_ERROR_NONE_CODE;
    auto* const entry = lookup_inode(path, nullptr, false);
    if (entry && special_entry(entry->type)) {
        auto* const file = wrap_owned_inode(entry);
        if (!file) {
            error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        }
        return file;
    }
    inode_put_ref(entry);
    return open_checked(path, mode, error);
}

bool marker_fits(const char* parent, const char* name) {
    const auto length = strlen(MINIOS_FS_OVERLAY_WHITEOUT_PREFIX) + strlen(name);
    if (length > abi::MINIOS_ABI_FILE_NAME_LIMIT) {
        return false;
    }
    // Parent path, slash, marker name and terminator.
    return strlen(parent) + 1 + length + 1 <= abi::MINIOS_ABI_FILE_PATH_BYTES;
}

bool is_marker(const char* name) {
    return strncmp(name, MINIOS_FS_OVERLAY_WHITEOUT_PREFIX, strlen(MINIOS_FS_OVERLAY_WHITEOUT_PREFIX)) == 0;
}

// 仅为已解析的下层目录补齐上层父路径，不写下层。path 是当前调用独占的副本。
bool prepare_parent(char* path) {
    for (auto* p = path + 1; *p; ++p) {
        if (*p != '/') {
            continue;
        }
        *p = 0;
        auto dir = path_lookup(path);
        if (!dir) {
            const auto created = mkdir(path);
            if (!created) {
                dir = path_lookup(path);
            }
            if (!created && !dir) {
                *p = '/';
                return false;
            }
        }
        *p = '/';
    }
    return true;
}

File* create_upper(char* path, Inode* stage = nullptr) {
    const auto prepared = prepare_parent(path);
    if (!prepared) {
        return nullptr;
    }
    if (stage) {
        return create_from_stage(path, stage);
    }
    return open(path, MINIOS_FS_OVERLAY_CREATE_FLAGS);
}

// 后端查询失败时不允许回落到下层，也不能把失败缓存为名字不存在。
bool probe(const char* path, bool& present) {
    FileError error{};
    const auto found = path_lookup(path, false, &error, false);
    present = found != nullptr;
    return present || error == FileError::MINIOS_FS_ERROR_MISSING_CODE;
}

bool probe_any_lower(const OverlayNode& node, bool& present) {
    present = false;
    const auto count = visible_lower_count(node);
    for (usize i = 0; i < count; ++i) {
        if (!probe(node.lowers[i], present)) {
            return false;
        }
        if (present) {
            return true;
        }
    }
    return true;
}

Inode* lookup_effective_lower(const OverlayNode& node, FileError& error) {
    error = FileError::MINIOS_FS_ERROR_NONE_CODE;
    const auto count = visible_lower_count(node);
    for (usize i = 0; i < count; ++i) {
        FileError current{};
        auto* const inode = lookup_inode(node.lowers[i], &current, false);
        if (inode) {
            error = FileError::MINIOS_FS_ERROR_NONE_CODE;
            return inode;
        }
        if (current != FileError::MINIOS_FS_ERROR_MISSING_CODE) {
            error = current;
            return nullptr;
        }
    }
    error = FileError::MINIOS_FS_ERROR_MISSING_CODE;
    return nullptr;
}

enum class CopyTarget : u8 {
    MINIOS_FS_COPY_TARGET_ERROR,
    MINIOS_FS_COPY_TARGET_PRIVATE,
    MINIOS_FS_COPY_TARGET_UPPER,
};

// 旧句柄可能是后备名字改变后的第一个访问者。先核对当前名字，再决定能否发布到上层。
// 查找出错与原对象确实已经摘名必须区分，前者不能改变句柄的后备对象。
CopyTarget copy_target(Inode& inode) {
    if (!inode.nlink) {
        return CopyTarget::MINIOS_FS_COPY_TARGET_PRIVATE;
    }
    auto& node = node_of(&inode);
    FileError error{};
    lib::ScopedOwner<Inode, inode_put_ref> current(lookup_effective_lower(node, error));
    if (!current && error != FileError::MINIOS_FS_ERROR_MISSING_CODE) {
        return CopyTarget::MINIOS_FS_COPY_TARGET_ERROR;
    }
    if (current.get() != node.backing->inode) {
        return CopyTarget::MINIOS_FS_COPY_TARGET_PRIVATE;
    }
    bool exists = false;
    const auto checked = probe(node.upper.get(), exists);
    if (!checked) {
        return CopyTarget::MINIOS_FS_COPY_TARGET_ERROR;
    }
    return exists ? CopyTarget::MINIOS_FS_COPY_TARGET_PRIVATE : CopyTarget::MINIOS_FS_COPY_TARGET_UPPER;
}

void install_copy(Inode& inode, File* copy, CopyTarget target) {
    auto& node = node_of(&inode);
    close(node.backing);
    node.backing = copy;
    node.copied = true;
    inode.size = copy->inode->size;
    if (target == CopyTarget::MINIOS_FS_COPY_TARGET_PRIVATE) {
        inode.nlink = 0;
    }
}

bool metacopy_digest_size(u8 algorithm, usize& size) {
    if (algorithm == MINIOS_FS_OVERLAY_METACOPY_DIGEST_SHA256) {
        size = MINIOS_FS_OVERLAY_METACOPY_SHA256_BYTES;
        return true;
    }
    if (algorithm == MINIOS_FS_OVERLAY_METACOPY_DIGEST_SHA512) {
        size = MINIOS_FS_OVERLAY_METACOPY_SHA512_BYTES;
        return true;
    }
    return false;
}

const Inode* metacopy_data_inode(const OverlayNode& node) {
    if (node.metacopy && node.data_backing) {
        if (node.data_backing->inode) {
            return node.data_backing->inode;
        }
    }
    if (node.backing && node.backing->inode) {
        return node.backing->inode;
    }
    return nullptr;
}

bool validate_metacopy_verity(const OverlayNode& node) {
    if (!node.metacopy || !node.config) {
        return true;
    }
    if (!node.backing || !node.backing->inode) {
        return true;
    }
    const auto verity = node.config->options.verity;
    if (verity == OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF) {
        return true;
    }
    u8 value[MINIOS_FS_OVERLAY_METACOPY_MAX_BYTES]{};
    const auto length = get_overlay_xattr(node, *node.backing->inode, MINIOS_FS_OVERLAY_METACOPY_USER_XATTR,
                                          MINIOS_FS_OVERLAY_METACOPY_TRUSTED_XATTR, value, sizeof(value));
    if (length < 0) {
        return false;
    }
    if (length == 0) {
        return verity != OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_REQUIRE;
    }
    if (length < static_cast<i64>(MINIOS_FS_OVERLAY_METACOPY_HEADER_BYTES)) {
        return false;
    }
    if (value[0] != MINIOS_FS_OVERLAY_METACOPY_VERSION) {
        return false;
    }
    if (value[1] != static_cast<u8>(length)) {
        return false;
    }
    if (value[3] == MINIOS_FS_OVERLAY_METACOPY_DIGEST_NONE) {
        return verity != OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_REQUIRE;
    }
    usize expected_size = 0;
    if (!metacopy_digest_size(value[3], expected_size)) {
        return false;
    }
    if (length != static_cast<i64>(MINIOS_FS_OVERLAY_METACOPY_DIGEST_OFFSET + expected_size)) {
        return false;
    }
    const auto* const data_inode = metacopy_data_inode(node);
    if (!data_inode) {
        return false;
    }
    InodeVerityDigest actual{};
    if (!get_inode_verity_digest(*data_inode, actual)) {
        return false;
    }
    if (actual.algorithm != value[3]) {
        return false;
    }
    if (actual.size != expected_size) {
        return false;
    }
    return memcmp(value + MINIOS_FS_OVERLAY_METACOPY_DIGEST_OFFSET, actual.bytes, actual.size) == 0;
}

bool write_metacopy_xattr(const OverlayNode& node, Inode& upper) {
    const u8 empty = 0;
    if (!node.config || node.config->options.verity == OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF) {
        return set_overlay_xattr(node, upper, MINIOS_FS_OVERLAY_METACOPY_USER_XATTR,
                                 MINIOS_FS_OVERLAY_METACOPY_TRUSTED_XATTR, &empty, 0);
    }
    InodeVerityDigest digest{};
    const auto* const data_inode = metacopy_data_inode(node);
    if (!data_inode || !get_inode_verity_digest(*data_inode, digest)) {
        if (node.config->options.verity == OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_REQUIRE) {
            return false;
        }
        return set_overlay_xattr(node, upper, MINIOS_FS_OVERLAY_METACOPY_USER_XATTR,
                                 MINIOS_FS_OVERLAY_METACOPY_TRUSTED_XATTR, &empty, 0);
    }
    usize expected_size = 0;
    if (!metacopy_digest_size(digest.algorithm, expected_size) || digest.size != expected_size) {
        return false;
    }
    u8 value[MINIOS_FS_OVERLAY_METACOPY_MAX_BYTES]{};
    value[0] = MINIOS_FS_OVERLAY_METACOPY_VERSION;
    value[1] = static_cast<u8>(MINIOS_FS_OVERLAY_METACOPY_DIGEST_OFFSET + digest.size);
    value[2] = 0;
    value[3] = digest.algorithm;
    memcpy(value + MINIOS_FS_OVERLAY_METACOPY_DIGEST_OFFSET, digest.bytes, digest.size);
    return set_overlay_xattr(node, upper, MINIOS_FS_OVERLAY_METACOPY_USER_XATTR,
                             MINIOS_FS_OVERLAY_METACOPY_TRUSTED_XATTR, value,
                             MINIOS_FS_OVERLAY_METACOPY_DIGEST_OFFSET + digest.size);
}

bool open_metacopy_data(OverlayNode& node, FileError& error) {
    if (node.data_backing) {
        return true;
    }
    if (node.backing && node.backing->inode) {
        Path redirect(new char[abi::MINIOS_ABI_FILE_PATH_BYTES]{});
        if (redirect &&
            read_overlay_redirect(node, *node.backing->inode, redirect.get(), abi::MINIOS_ABI_FILE_PATH_BYTES)) {
            if (redirect.get()[0] == '/' && node.config) {
                for (usize i = 0; i < node.lower_count; ++i) {
                    const char* const root = node.config->lower_roots[i];
                    if (!root) {
                        continue;
                    }
                    Path candidate(append_path(root, redirect.get()));
                    if (!candidate) {
                        error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
                        return false;
                    }
                    bool exists = false;
                    if (!probe(candidate.get(), exists)) {
                        error = FileError::MINIOS_FS_ERROR_IO_CODE;
                        return false;
                    }
                    if (!exists) {
                        continue;
                    }
                    FileError current{};
                    auto* const data = open_checked(candidate.get(), MINIOS_FS_OPEN_RDONLY_MODE, current);
                    if (data) {
                        node.data_backing = data;
                        return true;
                    }
                    error = current;
                    return false;
                }
                error = FileError::MINIOS_FS_ERROR_MISSING_CODE;
                return false;
            }
        }
    }
    const auto count = visible_lower_count(node);
    for (usize i = 0; i < count; ++i) {
        bool exists = false;
        if (!probe(node.lowers[i], exists)) {
            error = FileError::MINIOS_FS_ERROR_IO_CODE;
            return false;
        }
        if (!exists) {
            continue;
        }
        FileError current{};
        auto* const data = open_checked(node.lowers[i], MINIOS_FS_OPEN_RDONLY_MODE, current);
        if (data) {
            node.data_backing = data;
            return true;
        }
        error = current;
        return false;
    }
    error = FileError::MINIOS_FS_ERROR_MISSING_CODE;
    return false;
}

enum class MetacopyPresence : u8 {
    MINIOS_FS_OVERLAY_METACOPY_NONE,
    MINIOS_FS_OVERLAY_METACOPY_PRESENT,
    MINIOS_FS_OVERLAY_METACOPY_INVALID,
};

MetacopyPresence upper_metacopy_presence(const OverlayNode& node, Inode& upper) {
    if (upper.type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MetacopyPresence::MINIOS_FS_OVERLAY_METACOPY_NONE;
    }
    const auto length = get_overlay_xattr(node, upper, MINIOS_FS_OVERLAY_METACOPY_USER_XATTR,
                                          MINIOS_FS_OVERLAY_METACOPY_TRUSTED_XATTR, nullptr, 0);
    if (length < 0) {
        if (length == static_cast<i64>(FileError::MINIOS_FS_ERROR_NO_DATA_CODE)) {
            return MetacopyPresence::MINIOS_FS_OVERLAY_METACOPY_NONE;
        }
        return MetacopyPresence::MINIOS_FS_OVERLAY_METACOPY_INVALID;
    }
    if (length == 0) {
        return MetacopyPresence::MINIOS_FS_OVERLAY_METACOPY_PRESENT;
    }
    if (length < static_cast<i64>(MINIOS_FS_OVERLAY_METACOPY_HEADER_BYTES)) {
        return MetacopyPresence::MINIOS_FS_OVERLAY_METACOPY_INVALID;
    }
    return MetacopyPresence::MINIOS_FS_OVERLAY_METACOPY_PRESENT;
}

bool metadata_copy_up(Inode& inode) {
    auto& node = node_of(&inode);
    if (!node.backing || !node.backing->inode) {
        return false;
    }
    Handle upper(create_upper(node.upper.get(), nullptr));
    if (!upper) {
        return false;
    }
    if (!copy_backing_state(*node.backing->inode, *upper->inode)) {
        close(upper.release());
        (void)unlink(node.upper.get());
        return false;
    }
    if (!write_metacopy_xattr(node, *upper->inode)) {
        close(upper.release());
        (void)unlink(node.upper.get());
        return false;
    }
    if (!upper->inode->iops || !upper->inode->iops->truncate) {
        close(upper.release());
        (void)unlink(node.upper.get());
        return false;
    }
    {
        sync::IrqLockGuard mutation(upper->inode->mutation_lock);
        if (!upper->inode->iops->truncate(upper->inode, node.backing->inode->size)) {
            close(upper.release());
            (void)unlink(node.upper.get());
            return false;
        }
    }
    if (!create_upper_index_entry(node, *upper->inode, *node.backing->inode)) {
        close(upper.release());
        (void)unlink(node.upper.get());
        return false;
    }
    File* const data_backing = node.backing;
    node.backing = upper.release();
    node.data_backing = data_backing;
    node.copied = true;
    node.metacopy = true;
    return true;
}

bool materialize_metacopy(Inode& inode) {
    auto& node = node_of(&inode);
    if (!node.metacopy) {
        return true;
    }
    if (!node.data_backing) {
        FileError error{};
        if (!open_metacopy_data(node, error)) {
            return false;
        }
    }
    if (!node.backing || !node.backing->inode) {
        return false;
    }
    Handle stage(open_temporary());
    if (!stage) {
        return false;
    }
    node.data_backing->offset = 0;
    const auto complete = replace_contents(node.data_backing, stage.get());
    if (complete != MINIOS_ABI_FILE_PUBLISH_COMPLETE) {
        return false;
    }
    auto* const upper = node.backing->inode;
    if (!upper->iops || !upper->iops->replace) {
        return false;
    }
    sync::IrqLockGuard mutation(upper->mutation_lock);
    const auto outcome = upper->iops->replace(upper, stage->inode);
    if (outcome == MINIOS_ABI_FILE_NOT_PUBLISHED) {
        return false;
    }
    if (!remove_overlay_xattr(node, *upper, MINIOS_FS_OVERLAY_METACOPY_USER_XATTR,
                              MINIOS_FS_OVERLAY_METACOPY_TRUSTED_XATTR)) {
        return false;
    }
    close(node.data_backing);
    node.data_backing = nullptr;
    node.metacopy = false;
    inode.size = upper->size;
    return true;
}

bool directory_copy_up(Inode& inode) {
    auto& node = node_of(&inode);
    if (!node.backing || !node.backing->inode) {
        return false;
    }
    const auto target = copy_target(inode);
    if (target != CopyTarget::MINIOS_FS_COPY_TARGET_UPPER) {
        return false;
    }
    if (!prepare_parent(node.upper.get())) {
        return false;
    }
    if (!mkdir(node.upper.get())) {
        return false;
    }
    Handle upper(open(node.upper.get(), MINIOS_FS_OPEN_DIRECTORY_MASK));
    if (!upper) {
        (void)unlink(node.upper.get());
        return false;
    }
    if (!copy_backing_state(*node.backing->inode, *upper->inode)) {
        close(upper.release());
        (void)unlink(node.upper.get());
        return false;
    }
    if (!create_upper_index_entry(node, *upper->inode, *node.backing->inode)) {
        close(upper.release());
        (void)unlink(node.upper.get());
        return false;
    }
    install_copy(inode, upper.release(), target);
    return true;
}

bool socket_copy_up(Inode& inode) {
    auto& node = node_of(&inode);
    const auto target = copy_target(inode);
    if (target != CopyTarget::MINIOS_FS_COPY_TARGET_UPPER || !prepare_parent(node.upper.get())) {
        return false;
    }
    // Publish a filesystem node only. A live listener stays on the inode
    // where it was bound; copying its pointer would alias socket lifetime.
    Inode* created = nullptr;
    const auto result = create_socket_node(node.upper.get(), created);
    if (result != FileError::MINIOS_FS_ERROR_NONE_CODE || !created) {
        return false;
    }
    lib::ScopedOwner<Inode, inode_put_ref> upper(created);
    Handle backing(wrap_upper_inode(created));
    auto& lower = *node.backing->inode;
    const auto prepared = backing && copy_backing_state(lower, *created);
    if (!prepared || !create_upper_index_entry(node, *created, lower)) {
        (void)unlink_matching(node.upper.get(), *created);
        return false;
    }
    install_copy(inode, backing.release(), target);
    return true;
}

bool symlink_copy_up(Inode& inode) {
    auto& node = node_of(&inode);
    if (!node.backing || !node.backing->inode) {
        return false;
    }
    const auto target = copy_target(inode);
    if (target != CopyTarget::MINIOS_FS_COPY_TARGET_UPPER) {
        return false;
    }
    auto* const backing = node.backing->inode;
    if (!backing->iops || !backing->iops->readlink) {
        return false;
    }
    Path link_target(new char[abi::MINIOS_ABI_FILE_PATH_BYTES]{});
    if (!link_target) {
        return false;
    }
    const auto length =
        backing->iops->readlink(node.backing->inode, link_target.get(), abi::MINIOS_ABI_FILE_PATH_BYTES - 1);
    if (length <= 0 || static_cast<usize>(length) >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return false;
    }
    link_target.get()[length] = '\0';
    if (!prepare_parent(node.upper.get())) {
        return false;
    }
    const auto created = create_symlink(link_target.get(), node.upper.get());
    if (created != FileError::MINIOS_FS_ERROR_NONE_CODE) {
        return false;
    }
    FileError open_error{};
    Handle upper(open_backing_entry(node.upper.get(), MINIOS_FS_OPEN_RDONLY_MODE, open_error));
    if (!upper || !upper->inode) {
        if (upper) {
            close(upper.release());
        }
        (void)unlink(node.upper.get());
        return false;
    }
    if (!copy_backing_state(*backing, *upper->inode)) {
        close(upper.release());
        (void)unlink(node.upper.get());
        return false;
    }
    if (!create_upper_index_entry(node, *upper->inode, *backing)) {
        close(upper.release());
        (void)unlink(node.upper.get());
        return false;
    }
    install_copy(inode, upper.release(), target);
    return true;
}

// 调用者持有联合 inode 的 io_lock。已有句柄始终指向完整版本。
bool copy_up_backing(Inode* inode, bool metadata_only) {
    auto& node = node_of(inode);
    if (!validate_metacopy_verity(node)) {
        return false;
    }
    if (node.copied) {
        if (node.metacopy && !metadata_only) {
            return materialize_metacopy(*inode);
        }
        return true;
    }
    if (!node.backing) {
        return false;
    }
    if (inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return directory_copy_up(*inode);
    }
    if (inode->type == InodeType::MINIOS_FS_INODE_SYMLINK_TYPE) {
        return symlink_copy_up(*inode);
    }
    if (inode->type == InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
        return socket_copy_up(*inode);
    }
    if (metadata_only) {
        if (node.config) {
            const auto metacopy = node.config->options.metacopy;
            if (metacopy && inode->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
                if (node.backing->inode && node.backing->inode->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
                    const auto target = copy_target(*inode);
                    if (target == CopyTarget::MINIOS_FS_COPY_TARGET_ERROR) {
                        return false;
                    }
                    if (target == CopyTarget::MINIOS_FS_COPY_TARGET_UPPER) {
                        auto metadata_only_allowed =
                            node.config->options.verity != OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_REQUIRE;
                        if (!metadata_only_allowed) {
                            InodeVerityDigest digest{};
                            const auto* const data_inode = metacopy_data_inode(node);
                            metadata_only_allowed = data_inode && get_inode_verity_digest(*data_inode, digest);
                        }
                        if (metadata_only_allowed) {
                            return metadata_copy_up(*inode);
                        }
                    }
                }
            }
        }
    }
    Handle stage(open_temporary());
    if (!stage) {
        return false;
    }
    const auto complete = replace_contents(node.backing, stage.get());
    if (complete != MINIOS_ABI_FILE_PUBLISH_COMPLETE) {
        return false;
    }
    const auto target = copy_target(*inode);
    if (target == CopyTarget::MINIOS_FS_COPY_TARGET_ERROR) {
        return false;
    }
    if (target == CopyTarget::MINIOS_FS_COPY_TARGET_PRIVATE) {
        if (!copy_backing_attributes(*node.backing->inode, *stage->inode)) {
            return false;
        }
        install_copy(*inode, stage.release(), target);
        return true;
    }
    auto* const upper = create_upper(node.upper.get(), stage->inode);
    if (!upper) {
        return false;
    }
    if (!copy_backing_state(*node.backing->inode, *upper->inode)) {
        (void)unlink_matching(node.upper.get(), *upper->inode);
        close(upper);
        return false;
    }
    if (!create_upper_index_entry(node, *upper->inode, *node.backing->inode)) {
        close(upper);
        (void)unlink(node.upper.get());
        return false;
    }
    install_copy(*inode, upper, target);
    return true;
}

bool copy_up(Inode* inode, bool metadata_only = false) {
    BackingPaths paths;
    return copy_up_backing(inode, metadata_only);
}

i64 ovl_file_open(File* file) {
    if (!file || !file->inode) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_IO_CODE);
    }
    sync::IrqLockGuard guard(file->inode->io_lock);
    if (!validate_metacopy_verity(node_of(file->inode))) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_IO_CODE);
    }
    return 0;
}

isize ovl_file_read(File* file, void* buf, usize bytes) {
    sync::IrqLockGuard guard(file->inode->io_lock);
    auto& node = node_of(file->inode);
    if (!validate_metacopy_verity(node)) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_IO_CODE);
    }
    auto* const backing = node.metacopy ? node.data_backing : node.backing;
    if (!backing) {
        return -1;
    }
    backing->offset = file->offset;
    const auto flags = backing->flags;
    backing->flags |= file->flags & MINIOS_FS_OPEN_DIRECT_MASK;
    const auto result = read(backing, buf, bytes);
    backing->flags = flags;
    file->offset = backing->offset;
    return result;
}

isize ovl_file_write(File* file, const void* buf, usize bytes) {
    if (!bytes) {
        return 0;
    }
    auto* const inode = file->inode;
    sync::IrqLockGuard guard(inode->io_lock);
    BackingPaths paths;
    const auto ready = copy_up_backing(inode, false);
    if (!ready) {
        return -1;
    }
    auto& node = node_of(inode);
    if (!node.backing || !(node.backing->flags & (MINIOS_FS_OPEN_WRONLY_MODE | MINIOS_FS_OPEN_RDWR_MODE))) {
        FileError error{};
        auto* const writable = open_checked(node.upper.get(), MINIOS_FS_OPEN_RDWR_MODE, error);
        if (!writable) {
            return -1;
        }
        close(node.backing);
        node.backing = writable;
    }
    auto* const backing = node.backing;
    // 由上层文件系统在自己的写锁内读取 EOF。联合 inode 独占这个后备句柄。
    const auto original_flags = backing->flags;
    backing->flags = (original_flags & ~MINIOS_FS_OPEN_APPEND_MASK) | (file->flags & MINIOS_FS_OPEN_DIRECT_MASK);
    if (file->append_requested()) {
        backing->flags |= MINIOS_FS_OPEN_APPEND_MASK;
    }
    backing->offset = file->offset;
    const auto result = write(backing, buf, bytes);
    backing->flags = original_flags;
    file->offset = backing->offset;
    inode->size = backing->inode->size;
    return result;
}

bool volatile_sync(const OverlayConfig& config) {
    return config.upper_sb &&
           !page_cache::superblock_writeback_error_since(*config.upper_sb, config.volatile_writeback_cursor);
}

bool volatile_sync_fs(Superblock* sb, bool) {
    return volatile_sync(*static_cast<const OverlayConfig*>(sb->fs_priv));
}

bool ovl_sync(Inode* inode, u64& cursor) {
    sync::IrqLockGuard guard(inode->io_lock);
    auto& node = node_of(inode);
    if (node.config && node.config->options.mount_volatile) {
        return volatile_sync(*node.config);
    }
    const auto* const backing = node.backing;
    if (!backing || !backing->fops) {
        return false;
    }
    if (!backing->fops->sync) {
        return true;
    }
    return backing->fops->sync(backing->inode, cursor);
}

bool ovl_truncate(Inode* inode, u64 size) {
    sync::IrqLockGuard guard(inode->io_lock);
    const auto ready = copy_up(inode);
    if (!ready) {
        return false;
    }
    auto* const upper = node_of(inode).backing->inode;
    if (!upper->iops || !upper->iops->truncate) {
        return false;
    }
    sync::IrqLockGuard mutation(upper->mutation_lock);
    const auto resized = upper->iops->truncate(upper, size);
    inode->size = upper->size;
    return resized;
}

// 只在内容准备成功后切换 backing。匿名副本和上层名字共用这一个发布点。
abi::PublishResult replace_lower(Inode& inode, Inode* stage) {
    const auto target = copy_target(inode);
    if (target == CopyTarget::MINIOS_FS_COPY_TARGET_ERROR) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    auto& node = node_of(&inode);
    if (target == CopyTarget::MINIOS_FS_COPY_TARGET_UPPER) {
        auto* const pending = create_upper(node.upper.get(), stage);
        if (!pending) {
            return MINIOS_ABI_FILE_NOT_PUBLISHED;
        }
        if (!copy_backing_state(*node.backing->inode, *pending->inode) ||
            !create_upper_index_entry(node, *pending->inode, *node.backing->inode)) {
            (void)unlink_matching(node.upper.get(), *pending->inode);
            close(pending);
            return MINIOS_ABI_FILE_NOT_PUBLISHED;
        }
        install_copy(inode, pending, target);
        return MINIOS_ABI_FILE_PUBLISH_COMPLETE;
    }
    Handle temporary(open_temporary());
    if (!temporary) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    auto* const detached = temporary->inode;
    const auto outcome = detached->iops->replace(detached, stage);
    if (outcome != MINIOS_ABI_FILE_NOT_PUBLISHED) {
        if (!copy_backing_attributes(*node.backing->inode, *detached)) {
            return MINIOS_ABI_FILE_NOT_PUBLISHED;
        }
        install_copy(inode, temporary.release(), target);
    }
    return outcome;
}

abi::PublishResult ovl_replace(Inode* target, Inode* stage) {
    BackingPaths paths;
    sync::IrqLockGuard guard(target->io_lock);
    auto& node = node_of(target);
    if (!node.copied) {
        return replace_lower(*target, stage);
    }
    if (node.metacopy && !materialize_metacopy(*target)) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    auto* const upper = node.backing->inode;
    if (!upper->iops || !upper->iops->replace) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    sync::IrqLockGuard mutation(upper->mutation_lock);
    const auto outcome = upper->iops->replace(upper, stage);
    if (outcome != MINIOS_ABI_FILE_NOT_PUBLISHED) {
        target->size = upper->size;
    }
    return outcome;
}

Inode* pin_overlay_backing(Inode* inode) {
    sync::IrqLockGuard guard(inode->io_lock);
    auto* const backing = node_of(inode).backing->inode;
    inode_get_ref(backing);
    return backing;
}

bool ovl_set_metadata(Inode* inode, u32 mode, u32 uid, u32 gid) {
    if (!inode) {
        return false;
    }
    sync::IrqLockGuard guard(inode->io_lock);
    if (!copy_up(inode, true)) {
        return false;
    }
    auto* const backing = node_of(inode).backing;
    if (!backing || !backing->inode) {
        return false;
    }
    return persist_backing_metadata(*backing->inode, mode, uid, gid);
}

bool ovl_set_times(Inode* inode, u64 atime_ns, u64 mtime_ns) {
    if (!inode) {
        return false;
    }
    sync::IrqLockGuard guard(inode->io_lock);
    if (!copy_up(inode, true)) {
        return false;
    }
    auto* const backing = node_of(inode).backing;
    if (!backing || !backing->inode) {
        return false;
    }
    if (!persist_backing_times(*backing->inode, atime_ns, mtime_ns)) {
        return false;
    }
    backing->inode->ctime_ns = current_time_ns();
    return true;
}

struct SavedOverlayXattrs {
    struct Entry {
        const char* user_name;
        const char* trusted_name;
        u8* data = nullptr;
        usize size = 0;
        bool present = false;
    };
    static constexpr usize MINIOS_FS_OVERLAY_SAVED_XATTR_COUNT = 6;
    Entry entries[MINIOS_FS_OVERLAY_SAVED_XATTR_COUNT]{
        {MINIOS_FS_OVERLAY_UUID_USER_XATTR, MINIOS_FS_OVERLAY_UUID_TRUSTED_XATTR, nullptr, 0, false},
        {MINIOS_FS_OVERLAY_IMPURE_USER_XATTR, MINIOS_FS_OVERLAY_IMPURE_TRUSTED_XATTR, nullptr, 0, false},
        {MINIOS_FS_OVERLAY_ORIGIN_USER_XATTR, MINIOS_FS_OVERLAY_ORIGIN_TRUSTED_XATTR, nullptr, 0, false},
        {MINIOS_FS_OVERLAY_REDIRECT_USER_XATTR, MINIOS_FS_OVERLAY_REDIRECT_TRUSTED_XATTR, nullptr, 0, false},
        {MINIOS_FS_OVERLAY_METACOPY_USER_XATTR, MINIOS_FS_OVERLAY_METACOPY_TRUSTED_XATTR, nullptr, 0, false},
        {MINIOS_FS_OVERLAY_OPAQUE_USER_XATTR, MINIOS_FS_OVERLAY_OPAQUE_TRUSTED_XATTR, nullptr, 0, false}};

    ~SavedOverlayXattrs() {
        for (auto& entry : this->entries) {
            delete[] entry.data;
        }
    }
    SavedOverlayXattrs() = default;
    SavedOverlayXattrs(const SavedOverlayXattrs&) = delete;
    SavedOverlayXattrs& operator=(const SavedOverlayXattrs&) = delete;

    [[nodiscard]] bool save(const OverlayNode& node, Inode& backing) {
        for (auto& entry : this->entries) {
            const auto length = get_overlay_xattr(node, backing, entry.user_name, entry.trusted_name, nullptr, 0);
            if (length < 0) {
                continue;
            }
            entry.present = true;
            entry.size = static_cast<usize>(length);
            if (!entry.size) {
                continue;
            }
            entry.data = new u8[entry.size];
            if (!entry.data) {
                return false;
            }
            if (get_overlay_xattr(node, backing, entry.user_name, entry.trusted_name, entry.data, entry.size) !=
                length) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] bool restore(const OverlayNode& node, Inode& backing) const {
        const u8 empty = 0;
        for (const auto& entry : this->entries) {
            if (!entry.present) {
                continue;
            }
            const void* const value = entry.data ? static_cast<const void*>(entry.data) : &empty;
            if (!set_overlay_xattr(node, backing, entry.user_name, entry.trusted_name, value, entry.size)) {
                return false;
            }
        }
        return true;
    }
};

bool ovl_store_xattrs(Inode* inode, const u8* data, usize length) {
    if (!inode) {
        return false;
    }
    sync::IrqLockGuard guard(inode->io_lock);
    if (!copy_up(inode, true)) {
        return false;
    }
    auto& node = node_of(inode);
    auto* const backing = node.backing;
    if (!backing || !backing->inode) {
        return false;
    }
    SavedOverlayXattrs saved;
    if (!saved.save(node, *backing->inode)) {
        return false;
    }
    const auto* const source_ns = inode->sb ? inode->sb->user_ns : nullptr;
    if (!replace_inode_xattrs(*backing->inode, data, length, source_ns)) {
        return false;
    }
    return saved.restore(node, *backing->inode);
}

isize ovl_readlink(Inode* inode, char* out, usize capacity) {
    if (!inode) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    sync::IrqLockGuard guard(inode->io_lock);
    auto& node = node_of(inode);
    if (!node.backing || !node.backing->inode) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_IO_CODE);
    }
    const auto* const backing = node.backing->inode;
    if (!backing->iops || !backing->iops->readlink) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_UNSUPPORTED_CODE);
    }
    return backing->iops->readlink(node.backing->inode, out, capacity);
}

void destroy_overlay(Inode* inode) {
    delete static_cast<OverlayNode*>(inode->fs_priv);
    delete inode;
}

const FileOps MINIOS_FS_OVERLAY_FILE_OPS = {.read = ovl_file_read,
                                            .write = ovl_file_write,
                                            .sync = ovl_sync,
                                            .open = ovl_file_open};
const InodeOps MINIOS_FS_OVERLAY_FILE_INODE_OPS = {.truncate = ovl_truncate,
                                                   .replace = ovl_replace,
                                                   .pin_backing = pin_overlay_backing,
                                                   .set_metadata = ovl_set_metadata,
                                                   .set_times = ovl_set_times,
                                                   .store_xattrs = ovl_store_xattrs,
                                                   .destroy = destroy_overlay};
const InodeOps MINIOS_FS_OVERLAY_SYMLINK_INODE_OPS = {.set_metadata = ovl_set_metadata,
                                                      .set_times = ovl_set_times,
                                                      .store_xattrs = ovl_store_xattrs,
                                                      .readlink = ovl_readlink,
                                                      .destroy = destroy_overlay};
const InodeOps MINIOS_FS_OVERLAY_SOCKET_INODE_OPS = {.set_metadata = ovl_set_metadata,
                                                     .set_times = ovl_set_times,
                                                     .store_xattrs = ovl_store_xattrs,
                                                     .destroy = destroy_overlay};
extern const InodeOps MINIOS_FS_OVERLAY_DIR_INODE_OPS;

Inode* make_overlay(Superblock* sb, OverlayNode* node, InodeType type) {
    auto* const inode = new Inode();
    if (!inode) {
        return nullptr;
    }
    inode->sb = sb;
    inode->type = type;
    inode->fs_priv = node;
    inode->init_lists();
    if (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        inode->iops = &MINIOS_FS_OVERLAY_DIR_INODE_OPS;
    } else if (type == InodeType::MINIOS_FS_INODE_SYMLINK_TYPE) {
        inode->iops = &MINIOS_FS_OVERLAY_SYMLINK_INODE_OPS;
    } else if (type == InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
        inode->iops = &MINIOS_FS_OVERLAY_SOCKET_INODE_OPS;
    } else {
        inode->iops = &MINIOS_FS_OVERLAY_FILE_INODE_OPS;
        inode->fops = &MINIOS_FS_OVERLAY_FILE_OPS;
    }
    return inode;
}

// 短名字继续使用 .wh. 文件。放不下前缀时借用原名，持有上层目录引用到操作结束，
// 确保删除上层失败时撤销标记不需要再查路径或分配内存。
struct Whiteout {
    const char* name;
    Path file{nullptr};
    lib::ScopedOwner<Inode, inode_put_ref> directory{nullptr};
    FileError error{};

    [[nodiscard]] bool check(bool& hidden) const {
        if (this->file) {
            return probe(this->file.get(), hidden);
        }
        if (!this->directory) {
            hidden = false;
            return this->error == FileError::MINIOS_FS_ERROR_MISSING_CODE;
        }
        return tmpfs::probe_whiteout(*this->directory, this->name, hidden);
    }

    [[nodiscard]] bool create() const {
        if (this->file) {
            Handle marker(open(this->file.get(), MINIOS_FS_OVERLAY_CREATE_FLAGS));
            return marker.get() != nullptr;
        }
        if (!this->directory) {
            return false;
        }
        return tmpfs::add_whiteout(*this->directory, this->name);
    }

    [[nodiscard]] bool clear() const {
        if (this->file) {
            return unlink(this->file.get());
        }
        if (!this->directory) {
            return false;
        }
        return tmpfs::remove_whiteout(*this->directory, this->name);
    }
};

Whiteout locate_whiteout(const char* parent, const char* name) {
    if (marker_fits(parent, name)) {
        auto* const path = join(parent, name, MINIOS_FS_OVERLAY_WHITEOUT_PREFIX);
        const auto error = path ? FileError::MINIOS_FS_ERROR_NONE_CODE : FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return {.name = name, .file = Path(path), .error = error};
    }
    FileError error{};
    auto* const dir = lookup_inode(parent, &error);
    return {.name = name, .directory = lib::ScopedOwner<Inode, inode_put_ref>(dir), .error = error};
}

enum class Operation : u8 {
    MINIOS_FS_OVERLAY_LOOKUP_OP,
    MINIOS_FS_OVERLAY_CREATE_OP,
    MINIOS_FS_OVERLAY_MKDIR_OP,
    MINIOS_FS_OVERLAY_SYMLINK_OP,
    MINIOS_FS_OVERLAY_SOCKET_OP,
};

bool note_merged_directory(const OverlayNode& node) {
    if (node.config->impure.load() || directory_opaque(node)) {
        return true;
    }
    FileError error{};
    lib::ScopedOwner<Inode, inode_put_ref> lower(lookup_effective_lower(node, error));
    if (!lower) {
        return error == FileError::MINIOS_FS_ERROR_MISSING_CODE;
    }
    return lower->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE || mark_upper_impure(*node.config);
}

LookupResult resolve_child(Inode* dir, const char* name, Operation op, Inode* stage = nullptr, Inode* cached = nullptr,
                           const InodeAttributes* attributes = nullptr, const char* symlink_target = nullptr) {
    BackingPaths paths;
    if (is_marker(name)) {
        return {.failed = true};
    }
    auto& parent = node_of(dir);
    Path upper(join(parent.upper.get(), name));
    Path rel(join(parent.rel.get(), name));
    Path data_rel(join(parent.data_rel.get(), name));
    char* lowers[MINIOS_FS_OVERLAY_LOWER_LIMIT]{};
    const auto lowers_ready = join_lower_paths(parent, name, lowers);
    if (!upper || !rel) {
        free_lower_paths(lowers, parent.lower_count);
        return {.failed = true, .error = FileError::MINIOS_FS_ERROR_MEMORY_CODE};
    }
    if (!data_rel || !lowers_ready) {
        free_lower_paths(lowers, parent.lower_count);
        return {.failed = true, .error = FileError::MINIOS_FS_ERROR_MEMORY_CODE};
    }
    const auto marker = locate_whiteout(parent.upper.get(), name);
    bool masked = false;
    const auto mask_checked = marker.check(masked);
    if (!mask_checked) {
        free_lower_paths(lowers, parent.lower_count);
        const auto error =
            marker.error == FileError::MINIOS_FS_ERROR_NONE_CODE ? FileError::MINIOS_FS_ERROR_IO_CODE : marker.error;
        return {.failed = true, .error = error};
    }
    auto* const raw_node =
        new OverlayNode(upper.get(), rel.get(), data_rel.get(), lowers, parent.lower_count, parent.config);
    if (!raw_node) {
        free_lower_paths(lowers, parent.lower_count);
        return {.failed = true, .error = FileError::MINIOS_FS_ERROR_MEMORY_CODE};
    }
    (void)upper.release();
    (void)rel.release();
    (void)data_rel.release();
    for (usize i = 0; i < parent.lower_count; ++i) {
        lowers[i] = nullptr;
    }
    lib::ScopedOwner<OverlayNode> node(raw_node);
    auto type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    if (op == Operation::MINIOS_FS_OVERLAY_LOOKUP_OP) {
        if (masked) {
            return {};
        }
        const auto upper_checked = probe(node->upper.get(), node->copied);
        if (!upper_checked) {
            return {.failed = true};
        }
        const bool parent_opaque = directory_opaque(parent);
        FileError error = FileError::MINIOS_FS_ERROR_MISSING_CODE;
        const char* path = nullptr;
        usize matched_lower = 0;
        bool has_matched_lower = false;
        auto mode = MINIOS_FS_OPEN_RDONLY_MODE;
        if (node->copied) {
            path = node->upper.get();
            mode = MINIOS_FS_OPEN_RDWR_MODE;
        } else if (!parent_opaque) {
            const auto count = visible_lower_count(*node);
            for (usize i = 0; i < count; ++i) {
                bool exists = false;
                if (!probe(node->lowers[i], exists)) {
                    return {.failed = true};
                }
                if (!exists) {
                    continue;
                }
                path = node->lowers[i];
                matched_lower = i;
                has_matched_lower = true;
                break;
            }
        }
        if (has_matched_lower && node->config) {
            node->source_fsid = node->config->lower_fsids[matched_lower];
            node->source_layer = static_cast<u8>(matched_lower);
        }
        if (path) {
            node->backing = open_backing_entry(path, mode, error);
            if (!node->backing) {
                if (node->copied && error == FileError::MINIOS_FS_ERROR_ACCESS_CODE) {
                    error = FileError::MINIOS_FS_ERROR_NONE_CODE;
                    node->backing = open_checked(path, MINIOS_FS_OPEN_RDONLY_MODE, error);
                }
            }
            if (!node->backing) {
                if (error == FileError::MINIOS_FS_ERROR_DIRECTORY_CODE) {
                    error = FileError::MINIOS_FS_ERROR_NONE_CODE;
                    node->backing = open_checked(path, MINIOS_FS_OPEN_DIRECTORY_MASK, error);
                }
            }
        }
        if (!node->backing) {
            return {.failed = error != FileError::MINIOS_FS_ERROR_MISSING_CODE, .error = error};
        }
        auto* const backing = node->backing->inode;
        type = backing->type;
        if (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            if (node->copied && node->config) {
                const auto redirect_mode = node->config->options.redirect;
                const auto follows = redirect_mode == OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_FOLLOW ||
                                     redirect_mode == OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_ON;
                Path redirect(new char[abi::MINIOS_ABI_FILE_PATH_BYTES]{});
                bool has_redirect = false;
                if (redirect) {
                    has_redirect =
                        read_overlay_redirect(*node, *backing, redirect.get(), abi::MINIOS_ABI_FILE_PATH_BYTES);
                }
                if (has_redirect && !follows) {
                    return {.failed = true, .error = FileError::MINIOS_FS_ERROR_PERMISSION_CODE};
                }
                if (has_redirect) {
                    char* redirected[MINIOS_FS_OVERLAY_LOWER_LIMIT]{};
                    bool ok = true;
                    const bool absolute = redirect.get()[0] == '/';
                    const auto redirect_count = visible_lower_count(*node);
                    for (usize i = 0; i < redirect_count; ++i) {
                        const char* const base = absolute ? node->config->lower_roots[i] : parent.lowers[i];
                        redirected[i] = append_path(base, redirect.get());
                        if (!redirected[i]) {
                            ok = false;
                            break;
                        }
                    }
                    Path next_data_rel(absolute ? (new char[strlen(redirect.get()) + 1]{})
                                                : join_data_path(parent.data_rel.get(), redirect.get()));
                    if (!next_data_rel) {
                        ok = false;
                    } else if (absolute) {
                        memcpy(next_data_rel.get(), redirect.get(), strlen(redirect.get()) + 1);
                    }
                    if (!ok) {
                        free_lower_paths(redirected, node->lower_count);
                    } else {
                        for (usize i = 0; i < redirect_count; ++i) {
                            delete[] node->lowers[i];
                            node->lowers[i] = redirected[i];
                        }
                        for (usize i = redirect_count; i < node->lower_count; ++i) {
                            redirected[i] = nullptr;
                        }
                        node->data_rel.reset(next_data_rel.release());
                    }
                }
                if (!parent_opaque && !note_merged_directory(*node)) {
                    return {.failed = true, .error = FileError::MINIOS_FS_ERROR_IO_CODE};
                }
            }
        }
        if (type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE && node->config) {
            const auto metacopy = upper_metacopy_presence(*node, *backing);
            if (metacopy == MetacopyPresence::MINIOS_FS_OVERLAY_METACOPY_INVALID) {
                return {.failed = true, .error = FileError::MINIOS_FS_ERROR_IO_CODE};
            }
            if (metacopy == MetacopyPresence::MINIOS_FS_OVERLAY_METACOPY_PRESENT) {
                if (!node->config->options.metacopy) {
                    return {.failed = true, .error = FileError::MINIOS_FS_ERROR_IO_CODE};
                }
                node->metacopy = true;
                FileError data_error{};
                if (!open_metacopy_data(*node, data_error)) {
                    return {.failed = true, .error = FileError::MINIOS_FS_ERROR_IO_CODE};
                }
            }
        }
        if (cached && cached->type == type) {
            sync::IrqLockGuard guard(cached->io_lock);
            const auto& previous = node_of(cached);
            if (previous.backing && previous.backing->inode == backing) {
                cached->size = node->metacopy && node->data_backing ? node->data_backing->inode->size : backing->size;
                adopt_backing_metadata(*cached, *backing);
                return {cached};
            }
        }
    } else if (op == Operation::MINIOS_FS_OVERLAY_MKDIR_OP) {
        if (masked) {
            return {.failed = true};
        }
        type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
        node->copied = true;
    } else if (op == Operation::MINIOS_FS_OVERLAY_SYMLINK_OP) {
        if (!symlink_target) {
            return {.failed = true, .error = FileError::MINIOS_FS_ERROR_INVALID_CODE};
        }
        type = InodeType::MINIOS_FS_INODE_SYMLINK_TYPE;
        node->copied = true;
    } else if (op == Operation::MINIOS_FS_OVERLAY_SOCKET_OP) {
        type = InodeType::MINIOS_FS_INODE_SOCKET_TYPE;
        node->copied = true;
    } else {
        node->copied = true;
    }
    // 先分配外层对象。目录也固定后备对象，删除时要确认同名目录没有被替换。
    lib::ScopedOwner<Inode> inode(make_overlay(dir->sb, node.get(), type));
    if (!inode) {
        return {.failed = true, .error = FileError::MINIOS_FS_ERROR_MEMORY_CODE};
    }
    if (op == Operation::MINIOS_FS_OVERLAY_MKDIR_OP) {
        const auto prepared = prepare_parent(node->upper.get());
        if (!prepared) {
            return {.failed = true};
        }
        const auto made = mkdir(node->upper.get());
        if (!made) {
            return {.failed = true};
        }
        node->backing = open(node->upper.get(), MINIOS_FS_OPEN_DIRECTORY_MASK);
        if (!node->backing) {
            unlink(node->upper.get());
            return {.failed = true};
        }
    } else if (op == Operation::MINIOS_FS_OVERLAY_CREATE_OP) {
        node->backing = create_upper(node->upper.get(), stage);
        if (!node->backing) {
            return {.failed = true};
        }
    } else if (op == Operation::MINIOS_FS_OVERLAY_SYMLINK_OP) {
        const auto prepared = prepare_parent(node->upper.get());
        if (!prepared) {
            return {.failed = true};
        }
        const auto created = create_symlink(symlink_target, node->upper.get());
        if (created != FileError::MINIOS_FS_ERROR_NONE_CODE) {
            return {.failed = true, .error = created};
        }
        FileError open_error{};
        node->backing = open_backing_entry(node->upper.get(), MINIOS_FS_OPEN_RDONLY_MODE, open_error);
        if (!node->backing) {
            (void)unlink(node->upper.get());
            return {.failed = true, .error = open_error};
        }
    } else if (op == Operation::MINIOS_FS_OVERLAY_SOCKET_OP) {
        const auto prepared = prepare_parent(node->upper.get());
        if (!prepared) {
            return {.failed = true};
        }
        Inode* created_inode = nullptr;
        const auto created = create_socket_node(node->upper.get(), created_inode);
        if (created != FileError::MINIOS_FS_ERROR_NONE_CODE) {
            return {.failed = true, .error = created};
        }
        node->backing = wrap_owned_inode(created_inode);
        if (!node->backing) {
            (void)unlink(node->upper.get());
            return {.failed = true, .error = FileError::MINIOS_FS_ERROR_MEMORY_CODE};
        }
    }
    if (!node->backing) {
        return {.failed = true};
    }
    if (masked) {
        const auto cleared = marker.clear();
        if (!cleared) {
            (void)unlink_matching(node->upper.get(), *node->backing->inode);
            return {.failed = true};
        }
    }
    if (attributes && op != Operation::MINIOS_FS_OVERLAY_LOOKUP_OP) {
        if (!persist_backing_metadata(*node->backing->inode, attributes->mode, attributes->uid, attributes->gid)) {
            return {.failed = true};
        }
    }
    inode->ino = map_overlay_inode(node->config, node->backing->inode->ino, node->source_fsid, type);
    inode->size = node->metacopy && node->data_backing ? node->data_backing->inode->size : node->backing->inode->size;
    adopt_backing_metadata(*inode, *node->backing->inode);
    if (!copy_inode_xattrs(*node->backing->inode, *inode)) {
        if (op != Operation::MINIOS_FS_OVERLAY_LOOKUP_OP) {
            (void)unlink_matching(node->upper.get(), *node->backing->inode);
        }
        return {.failed = true};
    }
    strip_internal_overlay_xattrs(*inode);
    (void)node.release();
    return {inode.release()};
}
LookupResult ovl_lookup(Inode* dir, const char* name, Inode* cached) {
    return resolve_child(dir, name, Operation::MINIOS_FS_OVERLAY_LOOKUP_OP, nullptr, cached);
}

Inode* ovl_create(Inode* dir, const char* name, Inode* stage, FileError& error, const InodeAttributes& attributes) {
    const auto result = resolve_child(dir, name, Operation::MINIOS_FS_OVERLAY_CREATE_OP, stage, nullptr, &attributes);
    error = result.error;
    return result.inode;
}

Inode* ovl_mkdir(Inode* dir, const char* name, const InodeAttributes& attributes, FileError& error) {
    const auto result = resolve_child(dir, name, Operation::MINIOS_FS_OVERLAY_MKDIR_OP, nullptr, nullptr, &attributes);
    error = result.error;
    return result.inode;
}

Inode* ovl_symlink(Inode* dir, const char* name, const char* target, FileError& error) {
    const auto result =
        resolve_child(dir, name, Operation::MINIOS_FS_OVERLAY_SYMLINK_OP, nullptr, nullptr, nullptr, target);
    error = result.error;
    return result.inode;
}

Inode* ovl_create_socket(Inode* dir, const char* name, const InodeAttributes& attributes, FileError& error) {
    const auto result = resolve_child(dir, name, Operation::MINIOS_FS_OVERLAY_SOCKET_OP, nullptr, nullptr, &attributes);
    error = result.error;
    return result.inode;
}

bool hide_lower(OverlayNode& node, const char* parent, const char* name) {
    const auto prepared = prepare_parent(node.upper.get());
    if (!prepared) {
        return false;
    }
    const auto marker = locate_whiteout(parent, name);
    const auto hidden = marker.create();
    if (!hidden) {
        return false;
    }
    if (node.copied) {
        const auto removed = unlink_matching(node.upper.get(), *node.backing->inode);
        if (!removed) {
            (void)marker.clear();
            return false;
        }
    }
    return true;
}

bool ovl_unlink(Inode* dir, const char* name, Inode* target) {
    BackingPaths paths;
    sync::IrqLockGuard guard(target->io_lock);
    auto& node = node_of(target);
    bool lower = false;
    const auto checked = probe_any_lower(node, lower);
    if (!checked) {
        return false;
    }
    if (target->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        // 只删除上层独有的目录，由 tmpfs 在目录锁内确认它已空。
        if (lower || !node.copied) {
            return false;
        }
    }
    if (!node.copied) {
        FileError error{};
        lib::ScopedOwner<Inode, inode_put_ref> current(lookup_effective_lower(node, error));
        if (error != FileError::MINIOS_FS_ERROR_NONE_CODE) {
            return false;
        }
        if (current.get() != node.backing->inode) {
            return false;
        }
    }
    if (lower) {
        const auto hidden = hide_lower(node, node_of(dir).upper.get(), name);
        if (!hidden) {
            return false;
        }
    } else if (node.copied) {
        const auto removed = unlink_matching(node.upper.get(), *node.backing->inode);
        if (!removed) {
            return false;
        }
    }
    target->nlink = 0;
    return true;
}

void free_entries(DirEntryInfo* entries) {
    delete[] entries;
}

struct DirectoryBatch {
    DirEntryInfo* out;
    usize limit;
    usize skip;
    usize count = 0;
};

// Overlay backends are tmpfs directories. Resolve each lower name against
// the upper layer and every higher-priority lower layer, including names
// preceding the caller's current batch.
bool merge_layer(OverlayNode& node, usize layer, DirectoryBatch& batch, DirEntryInfo* entries) {
    const auto upper = layer == 0;
    const auto lower_index = layer - 1;
    const auto* path = upper ? node.upper.get() : node.lowers[lower_index];
    FileError error{};
    lib::ScopedOwner<Inode, inode_put_ref> dir(lookup_inode(path, &error));
    if (!dir) {
        return error == FileError::MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return true;
    }
    if (!dir->iops || !dir->iops->readdir) {
        return false;
    }
    usize offset = 0;
    while (batch.count < batch.limit) {
        const auto n = dir->iops->readdir(dir.get(), entries, MINIOS_FS_OVERLAY_BATCH_ENTRIES, offset);
        if (n < 0) {
            return false;
        }
        if (!n) {
            break;
        }
        offset += static_cast<usize>(n);
        for (isize i = 0; i < n && batch.count < batch.limit; ++i) {
            const auto& entry = entries[i];
            if (is_marker(entry.name)) {
                continue;
            }
            if (!upper) {
                bool shadow = false;
                Path duplicate(join(node.upper.get(), entry.name));
                if (!duplicate) {
                    return false;
                }
                const auto shadow_checked = probe(duplicate.get(), shadow);
                if (!shadow_checked) {
                    return false;
                }
                if (!shadow && lower_index > 0) {
                    for (usize j = 0; j < lower_index; ++j) {
                        Path higher(join(node.lowers[j], entry.name));
                        if (!higher) {
                            return false;
                        }
                        if (!probe(higher.get(), shadow)) {
                            return false;
                        }
                        if (shadow) {
                            break;
                        }
                    }
                }
                if (shadow) {
                    continue;
                }
                const auto marker = locate_whiteout(node.upper.get(), entry.name);
                bool hidden = false;
                const auto hidden_checked = marker.check(hidden);
                if (!hidden_checked) {
                    return false;
                }
                if (hidden) {
                    continue;
                }
            }
            if (batch.skip) {
                --batch.skip;
                continue;
            }
            batch.out[batch.count++] = entry;
        }
    }
    return true;
}

isize ovl_readdir(Inode* dir, DirEntryInfo* out, usize limit, usize skip) {
    BackingPaths paths;
    if (!out || !limit) {
        return 0;
    }
    auto& node = node_of(dir);
    DirectoryBatch batch{out, limit, skip};
    lib::ScopedOwner<DirEntryInfo, free_entries> entries(new DirEntryInfo[MINIOS_FS_OVERLAY_BATCH_ENTRIES]);
    if (!entries) {
        return -1;
    }
    const auto upper = merge_layer(node, 0, batch, entries.get());
    if (!upper) {
        return -1;
    }
    if (!directory_opaque(node)) {
        const auto count = visible_lower_count(node);
        for (usize i = 0; i < count && batch.count < limit; ++i) {
            if (!merge_layer(node, i + 1, batch, entries.get())) {
                return -1;
            }
        }
    }
    return static_cast<isize>(batch.count);
}
// Never wait for a holder of io_lock while VFS has excluded path readers:
// the holder may be trying to resolve a backing name.
class RenameLock {
public:
    explicit RenameLock(Inode* inode) : inode_(inode) {
        if (this->inode_) {
            this->locked_ = this->inode_->io_lock.try_lock_irqsave(this->enabled_);
        }
    }
    ~RenameLock() {
        if (this->locked_) {
            this->inode_->io_lock.unlock_irqrestore(this->enabled_);
        }
    }
    RenameLock(const RenameLock&) = delete;
    RenameLock& operator=(const RenameLock&) = delete;
    explicit operator bool() const { return !this->inode_ || this->locked_; }

private:
    Inode* inode_;
    bool enabled_ = false;
    bool locked_ = false;
};

// Short markers are real entries. Pin one before committing so even an
// allocation failure in the nested rename cannot prevent rollback.
struct RenameMarker {
    Whiteout marker;
    DentryRef pinned{};
    bool present = false;

    bool prepare_destination(const Superblock* upper) {
        if (!this->marker.file) {
            return this->marker.check(this->present);
        }
        FileError error{};
        this->pinned = path_lookup(this->marker.file.get(), false, &error, false);
        if (!this->pinned) {
            return error == FileError::MINIOS_FS_ERROR_MISSING_CODE;
        }
        const auto* const inode = this->pinned->inode.load();
        if (!inode || this->pinned->mount_root) {
            return false;
        }
        if (inode->sb != upper || !this->pinned->parent) {
            return false;
        }
        this->present = true;
        return inode->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    }

    bool create() {
        bool hidden = false;
        if (!this->marker.check(hidden) || hidden) {
            return false;
        }
        if (this->marker.file) {
            Handle created(open(this->marker.file.get(), MINIOS_FS_OVERLAY_CREATE_FLAGS));
            if (!created) {
                return false;
            }
            this->pinned = created->dentry;
        } else if (!this->marker.create()) {
            return false;
        }
        this->present = true;
        return true;
    }

    void discard() const {
        if (!this->present) {
            return;
        }
        if (this->pinned) {
            detail::discard_rename_marker(*this->pinned.get());
            return;
        }
        const auto removed = this->marker.clear();
        KASSERT(removed, "long whiteout disappeared during exclusive rename");
    }
};

FileError move_upper_entry(const RenameEntry& from, const RenameEntry& to, OverlayNode& next, bool hide_source) {
    using enum FileError;
    auto& current = node_of(from.inode);
    const auto& src = node_of(from.directory);
    const auto& dst = node_of(to.directory);
    const auto* const upper = current.config->upper_sb;
    const auto source_parent = path_lookup(src.upper.get());
    const auto dest_parent = path_lookup(dst.upper.get());
    if (!source_parent || !dest_parent) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    const auto* const source_dir = source_parent->inode.load();
    const auto* const dest_dir = dest_parent->inode.load();
    if (!source_dir || !dest_dir) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (source_dir->sb != upper || dest_dir->sb != upper) {
        return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
    }
    RenameMarker target{locate_whiteout(dst.upper.get(), to.name)};
    if (!target.prepare_destination(upper)) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    RenameMarker source{locate_whiteout(src.upper.get(), from.name)};
    if (hide_source && !source.create()) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    const auto moved = rename(current.upper.get(), next.upper.get(), false, current.backing->inode);
    if (moved != MINIOS_FS_ERROR_NONE_CODE) {
        source.discard();
        return moved;
    }
    target.discard();
    if (to.inode) {
        to.inode->nlink = 0;
    }
    current.upper.reset(next.upper.release());
    current.rel.reset(next.rel.release());
    current.data_rel.reset(next.data_rel.release());
    free_lower_paths(current.lowers, current.lower_count);
    current.lower_count = next.lower_count;
    for (usize i = 0; i < current.lower_count; ++i) {
        current.lowers[i] = next.lowers[i];
        next.lowers[i] = nullptr;
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError rename_file_entry(const RenameEntry& from, const RenameEntry& to) {
    using enum FileError;
    const RenameLock source(from.inode);
    const RenameLock destination(to.inode);
    if (!source || !destination) {
        return MINIOS_FS_ERROR_AGAIN_CODE;
    }
    auto& node = node_of(from.inode);
    const auto& parent = node_of(to.directory);
    if (!node.config || node.config != parent.config) {
        return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
    }
    if (is_marker(from.name) || is_marker(to.name)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    auto* const upper = node.config->upper_sb;
    if (!upper || !upper->root) {
        return MINIOS_FS_ERROR_UNSUPPORTED_CODE;
    }
    auto* const root = upper->root->inode.load();
    if (!root || !tmpfs::supports_whiteouts(*root)) {
        return MINIOS_FS_ERROR_UNSUPPORTED_CODE;
    }
    bool lower = false;
    if (!probe_any_lower(node, lower)) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    if (!node.copied) {
        const auto target = copy_target(*from.inode);
        if (target == CopyTarget::MINIOS_FS_COPY_TARGET_ERROR) {
            return MINIOS_FS_ERROR_IO_CODE;
        }
        if (target != CopyTarget::MINIOS_FS_COPY_TARGET_UPPER) {
            return MINIOS_FS_ERROR_MISSING_CODE;
        }
    }
    char* lowers[MINIOS_FS_OVERLAY_LOWER_LIMIT]{};
    if (!join_lower_paths(parent, to.name, lowers)) {
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    OverlayNode next(join(parent.upper.get(), to.name), join(parent.rel.get(), to.name),
                     join(parent.data_rel.get(), to.name), lowers, parent.lower_count, parent.config);
    if (!next.upper || !next.rel || !next.data_rel) {
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    if (!prepare_parent(next.upper.get()) || !copy_up_backing(from.inode, false)) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    return move_upper_entry(from, to, next, lower);
}

FileError ovl_rename(const RenameEntry& from, const RenameEntry& to) {
    using enum FileError;
    BackingPaths paths;
    if (!from.inode || !from.directory) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (!to.directory) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    const auto type = from.inode->type;
    if (special_entry(type) || type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return rename_file_entry(from, to);
    }
    if (type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_FS_ERROR_UNSUPPORTED_CODE;
    }
    if (to.inode) {
        return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
    }
    auto& src_parent = node_of(from.directory);
    auto& dst_parent = node_of(to.directory);
    auto& node = node_of(from.inode);
    if (!node.config) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    const bool same_parent = from.directory == to.directory;
    bool lower = false;
    if (!probe_any_lower(node, lower)) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    const auto redirect_mode = node.config->options.redirect;
    const bool redirect_enabled = redirect_mode == OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_ON;
    const bool needs_redirect = lower || !node.copied;
    if (needs_redirect && !redirect_enabled) {
        return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
    }
    Path upper_src(join(src_parent.upper.get(), from.name));
    Path upper_dst(join(dst_parent.upper.get(), to.name));
    if (!upper_src || !upper_dst) {
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    bool created_upper = false;
    Handle upper_dir(nullptr);
    if (!node.copied) {
        const auto prepared = prepare_parent(upper_src.get());
        if (!prepared) {
            return MINIOS_FS_ERROR_IO_CODE;
        }
        if (!mkdir(upper_src.get())) {
            return MINIOS_FS_ERROR_IO_CODE;
        }
        created_upper = true;
        FileError open_error{};
        upper_dir.reset(open_checked(upper_src.get(), MINIOS_FS_OPEN_DIRECTORY_MASK, open_error));
        if (!upper_dir) {
            (void)unlink(upper_src.get());
            return open_error;
        }
        if (!node.backing || !node.backing->inode) {
            close(upper_dir.release());
            (void)unlink(upper_src.get());
            return MINIOS_FS_ERROR_IO_CODE;
        }
        if (!copy_backing_state(*node.backing->inode, *upper_dir->inode)) {
            close(upper_dir.release());
            (void)unlink(upper_src.get());
            return MINIOS_FS_ERROR_IO_CODE;
        }
        if (!create_upper_index_entry(node, *upper_dir->inode, *node.backing->inode)) {
            close(upper_dir.release());
            (void)unlink(upper_src.get());
            return MINIOS_FS_ERROR_IO_CODE;
        }
    } else {
        FileError open_error{};
        upper_dir.reset(open_checked(upper_src.get(), MINIOS_FS_OPEN_DIRECTORY_MASK, open_error));
        if (!upper_dir) {
            return open_error;
        }
    }
    if (needs_redirect) {
        Path existing(new char[abi::MINIOS_ABI_FILE_PATH_BYTES]{});
        if (!existing) {
            close(upper_dir.release());
            if (created_upper) {
                (void)unlink(upper_src.get());
            }
            return MINIOS_FS_ERROR_MEMORY_CODE;
        }
        const bool has_existing =
            read_overlay_redirect(node, *upper_dir->inode, existing.get(), abi::MINIOS_ABI_FILE_PATH_BYTES);
        const bool keep_existing = has_existing && (same_parent || existing.get()[0] == '/');
        if (!keep_existing) {
            const char* const value = same_parent ? from.name : node.data_rel.get();
            if (!value || !value[0]) {
                close(upper_dir.release());
                if (created_upper) {
                    (void)unlink(upper_src.get());
                }
                return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
            }
            const auto redirect_set = set_overlay_xattr(node, *upper_dir->inode, MINIOS_FS_OVERLAY_REDIRECT_USER_XATTR,
                                                        MINIOS_FS_OVERLAY_REDIRECT_TRUSTED_XATTR, value, strlen(value));
            if (!redirect_set) {
                close(upper_dir.release());
                if (created_upper) {
                    (void)unlink(upper_src.get());
                }
                return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
            }
        }
    }
    Path new_upper(join(dst_parent.upper.get(), to.name));
    Path new_rel(join(dst_parent.rel.get(), to.name));
    if (!new_upper || !new_rel) {
        close(upper_dir.release());
        if (created_upper) {
            (void)unlink(upper_src.get());
        }
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    const auto prepared_parent = prepare_parent(upper_dst.get());
    if (!prepared_parent) {
        close(upper_dir.release());
        if (created_upper) {
            (void)unlink(upper_src.get());
        }
        return MINIOS_FS_ERROR_IO_CODE;
    }
    const auto moved = rename(upper_src.get(), upper_dst.get(), false);
    if (moved != MINIOS_FS_ERROR_NONE_CODE) {
        close(upper_dir.release());
        if (created_upper) {
            (void)unlink(upper_src.get());
        }
        return moved;
    }
    if (lower) {
        const auto marker = locate_whiteout(src_parent.upper.get(), from.name);
        if (!marker.create()) {
            const auto rolled_back = rename(upper_dst.get(), upper_src.get(), false);
            close(upper_dir.release());
            if (rolled_back != MINIOS_FS_ERROR_NONE_CODE) {
                (void)unlink(upper_dst.get());
            }
            if (created_upper) {
                (void)unlink(upper_src.get());
            }
            return MINIOS_FS_ERROR_IO_CODE;
        }
    }
    node.upper.reset(new_upper.release());
    node.rel.reset(new_rel.release());
    close(node.data_backing);
    node.data_backing = nullptr;
    node.metacopy = false;
    close(node.backing);
    node.backing = upper_dir.release();
    node.copied = true;
    return MINIOS_FS_ERROR_NONE_CODE;
}

bool separate_upper_name(Inode* dir, const char* name, const Dentry& other) {
    BackingPaths paths;
    Path upper(join(node_of(dir).upper.get(), name));
    if (!upper) {
        return false;
    }
    FileError error{};
    const auto candidate = path_lookup(upper.get(), true, &error);
    if (!candidate) {
        // 允许末级负目录项后，缺失只能来自父目录。other 的父目录已经存在，
        // 它与将来补齐上层目录后创建的文件不会是同一个名字。
        return error == FileError::MINIOS_FS_ERROR_MISSING_CODE;
    }
    return candidate.get() != &other;
}

enum class OverlayInodeSearch : u8 {
    MINIOS_FS_OVERLAY_SEARCH_FOUND = 0,
    MINIOS_FS_OVERLAY_SEARCH_MISSING = 1,
    MINIOS_FS_OVERLAY_SEARCH_ERROR = 2,
};

void free_directory_entry(DirEntryInfo* entry) {
    delete entry;
}

bool overlay_search_name_skipped(const char* name) {
    if (!name || !name[0]) {
        return true;
    }
    if (strcmp(name, ".") == 0) {
        return true;
    }
    if (strcmp(name, "..") == 0) {
        return true;
    }
    return is_marker(name);
}

OverlayInodeSearch search_inode_path(Inode& dir, const char* raw_base, const char* rel_base, u64 target_ino,
                                     InodeType target_type, char* out_rel, usize capacity, usize depth) {
    if (dir.ino == target_ino && dir.type == target_type) {
        const auto rel_length = strlen(rel_base);
        if (rel_length + 1 > capacity) {
            return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR;
        }
        memcpy(out_rel, rel_base, rel_length + 1);
        return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_FOUND;
    }
    if (dir.type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_MISSING;
    }
    if (depth >= MINIOS_FS_OVERLAY_HANDLE_SEARCH_DEPTH) {
        return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_MISSING;
    }
    if (!dir.iops || !dir.iops->readdir) {
        return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR;
    }
    lib::ScopedOwner<DirEntryInfo, free_directory_entry> entry(new DirEntryInfo());
    if (!entry) {
        return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR;
    }
    usize offset = 0;
    for (;;) {
        const auto count = dir.iops->readdir(&dir, entry.get(), 1, offset);
        if (count < 0) {
            return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR;
        }
        if (count == 0) {
            return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_MISSING;
        }
        offset += static_cast<usize>(count);
        const char* const name = entry->name;
        if (overlay_search_name_skipped(name)) {
            continue;
        }
        Path raw(join(raw_base, name));
        Path rel(join(rel_base, name));
        if (!raw || !rel) {
            return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR;
        }
        FileError error = FileError::MINIOS_FS_ERROR_NONE_CODE;
        lib::ScopedOwner<Inode, inode_put_ref> child(lookup_inode(raw.get(), &error, false));
        if (!child) {
            if (error == FileError::MINIOS_FS_ERROR_MISSING_CODE) {
                continue;
            }
            return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR;
        }
        const auto nested =
            search_inode_path(*child, raw.get(), rel.get(), target_ino, target_type, out_rel, capacity, depth + 1);
        if (nested != OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_MISSING) {
            return nested;
        }
    }
}

OverlayInodeSearch find_inode_relative_path(const char* root_path, u64 target_ino, InodeType target_type, char* out_rel,
                                            usize capacity) {
    if (!root_path || !out_rel) {
        return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR;
    }
    FileError error = FileError::MINIOS_FS_ERROR_NONE_CODE;
    lib::ScopedOwner<Inode, inode_put_ref> root(lookup_inode(root_path, &error));
    if (!root) {
        return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR;
    }
    if (root->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR;
    }
    return search_inode_path(*root, root_path, "", target_ino, target_type, out_rel, capacity, 0);
}

bool decode_overlay_private_handle(const OverlayConfig& config, const u8* handle, usize length, bool& upper,
                                   InodeType& type, u64& ino, u8& layer) {
    if (!handle) {
        return false;
    }
    if (length != MINIOS_FS_OVERLAY_HANDLE_BYTES) {
        return false;
    }
    if (handle[0] != MINIOS_FS_OVERLAY_HANDLE_VERSION) {
        return false;
    }
    if (handle[1] != MINIOS_FS_OVERLAY_HANDLE_MAGIC) {
        return false;
    }
    if ((handle[2] & ~MINIOS_FS_OVERLAY_HANDLE_UPPER_FLAG) != 0) {
        return false;
    }
    if (handle[3] >= MINIOS_FS_OVERLAY_LOWER_LIMIT) {
        return false;
    }
    if (handle[5] != 0) {
        return false;
    }
    if (handle[6] != 0) {
        return false;
    }
    if (handle[7] != 0) {
        return false;
    }
    if (memcmp(handle + MINIOS_FS_OVERLAY_HANDLE_UUID_OFFSET, config.uuid_value, MINIOS_FS_OVERLAY_UUID_BYTES) != 0) {
        return false;
    }
    upper = (handle[2] & MINIOS_FS_OVERLAY_HANDLE_UPPER_FLAG) != 0;
    if (upper && handle[3] != 0) {
        return false;
    }
    type = static_cast<InodeType>(handle[4]);
    ino = load_handle_u64(handle + MINIOS_FS_OVERLAY_HANDLE_INODE_OFFSET);
    layer = upper ? 0 : handle[3];
    return true;
}

i64 overlay_handle_lookup(Superblock& sb, OverlayConfig& config, const char* rel, InodeType expected_type, bool upper,
                          u64 expected_ino, const u8* lower_handle, usize lower_layer, Inode*& out) {
    out = nullptr;
    if (!config.mount_path) {
        return MINIOS_FS_OVERLAY_EXPORT_ENOTSUP;
    }
    Path full(nullptr);
    if (rel && rel[0]) {
        full.reset(append_path(config.mount_path, rel));
    } else {
        const auto bytes = strlen(config.mount_path) + 1;
        auto* const copy = new char[bytes];
        if (copy) {
            memcpy(copy, config.mount_path, bytes);
        }
        full.reset(copy);
    }
    if (!full) {
        return MINIOS_FS_OVERLAY_EXPORT_ENOMEM;
    }
    FileError error = FileError::MINIOS_FS_ERROR_NONE_CODE;
    lib::ScopedOwner<Inode, inode_put_ref> found(lookup_inode(full.get(), &error, false));
    if (!found) {
        if (error == FileError::MINIOS_FS_ERROR_MISSING_CODE) {
            return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
        }
        return static_cast<i64>(error);
    }
    if (found->sb != &sb) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    OverlayNode& node = node_of(found.get());
    if (upper) {
        if (!node.copied) {
            return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
        }
        if (!node.backing || !node.backing->inode) {
            return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
        }
        if (node.backing->inode->ino != expected_ino) {
            return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
        }
        if (node.backing->inode->type != expected_type) {
            return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
        }
        out = found.release();
        return 0;
    }
    if (node.copied) {
        if (!node.backing || !node.backing->inode) {
            return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
        }
        if (!lower_handle) {
            return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
        }
        u8 origin[MINIOS_FS_OVERLAY_HANDLE_BYTES]{};
        const auto length = get_config_xattr(config, *node.backing->inode, MINIOS_FS_OVERLAY_ORIGIN_USER_XATTR,
                                             MINIOS_FS_OVERLAY_ORIGIN_TRUSTED_XATTR, origin, sizeof(origin));
        if (length != static_cast<i64>(MINIOS_FS_OVERLAY_HANDLE_BYTES)) {
            return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
        }
        if (memcmp(origin, lower_handle, sizeof(origin)) != 0) {
            return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
        }
        out = found.release();
        return 0;
    }
    if (!node.backing || !node.backing->inode) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    if (node.backing->inode->ino != expected_ino) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    if (node.backing->inode->type != expected_type) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    if (lower_layer >= config.normal_lower_count) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    if (node.source_fsid != config.lower_fsids[lower_layer]) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    out = found.release();
    return 0;
}

bool overlay_export_encode(Inode& inode, u8* out, usize capacity, usize& length, i32& type) {
    auto& node = node_of(&inode);
    auto* const config = node.config;
    if (!config) {
        return false;
    }
    if (!config->options.nfs_export) {
        return false;
    }
    if (!config->mount_path) {
        return false;
    }
    if (!out || capacity < MINIOS_FS_OVERLAY_EXPORT_HANDLE_BYTES) {
        return false;
    }
    if (!node.backing || !node.backing->inode) {
        return false;
    }
    const bool upper = node.copied;
    u8 private_handle[MINIOS_FS_OVERLAY_HANDLE_BYTES]{};
    encode_overlay_handle(*config, *node.backing->inode, upper, private_handle, node.source_layer);
    memset(out, 0, MINIOS_FS_OVERLAY_EXPORT_HANDLE_BYTES);
    memcpy(out, private_handle, sizeof(private_handle));
    memcpy(out + MINIOS_FS_OVERLAY_EXPORT_MARKER_OFFSET, MINIOS_FS_OVERLAY_EXPORT_HANDLE_MARKER,
           MINIOS_FS_OVERLAY_EXPORT_HANDLE_MARKER_BYTES);
    length = MINIOS_FS_OVERLAY_EXPORT_HANDLE_BYTES;
    type = MINIOS_FS_OVERLAY_EXPORT_HANDLE_TYPE;
    return true;
}

i64 decode_overlay_upper_handle(Superblock& sb, OverlayConfig& config, InodeType expected_type, u64 expected_ino,
                                Inode*& out) {
    if (!config.upper_root) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    Path rel(new char[abi::MINIOS_ABI_FILE_PATH_BYTES]{});
    if (!rel) {
        return MINIOS_FS_OVERLAY_EXPORT_ENOMEM;
    }
    const auto search = find_inode_relative_path(config.upper_root, expected_ino, expected_type, rel.get(),
                                                 abi::MINIOS_ABI_FILE_PATH_BYTES);
    if (search == OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR) {
        return MINIOS_FS_OVERLAY_EXPORT_EIO;
    }
    if (search == OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_MISSING) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    return overlay_handle_lookup(sb, config, rel.get(), expected_type, true, expected_ino, nullptr, 0, out);
}

i64 decode_overlay_lower_handle(Superblock& sb, OverlayConfig& config, const u8* lower_handle, InodeType expected_type,
                                u64 expected_ino, u8 layer, Inode*& out) {
    if (layer >= config.normal_lower_count) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    if (!config.normal_lower_count) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    Path rel(new char[abi::MINIOS_ABI_FILE_PATH_BYTES]{});
    if (!rel) {
        return MINIOS_FS_OVERLAY_EXPORT_ENOMEM;
    }
    if (config.index_root) {
        Path index_path(overlay_index_entry_path(config, lower_handle));
        if (!index_path) {
            return MINIOS_FS_OVERLAY_EXPORT_ENOMEM;
        }
        bool exists = false;
        if (!probe(index_path.get(), exists)) {
            return MINIOS_FS_OVERLAY_EXPORT_EIO;
        }
        if (exists) {
            FileError error = FileError::MINIOS_FS_ERROR_NONE_CODE;
            lib::ScopedOwner<Inode, inode_put_ref> index_entry(lookup_inode(index_path.get(), &error, false));
            if (!index_entry) {
                if (error == FileError::MINIOS_FS_ERROR_MISSING_CODE) {
                    return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
                }
                return static_cast<i64>(error);
            }
            u64 upper_ino = 0;
            InodeType upper_type = expected_type;
            if (index_entry->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
                if (expected_type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
                    return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
                }
                u8 upper_handle[MINIOS_FS_OVERLAY_HANDLE_BYTES]{};
                const auto handle_length =
                    get_config_xattr(config, *index_entry, MINIOS_FS_OVERLAY_UPPER_USER_XATTR,
                                     MINIOS_FS_OVERLAY_UPPER_TRUSTED_XATTR, upper_handle, sizeof(upper_handle));
                if (handle_length != static_cast<i64>(MINIOS_FS_OVERLAY_HANDLE_BYTES)) {
                    return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
                }
                bool upper_flag = false;
                InodeType upper_handle_type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
                u8 upper_layer = 0;
                if (!decode_overlay_private_handle(config, upper_handle, sizeof(upper_handle), upper_flag,
                                                   upper_handle_type, upper_ino, upper_layer)) {
                    return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
                }
                if (!upper_flag) {
                    return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
                }
                if (upper_layer != 0) {
                    return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
                }
                if (upper_handle_type != expected_type) {
                    return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
                }
                upper_type = upper_handle_type;
            } else {
                if (index_entry->type != expected_type) {
                    return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
                }
                upper_ino = index_entry->ino;
                upper_type = index_entry->type;
            }
            if (!config.upper_root) {
                return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
            }
            const auto search = find_inode_relative_path(config.upper_root, upper_ino, upper_type, rel.get(),
                                                         abi::MINIOS_ABI_FILE_PATH_BYTES);
            if (search == OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR) {
                return MINIOS_FS_OVERLAY_EXPORT_EIO;
            }
            if (search == OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_MISSING) {
                return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
            }
            return overlay_handle_lookup(sb, config, rel.get(), expected_type, true, upper_ino, nullptr, 0, out);
        }
    }
    const char* const root = config.lower_roots[layer];
    if (!root) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    const auto search =
        find_inode_relative_path(root, expected_ino, expected_type, rel.get(), abi::MINIOS_ABI_FILE_PATH_BYTES);
    if (search == OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_ERROR) {
        return MINIOS_FS_OVERLAY_EXPORT_EIO;
    }
    if (search == OverlayInodeSearch::MINIOS_FS_OVERLAY_SEARCH_MISSING) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    return overlay_handle_lookup(sb, config, rel.get(), expected_type, false, expected_ino, lower_handle, layer, out);
}

i64 overlay_export_decode(Superblock& sb, i32 type, const u8* data, usize length, Inode*& out) {
    out = nullptr;
    auto* const config = static_cast<OverlayConfig*>(sb.fs_priv);
    if (!config || !config->options.nfs_export) {
        return MINIOS_FS_OVERLAY_EXPORT_ENOTSUP;
    }
    if (type != MINIOS_FS_OVERLAY_EXPORT_HANDLE_TYPE) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    if (length != MINIOS_FS_OVERLAY_EXPORT_HANDLE_BYTES) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    if (!data) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    if (memcmp(data + MINIOS_FS_OVERLAY_EXPORT_MARKER_OFFSET, MINIOS_FS_OVERLAY_EXPORT_HANDLE_MARKER,
               MINIOS_FS_OVERLAY_EXPORT_HANDLE_MARKER_BYTES) != 0) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    bool upper = false;
    InodeType expected_type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    u64 expected_ino = 0;
    u8 layer = 0;
    if (!decode_overlay_private_handle(*config, data, MINIOS_FS_OVERLAY_HANDLE_BYTES, upper, expected_type,
                                       expected_ino, layer)) {
        return MINIOS_FS_OVERLAY_EXPORT_ESTALE;
    }
    if (upper) {
        return decode_overlay_upper_handle(sb, *config, expected_type, expected_ino, out);
    }
    u8 lower_handle[MINIOS_FS_OVERLAY_HANDLE_BYTES]{};
    memcpy(lower_handle, data, sizeof(lower_handle));
    return decode_overlay_lower_handle(sb, *config, lower_handle, expected_type, expected_ino, layer, out);
}

const ExportOps MINIOS_FS_OVERLAY_EXPORT_OPS = {.encode = overlay_export_encode, .decode = overlay_export_decode};

void destroy_overlay_config(Superblock* sb) {
    delete static_cast<OverlayConfig*>(sb->fs_priv);
    sb->fs_priv = nullptr;
}

const InodeOps MINIOS_FS_OVERLAY_DIR_INODE_OPS = {.lookup = ovl_lookup,
                                                  .create = ovl_create,
                                                  .mkdir = ovl_mkdir,
                                                  .create_socket = ovl_create_socket,
                                                  .unlink = ovl_unlink,
                                                  .rename = ovl_rename,
                                                  .readdir = ovl_readdir,
                                                  .separate_write_name = separate_upper_name,
                                                  .set_metadata = ovl_set_metadata,
                                                  .set_times = ovl_set_times,
                                                  .store_xattrs = ovl_store_xattrs,
                                                  .symlink = ovl_symlink,
                                                  .destroy = destroy_overlay};
}  // namespace

Superblock* create_overlayfs(const char* const* lower_paths, usize lower_count, const char* upper_path,
                             Superblock* private_upper, proc::userns::UserNamespace* owner,
                             const OverlayCreateOptions& options, const char* work_path, const char* mount_path) {
    if (!lower_paths) {
        return nullptr;
    }
    if (!upper_path) {
        return nullptr;
    }
    if (!lower_count) {
        return nullptr;
    }
    if (lower_count > MINIOS_FS_OVERLAY_LOWER_LIMIT) {
        return nullptr;
    }
    lib::ScopedOwner<Superblock> sb(new Superblock());
    lib::ScopedOwner<Dentry> root(new Dentry());
    if (!sb || !root) {
        return nullptr;
    }
    BackingPaths paths;
    for (usize i = 0; i < lower_count; ++i) {
        if (!lower_paths[i]) {
            return nullptr;
        }
        lib::ScopedOwner<Inode, inode_put_ref> lower(lookup_inode(lower_paths[i]));
        if (!lower || lower->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            return nullptr;
        }
        sb->lower_layers[i] = lower->sb;
        sb->lower_layer_count = i + 1;
    }
    sb->lower = sb->lower_layers[0];
    Inode* upper_inode = nullptr;
    if (private_upper) {
        if (private_upper->root) {
            upper_inode = private_upper->root->inode.load();
        }
        if (upper_inode) {
            inode_get_ref(upper_inode);
        }
    } else {
        upper_inode = lookup_inode(upper_path);
    }
    lib::ScopedOwner<Inode, inode_put_ref> upper(upper_inode);
    if (!upper || upper->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return nullptr;
    }
    sb->upper = upper->sb;
    auto copy = [](const char* path) -> char* {
        const auto bytes = strlen(path) + 1;
        if (bytes < 2 || bytes > abi::MINIOS_ABI_FILE_PATH_BYTES) {
            return nullptr;
        }
        auto* const result = new char[bytes];
        if (result) {
            memcpy(result, path, bytes);
        }
        return result;
    };
    char* lower_copies[MINIOS_FS_OVERLAY_LOWER_LIMIT]{};
    for (usize i = 0; i < lower_count; ++i) {
        lower_copies[i] = copy(lower_paths[i]);
        if (!lower_copies[i]) {
            free_lower_paths(lower_copies, i);
            return nullptr;
        }
    }
    lib::ScopedOwner<OverlayConfig> config(new OverlayConfig());
    if (!config) {
        free_lower_paths(lower_copies, lower_count);
        return nullptr;
    }
    config->options = options;
    config->upper_sb = upper->sb;
    if (options.mount_volatile) {
        u64 cursor = 0;
        if (!page_cache::sample_superblock_writeback_error(*upper->sb, cursor)) {
            free_lower_paths(lower_copies, lower_count);
            return nullptr;
        }
        config->volatile_writeback_cursor = cursor;
    }
    config->upper_root = copy(upper_path);
    if (!config->upper_root) {
        free_lower_paths(lower_copies, lower_count);
        return nullptr;
    }
    if (mount_path) {
        config->mount_path = copy(mount_path);
        if (!config->mount_path) {
            free_lower_paths(lower_copies, lower_count);
            return nullptr;
        }
    }
    usize next_fsid = 1;
    bool same_fs = true;
    for (usize i = 0; i < lower_count; ++i) {
        bool found = false;
        if (sb->lower_layers[i] == sb->upper) {
            config->lower_fsids[i] = 0;
            found = true;
        }
        for (usize j = 0; j < i && !found; ++j) {
            if (sb->lower_layers[i] == sb->lower_layers[j]) {
                config->lower_fsids[i] = config->lower_fsids[j];
                found = true;
            }
        }
        if (!found) {
            config->lower_fsids[i] = next_fsid;
            ++next_fsid;
            same_fs = false;
        }
    }
    config->fs_count = next_fsid;
    config->same_fs = same_fs;
    if (!same_fs && options.xino != OverlayXinoMode::MINIOS_FS_OVERLAY_XINO_OFF) {
        usize span = config->fs_count - 1;
        usize bits = 0;
        while (span > 1) {
            span >>= 1;
            ++bits;
        }
        config->xino_bits = bits + MINIOS_FS_OVERLAY_XINO_EXTRA_BITS;
        config->xino_shift = MINIOS_FS_OVERLAY_XINO_TOTAL_BITS - config->xino_bits;
    }
    const auto normal_lower_count = options.data_lower_start < lower_count ? options.data_lower_start : lower_count;
    if (!normal_lower_count) {
        free_lower_paths(lower_copies, lower_count);
        return nullptr;
    }
    config->normal_lower_count = normal_lower_count;
    for (usize i = 0; i < lower_count; ++i) {
        config->lower_roots[i] = copy(lower_paths[i]);
        if (!config->lower_roots[i]) {
            free_lower_paths(lower_copies, lower_count);
            return nullptr;
        }
        config->lower_count = i + 1;
    }
    auto* const raw_node =
        new OverlayNode(copy(upper_path), empty_path(), empty_path(), lower_copies, lower_count, config.get());
    if (!raw_node) {
        free_lower_paths(lower_copies, lower_count);
        return nullptr;
    }
    lib::ScopedOwner<OverlayNode> node(raw_node);
    if (!node->upper || !node->rel) {
        return nullptr;
    }
    if (!node->data_rel) {
        return nullptr;
    }
    for (usize i = 0; i < lower_count; ++i) {
        if (!node->lowers[i]) {
            return nullptr;
        }
    }
    node->copied = true;
    node->backing = wrap_upper_inode(upper.get());
    if (!node->backing) {
        return nullptr;
    }
    auto* const inode = make_overlay(sb.get(), node.get(), InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
    if (!inode) {
        return nullptr;
    }
    (void)node.release();
    adopt_backing_metadata(*inode, *upper);
    if (!copy_inode_xattrs(*upper, *inode)) {
        destroy_overlay(inode);
        return nullptr;
    }
    strip_internal_overlay_xattrs(*inode);
    config->upper_directory = upper.get();
    sb->mount_options = setup_overlay_uuid_mount(*config, *upper);
    if (!setup_overlay_work_mount(*config, work_path)) {
        destroy_overlay(inode);
        return nullptr;
    }
    if (!setup_overlay_index_mount(*config, *upper, lower_paths[0], work_path)) {
        destroy_overlay(inode);
        return nullptr;
    }
    inode->ino = map_overlay_inode(config.get(), upper->ino, 0, InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
    memcpy(sb->fs_type, "overlayfs", sizeof("overlayfs"));
    constexpr u32 MINIOS_FS_OVERLAY_SUPER_MAGIC = 0x794c7630;
    sb->magic = MINIOS_FS_OVERLAY_SUPER_MAGIC;
    memcpy(root->name, "overlay", sizeof("overlay"));
    root->inode.store(inode);
    root->init_lists();
    sb->root = root.release();
    sb->mount_release = true;
    sb->fs_priv = config.release();
    if (options.mount_volatile) {
        sb->sync_fs = volatile_sync_fs;
    }
    sb->destroy_fs_priv = destroy_overlay_config;
    sb->export_ops = &MINIOS_FS_OVERLAY_EXPORT_OPS;
    if (owner) {
        proc::userns::get(owner);
        sb->user_ns = owner;
    }
    return sb.release();
}

Superblock* create_overlayfs(const char* lower_path, const char* upper_path, Superblock* private_upper,
                             proc::userns::UserNamespace* owner, const OverlayCreateOptions& options) {
    if (!lower_path) {
        return nullptr;
    }
    const char* lower_paths[]{lower_path};
    return create_overlayfs(lower_paths, 1, upper_path, private_upper, owner, options);
}
}  // namespace fs
