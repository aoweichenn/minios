#pragma once

#include <lib/types.hpp>

namespace fs::detail {

// 每个 inode 固定容量扩展属性。MiniFS 以单个 4 KiB 块持久化同一份编码。
constexpr usize MINIOS_FS_XATTR_ENTRY_LIMIT = 8;
constexpr usize MINIOS_FS_XATTR_NAME_LIMIT = 255;
constexpr usize MINIOS_FS_XATTR_NAME_STORAGE_BYTES = MINIOS_FS_XATTR_NAME_LIMIT + 1;
constexpr usize MINIOS_FS_XATTR_VALUE_LIMIT = 1024;
constexpr usize MINIOS_FS_XATTR_TOTAL_BYTES_LIMIT = 2048;
constexpr usize MINIOS_FS_XATTR_BLOCK_BYTES = 4096;
constexpr u32 MINIOS_FS_XATTR_BLOCK_MAGIC = 0x4D585452U;  // "MXTR"
constexpr u32 MINIOS_FS_XATTR_BLOCK_VERSION = 1U;
constexpr u32 MINIOS_FS_XATTR_DISK_HEADER_BYTES = 16;
constexpr u32 MINIOS_FS_XATTR_DISK_ENTRY_BYTES = 8;

constexpr char MINIOS_FS_XATTR_NAME_ACL_ACCESS[] = "system.posix_acl_access";
constexpr char MINIOS_FS_XATTR_NAME_ACL_DEFAULT[] = "system.posix_acl_default";
constexpr char MINIOS_FS_XATTR_NAME_SECURITY_CAPABILITY[] = "security.capability";
constexpr char MINIOS_FS_XATTR_PREFIX_USER[] = "user.";
constexpr char MINIOS_FS_XATTR_PREFIX_TRUSTED[] = "trusted.";
constexpr char MINIOS_FS_XATTR_PREFIX_SECURITY[] = "security.";
constexpr char MINIOS_FS_XATTR_PREFIX_SYSTEM[] = "system.";

constexpr u32 MINIOS_FS_XATTR_SET_CREATE_FLAG = 1U;
constexpr u32 MINIOS_FS_XATTR_SET_REPLACE_FLAG = 2U;

struct XattrDiskHeader {
    u32 magic;
    u32 version;
    u32 count;
    u32 reserved;
};
static_assert(sizeof(XattrDiskHeader) == MINIOS_FS_XATTR_DISK_HEADER_BYTES);

struct XattrDiskEntry {
    u16 name_len;
    u16 value_len;
    u32 reserved;
};
static_assert(sizeof(XattrDiskEntry) == MINIOS_FS_XATTR_DISK_ENTRY_BYTES);

struct XattrEntry {
    u16 name_len = 0;
    u16 value_len = 0;
    char name[MINIOS_FS_XATTR_NAME_STORAGE_BYTES]{};
    u8 value[MINIOS_FS_XATTR_VALUE_LIMIT]{};
};

struct XattrSet {
    u32 count = 0;
    XattrEntry entries[MINIOS_FS_XATTR_ENTRY_LIMIT]{};
};

}  // namespace fs::detail
