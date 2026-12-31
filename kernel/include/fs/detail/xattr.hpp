#pragma once

#include <lib/types.hpp>

namespace fs::detail {

// 每个 inode 按需分配扩展属性；单值上限与 Linux XATTR_SIZE_MAX 一致。
// MiniFS 将同一份编码拆成链式 4 KiB 块持久化。
constexpr usize MINIOS_FS_XATTR_ENTRY_LIMIT = 128;
constexpr usize MINIOS_FS_XATTR_NAME_LIMIT = 255;
constexpr usize MINIOS_FS_XATTR_VALUE_LIMIT = 65536;
constexpr usize MINIOS_FS_XATTR_TOTAL_BYTES_LIMIT = 131072;
constexpr usize MINIOS_FS_XATTR_BLOCK_BYTES = 4096;
constexpr u32 MINIOS_FS_XATTR_BLOCK_MAGIC = 0x4D585452U;  // "MXTR"
constexpr u32 MINIOS_FS_XATTR_BLOCK_VERSION = 2U;
constexpr u32 MINIOS_FS_XATTR_BLOCK_LEGACY_VERSION = 1U;
constexpr u32 MINIOS_FS_XATTR_DISK_HEADER_BYTES = 16;
constexpr u32 MINIOS_FS_XATTR_DISK_ENTRY_BYTES = 8;
constexpr usize MINIOS_FS_XATTR_MAX_ENCODED_BYTES = MINIOS_FS_XATTR_DISK_HEADER_BYTES +
                                                    MINIOS_FS_XATTR_ENTRY_LIMIT * MINIOS_FS_XATTR_DISK_ENTRY_BYTES +
                                                    MINIOS_FS_XATTR_TOTAL_BYTES_LIMIT;
constexpr u32 MINIOS_FS_XATTR_CHAIN_MAGIC = 0x4D584348U;  // "MXCH"
constexpr u32 MINIOS_FS_XATTR_CHAIN_VERSION = 1U;
constexpr u32 MINIOS_FS_XATTR_CHAIN_HEADER_BYTES = 24;
constexpr usize MINIOS_FS_XATTR_CHAIN_PAYLOAD_BYTES = MINIOS_FS_XATTR_BLOCK_BYTES - MINIOS_FS_XATTR_CHAIN_HEADER_BYTES;
constexpr usize MINIOS_FS_XATTR_CHAIN_BLOCK_LIMIT = 64;

constexpr char MINIOS_FS_XATTR_NAME_ACL_ACCESS[] = "system.posix_acl_access";
constexpr char MINIOS_FS_XATTR_NAME_ACL_DEFAULT[] = "system.posix_acl_default";
constexpr char MINIOS_FS_XATTR_NAME_SECURITY_CAPABILITY[] = "security.capability";
// 文件系统内部持久化元数据（如 fs-verity 描述），不通过用户 xattr 接口暴露。
constexpr char MINIOS_FS_XATTR_NAME_INTERNAL_VERITY[] = "system.minios.fsverity";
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
    u16 reserved;
    u32 value_len;
};
static_assert(sizeof(XattrDiskEntry) == MINIOS_FS_XATTR_DISK_ENTRY_BYTES);

struct XattrChainHeader {
    u32 magic;
    u32 version;
    u64 next_block;
    u32 payload_len;
    u32 total_length;
};
static_assert(sizeof(XattrChainHeader) == MINIOS_FS_XATTR_CHAIN_HEADER_BYTES);

struct XattrEntry {
    u32 name_len = 0;
    u32 value_len = 0;
    char* name = nullptr;
    u8* value = nullptr;
};

struct XattrSet {
    u32 count = 0;
    u32 capacity = 0;
    XattrEntry* entries = nullptr;

    XattrSet() = default;
    ~XattrSet();
    XattrSet(const XattrSet&) = delete;
    XattrSet& operator=(const XattrSet&) = delete;
    void clear();
    void remove_entry(usize index);
};

}  // namespace fs::detail
