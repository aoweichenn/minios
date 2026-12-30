#pragma once

#include <fs/detail/xattr.hpp>
#include <lib/types.hpp>

namespace fs::detail {

// Linux posix_acl_xattr 的二进制布局：版本 2 后跟定长 8 字节项。
constexpr u32 MINIOS_FS_POSIX_ACL_XATTR_VERSION = 2U;
constexpr u32 MINIOS_FS_POSIX_ACL_XATTR_HEADER_BYTES = 4;
constexpr u32 MINIOS_FS_POSIX_ACL_XATTR_ENTRY_BYTES = 8;
constexpr usize MINIOS_FS_POSIX_ACL_ENTRY_LIMIT =
    (MINIOS_FS_XATTR_VALUE_LIMIT - MINIOS_FS_POSIX_ACL_XATTR_HEADER_BYTES) / MINIOS_FS_POSIX_ACL_XATTR_ENTRY_BYTES;
constexpr usize MINIOS_FS_POSIX_ACL_XATTR_MAX_BYTES =
    MINIOS_FS_POSIX_ACL_XATTR_HEADER_BYTES + MINIOS_FS_POSIX_ACL_ENTRY_LIMIT * MINIOS_FS_POSIX_ACL_XATTR_ENTRY_BYTES;

constexpr u16 MINIOS_FS_POSIX_ACL_TAG_USER_OBJ = 0x01;
constexpr u16 MINIOS_FS_POSIX_ACL_TAG_USER = 0x02;
constexpr u16 MINIOS_FS_POSIX_ACL_TAG_GROUP_OBJ = 0x04;
constexpr u16 MINIOS_FS_POSIX_ACL_TAG_GROUP = 0x08;
constexpr u16 MINIOS_FS_POSIX_ACL_TAG_MASK = 0x10;
constexpr u16 MINIOS_FS_POSIX_ACL_TAG_OTHER = 0x20;
constexpr u32 MINIOS_FS_POSIX_ACL_UNDEFINED_ID = 0xFFFFFFFFU;
constexpr u16 MINIOS_FS_POSIX_ACL_PERMISSION_MASK = 7U;
constexpr u16 MINIOS_FS_POSIX_ACL_USER_OBJ_RANK = 1;
constexpr u16 MINIOS_FS_POSIX_ACL_USER_RANK = 2;
constexpr u16 MINIOS_FS_POSIX_ACL_GROUP_OBJ_RANK = 3;
constexpr u16 MINIOS_FS_POSIX_ACL_GROUP_RANK = 4;
constexpr u16 MINIOS_FS_POSIX_ACL_MASK_RANK = 5;
constexpr u16 MINIOS_FS_POSIX_ACL_OTHER_RANK = 6;

struct PosixAclEntry {
    u16 tag = 0;
    u16 permission = 0;
    u32 id = MINIOS_FS_POSIX_ACL_UNDEFINED_ID;
};

struct PosixAcl {
    usize count = 0;
    PosixAclEntry* entries = nullptr;

    PosixAcl() = default;
    ~PosixAcl();
    PosixAcl(const PosixAcl&) = delete;
    PosixAcl& operator=(const PosixAcl&) = delete;
    void clear();
    [[nodiscard]] bool allocate(usize count);
};

}  // namespace fs::detail
