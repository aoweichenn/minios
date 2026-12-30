#pragma once

#include <lib/types.hpp>

namespace fs::detail {

// Linux vfs_cap_data xattr 格式与能力标志。
constexpr u32 MINIOS_FS_FILECAP_REVISION_1 = 0x01000000U;
constexpr u32 MINIOS_FS_FILECAP_REVISION_2 = 0x02000000U;
constexpr u32 MINIOS_FS_FILECAP_REVISION_3 = 0x03000000U;
constexpr u32 MINIOS_FS_FILECAP_REVISION_MASK = 0xFF000000U;
constexpr u32 MINIOS_FS_FILECAP_EFFECTIVE_FLAG = 0x000001U;
constexpr u32 MINIOS_FS_FILECAP_FLAGS_MASK = 0x000000FFU;
constexpr usize MINIOS_FS_FILECAP_V1_BYTES = 12;
constexpr usize MINIOS_FS_FILECAP_V2_BYTES = 20;
constexpr usize MINIOS_FS_FILECAP_V3_BYTES = 24;

struct FileCapabilities {
    bool present = false;
    bool effective = false;
    u32 revision = 0;
    u64 permitted = 0;
    u64 inheritable = 0;
    u32 root_id = 0;
};

}  // namespace fs::detail
