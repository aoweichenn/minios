#pragma once

#include <abi/file_result.hpp>
#include <lib/types.hpp>

namespace fs {
struct File;
struct Inode;

constexpr usize MINIOS_FS_VERITY_MAX_DIGEST_BYTES = 64;

struct InodeVerityDigest {
    u8 algorithm = 0;
    usize size = 0;
    u8 bytes[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
};

// 查询 tmpfs 普通文件的 fs-verity 文件摘要；未启用或文件系统不支持时返回 false。
[[nodiscard]] bool get_inode_verity_digest(const Inode& inode, InodeVerityDigest& out);
// 为可验证文件计算摘要、根哈希并安装内存 Merkle 树，返回 0 或负 errno。
[[nodiscard]] i64 enable_inode_verity(Inode& inode, u32 hash_algorithm, u32 block_size, const u8* salt,
                                      usize salt_size);
// 校验文件页包含的全部 fs-verity 数据块；未启用时返回 true。
[[nodiscard]] bool verify_inode_verity_page(const Inode& inode, u64 page_index, const u8* page_data);
// 处理普通缓存文件的 FS_IOC_ENABLE_VERITY 与 FS_IOC_MEASURE_VERITY。
i64 verity_ioctl(File* file, u64 request, u64 argument);

}  // namespace fs
