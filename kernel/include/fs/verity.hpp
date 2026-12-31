#pragma once

#include <abi/file_result.hpp>
#include <lib/types.hpp>

namespace fs {
struct File;
struct Inode;

constexpr usize MINIOS_FS_VERITY_MAX_DIGEST_BYTES = 64;
constexpr usize MINIOS_FS_VERITY_KEYRING_CERT_LIMIT = 8;
constexpr usize MINIOS_FS_VERITY_KEYRING_CERT_BYTES = 2048;
constexpr usize MINIOS_FS_VERITY_KEYRING_DESC_BYTES = 64;
constexpr u32 MINIOS_FS_VERITY_KEYRING_SERIAL = 0x40000000U;
constexpr i64 MINIOS_FS_VERITY_KEYRING_SPEC = -11;

struct InodeVerityDigest {
    u8 algorithm = 0;
    usize size = 0;
    u8 bytes[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
};

// 查询支持 fs-verity 的普通文件（tmpfs/MiniFS）摘要；未启用或不支持时返回 false。
[[nodiscard]] bool get_inode_verity_digest(const Inode& inode, InodeVerityDigest& out);
// 为可验证文件计算摘要、根哈希、安装内存 Merkle 树并持久化元数据（如后端支持），返回 0 或负 errno。
[[nodiscard]] i64 enable_inode_verity(Inode& inode, u32 hash_algorithm, u32 block_size, const u8* salt, usize salt_size,
                                      const u8* signature = nullptr, usize signature_size = 0);
// 从内部持久化 xattr 恢复 verity 元数据并检查摘要字段；无记录返回 true，损坏返回 false。
[[nodiscard]] bool load_inode_verity_metadata(Inode& inode);
// 校验文件页包含的全部 fs-verity 数据块；未启用时返回 true，必要时按需重建持久化 Merkle 树。
[[nodiscard]] bool verify_inode_verity_page(Inode& inode, u64 page_index, const u8* page_data);
// 处理普通缓存文件的 FS_IOC_ENABLE_VERITY 与 FS_IOC_MEASURE_VERITY。
i64 verity_ioctl(File* file, u64 request, u64 argument);
// 返回 ".fs-verity" 密钥环的固定序列号。
[[nodiscard]] i64 verity_keyring_id();
// 把 DER X.509 证书加入 ".fs-verity" 密钥环；同描述更新返回原序列号。
[[nodiscard]] i64 verity_keyring_add(const char* description, const u8* cert, usize cert_size);
// 清空 ".fs-verity" 密钥环中的全部证书。
i64 verity_keyring_clear();
// 从 ".fs-verity" 密钥环移除指定证书序列号。
i64 verity_keyring_remove(u32 serial);
// 撤销或失效指定证书；撤销后不再参与验签，仍可通过 unlink 移除。
i64 verity_keyring_revoke(u32 serial);
i64 verity_keyring_invalidate(u32 serial);
// 描述/读取指定证书；out 为空时返回长度，吊销返回 -EKEYREVOKED。
i64 verity_keyring_describe_cert(u32 serial, char* out, usize capacity);
i64 verity_keyring_read_cert(u32 serial, u8* out, usize capacity, usize& required);
// 按描述查找 ".fs-verity" 密钥环中的证书序列号。
[[nodiscard]] i64 verity_keyring_find(const char* description);
// 将 ".fs-verity" 密钥环置为禁止继续添加证书。
i64 verity_keyring_restrict();
// 读取密钥环中的证书序列号列表；out 为空时只写入容量需求（字节）。
i64 verity_keyring_read_serials(u32* out, usize capacity_bytes, usize& required_bytes);
// 查询或设置 fs.verity.require_signatures。
[[nodiscard]] bool verity_signature_required();
void verity_set_signature_required(bool required);
// 校验 verity 文件的当前摘要签名（未启用 verity 返回 0）。
[[nodiscard]] i64 verify_inode_verity_signature(const Inode& inode);

}  // namespace fs
