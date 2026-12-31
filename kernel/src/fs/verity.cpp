#include <arch/address.hpp>
#include <fs/detail/xattr.hpp>
#include <fs/verity.hpp>
#include <fs/vfs.hpp>
#include <lib/hash.hpp>
#include <lib/pkcs7.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <proc/syscall.hpp>
#include <sync/spinlock.hpp>

namespace fs {
namespace {
constexpr u64 MINIOS_FS_VERITY_IOC_ENABLE = 0x40806685ULL;
constexpr u64 MINIOS_FS_VERITY_IOC_MEASURE = 0xc0046686ULL;
constexpr u64 MINIOS_FS_VERITY_IOC_READ_METADATA = 0xc0286687ULL;
constexpr u64 MINIOS_FS_VERITY_IOC_GETFLAGS = 0x80086601ULL;
constexpr u64 MINIOS_FS_VERITY_GETFLAGS_VERITY_MASK = 0x00100000ULL;
constexpr u32 MINIOS_FS_VERITY_ENABLE_VERSION = 1;
constexpr u32 MINIOS_FS_VERITY_HASH_SHA256 = 1;
constexpr u32 MINIOS_FS_VERITY_HASH_SHA512 = 2;
constexpr u32 MINIOS_FS_VERITY_BLOCK_MIN_BYTES = 1024;
constexpr u32 MINIOS_FS_VERITY_BLOCK_MAX_BYTES = 4096;
constexpr u32 MINIOS_FS_VERITY_SALT_MAX_BYTES = 32;
constexpr u32 MINIOS_FS_VERITY_SIGNATURE_MAX_BYTES = 16128;
constexpr u32 MINIOS_FS_VERITY_SHA256_COMPRESS_BYTES = 64;
constexpr u32 MINIOS_FS_VERITY_SHA512_COMPRESS_BYTES = 128;
constexpr u64 MINIOS_FS_VERITY_METADATA_TYPE_MERKLE_TREE = 1;
constexpr u64 MINIOS_FS_VERITY_METADATA_TYPE_DESCRIPTOR = 2;
constexpr u64 MINIOS_FS_VERITY_METADATA_TYPE_SIGNATURE = 3;
constexpr usize MINIOS_FS_VERITY_DESCRIPTOR_BYTES = 256;
constexpr usize MINIOS_FS_VERITY_DESCRIPTOR_DATA_SIZE_OFFSET = 8;
constexpr usize MINIOS_FS_VERITY_DESCRIPTOR_ROOT_OFFSET = 16;
constexpr usize MINIOS_FS_VERITY_DESCRIPTOR_SALT_OFFSET = 80;
constexpr usize MINIOS_FS_VERITY_MAX_LEVELS = 16;
constexpr usize MINIOS_FS_VERITY_SHA256_SIZE = 32;
constexpr usize MINIOS_FS_VERITY_SHA512_SIZE = 64;
constexpr usize MINIOS_FS_VERITY_STATE_BYTES = 8;
constexpr usize MINIOS_FS_VERITY_STATE_WORDS = 4;
constexpr usize MINIOS_FS_VERITY_PERSIST_MAGIC_OFFSET = 0;
constexpr usize MINIOS_FS_VERITY_PERSIST_VERSION_OFFSET = 4;
constexpr usize MINIOS_FS_VERITY_PERSIST_ALGORITHM_OFFSET = 5;
constexpr usize MINIOS_FS_VERITY_PERSIST_DIGEST_SIZE_OFFSET = 6;
constexpr usize MINIOS_FS_VERITY_PERSIST_SALT_SIZE_OFFSET = 7;
constexpr usize MINIOS_FS_VERITY_PERSIST_BLOCK_SIZE_OFFSET = 8;
constexpr usize MINIOS_FS_VERITY_PERSIST_DATA_SIZE_OFFSET = 12;
constexpr usize MINIOS_FS_VERITY_PERSIST_DIGEST_OFFSET = 20;
constexpr usize MINIOS_FS_VERITY_PERSIST_ROOT_OFFSET = 84;
constexpr usize MINIOS_FS_VERITY_PERSIST_SALT_OFFSET = 148;
constexpr usize MINIOS_FS_VERITY_PERSIST_V1_BYTES = 180;
constexpr usize MINIOS_FS_VERITY_PERSIST_SIGNATURE_SIZE_OFFSET = 180;
constexpr usize MINIOS_FS_VERITY_PERSIST_SIGNATURE_OFFSET = 184;
constexpr usize MINIOS_FS_VERITY_PERSIST_HEADER_BYTES = 184;
constexpr u32 MINIOS_FS_VERITY_PERSIST_MAGIC = 0x56524631U;
constexpr u8 MINIOS_FS_VERITY_PERSIST_VERSION_V1 = 1;
constexpr u8 MINIOS_FS_VERITY_PERSIST_VERSION_V2 = 2;
constexpr i64 MINIOS_FS_VERITY_ERR_EPERM = -1;
constexpr i64 MINIOS_FS_VERITY_ERR_EIO = -5;
constexpr i64 MINIOS_FS_VERITY_ERR_EBADF = -9;
constexpr i64 MINIOS_FS_VERITY_ERR_ENOMEM = -12;
constexpr i64 MINIOS_FS_VERITY_ERR_EFAULT = -14;
constexpr i64 MINIOS_FS_VERITY_ERR_EEXIST = -17;
constexpr i64 MINIOS_FS_VERITY_ERR_EINVAL = -22;
constexpr i64 MINIOS_FS_VERITY_ERR_ENOTTY = -25;
constexpr i64 MINIOS_FS_VERITY_ERR_ETXTBSY = -26;
constexpr i64 MINIOS_FS_VERITY_ERR_EROFS = -30;
constexpr i64 MINIOS_FS_VERITY_ERR_ENODATA = -61;
constexpr i64 MINIOS_FS_VERITY_ERR_EOVERFLOW = -75;
constexpr i64 MINIOS_FS_VERITY_ERR_EMSGSIZE = -90;
constexpr i64 MINIOS_FS_VERITY_ERR_EOPNOTSUPP = -95;
constexpr i64 MINIOS_FS_VERITY_ERR_ENOENT = -2;
constexpr i64 MINIOS_FS_VERITY_ERR_ENAMETOOLONG = -36;
constexpr i64 MINIOS_FS_VERITY_ERR_ENOSPC = -28;
constexpr i64 MINIOS_FS_VERITY_ERR_ERANGE = -34;
constexpr i64 MINIOS_FS_VERITY_ERR_EBADMSG = -74;
constexpr i64 MINIOS_FS_VERITY_ERR_ENOKEY = -126;
constexpr i64 MINIOS_FS_VERITY_ERR_EKEYREJECTED = -129;
constexpr i64 MINIOS_FS_VERITY_ERR_EKEYREVOKED = -128;
constexpr char MINIOS_FS_VERITY_CERT_DESCRIBE_PREFIX[] = "asymmetric;0;0;3f010000;";
constexpr char MINIOS_FS_VERITY_CERT_DESCRIBE_SUFFIX = '\n';
constexpr u32 MINIOS_FS_VERITY_KEYRING_FIRST_CERT_SERIAL = 0x40000001U;
constexpr usize MINIOS_FS_VERITY_FORMATTED_DIGEST_PREFIX = 12;

struct VerityKeyringSlot {
    bool used = false;
    bool revoked = false;
    u32 serial = 0;
    u32 size = 0;
    char description[MINIOS_FS_VERITY_KEYRING_DESC_BYTES]{};
    u8 der[MINIOS_FS_VERITY_KEYRING_CERT_BYTES]{};
};

sync::IrqSpinLock g_verity_keyring_lock;
VerityKeyringSlot g_verity_keyring_slots[MINIOS_FS_VERITY_KEYRING_CERT_LIMIT]{};
u32 g_verity_keyring_next_serial = MINIOS_FS_VERITY_KEYRING_FIRST_CERT_SERIAL;
bool g_verity_keyring_restricted = false;
bool g_verity_require_signatures = false;

void store_le16(u8* out, u16 value) {
    out[0] = static_cast<u8>(value);
    out[1] = static_cast<u8>(value >> 8);
}

i64 verify_digest_signature(u8 algorithm, const u8* digest, usize digest_size, const u8* signature,
                            usize signature_size) {
    if (!digest || !signature) {
        return MINIOS_FS_VERITY_ERR_EBADMSG;
    }
    if (!digest_size || digest_size > MINIOS_FS_VERITY_MAX_DIGEST_BYTES) {
        return MINIOS_FS_VERITY_ERR_EBADMSG;
    }
    u8 message[MINIOS_FS_VERITY_FORMATTED_DIGEST_PREFIX + MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    memcpy(message, "FSVerity", 8);
    store_le16(message + 8, static_cast<u16>(algorithm));
    store_le16(message + 10, static_cast<u16>(digest_size));
    memcpy(message + MINIOS_FS_VERITY_FORMATTED_DIGEST_PREFIX, digest, digest_size);
    u8* snapshot = new u8[MINIOS_FS_VERITY_KEYRING_CERT_LIMIT * MINIOS_FS_VERITY_KEYRING_CERT_BYTES]();
    if (!snapshot) {
        return MINIOS_FS_VERITY_ERR_ENOMEM;
    }
    lib::Pkcs7Certificate trusted[MINIOS_FS_VERITY_KEYRING_CERT_LIMIT]{};
    usize trusted_count = 0;
    usize snapshot_offset = 0;
    {
        sync::IrqLockGuard guard(g_verity_keyring_lock);
        for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
            const auto& slot = g_verity_keyring_slots[i];
            if (!slot.used || slot.revoked) {
                continue;
            }
            memcpy(snapshot + snapshot_offset, slot.der, slot.size);
            trusted[trusted_count].der = snapshot + snapshot_offset;
            trusted[trusted_count].size = slot.size;
            snapshot_offset += slot.size;
            ++trusted_count;
        }
    }
    if (!trusted_count) {
        delete[] snapshot;
        return MINIOS_FS_VERITY_ERR_ENOKEY;
    }
    const auto result = lib::pkcs7_verify_detached(message, MINIOS_FS_VERITY_FORMATTED_DIGEST_PREFIX + digest_size,
                                                   signature, signature_size, trusted, trusted_count);
    delete[] snapshot;
    if (result == lib::Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK) {
        return 0;
    }
    if (result == lib::Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNKNOWN_KEY) {
        return MINIOS_FS_VERITY_ERR_ENOKEY;
    }
    if (result == lib::Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_BAD_SIGNATURE) {
        return MINIOS_FS_VERITY_ERR_EKEYREJECTED;
    }
    if (result == lib::Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED) {
        return MINIOS_FS_VERITY_ERR_EOPNOTSUPP;
    }
    return MINIOS_FS_VERITY_ERR_EBADMSG;
}

struct EnableArg {
    u32 version;
    u32 hash_algorithm;
    u32 block_size;
    u32 salt_size;
    u64 salt_ptr;
    u32 sig_size;
    u32 reserved1;
    u64 sig_ptr;
    u64 reserved2[11];
};
static_assert(sizeof(EnableArg) == 128);

struct DigestHeader {
    u16 algorithm;
    u16 size;
};
static_assert(sizeof(DigestHeader) == 4);

struct ReadMetadataArg {
    u64 metadata_type;
    u64 offset;
    u64 length;
    u64 buf_ptr;
    u64 reserved;
};
static_assert(sizeof(ReadMetadataArg) == 40);

bool valid_algorithm(u32 value, usize& digest_size) {
    if (value == MINIOS_FS_VERITY_HASH_SHA256) {
        digest_size = MINIOS_FS_VERITY_SHA256_SIZE;
        return true;
    }
    if (value == MINIOS_FS_VERITY_HASH_SHA512) {
        digest_size = MINIOS_FS_VERITY_SHA512_SIZE;
        return true;
    }
    return false;
}

bool valid_block_size(u32 value) {
    if (value < MINIOS_FS_VERITY_BLOCK_MIN_BYTES || value > MINIOS_FS_VERITY_BLOCK_MAX_BYTES) {
        return false;
    }
    return (value & (value - 1U)) == 0;
}

constexpr u8 MINIOS_FS_VERITY_ZERO_BLOCK[MINIOS_FS_VERITY_BLOCK_MAX_BYTES]{};

bool hash_with_salt_padded(u8 algorithm, const u8* salt, usize salt_size, const u8* data, usize data_length,
                           usize total_length, u8* out) {
    if (data_length > total_length || total_length > MINIOS_FS_VERITY_BLOCK_MAX_BYTES) {
        return false;
    }
    if (data_length && !data) {
        return false;
    }
    if (algorithm == MINIOS_FS_VERITY_HASH_SHA256) {
        lib::Sha256Context context{};
        lib::sha256_init(context);
        if (salt_size) {
            if (!salt || salt_size > MINIOS_FS_VERITY_SHA256_COMPRESS_BYTES) {
                return false;
            }
            u8 padded[MINIOS_FS_VERITY_SHA256_COMPRESS_BYTES]{};
            memcpy(padded, salt, salt_size);
            lib::sha256_update(context, padded, sizeof(padded));
        }
        if (data_length) {
            lib::sha256_update(context, data, data_length);
        }
        usize remaining = total_length - data_length;
        while (remaining) {
            const auto chunk =
                remaining < sizeof(MINIOS_FS_VERITY_ZERO_BLOCK) ? remaining : sizeof(MINIOS_FS_VERITY_ZERO_BLOCK);
            lib::sha256_update(context, MINIOS_FS_VERITY_ZERO_BLOCK, chunk);
            remaining -= chunk;
        }
        lib::sha256_final(context, out);
        return true;
    }
    if (algorithm == MINIOS_FS_VERITY_HASH_SHA512) {
        lib::Sha512Context context{};
        lib::sha512_init(context);
        if (salt_size) {
            if (!salt || salt_size > MINIOS_FS_VERITY_SHA512_COMPRESS_BYTES) {
                return false;
            }
            u8 padded[MINIOS_FS_VERITY_SHA512_COMPRESS_BYTES]{};
            memcpy(padded, salt, salt_size);
            lib::sha512_update(context, padded, sizeof(padded));
        }
        if (data_length) {
            lib::sha512_update(context, data, data_length);
        }
        usize remaining = total_length - data_length;
        while (remaining) {
            const auto chunk =
                remaining < sizeof(MINIOS_FS_VERITY_ZERO_BLOCK) ? remaining : sizeof(MINIOS_FS_VERITY_ZERO_BLOCK);
            lib::sha512_update(context, MINIOS_FS_VERITY_ZERO_BLOCK, chunk);
            remaining -= chunk;
        }
        lib::sha512_final(context, out);
        return true;
    }
    return false;
}

bool hash_with_salt(u8 algorithm, const u8* salt, usize salt_size, const u8* data, usize length, u8* out) {
    return hash_with_salt_padded(algorithm, salt, salt_size, data, length, length, out);
}

u64 ceil_div(u64 value, u64 divisor) {
    return (value + divisor - 1) / divisor;
}

void store_le32(u8* out, u32 value) {
    for (usize i = 0; i < MINIOS_FS_VERITY_STATE_WORDS; ++i) {
        out[i] = static_cast<u8>(value >> (i * 8));
    }
}

u32 load_le32(const u8* data) {
    return static_cast<u32>(data[0]) | (static_cast<u32>(data[1]) << 8) | (static_cast<u32>(data[2]) << 16) |
           (static_cast<u32>(data[3]) << 24);
}

void store_le64(u8* out, u64 value) {
    for (usize i = 0; i < MINIOS_FS_VERITY_STATE_BYTES; ++i) {
        out[i] = static_cast<u8>(value >> (i * 8));
    }
}

u64 load_le64(const u8* data) {
    u64 value = 0;
    for (usize i = 0; i < MINIOS_FS_VERITY_STATE_BYTES; ++i) {
        value |= static_cast<u64>(data[i]) << (i * 8);
    }
    return value;
}

void encode_verity_record(u8* out, u8 algorithm, u32 block_size, u64 data_size, u8 digest_size, const u8* digest,
                          const u8* root, u8 salt_size, const u8* salt, const u8* signature, usize signature_size) {
    memset(out, 0, MINIOS_FS_VERITY_PERSIST_HEADER_BYTES + signature_size);
    store_le32(out + MINIOS_FS_VERITY_PERSIST_MAGIC_OFFSET, MINIOS_FS_VERITY_PERSIST_MAGIC);
    out[MINIOS_FS_VERITY_PERSIST_VERSION_OFFSET] = MINIOS_FS_VERITY_PERSIST_VERSION_V2;
    out[MINIOS_FS_VERITY_PERSIST_ALGORITHM_OFFSET] = algorithm;
    out[MINIOS_FS_VERITY_PERSIST_DIGEST_SIZE_OFFSET] = digest_size;
    out[MINIOS_FS_VERITY_PERSIST_SALT_SIZE_OFFSET] = salt_size;
    store_le32(out + MINIOS_FS_VERITY_PERSIST_BLOCK_SIZE_OFFSET, block_size);
    store_le64(out + MINIOS_FS_VERITY_PERSIST_DATA_SIZE_OFFSET, data_size);
    memcpy(out + MINIOS_FS_VERITY_PERSIST_DIGEST_OFFSET, digest, digest_size);
    memcpy(out + MINIOS_FS_VERITY_PERSIST_ROOT_OFFSET, root, digest_size);
    if (salt_size) {
        memcpy(out + MINIOS_FS_VERITY_PERSIST_SALT_OFFSET, salt, salt_size);
    }
    store_le32(out + MINIOS_FS_VERITY_PERSIST_SIGNATURE_SIZE_OFFSET, static_cast<u32>(signature_size));
    if (signature_size) {
        memcpy(out + MINIOS_FS_VERITY_PERSIST_SIGNATURE_OFFSET, signature, signature_size);
    }
}

bool encode_descriptor(u8* descriptor, u32 hash_algorithm, u32 block_size, const u8* salt, usize salt_size,
                       u64 data_size, const u8* root_hash) {
    usize digest_size = 0;
    if (!valid_algorithm(hash_algorithm, digest_size)) {
        return false;
    }
    if (!root_hash || salt_size > MINIOS_FS_VERITY_SALT_MAX_BYTES) {
        return false;
    }
    if (salt_size && !salt) {
        return false;
    }
    memset(descriptor, 0, MINIOS_FS_VERITY_DESCRIPTOR_BYTES);
    descriptor[0] = 1;
    descriptor[1] = static_cast<u8>(hash_algorithm);
    u8 log_block = 0;
    for (auto value = block_size; value > 1; value >>= 1) {
        ++log_block;
    }
    descriptor[2] = log_block;
    descriptor[3] = static_cast<u8>(salt_size);
    store_le64(descriptor + MINIOS_FS_VERITY_DESCRIPTOR_DATA_SIZE_OFFSET, data_size);
    memcpy(descriptor + MINIOS_FS_VERITY_DESCRIPTOR_ROOT_OFFSET, root_hash, digest_size);
    if (salt_size) {
        memcpy(descriptor + MINIOS_FS_VERITY_DESCRIPTOR_SALT_OFFSET, salt, salt_size);
    }
    return true;
}

struct MerkleLayout {
    u32 block_size = 0;
    usize digest_size = 0;
    usize hashes_per_block = 0;
    usize levels = 0;
    u64 data_blocks = 0;
    u64 level_blocks[MINIOS_FS_VERITY_MAX_LEVELS]{};
    u64 tree_size = 0;
};

bool build_merkle_layout_for(u64 data_size, u32 hash_algorithm, u32 block_size, MerkleLayout& layout) {
    usize digest_size = 0;
    if (!valid_algorithm(hash_algorithm, digest_size)) {
        return false;
    }
    if (!valid_block_size(block_size)) {
        return false;
    }
    if (block_size < digest_size * 2) {
        return false;
    }
    layout.block_size = block_size;
    layout.digest_size = digest_size;
    layout.hashes_per_block = block_size / digest_size;
    layout.data_blocks = data_size ? ceil_div(data_size, block_size) : 0;
    layout.levels = 0;
    layout.tree_size = 0;
    if (layout.data_blocks <= 1) {
        return true;
    }
    auto blocks = ceil_div(layout.data_blocks, layout.hashes_per_block);
    layout.level_blocks[0] = blocks;
    layout.levels = 1;
    while (blocks > 1) {
        if (layout.levels >= MINIOS_FS_VERITY_MAX_LEVELS) {
            return false;
        }
        blocks = ceil_div(blocks, layout.hashes_per_block);
        layout.level_blocks[layout.levels] = blocks;
        ++layout.levels;
    }
    u64 total_blocks = 0;
    for (usize level = 0; level < layout.levels; ++level) {
        if (layout.level_blocks[level] > (~0ULL) - total_blocks) {
            return false;
        }
        total_blocks += layout.level_blocks[level];
    }
    if (total_blocks > (~0ULL) / layout.block_size) {
        return false;
    }
    layout.tree_size = total_blocks * layout.block_size;
    return true;
}

bool build_merkle_layout(const Inode& inode, MerkleLayout& layout) {
    return build_merkle_layout_for(inode.size, inode.verity_algorithm, inode.verity_block_size, layout);
}

u64 merkle_level_offset(const MerkleLayout& layout, usize level) {
    u64 offset = 0;
    for (usize i = 0; i < level && i < layout.levels; ++i) {
        offset += layout.level_blocks[i] * layout.block_size;
    }
    return offset;
}

struct MerkleBuilder {
    u8 algorithm = 0;
    u32 block_size = 0;
    const u8* salt = nullptr;
    usize salt_size = 0;
    usize digest_size = 0;
    usize levels = 0;
    const MerkleLayout* layout = nullptr;
    u8* tree = nullptr;
    u64 stored_blocks[MINIOS_FS_VERITY_MAX_LEVELS]{};
    u8* data_block = nullptr;
    u8* level_blocks[MINIOS_FS_VERITY_MAX_LEVELS]{};
    usize filled[MINIOS_FS_VERITY_MAX_LEVELS]{};
    u8 root_hash[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    bool root_ready = false;
    bool out_of_memory = false;

    MerkleBuilder() = default;
    ~MerkleBuilder() {
        delete[] this->data_block;
        for (usize i = 0; i < this->levels; ++i) {
            delete[] this->level_blocks[i];
        }
    }
    MerkleBuilder(const MerkleBuilder&) = delete;
    MerkleBuilder& operator=(const MerkleBuilder&) = delete;

    bool allocate(const MerkleLayout& merkle_layout, u8 hash_algorithm, const u8* salt_ptr, usize salt_length,
                  u8* tree_buffer) {
        if (!valid_algorithm(hash_algorithm, this->digest_size)) {
            return false;
        }
        if (this->digest_size != merkle_layout.digest_size) {
            return false;
        }
        if (!valid_block_size(merkle_layout.block_size) || merkle_layout.block_size < this->digest_size * 2) {
            return false;
        }
        this->algorithm = hash_algorithm;
        this->block_size = merkle_layout.block_size;
        this->salt = salt_ptr;
        this->salt_size = salt_length;
        this->layout = &merkle_layout;
        this->tree = tree_buffer;
        this->root_ready = false;
        this->out_of_memory = false;
        this->filled[0] = 0;
        if (!merkle_layout.data_blocks) {
            memset(this->root_hash, 0, sizeof(this->root_hash));
            this->root_ready = true;
            return true;
        }
        this->levels = merkle_layout.levels;
        this->data_block = new u8[this->block_size]();
        if (!this->data_block) {
            this->out_of_memory = true;
            return false;
        }
        for (usize i = 0; i < this->levels; ++i) {
            this->level_blocks[i] = new u8[this->block_size]();
            if (!this->level_blocks[i]) {
                this->out_of_memory = true;
                return false;
            }
        }
        return true;
    }

    bool hash_block(const u8* block, u8* out) {
        return hash_with_salt(this->algorithm, this->salt, this->salt_size, block, this->block_size, out);
    }

    bool store_block(usize level, const u8* block) {
        if (!this->tree || !this->layout) {
            return false;
        }
        if (level >= this->levels || this->stored_blocks[level] >= this->layout->level_blocks[level]) {
            return false;
        }
        const auto offset =
            merkle_level_offset(*this->layout, level) + this->stored_blocks[level] * this->layout->block_size;
        memcpy(this->tree + offset, block, this->layout->block_size);
        ++this->stored_blocks[level];
        return true;
    }

    bool append_hash(const u8* hash) {
        u8 current[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
        u8 next[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
        memcpy(current, hash, this->digest_size);
        for (usize level = 0; level < this->levels; ++level) {
            if (this->filled[level] + this->digest_size > this->block_size) {
                return false;
            }
            memcpy(this->level_blocks[level] + this->filled[level], current, this->digest_size);
            this->filled[level] += this->digest_size;
            if (this->filled[level] + this->digest_size <= this->block_size) {
                return true;
            }
            if (!this->store_block(level, this->level_blocks[level])) {
                return false;
            }
            if (!this->hash_block(this->level_blocks[level], next)) {
                return false;
            }
            memset(this->level_blocks[level], 0, this->block_size);
            this->filled[level] = 0;
            memcpy(current, next, this->digest_size);
        }
        memcpy(this->root_hash, current, this->digest_size);
        this->root_ready = true;
        return true;
    }

    bool finish_pending() {
        if (this->root_ready) {
            return true;
        }
        u8 digest[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
        for (usize level = 0; level < this->levels; ++level) {
            if (!this->filled[level]) {
                continue;
            }
            if (!this->store_block(level, this->level_blocks[level])) {
                return false;
            }
            if (!this->hash_block(this->level_blocks[level], digest)) {
                return false;
            }
            memset(this->level_blocks[level], 0, this->block_size);
            this->filled[level] = 0;
            if (level + 1 == this->levels) {
                memcpy(this->root_hash, digest, this->digest_size);
                this->root_ready = true;
            } else {
                if (this->filled[level + 1] + this->digest_size > this->block_size) {
                    return false;
                }
                memcpy(this->level_blocks[level + 1] + this->filled[level + 1], digest, this->digest_size);
                this->filled[level + 1] += this->digest_size;
            }
        }
        return this->root_ready;
    }
};

struct PhysicalPageGuard {
    paddr_t page = 0;
    ~PhysicalPageGuard() {
        if (this->page) {
            mm::buddy::free_page(this->page);
        }
    }
    PhysicalPageGuard() = default;
    PhysicalPageGuard(const PhysicalPageGuard&) = delete;
    PhysicalPageGuard& operator=(const PhysicalPageGuard&) = delete;
};

bool compute_file_digest(Inode& inode, u32 hash_algorithm, u32 block_size, const u8* salt, usize salt_size, u8* out,
                         u8* root_out, u8*& tree_out, u64& tree_size_out, bool& allocation_failed, bool raw_backing) {
    tree_out = nullptr;
    tree_size_out = 0;
    allocation_failed = false;
    MerkleLayout layout{};
    if (!build_merkle_layout_for(inode.size, hash_algorithm, block_size, layout)) {
        return false;
    }
    u8* tree = nullptr;
    if (layout.tree_size) {
        tree = new u8[layout.tree_size]();
        if (!tree) {
            allocation_failed = true;
            return false;
        }
    }
    MerkleBuilder builder;
    if (!builder.allocate(layout, static_cast<u8>(hash_algorithm), salt, salt_size, tree)) {
        delete[] tree;
        allocation_failed = builder.out_of_memory;
        return false;
    }
    if (inode.size) {
        File reader{};
        const auto backing_reader = raw_backing && inode.iops && inode.iops->read_page;
        if (raw_backing && !backing_reader) {
            delete[] tree;
            return false;
        }
        if (!raw_backing) {
            reader.inode = &inode;
            reader.flags = MINIOS_FS_OPEN_RDONLY_MODE;
            reader.fops = &MINIOS_FS_CACHE_FILE_OPS;
        }
        PhysicalPageGuard raw_page;
        if (raw_backing) {
            raw_page.page = mm::buddy::alloc_kernel_pages();
            if (!raw_page.page) {
                delete[] tree;
                allocation_failed = true;
                return false;
            }
        }
        u8 digest[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
        u64 offset = 0;
        while (offset < inode.size) {
            const auto remaining = inode.size - offset;
            const auto chunk = remaining < layout.block_size ? remaining : layout.block_size;
            memset(builder.data_block, 0, layout.block_size);
            if (raw_backing) {
                const auto page_index = offset / mm::MINIOS_MM_PAGE_SIZE_BYTES;
                const auto page_offset = static_cast<usize>(offset % mm::MINIOS_MM_PAGE_SIZE_BYTES);
                if (page_offset + chunk > mm::MINIOS_MM_PAGE_SIZE_BYTES) {
                    delete[] tree;
                    return false;
                }
                const auto loaded = inode.iops->read_page(&inode, page_index, arch::direct_ptr<void>(raw_page.page));
                if (!loaded) {
                    delete[] tree;
                    return false;
                }
                memcpy(builder.data_block, arch::direct_ptr<const u8>(raw_page.page) + page_offset,
                       static_cast<usize>(chunk));
            } else {
                const auto got = read(&reader, builder.data_block, static_cast<usize>(chunk));
                if (got != static_cast<isize>(chunk)) {
                    delete[] tree;
                    return false;
                }
            }
            if (!builder.hash_block(builder.data_block, digest)) {
                delete[] tree;
                return false;
            }
            if (!layout.levels) {
                memcpy(builder.root_hash, digest, layout.digest_size);
                builder.root_ready = true;
            } else if (!builder.append_hash(digest)) {
                delete[] tree;
                return false;
            }
            offset += chunk;
        }
    }
    if (!builder.finish_pending()) {
        delete[] tree;
        return false;
    }
    if (!builder.root_ready) {
        delete[] tree;
        return false;
    }
    if (root_out) {
        memcpy(root_out, builder.root_hash, layout.digest_size);
    }
    u8 descriptor[MINIOS_FS_VERITY_DESCRIPTOR_BYTES]{};
    if (!encode_descriptor(descriptor, hash_algorithm, block_size, salt, salt_size, inode.size, builder.root_hash)) {
        delete[] tree;
        return false;
    }
    if (!hash_with_salt(static_cast<u8>(hash_algorithm), nullptr, 0, descriptor, sizeof(descriptor), out)) {
        delete[] tree;
        return false;
    }
    tree_out = tree;
    tree_size_out = layout.tree_size;
    return true;
}

bool ensure_verity_tree_locked(Inode& inode, const MerkleLayout& layout) {
    if (!layout.tree_size) {
        return true;
    }
    if (inode.verity_tree && inode.verity_tree_size == layout.tree_size) {
        return true;
    }
    if (!inode.verity_persist || inode.verity_tree_invalid) {
        return false;
    }
    u8 digest[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    u8 root[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    u8* tree = nullptr;
    u64 tree_size = 0;
    bool allocation_failed = false;
    const auto computed =
        compute_file_digest(inode, inode.verity_algorithm, inode.verity_block_size, inode.verity_salt,
                            inode.verity_salt_size, digest, root, tree, tree_size, allocation_failed, true);
    if (!computed) {
        inode.verity_tree_invalid = true;
        return false;
    }
    const auto root_matches = memcmp(root, inode.verity_root_hash, layout.digest_size) == 0;
    const auto digest_matches = memcmp(digest, inode.verity_digest, inode.verity_digest_size) == 0;
    if (tree_size != layout.tree_size) {
        delete[] tree;
        inode.verity_tree_invalid = true;
        return false;
    }
    if (!root_matches || !digest_matches) {
        delete[] tree;
        inode.verity_tree_invalid = true;
        return false;
    }
    delete[] inode.verity_tree;
    inode.verity_tree = tree;
    inode.verity_tree_size = tree_size;
    return true;
}

i64 read_merkle_metadata(Inode& inode, u64 offset, u64 length, u64 buf_ptr) {
    MerkleLayout layout{};
    if (!build_merkle_layout(inode, layout)) {
        return MINIOS_FS_VERITY_ERR_EIO;
    }
    if (offset >= layout.tree_size || !length) {
        return 0;
    }
    if (layout.tree_size != inode.verity_tree_size || !inode.verity_tree) {
        sync::IrqLockGuard io(inode.io_lock);
        if (!ensure_verity_tree_locked(inode, layout)) {
            return MINIOS_FS_VERITY_ERR_EIO;
        }
    }
    const auto available = layout.tree_size - offset;
    const auto requested = length < available ? length : available;
    if (!buf_ptr) {
        return MINIOS_FS_VERITY_ERR_EFAULT;
    }
    u64 done = 0;
    u64 tree_pos = 0;
    const auto request_end = offset + requested;
    for (usize order = 0; order < layout.levels && done < requested; ++order) {
        const auto level = layout.levels - 1 - order;
        const auto level_base = merkle_level_offset(layout, level);
        const auto level_size = layout.level_blocks[level] * layout.block_size;
        const auto level_end = tree_pos + level_size;
        const auto read_start = offset > tree_pos ? offset : tree_pos;
        const auto read_end = request_end < level_end ? request_end : level_end;
        if (read_start < read_end) {
            const auto count = static_cast<usize>(read_end - read_start);
            const auto source_offset = level_base + (read_start - tree_pos);
            if (!proc::syscall::copy_to_user(buf_ptr + done, inode.verity_tree + source_offset, count)) {
                return MINIOS_FS_VERITY_ERR_EFAULT;
            }
            done += count;
        }
        tree_pos = level_end;
    }
    return static_cast<i64>(done);
}

i64 read_metadata(File& file, u64 argument) {
    auto* const inode = file.inode;
    if (!inode || !inode->verity_capable) {
        return MINIOS_FS_VERITY_ERR_ENOTTY;
    }
    if ((file.flags & MINIOS_FS_OPEN_WRONLY_MODE) != 0 && (file.flags & MINIOS_FS_OPEN_RDWR_MODE) == 0) {
        return MINIOS_FS_VERITY_ERR_EBADF;
    }
    if (!argument) {
        return MINIOS_FS_VERITY_ERR_EFAULT;
    }
    ReadMetadataArg arg{};
    if (!proc::syscall::copy_from_user(&arg, argument, sizeof(arg))) {
        return MINIOS_FS_VERITY_ERR_EFAULT;
    }
    if (arg.reserved) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (arg.offset > (~0ULL) - arg.length) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (!inode->verity_active) {
        return MINIOS_FS_VERITY_ERR_ENODATA;
    }
    if (arg.metadata_type == MINIOS_FS_VERITY_METADATA_TYPE_SIGNATURE) {
        if (!inode->verity_signature_size || !inode->verity_signature) {
            return MINIOS_FS_VERITY_ERR_ENODATA;
        }
        if (arg.offset >= inode->verity_signature_size) {
            return 0;
        }
        const auto available = inode->verity_signature_size - arg.offset;
        const auto count = arg.length < available ? arg.length : available;
        if (!count) {
            return 0;
        }
        if (!arg.buf_ptr) {
            return MINIOS_FS_VERITY_ERR_EFAULT;
        }
        if (!proc::syscall::copy_to_user(arg.buf_ptr, inode->verity_signature + arg.offset,
                                         static_cast<usize>(count))) {
            return MINIOS_FS_VERITY_ERR_EFAULT;
        }
        return static_cast<i64>(count);
    }
    if (arg.metadata_type == MINIOS_FS_VERITY_METADATA_TYPE_DESCRIPTOR) {
        if (arg.offset >= MINIOS_FS_VERITY_DESCRIPTOR_BYTES) {
            return 0;
        }
        const auto available = MINIOS_FS_VERITY_DESCRIPTOR_BYTES - arg.offset;
        const auto count = arg.length < available ? arg.length : available;
        if (!count) {
            return 0;
        }
        u8 descriptor[MINIOS_FS_VERITY_DESCRIPTOR_BYTES]{};
        if (!encode_descriptor(descriptor, inode->verity_algorithm, inode->verity_block_size, inode->verity_salt,
                               inode->verity_salt_size, inode->size, inode->verity_root_hash)) {
            return MINIOS_FS_VERITY_ERR_EIO;
        }
        if (!proc::syscall::copy_to_user(arg.buf_ptr, descriptor + arg.offset, static_cast<usize>(count))) {
            return MINIOS_FS_VERITY_ERR_EFAULT;
        }
        return static_cast<i64>(count);
    }
    if (arg.metadata_type == MINIOS_FS_VERITY_METADATA_TYPE_MERKLE_TREE) {
        return read_merkle_metadata(*inode, arg.offset, arg.length, arg.buf_ptr);
    }
    return MINIOS_FS_VERITY_ERR_EINVAL;
}

i64 measure_verity(const Inode& inode, u64 argument) {
    if (!inode.verity_active) {
        return MINIOS_FS_VERITY_ERR_ENODATA;
    }
    if (!argument) {
        return MINIOS_FS_VERITY_ERR_EFAULT;
    }
    u16 requested = 0;
    const auto size_address = static_cast<vaddr_t>(argument) + sizeof(DigestHeader) - sizeof(u16);
    if (!proc::syscall::copy_from_user(&requested, size_address, sizeof(requested))) {
        return MINIOS_FS_VERITY_ERR_EFAULT;
    }
    if (requested < inode.verity_digest_size) {
        return MINIOS_FS_VERITY_ERR_EOVERFLOW;
    }
    const DigestHeader header{static_cast<u16>(inode.verity_algorithm), static_cast<u16>(inode.verity_digest_size)};
    if (!proc::syscall::copy_to_user(argument, &header, sizeof(header))) {
        return MINIOS_FS_VERITY_ERR_EFAULT;
    }
    if (!proc::syscall::copy_to_user(argument + sizeof(header), inode.verity_digest, inode.verity_digest_size)) {
        return MINIOS_FS_VERITY_ERR_EFAULT;
    }
    return 0;
}

i64 enable_verity(File& file, u64 argument) {
    auto* const inode = file.inode;
    if (!inode || !inode->verity_capable) {
        return MINIOS_FS_VERITY_ERR_ENOTTY;
    }
    if (!argument) {
        return MINIOS_FS_VERITY_ERR_EFAULT;
    }
    EnableArg arg{};
    if (!proc::syscall::copy_from_user(&arg, argument, sizeof(arg))) {
        return MINIOS_FS_VERITY_ERR_EFAULT;
    }
    if (arg.version != MINIOS_FS_VERITY_ENABLE_VERSION) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (arg.reserved1) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    for (usize i = 0; i < 11; ++i) {
        if (arg.reserved2[i]) {
            return MINIOS_FS_VERITY_ERR_EINVAL;
        }
    }
    if ((file.flags & (MINIOS_FS_OPEN_WRONLY_MODE | MINIOS_FS_OPEN_RDWR_MODE)) != 0) {
        return MINIOS_FS_VERITY_ERR_ETXTBSY;
    }
    if (mount_readonly(*inode)) {
        return MINIOS_FS_VERITY_ERR_EROFS;
    }
    if (!permission_allowed(*inode, MINIOS_FS_PERMISSION_WRITE_MASK)) {
        return MINIOS_FS_VERITY_ERR_EBADF;
    }
    if (inode->type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (!valid_block_size(arg.block_size)) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    usize digest_size = 0;
    if (!valid_algorithm(arg.hash_algorithm, digest_size)) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (arg.block_size < digest_size * 2) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (arg.salt_size > MINIOS_FS_VERITY_SALT_MAX_BYTES) {
        return MINIOS_FS_VERITY_ERR_EMSGSIZE;
    }
    if (arg.sig_size > MINIOS_FS_VERITY_SIGNATURE_MAX_BYTES) {
        return MINIOS_FS_VERITY_ERR_EMSGSIZE;
    }
    u8 salt[MINIOS_FS_VERITY_SALT_MAX_BYTES]{};
    if (arg.salt_size) {
        if (!arg.salt_ptr) {
            return MINIOS_FS_VERITY_ERR_EFAULT;
        }
        if (!proc::syscall::copy_from_user(salt, arg.salt_ptr, arg.salt_size)) {
            return MINIOS_FS_VERITY_ERR_EFAULT;
        }
    }
    u8* signature = nullptr;
    if (arg.sig_size) {
        if (!arg.sig_ptr) {
            return MINIOS_FS_VERITY_ERR_EFAULT;
        }
        signature = new u8[arg.sig_size]();
        if (!signature) {
            return MINIOS_FS_VERITY_ERR_ENOMEM;
        }
        if (!proc::syscall::copy_from_user(signature, arg.sig_ptr, arg.sig_size)) {
            delete[] signature;
            return MINIOS_FS_VERITY_ERR_EFAULT;
        }
    }
    const auto enabled =
        enable_inode_verity(*inode, arg.hash_algorithm, arg.block_size, salt, arg.salt_size, signature, arg.sig_size);
    delete[] signature;
    return enabled;
}
}  // namespace

i64 enable_inode_verity(Inode& inode, u32 hash_algorithm, u32 block_size, const u8* salt, usize salt_size,
                        const u8* signature, usize signature_size) {
    if (!inode.verity_capable || inode.type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_FS_VERITY_ERR_ENOTTY;
    }
    usize digest_size = 0;
    if (!valid_algorithm(hash_algorithm, digest_size)) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (!valid_block_size(block_size)) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (block_size < digest_size * 2) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (salt_size > MINIOS_FS_VERITY_SALT_MAX_BYTES) {
        return MINIOS_FS_VERITY_ERR_EMSGSIZE;
    }
    if (salt_size && !salt) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (signature_size > MINIOS_FS_VERITY_SIGNATURE_MAX_BYTES) {
        return MINIOS_FS_VERITY_ERR_EMSGSIZE;
    }
    if (signature_size && !signature) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    sync::IrqLockGuard mutation(inode.mutation_lock);
    if (inode.verity_active) {
        return MINIOS_FS_VERITY_ERR_EEXIST;
    }
    u8 digest[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    u8 root_hash[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    u8* tree = nullptr;
    u64 tree_size = 0;
    bool allocation_failed = false;
    const auto computed = compute_file_digest(inode, hash_algorithm, block_size, salt, salt_size, digest, root_hash,
                                              tree, tree_size, allocation_failed, false);
    if (!computed) {
        return allocation_failed ? MINIOS_FS_VERITY_ERR_ENOMEM : MINIOS_FS_VERITY_ERR_EINVAL;
    }
    if (signature_size) {
        const auto verified =
            verify_digest_signature(static_cast<u8>(hash_algorithm), digest, digest_size, signature, signature_size);
        if (verified < 0) {
            delete[] tree;
            return verified;
        }
    } else if (verity_signature_required()) {
        delete[] tree;
        return MINIOS_FS_VERITY_ERR_EPERM;
    }
    u8* signature_copy = nullptr;
    if (signature_size) {
        signature_copy = new u8[signature_size]();
        if (!signature_copy) {
            delete[] tree;
            return MINIOS_FS_VERITY_ERR_ENOMEM;
        }
        memcpy(signature_copy, signature, signature_size);
    }
    if (inode.verity_persist) {
        const auto record_bytes = MINIOS_FS_VERITY_PERSIST_HEADER_BYTES + signature_size;
        u8* const record = new u8[record_bytes]();
        if (!record) {
            delete[] signature_copy;
            delete[] tree;
            return MINIOS_FS_VERITY_ERR_ENOMEM;
        }
        encode_verity_record(record, static_cast<u8>(hash_algorithm), block_size, inode.size,
                             static_cast<u8>(digest_size), digest, root_hash, static_cast<u8>(salt_size), salt,
                             signature, signature_size);
        const auto persisted =
            set_internal_xattr(&inode, detail::MINIOS_FS_XATTR_NAME_INTERNAL_VERITY, record, record_bytes);
        delete[] record;
        if (!persisted) {
            delete[] signature_copy;
            delete[] tree;
            return MINIOS_FS_VERITY_ERR_EIO;
        }
    }
    {
        sync::IrqLockGuard io(inode.io_lock);
        delete[] inode.verity_tree;
        inode.verity_tree = tree;
        inode.verity_tree_size = tree_size;
        inode.verity_tree_invalid = false;
        delete[] inode.verity_signature;
        inode.verity_signature = signature_copy;
        inode.verity_signature_size = static_cast<u32>(signature_size);
        inode.verity_algorithm = static_cast<u8>(hash_algorithm);
        inode.verity_digest_size = static_cast<u8>(digest_size);
        memcpy(inode.verity_digest, digest, digest_size);
        memcpy(inode.verity_root_hash, root_hash, digest_size);
        inode.verity_salt_size = static_cast<u8>(salt_size);
        memset(inode.verity_salt, 0, sizeof(inode.verity_salt));
        if (salt_size) {
            memcpy(inode.verity_salt, salt, salt_size);
        }
        inode.verity_block_size = block_size;
        inode.verity_active = true;
    }
    return 0;
}

bool load_inode_verity_metadata(Inode& inode) {
    const auto record_bytes = get_internal_xattr(inode, detail::MINIOS_FS_XATTR_NAME_INTERNAL_VERITY, nullptr, 0);
    if (record_bytes == static_cast<i64>(FileError::MINIOS_FS_ERROR_NO_DATA_CODE)) {
        return true;
    }
    if (record_bytes < static_cast<i64>(MINIOS_FS_VERITY_PERSIST_V1_BYTES)) {
        return false;
    }
    if (record_bytes > static_cast<i64>(MINIOS_FS_VERITY_PERSIST_HEADER_BYTES + MINIOS_FS_VERITY_SIGNATURE_MAX_BYTES)) {
        return false;
    }
    u8* const record = new u8[static_cast<usize>(record_bytes)]();
    if (!record) {
        return false;
    }
    const auto got = get_internal_xattr(inode, detail::MINIOS_FS_XATTR_NAME_INTERNAL_VERITY, record,
                                        static_cast<usize>(record_bytes));
    if (got != record_bytes) {
        delete[] record;
        return false;
    }
    const auto version = record[MINIOS_FS_VERITY_PERSIST_VERSION_OFFSET];
    usize signature_size = 0;
    if (version == MINIOS_FS_VERITY_PERSIST_VERSION_V1) {
        if (record_bytes != static_cast<i64>(MINIOS_FS_VERITY_PERSIST_V1_BYTES)) {
            delete[] record;
            return false;
        }
    } else if (version == MINIOS_FS_VERITY_PERSIST_VERSION_V2) {
        if (record_bytes < static_cast<i64>(MINIOS_FS_VERITY_PERSIST_HEADER_BYTES)) {
            delete[] record;
            return false;
        }
        signature_size = load_le32(record + MINIOS_FS_VERITY_PERSIST_SIGNATURE_SIZE_OFFSET);
        if (signature_size > MINIOS_FS_VERITY_SIGNATURE_MAX_BYTES ||
            record_bytes != static_cast<i64>(MINIOS_FS_VERITY_PERSIST_HEADER_BYTES + signature_size)) {
            delete[] record;
            return false;
        }
    } else {
        delete[] record;
        return false;
    }
    if (load_le32(record + MINIOS_FS_VERITY_PERSIST_MAGIC_OFFSET) != MINIOS_FS_VERITY_PERSIST_MAGIC) {
        delete[] record;
        return false;
    }
    const auto algorithm = record[MINIOS_FS_VERITY_PERSIST_ALGORITHM_OFFSET];
    const auto digest_size = record[MINIOS_FS_VERITY_PERSIST_DIGEST_SIZE_OFFSET];
    const auto salt_size = record[MINIOS_FS_VERITY_PERSIST_SALT_SIZE_OFFSET];
    const auto block_size = load_le32(record + MINIOS_FS_VERITY_PERSIST_BLOCK_SIZE_OFFSET);
    const auto data_size = load_le64(record + MINIOS_FS_VERITY_PERSIST_DATA_SIZE_OFFSET);
    usize expected_digest = 0;
    if (!valid_algorithm(algorithm, expected_digest)) {
        delete[] record;
        return false;
    }
    if (digest_size != expected_digest || !valid_block_size(block_size)) {
        delete[] record;
        return false;
    }
    if (block_size < expected_digest * 2 || salt_size > MINIOS_FS_VERITY_SALT_MAX_BYTES) {
        delete[] record;
        return false;
    }
    if (data_size != inode.size) {
        delete[] record;
        return false;
    }
    const u8* const digest = record + MINIOS_FS_VERITY_PERSIST_DIGEST_OFFSET;
    const u8* const root = record + MINIOS_FS_VERITY_PERSIST_ROOT_OFFSET;
    const u8* const salt = record + MINIOS_FS_VERITY_PERSIST_SALT_OFFSET;
    u8 descriptor[MINIOS_FS_VERITY_DESCRIPTOR_BYTES]{};
    if (!encode_descriptor(descriptor, algorithm, block_size, salt, salt_size, data_size, root)) {
        delete[] record;
        return false;
    }
    u8 check[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    if (!hash_with_salt(algorithm, nullptr, 0, descriptor, sizeof(descriptor), check)) {
        delete[] record;
        return false;
    }
    if (memcmp(check, digest, digest_size) != 0) {
        delete[] record;
        return false;
    }
    u8* signature_copy = nullptr;
    if (signature_size) {
        signature_copy = new u8[signature_size]();
        if (!signature_copy) {
            delete[] record;
            return false;
        }
        memcpy(signature_copy, record + MINIOS_FS_VERITY_PERSIST_SIGNATURE_OFFSET, signature_size);
    }
    inode.verity_algorithm = algorithm;
    inode.verity_digest_size = digest_size;
    memcpy(inode.verity_digest, digest, digest_size);
    memcpy(inode.verity_root_hash, root, digest_size);
    inode.verity_salt_size = salt_size;
    memset(inode.verity_salt, 0, sizeof(inode.verity_salt));
    if (salt_size) {
        memcpy(inode.verity_salt, salt, salt_size);
    }
    delete[] record;
    inode.verity_block_size = block_size;
    inode.verity_tree_invalid = false;
    inode.verity_tree_size = 0;
    delete[] inode.verity_signature;
    inode.verity_signature = signature_copy;
    inode.verity_signature_size = static_cast<u32>(signature_size);
    inode.verity_active = true;
    return true;
}

bool verify_inode_verity_page(Inode& inode, u64 page_index, const u8* page_data) {
    if (!inode.verity_active) {
        return true;
    }
    if (!page_data || inode.verity_tree_invalid) {
        return false;
    }
    MerkleLayout layout{};
    if (!build_merkle_layout(inode, layout)) {
        return false;
    }
    if (layout.tree_size != inode.verity_tree_size) {
        if (!ensure_verity_tree_locked(inode, layout)) {
            return false;
        }
    }
    if (layout.tree_size != inode.verity_tree_size) {
        return false;
    }
    if (layout.tree_size && !inode.verity_tree) {
        return false;
    }
    const u64 page_start = page_index * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    if (page_start >= inode.size) {
        return true;
    }
    const auto page_limit = page_start + mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto page_end = page_limit < inode.size ? page_limit : inode.size;
    if (layout.data_blocks == 0 || mm::MINIOS_MM_PAGE_SIZE_BYTES % layout.block_size != 0) {
        return false;
    }
    const u64 first_block = page_start / layout.block_size;
    const u64 last_block = (page_end - 1) / layout.block_size;
    if (last_block >= layout.data_blocks) {
        return false;
    }
    u8 computed[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    for (u64 block = first_block;; ++block) {
        const u64 block_start = block * layout.block_size;
        const auto block_offset = static_cast<usize>(block_start - page_start);
        usize valid = static_cast<usize>(inode.size - block_start);
        if (valid > layout.block_size) {
            valid = layout.block_size;
        }
        if (!hash_with_salt_padded(inode.verity_algorithm, inode.verity_salt, inode.verity_salt_size,
                                   page_data + block_offset, valid, layout.block_size, computed)) {
            return false;
        }
        const u8* expected = nullptr;
        if (!layout.levels) {
            if (block != 0) {
                return false;
            }
            expected = inode.verity_root_hash;
        } else {
            const u64 parent_block = block / layout.hashes_per_block;
            const auto slot = static_cast<usize>(block % layout.hashes_per_block);
            if (parent_block >= layout.level_blocks[0]) {
                return false;
            }
            const u64 hash_offset =
                merkle_level_offset(layout, 0) + parent_block * layout.block_size + slot * layout.digest_size;
            if (hash_offset + layout.digest_size > layout.tree_size) {
                return false;
            }
            expected = inode.verity_tree + hash_offset;
        }
        if (memcmp(computed, expected, layout.digest_size) != 0) {
            return false;
        }
        if (block == last_block) {
            break;
        }
    }
    return true;
}

bool get_inode_verity_digest(const Inode& inode, InodeVerityDigest& out) {
    if (!inode.verity_active) {
        return false;
    }
    if (!inode.verity_digest_size) {
        return false;
    }
    if (inode.verity_digest_size > MINIOS_FS_VERITY_MAX_DIGEST_BYTES) {
        return false;
    }
    out.algorithm = inode.verity_algorithm;
    out.size = inode.verity_digest_size;
    memcpy(out.bytes, inode.verity_digest, inode.verity_digest_size);
    return true;
}

i64 verity_ioctl(File* file, u64 request, u64 argument) {
    if (!file || !file->inode) {
        return MINIOS_FS_VERITY_ERR_EBADF;
    }
    if (request == MINIOS_FS_VERITY_IOC_ENABLE) {
        return enable_verity(*file, argument);
    }
    if (request == MINIOS_FS_VERITY_IOC_MEASURE) {
        if (!file->inode->verity_capable) {
            return MINIOS_FS_VERITY_ERR_ENOTTY;
        }
        return measure_verity(*file->inode, argument);
    }
    if (request == MINIOS_FS_VERITY_IOC_READ_METADATA) {
        return read_metadata(*file, argument);
    }
    if (request == MINIOS_FS_VERITY_IOC_GETFLAGS) {
        if (!file->inode->verity_capable) {
            return MINIOS_FS_VERITY_ERR_ENOTTY;
        }
        if (!argument) {
            return MINIOS_FS_VERITY_ERR_EFAULT;
        }
        const u64 flags = file->inode->verity_active ? MINIOS_FS_VERITY_GETFLAGS_VERITY_MASK : 0;
        if (!proc::syscall::copy_to_user(argument, &flags, sizeof(flags))) {
            return MINIOS_FS_VERITY_ERR_EFAULT;
        }
        return 0;
    }
    return MINIOS_FS_VERITY_ERR_ENOTTY;
}

i64 verity_keyring_id() {
    return static_cast<i64>(MINIOS_FS_VERITY_KEYRING_SERIAL);
}

i64 verity_keyring_add(const char* description, const u8* cert, usize cert_size) {
    if (!description || !cert) {
        return MINIOS_FS_VERITY_ERR_EBADMSG;
    }
    if (!cert_size) {
        return MINIOS_FS_VERITY_ERR_EBADMSG;
    }
    if (cert_size > MINIOS_FS_VERITY_KEYRING_CERT_BYTES) {
        return MINIOS_FS_VERITY_ERR_EMSGSIZE;
    }
    const auto description_length = strlen(description);
    if (description_length >= MINIOS_FS_VERITY_KEYRING_DESC_BYTES) {
        return MINIOS_FS_VERITY_ERR_ENAMETOOLONG;
    }
    if (!lib::pkcs7_validate_certificate(cert, cert_size)) {
        return MINIOS_FS_VERITY_ERR_EBADMSG;
    }
    sync::IrqLockGuard guard(g_verity_keyring_lock);
    if (g_verity_keyring_restricted) {
        return MINIOS_FS_VERITY_ERR_EPERM;
    }
    for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
        auto& slot = g_verity_keyring_slots[i];
        if (!slot.used) {
            continue;
        }
        if (strcmp(slot.description, description) != 0) {
            continue;
        }
        if (slot.revoked) {
            return MINIOS_FS_VERITY_ERR_EKEYREVOKED;
        }
        memcpy(slot.der, cert, cert_size);
        slot.size = static_cast<u32>(cert_size);
        return static_cast<i64>(slot.serial);
    }
    for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
        auto& slot = g_verity_keyring_slots[i];
        if (slot.used) {
            continue;
        }
        slot.used = true;
        slot.revoked = false;
        slot.serial = g_verity_keyring_next_serial++;
        slot.size = static_cast<u32>(cert_size);
        memset(slot.description, 0, sizeof(slot.description));
        memcpy(slot.description, description, description_length);
        memcpy(slot.der, cert, cert_size);
        return static_cast<i64>(slot.serial);
    }
    return MINIOS_FS_VERITY_ERR_ENOSPC;
}

i64 verity_keyring_clear() {
    sync::IrqLockGuard guard(g_verity_keyring_lock);
    for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
        auto& slot = g_verity_keyring_slots[i];
        slot.used = false;
        slot.revoked = false;
        slot.serial = 0;
        slot.size = 0;
        memset(slot.description, 0, sizeof(slot.description));
        memset(slot.der, 0, sizeof(slot.der));
    }
    return 0;
}

i64 verity_keyring_remove(u32 serial) {
    sync::IrqLockGuard guard(g_verity_keyring_lock);
    for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
        auto& slot = g_verity_keyring_slots[i];
        if (!slot.used || slot.serial != serial) {
            continue;
        }
        slot.used = false;
        slot.revoked = false;
        slot.serial = 0;
        slot.size = 0;
        memset(slot.description, 0, sizeof(slot.description));
        memset(slot.der, 0, sizeof(slot.der));
        return 0;
    }
    return MINIOS_FS_VERITY_ERR_ENOKEY;
}

i64 verity_keyring_revoke(u32 serial) {
    sync::IrqLockGuard guard(g_verity_keyring_lock);
    for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
        if (!g_verity_keyring_slots[i].used || g_verity_keyring_slots[i].serial != serial) {
            continue;
        }
        g_verity_keyring_slots[i].revoked = true;
        return 0;
    }
    return MINIOS_FS_VERITY_ERR_ENOKEY;
}

i64 verity_keyring_invalidate(u32 serial) {
    sync::IrqLockGuard guard(g_verity_keyring_lock);
    for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
        auto& slot = g_verity_keyring_slots[i];
        if (!slot.used || slot.serial != serial) {
            continue;
        }
        if (slot.revoked) {
            return MINIOS_FS_VERITY_ERR_EKEYREVOKED;
        }
        slot.revoked = true;
        return 0;
    }
    return MINIOS_FS_VERITY_ERR_ENOKEY;
}

i64 verity_keyring_describe_cert(u32 serial, char* out, usize capacity) {
    char description[MINIOS_FS_VERITY_KEYRING_DESC_BYTES]{};
    bool revoked = false;
    bool found = false;
    {
        sync::IrqLockGuard guard(g_verity_keyring_lock);
        for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
            const auto& slot = g_verity_keyring_slots[i];
            if (!slot.used || slot.serial != serial) {
                continue;
            }
            memcpy(description, slot.description, sizeof(description));
            revoked = slot.revoked;
            found = true;
            break;
        }
    }
    if (!found) {
        return MINIOS_FS_VERITY_ERR_ENOKEY;
    }
    if (revoked) {
        return MINIOS_FS_VERITY_ERR_EKEYREVOKED;
    }
    const auto prefix_length = strlen(MINIOS_FS_VERITY_CERT_DESCRIBE_PREFIX);
    const auto description_length = strlen(description);
    const auto length = prefix_length + description_length + 1;
    if (!out) {
        return static_cast<i64>(length);
    }
    if (capacity < length) {
        return MINIOS_FS_VERITY_ERR_ERANGE;
    }
    memcpy(out, MINIOS_FS_VERITY_CERT_DESCRIBE_PREFIX, prefix_length);
    memcpy(out + prefix_length, description, description_length);
    out[prefix_length + description_length] = MINIOS_FS_VERITY_CERT_DESCRIBE_SUFFIX;
    return static_cast<i64>(length);
}

i64 verity_keyring_read_cert(u32 serial, u8* out, usize capacity, usize& required) {
    u8 der[MINIOS_FS_VERITY_KEYRING_CERT_BYTES]{};
    usize size = 0;
    bool revoked = false;
    bool found = false;
    {
        sync::IrqLockGuard guard(g_verity_keyring_lock);
        for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
            const auto& slot = g_verity_keyring_slots[i];
            if (!slot.used || slot.serial != serial) {
                continue;
            }
            size = slot.size;
            memcpy(der, slot.der, size);
            revoked = slot.revoked;
            found = true;
            break;
        }
    }
    if (!found) {
        return MINIOS_FS_VERITY_ERR_ENOKEY;
    }
    if (revoked) {
        return MINIOS_FS_VERITY_ERR_EKEYREVOKED;
    }
    required = size;
    if (!out) {
        return 0;
    }
    if (capacity < size) {
        return MINIOS_FS_VERITY_ERR_ERANGE;
    }
    memcpy(out, der, size);
    return 0;
}

i64 verity_keyring_find(const char* description) {
    if (!description) {
        return MINIOS_FS_VERITY_ERR_ENOENT;
    }
    sync::IrqLockGuard guard(g_verity_keyring_lock);
    for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
        const auto& slot = g_verity_keyring_slots[i];
        if (slot.used && strcmp(slot.description, description) == 0) {
            return slot.revoked ? MINIOS_FS_VERITY_ERR_EKEYREVOKED : static_cast<i64>(slot.serial);
        }
    }
    return MINIOS_FS_VERITY_ERR_ENOKEY;
}

i64 verity_keyring_restrict() {
    sync::IrqLockGuard guard(g_verity_keyring_lock);
    g_verity_keyring_restricted = true;
    return 0;
}

i64 verity_keyring_read_serials(u32* out, usize capacity_bytes, usize& required_bytes) {
    sync::IrqLockGuard guard(g_verity_keyring_lock);
    usize count = 0;
    for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
        if (g_verity_keyring_slots[i].used) {
            ++count;
        }
    }
    required_bytes = count * sizeof(u32);
    if (!out) {
        return 0;
    }
    if (capacity_bytes < required_bytes) {
        return MINIOS_FS_VERITY_ERR_ERANGE;
    }
    usize index = 0;
    for (usize i = 0; i < MINIOS_FS_VERITY_KEYRING_CERT_LIMIT; ++i) {
        if (g_verity_keyring_slots[i].used) {
            out[index++] = g_verity_keyring_slots[i].serial;
        }
    }
    return 0;
}

bool verity_signature_required() {
    sync::IrqLockGuard guard(g_verity_keyring_lock);
    return g_verity_require_signatures;
}

void verity_set_signature_required(bool required) {
    sync::IrqLockGuard guard(g_verity_keyring_lock);
    g_verity_require_signatures = required;
}

i64 verify_inode_verity_signature(const Inode& inode) {
    if (!inode.verity_active) {
        return 0;
    }
    if (!inode.verity_signature_size) {
        return verity_signature_required() ? MINIOS_FS_VERITY_ERR_EPERM : 0;
    }
    if (!inode.verity_signature) {
        return MINIOS_FS_VERITY_ERR_EBADMSG;
    }
    return verify_digest_signature(inode.verity_algorithm, inode.verity_digest, inode.verity_digest_size,
                                   inode.verity_signature, inode.verity_signature_size);
}

}  // namespace fs
