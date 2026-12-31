#include <fs/verity.hpp>
#include <fs/vfs.hpp>
#include <lib/hash.hpp>
#include <lib/string.hpp>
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

bool hash_with_salt(u8 algorithm, const u8* salt, usize salt_size, const u8* data, usize length, u8* out) {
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
        lib::sha256_update(context, data, length);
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
        lib::sha512_update(context, data, length);
        lib::sha512_final(context, out);
        return true;
    }
    return false;
}

u64 ceil_div(u64 value, u64 divisor) {
    return (value + divisor - 1) / divisor;
}

void store_le64(u8* out, u64 value) {
    for (usize i = 0; i < MINIOS_FS_VERITY_STATE_BYTES; ++i) {
        out[i] = static_cast<u8>(value >> (i * 8));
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

struct MerkleBuilder {
    u8 algorithm = 0;
    u32 block_size = 0;
    const u8* salt = nullptr;
    usize salt_size = 0;
    usize digest_size = 0;
    usize levels = 0;
    u8* data_block = nullptr;
    u8* level_blocks[MINIOS_FS_VERITY_MAX_LEVELS]{};
    usize filled[MINIOS_FS_VERITY_MAX_LEVELS]{};
    u8 root_hash[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    bool root_ready = false;

    MerkleBuilder() = default;
    ~MerkleBuilder() {
        delete[] this->data_block;
        for (usize i = 0; i < this->levels; ++i) {
            delete[] this->level_blocks[i];
        }
    }
    MerkleBuilder(const MerkleBuilder&) = delete;
    MerkleBuilder& operator=(const MerkleBuilder&) = delete;

    bool allocate(u32 size, u8 hash_algorithm, const u8* salt_ptr, usize salt_length, u64 data_size) {
        if (!valid_algorithm(hash_algorithm, this->digest_size)) {
            return false;
        }
        if (!valid_block_size(size) || size < this->digest_size * 2) {
            return false;
        }
        this->algorithm = hash_algorithm;
        this->block_size = size;
        this->salt = salt_ptr;
        this->salt_size = salt_length;
        this->root_ready = false;
        this->filled[0] = 0;
        if (!data_size) {
            memset(this->root_hash, 0, sizeof(this->root_hash));
            this->root_ready = true;
            return true;
        }
        const auto hashes_per_block = size / this->digest_size;
        u64 blocks = ceil_div(data_size, size);
        this->levels = 0;
        while (blocks > 1) {
            if (this->levels >= MINIOS_FS_VERITY_MAX_LEVELS) {
                return false;
            }
            blocks = ceil_div(blocks, hashes_per_block);
            ++this->levels;
        }
        this->data_block = new u8[size]();
        if (!this->data_block) {
            return false;
        }
        for (usize i = 0; i < this->levels; ++i) {
            this->level_blocks[i] = new u8[size]();
            if (!this->level_blocks[i]) {
                return false;
            }
            this->filled[i] = 0;
        }
        return true;
    }

    bool hash_block(const u8* block, u8* out) {
        return hash_with_salt(this->algorithm, this->salt, this->salt_size, block, this->block_size, out);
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

bool compute_file_digest(Inode& inode, u32 hash_algorithm, u32 block_size, const u8* salt, usize salt_size, u8* out,
                         u8* root_out) {
    usize digest_size = 0;
    if (!valid_algorithm(hash_algorithm, digest_size)) {
        return false;
    }
    MerkleBuilder builder;
    if (!builder.allocate(block_size, static_cast<u8>(hash_algorithm), const_cast<u8*>(salt), salt_size, inode.size)) {
        return false;
    }
    if (inode.size) {
        File reader{};
        reader.inode = &inode;
        reader.flags = MINIOS_FS_OPEN_RDONLY_MODE;
        reader.fops = &MINIOS_FS_CACHE_FILE_OPS;
        u8 digest[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
        u64 offset = 0;
        while (offset < inode.size) {
            const auto remaining = inode.size - offset;
            const auto chunk = remaining < block_size ? remaining : block_size;
            memset(builder.data_block, 0, block_size);
            const auto got = read(&reader, builder.data_block, static_cast<usize>(chunk));
            if (got != static_cast<isize>(chunk)) {
                return false;
            }
            if (!builder.hash_block(builder.data_block, digest)) {
                return false;
            }
            if (!builder.levels) {
                memcpy(builder.root_hash, digest, digest_size);
                builder.root_ready = true;
            } else if (!builder.append_hash(digest)) {
                return false;
            }
            offset += chunk;
        }
        if (!builder.finish_pending()) {
            return false;
        }
    }
    if (!builder.root_ready) {
        return false;
    }
    if (root_out) {
        memcpy(root_out, builder.root_hash, digest_size);
    }
    u8 descriptor[MINIOS_FS_VERITY_DESCRIPTOR_BYTES]{};
    if (!encode_descriptor(descriptor, hash_algorithm, block_size, salt, salt_size, inode.size, builder.root_hash)) {
        return false;
    }
    return hash_with_salt(static_cast<u8>(hash_algorithm), nullptr, 0, descriptor, sizeof(descriptor), out);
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

bool build_merkle_layout(const Inode& inode, MerkleLayout& layout) {
    if (!valid_algorithm(inode.verity_algorithm, layout.digest_size)) {
        return false;
    }
    if (!valid_block_size(inode.verity_block_size)) {
        return false;
    }
    if (inode.verity_block_size < layout.digest_size * 2) {
        return false;
    }
    layout.block_size = inode.verity_block_size;
    layout.hashes_per_block = layout.block_size / layout.digest_size;
    layout.data_blocks = inode.size ? ceil_div(inode.size, layout.block_size) : 0;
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

bool read_data_block(Inode& inode, u32 block_size, u64 index, u8* out) {
    memset(out, 0, block_size);
    const u64 offset = index * block_size;
    if (offset >= inode.size) {
        return true;
    }
    const u64 remaining = inode.size - offset;
    const auto chunk = remaining < block_size ? static_cast<usize>(remaining) : static_cast<usize>(block_size);
    File reader{};
    reader.inode = &inode;
    reader.flags = MINIOS_FS_OPEN_RDONLY_MODE;
    reader.fops = &MINIOS_FS_CACHE_FILE_OPS;
    reader.offset = offset;
    return read(&reader, out, chunk) == static_cast<isize>(chunk);
}

bool build_merkle_block(Inode& inode, const MerkleLayout& layout, usize level, u64 block_index, u8* out, u8* scratch) {
    memset(out, 0, layout.block_size);
    if (level >= layout.levels) {
        return false;
    }
    if (block_index >= layout.level_blocks[level]) {
        return false;
    }
    const u64 child_blocks = level == 0 ? layout.data_blocks : layout.level_blocks[level - 1];
    const u64 first_child = block_index * layout.hashes_per_block;
    if (first_child >= child_blocks) {
        return false;
    }
    u64 count = child_blocks - first_child;
    if (count > layout.hashes_per_block) {
        count = layout.hashes_per_block;
    }
    u8 hash[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    for (u64 i = 0; i < count; ++i) {
        if (level == 0) {
            if (!read_data_block(inode, layout.block_size, first_child + i, scratch)) {
                return false;
            }
            if (!hash_with_salt(inode.verity_algorithm, inode.verity_salt, inode.verity_salt_size, scratch,
                                layout.block_size, hash)) {
                return false;
            }
        } else {
            if (!build_merkle_block(inode, layout, level - 1, first_child + i, scratch, scratch + layout.block_size)) {
                return false;
            }
            if (!hash_with_salt(inode.verity_algorithm, inode.verity_salt, inode.verity_salt_size, scratch,
                                layout.block_size, hash)) {
                return false;
            }
        }
        memcpy(out + i * layout.digest_size, hash, layout.digest_size);
    }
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
    const auto available = layout.tree_size - offset;
    const auto requested = length < available ? length : available;
    if (!buf_ptr) {
        return MINIOS_FS_VERITY_ERR_EFAULT;
    }
    auto* const block = new u8[layout.block_size];
    if (!block) {
        return MINIOS_FS_VERITY_ERR_ENOMEM;
    }
    auto* const scratch = new u8[static_cast<usize>(layout.block_size) * layout.levels];
    if (!scratch) {
        delete[] block;
        return MINIOS_FS_VERITY_ERR_ENOMEM;
    }
    u64 done = 0;
    u64 tree_pos = 0;
    for (usize order = 0; order < layout.levels && done < requested; ++order) {
        const auto level = layout.levels - 1 - order;
        for (u64 block_index = 0; block_index < layout.level_blocks[level] && done < requested; ++block_index) {
            const u64 block_start = tree_pos;
            const u64 block_end = block_start + layout.block_size;
            tree_pos = block_end;
            const u64 read_start = offset > block_start ? offset : block_start;
            const u64 read_end = (offset + requested) < block_end ? (offset + requested) : block_end;
            if (read_start >= read_end) {
                continue;
            }
            if (!build_merkle_block(inode, layout, level, block_index, block, scratch)) {
                delete[] scratch;
                delete[] block;
                return MINIOS_FS_VERITY_ERR_EIO;
            }
            const auto in_block = static_cast<usize>(read_start - block_start);
            const auto chunk = static_cast<usize>(read_end - read_start);
            if (!proc::syscall::copy_to_user(buf_ptr + done, block + in_block, chunk)) {
                delete[] scratch;
                delete[] block;
                return MINIOS_FS_VERITY_ERR_EFAULT;
            }
            done += chunk;
        }
    }
    delete[] scratch;
    delete[] block;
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
        return MINIOS_FS_VERITY_ERR_ENODATA;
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
    if (arg.sig_size != 0) {
        return MINIOS_FS_VERITY_ERR_EOPNOTSUPP;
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
    u8 digest[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    u8 root_hash[MINIOS_FS_VERITY_MAX_DIGEST_BYTES]{};
    sync::IrqLockGuard mutation(inode->mutation_lock);
    if (inode->verity_active) {
        return MINIOS_FS_VERITY_ERR_EEXIST;
    }
    if (!compute_file_digest(*inode, arg.hash_algorithm, arg.block_size, salt, arg.salt_size, digest, root_hash)) {
        return MINIOS_FS_VERITY_ERR_EINVAL;
    }
    inode->verity_algorithm = static_cast<u8>(arg.hash_algorithm);
    inode->verity_digest_size = static_cast<u8>(digest_size);
    memcpy(inode->verity_digest, digest, digest_size);
    memcpy(inode->verity_root_hash, root_hash, digest_size);
    inode->verity_salt_size = static_cast<u8>(arg.salt_size);
    if (arg.salt_size) {
        memcpy(inode->verity_salt, salt, arg.salt_size);
    }
    inode->verity_block_size = arg.block_size;
    inode->verity_active = true;
    return 0;
}
}  // namespace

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

}  // namespace fs
