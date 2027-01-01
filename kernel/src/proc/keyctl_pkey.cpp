#include <drivers/random.hpp>
#include <fs/keyring.hpp>
#include <lib/hash.hpp>
#include <lib/owner.hpp>
#include <lib/pkcs7.hpp>
#include <lib/string.hpp>
#include <proc/detail/keyctl_pkey.hpp>
#include <proc/detail/linux_io.hpp>
#include <proc/syscall.hpp>

namespace proc::linux_abi::detail {
namespace {
constexpr usize MINIOS_PROC_PKEY_INFO_BYTES = 128;
constexpr usize MINIOS_PROC_PKEY_PARAMS_RESERVED_WORDS = 7;
constexpr usize MINIOS_PROC_PKEY_QUERY_RESERVED_WORDS = 10;
constexpr usize MINIOS_PROC_PKEY_PARAMS_BYTES = 40;
constexpr usize MINIOS_PROC_PKEY_QUERY_BYTES = 56;
constexpr u32 MINIOS_PROC_PKEY_VERIFY_MASK = 0x08;
constexpr u32 MINIOS_PROC_PKEY_ENCRYPT_MASK = 0x01;
constexpr i64 MINIOS_PROC_PKEY_IO_ERROR = -5;
constexpr i64 MINIOS_PROC_PKEY_UNSUPPORTED_ERROR = -95;
constexpr i64 MINIOS_PROC_PKEY_REJECTED_ERROR = -129;
constexpr char MINIOS_PROC_PKEY_OPTION_SEPARATOR = ' ';
constexpr char MINIOS_PROC_PKEY_OPTION_TAB = '\t';
constexpr char MINIOS_PROC_PKEY_ENCODING_PREFIX[] = "enc=";
constexpr char MINIOS_PROC_PKEY_DIGEST_PREFIX[] = "hash=";

struct Parameters {
    i32 serial;
    u32 data_bytes;
    u32 second_bytes;
    u32 reserved[MINIOS_PROC_PKEY_PARAMS_RESERVED_WORDS];
};
struct Query {
    u32 operations;
    u32 key_bits;
    u16 data_bytes;
    u16 signature_bytes;
    u16 encrypted_bytes;
    u16 decrypted_bytes;
    u32 reserved[MINIOS_PROC_PKEY_QUERY_RESERVED_WORDS];
};
static_assert(sizeof(Parameters) == MINIOS_PROC_PKEY_PARAMS_BYTES);
static_assert(sizeof(Query) == MINIOS_PROC_PKEY_QUERY_BYTES);

struct Workspace {
    u8 certificate[fs::MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES];
    u8 data[lib::MINIOS_LIB_PKCS7_MESSAGE_LIMIT];
    u8 second[lib::MINIOS_LIB_PKCS7_SIGNATURE_LIMIT];
    ~Workspace() { lib::erase_bytes(this->data, sizeof(this->data)); }
};

struct EncodingName {
    const char* option;
    lib::PublicKeyEncoding value;
};
constexpr EncodingName MINIOS_PROC_PKEY_ENCODING_NAMES[] = {
    {"enc=pkcs1", lib::PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_PKCS1},
    {"enc=oaep", lib::PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_OAEP},
    {"enc=pss", lib::PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_PSS},
    {"enc=x962", lib::PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_X962},
    {"enc=raw", lib::PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_RAW},
};
struct DigestName {
    const char* option;
    usize bytes;
};
constexpr DigestName MINIOS_PROC_PKEY_DIGEST_NAMES[] = {
    {"hash=sha256", lib::MINIOS_LIB_HASH_SHA256_BYTES},
    {"hash=sha384", lib::MINIOS_LIB_HASH_SHA384_BYTES},
    {"hash=sha512", lib::MINIOS_LIB_HASH_SHA512_BYTES},
};

bool separator(char value) {
    return value == MINIOS_PROC_PKEY_OPTION_SEPARATOR || value == MINIOS_PROC_PKEY_OPTION_TAB;
}

bool parse_encoding(const char* token, lib::PublicKeyProfile& profile) {
    for (const auto& entry : MINIOS_PROC_PKEY_ENCODING_NAMES) {
        if (!strcmp(token, entry.option)) {
            profile.encoding = entry.value;
            return true;
        }
    }
    return false;
}

bool parse_hash(const char* token, lib::PublicKeyProfile& profile) {
    for (const auto& entry : MINIOS_PROC_PKEY_DIGEST_NAMES) {
        if (!strcmp(token, entry.option)) {
            profile.digest_bytes = entry.bytes;
            return true;
        }
    }
    return false;
}

i64 parse_profile(vaddr_t address, lib::PublicKeyProfile& profile) {
    char text[MINIOS_PROC_PKEY_INFO_BYTES]{};
    const auto error = copy_key_cstring(address, text, sizeof(text));
    if (error) {
        return error;
    }
    auto* token = text;
    auto encoding_seen = false;
    while (*token) {
        if (separator(*token)) {
            ++token;
            continue;
        }
        auto* const start = token;
        while (*token && !separator(*token)) {
            ++token;
        }
        if (*token) {
            *token = 0;
            ++token;
        }
        if (!strncmp(start, MINIOS_PROC_PKEY_ENCODING_PREFIX, sizeof(MINIOS_PROC_PKEY_ENCODING_PREFIX) - 1)) {
            if (encoding_seen || !start[sizeof(MINIOS_PROC_PKEY_ENCODING_PREFIX) - 1]) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            if (!parse_encoding(start, profile)) {
                return MINIOS_PROC_PKEY_UNSUPPORTED_ERROR;
            }
            encoding_seen = true;
            continue;
        }
        if (profile.digest_bytes ||
            strncmp(start, MINIOS_PROC_PKEY_DIGEST_PREFIX, sizeof(MINIOS_PROC_PKEY_DIGEST_PREFIX) - 1)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!start[sizeof(MINIOS_PROC_PKEY_DIGEST_PREFIX) - 1]) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!parse_hash(start, profile)) {
            return MINIOS_PROC_PKEY_UNSUPPORTED_ERROR;
        }
    }
    return 0;
}

i64 encrypt(Workspace& work, lib::Pkcs7Certificate certificate, lib::PublicKeyProfile profile,
            const lib::PublicKeyLimits& limits, const Parameters& params, vaddr_t data, vaddr_t output) {
    if (!limits.encrypted_bytes) {
        return MINIOS_PROC_PKEY_UNSUPPORTED_ERROR;
    }
    if (params.data_bytes > limits.plaintext_bytes || params.second_bytes < limits.encrypted_bytes) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (params.data_bytes && !syscall::copy_from_user(work.data, data, params.data_bytes)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!lib::rsa_encrypt(certificate, profile, work.data, params.data_bytes, work.second, sizeof(work.second),
                          drivers::random::fill)) {
        return MINIOS_PROC_PKEY_IO_ERROR;
    }
    if (!syscall::copy_to_user(output, work.second, limits.encrypted_bytes)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return limits.encrypted_bytes;
}

i64 verify(Workspace& work, lib::Pkcs7Certificate certificate, lib::PublicKeyProfile profile,
           const lib::PublicKeyLimits& limits, const Parameters& params, vaddr_t data, vaddr_t signature) {
    if (!limits.signature_bytes) {
        return MINIOS_PROC_PKEY_UNSUPPORTED_ERROR;
    }
    if (params.data_bytes > limits.data_bytes || params.second_bytes > limits.signature_bytes) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (profile.digest_bytes && params.data_bytes != profile.digest_bytes) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!params.second_bytes) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (params.data_bytes && !syscall::copy_from_user(work.data, data, params.data_bytes)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!syscall::copy_from_user(work.second, signature, params.second_bytes)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    const auto valid =
        lib::verify_signature(certificate, profile, work.data, params.data_bytes, work.second, params.second_bytes);
    return valid ? 0 : MINIOS_PROC_PKEY_REJECTED_ERROR;
}
}  // namespace

i64 pkey_call(sched::Task& task, u64 option, u64 arg2, u64 arg3, u64 arg4, u64 arg5) {
    const auto query = option == MINIOS_PROC_KEYCTL_PKEY_QUERY;
    Parameters params{};
    if (query) {
        if (arg3) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        params.serial = static_cast<i32>(arg2);
    } else {
        if (option != MINIOS_PROC_KEYCTL_PKEY_VERIFY && option != MINIOS_PROC_KEYCTL_PKEY_ENCRYPT) {
            return MINIOS_PROC_PKEY_UNSUPPORTED_ERROR;
        }
        if (!syscall::copy_from_user(&params, arg2, sizeof(params))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    lib::PublicKeyProfile profile{};
    const auto error = parse_profile(query ? arg4 : arg3, profile);
    if (error) {
        return error;
    }
    const lib::ScopedOwner<Workspace> work(new Workspace{});
    if (!work) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto bytes = fs::keyring_certificate(task, params.serial, work->certificate);
    if (bytes < 0) {
        return bytes;
    }
    const lib::Pkcs7Certificate certificate{work->certificate, static_cast<usize>(bytes)};
    lib::PublicKeyLimits limits{};
    if (!lib::public_key_limits(certificate, profile, limits)) {
        return MINIOS_PROC_PKEY_UNSUPPORTED_ERROR;
    }
    if (option == MINIOS_PROC_KEYCTL_PKEY_ENCRYPT) {
        return encrypt(*work, certificate, profile, limits, params, arg4, arg5);
    }
    if (!query) {
        return verify(*work, certificate, profile, limits, params, arg4, arg5);
    }
    const auto mask = limits.encrypted_bytes ? MINIOS_PROC_PKEY_ENCRYPT_MASK : MINIOS_PROC_PKEY_VERIFY_MASK;
    const Query result{mask,
                       limits.key_bits,
                       limits.data_bytes,
                       limits.signature_bytes,
                       limits.encrypted_bytes,
                       limits.plaintext_bytes,
                       {}};
    return syscall::copy_to_user(arg5, &result, sizeof(result)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
}
}  // namespace proc::linux_abi::detail
