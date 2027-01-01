#pragma once

#include <lib/types.hpp>

namespace lib {

constexpr usize MINIOS_LIB_PKCS7_MAX_CERT_BYTES = 2048;

struct Pkcs7Certificate {
    const u8* der = nullptr;
    usize size = 0;
};

enum class Pkcs7Result : i32 {
    MINIOS_LIB_PKCS7_RESULT_OK = 0,
    MINIOS_LIB_PKCS7_RESULT_MALFORMED = -1,
    MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED = -2,
    MINIOS_LIB_PKCS7_RESULT_UNKNOWN_KEY = -3,
    MINIOS_LIB_PKCS7_RESULT_BAD_SIGNATURE = -4,
};

// These operations borrow a DER X.509 public certificate. They do not
// establish a trust chain. No global state or allocation. Key sizes are
// bounded by the certificate parser; Ed25519 takes a message, other signature
// schemes take one complete precomputed digest. PSS uses a digest-sized salt.
enum class PublicKeyEncoding : u8 {
    MINIOS_LIB_PKCS7_ENCODING_PKCS1,
    MINIOS_LIB_PKCS7_ENCODING_OAEP,
    MINIOS_LIB_PKCS7_ENCODING_PSS,
    MINIOS_LIB_PKCS7_ENCODING_X962,
    MINIOS_LIB_PKCS7_ENCODING_RAW,
};
struct PublicKeyProfile {
    PublicKeyEncoding encoding = PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_RAW;
    usize digest_bytes = 0;
};
struct PublicKeyLimits {
    u32 key_bits = 0;
    u16 data_bytes = 0;
    u16 signature_bytes = 0;
    u16 encrypted_bytes = 0;
    u16 plaintext_bytes = 0;
};
constexpr usize MINIOS_LIB_PKCS7_MESSAGE_LIMIT = 4096;
constexpr usize MINIOS_LIB_PKCS7_SIGNATURE_LIMIT = 512;
[[nodiscard]] bool public_key_limits(Pkcs7Certificate certificate, PublicKeyProfile profile, PublicKeyLimits& out);
[[nodiscard]] bool verify_signature(Pkcs7Certificate certificate, PublicKeyProfile profile, const u8* data,
                                    usize length, const u8* signature, usize signature_bytes);

// RSAES-OAEP with SHA-256, MGF1-SHA256 and empty label, or RSAES-PKCS1-v1_5
// for compatibility. The caller supplies a CSPRNG accepting up to 64 bytes
// per call. Writes exactly encrypted_bytes on success, nothing on failure.
using EncryptionRandom = bool (*)(u8*, usize);
[[nodiscard]] bool rsa_encrypt(Pkcs7Certificate certificate, PublicKeyProfile profile, const u8* data, usize length,
                               u8* ciphertext, usize capacity, EncryptionRandom random);

// 校验 DER X.509 证书结构和公钥格式。
[[nodiscard]] bool pkcs7_validate_certificate(const u8* der, usize size);
// 验证分离式 DER PKCS#7 SignedData（RSA PKCS#1 v1.5 + SHA-256/SHA-512）对 content 的签名。
// 证书为可信集合，签名内的签署证书须与其中某个证书的公钥标识一致。
[[nodiscard]] Pkcs7Result pkcs7_verify_detached(const u8* content, usize content_size, const u8* signature,
                                                usize signature_size, const Pkcs7Certificate* trusted,
                                                usize trusted_count);

}  // namespace lib
