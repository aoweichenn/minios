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

// 校验 DER X.509 证书并确认包含可用的 RSA 公钥。
[[nodiscard]] bool pkcs7_validate_certificate(const u8* der, usize size);
// 验证分离式 DER PKCS#7 SignedData（RSA PKCS#1 v1.5 + SHA-256/SHA-512）对 content 的签名。
// 证书为可信集合，签名内的签署证书须与其中某个证书的公钥标识一致。
[[nodiscard]] Pkcs7Result pkcs7_verify_detached(const u8* content, usize content_size, const u8* signature,
                                                usize signature_size, const Pkcs7Certificate* trusted,
                                                usize trusted_count);

}  // namespace lib
