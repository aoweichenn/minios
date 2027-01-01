#include <lib/hash.hpp>
#include <lib/pkcs7.hpp>
#include <lib/string.hpp>

namespace lib {
namespace {

constexpr u8 MINIOS_LIB_PKCS7_TAG_INTEGER = 0x02;
constexpr u8 MINIOS_LIB_PKCS7_TAG_BIT_STRING = 0x03;
constexpr u8 MINIOS_LIB_PKCS7_TAG_OCTET_STRING = 0x04;
constexpr u8 MINIOS_LIB_PKCS7_TAG_NULL = 0x05;
constexpr u8 MINIOS_LIB_PKCS7_TAG_OID = 0x06;
constexpr u8 MINIOS_LIB_PKCS7_TAG_SEQUENCE = 0x30;
constexpr u8 MINIOS_LIB_PKCS7_TAG_SET = 0x31;
constexpr u8 MINIOS_LIB_PKCS7_TAG_CONTEXT_0 = 0xa0;
constexpr u8 MINIOS_LIB_PKCS7_TAG_CONTEXT_1 = 0xa1;
constexpr u8 MINIOS_LIB_PKCS7_TAG_CONTEXT_2 = 0xa2;
constexpr u8 MINIOS_LIB_PKCS7_TAG_CONTEXT_3 = 0xa3;
constexpr u8 MINIOS_LIB_PKCS7_TAG_SET_REPLACEMENT = 0x31;
constexpr u8 MINIOS_LIB_PKCS7_HIGH_TAG_MASK = 0x1f;
constexpr u8 MINIOS_LIB_PKCS7_LENGTH_LONG_FLAG = 0x80;
constexpr u8 MINIOS_LIB_PKCS7_LENGTH_LOW_MASK = 0x7f;
constexpr u8 MINIOS_LIB_PKCS7_TAG_BOOLEAN = 0x01;
constexpr u8 MINIOS_LIB_PKCS7_TAG_UTC_TIME = 0x17;
constexpr u8 MINIOS_LIB_PKCS7_TAG_GENERALIZED_TIME = 0x18;
constexpr u8 MINIOS_LIB_PKCS7_OID_BASIC_CONSTRAINTS[] = {0x55, 0x1d, 0x13};
constexpr i32 MINIOS_LIB_PKCS7_CERT_PATH_LEN_UNLIMITED = -1;
constexpr usize MINIOS_LIB_PKCS7_MAX_CHAIN_DEPTH = 16;
constexpr usize MINIOS_LIB_PKCS7_LENGTH_MAX_BYTES = 4;
constexpr usize MINIOS_LIB_PKCS7_HASH_SHA256_BYTES = 32;
constexpr usize MINIOS_LIB_PKCS7_HASH_SHA512_BYTES = 64;
constexpr usize MINIOS_LIB_PKCS7_MAX_HASH_BYTES = MINIOS_LIB_PKCS7_HASH_SHA512_BYTES;
constexpr usize MINIOS_LIB_PKCS7_MAX_INCLUDED_CERTS = 8;
constexpr usize MINIOS_LIB_PKCS7_MAX_INCLUDED_CRLS = 8;
constexpr usize MINIOS_LIB_PKCS7_MAX_TRUSTED_CERTS = 16;
constexpr usize MINIOS_LIB_PKCS7_RSA_MAX_BITS = 4096;
constexpr usize MINIOS_LIB_PKCS7_RSA_MIN_BITS = 1024;
constexpr usize MINIOS_LIB_PKCS7_RSA_LIMB_BITS = 32;
constexpr usize MINIOS_LIB_PKCS7_RSA_MAX_LIMBS = MINIOS_LIB_PKCS7_RSA_MAX_BITS / MINIOS_LIB_PKCS7_RSA_LIMB_BITS;
constexpr usize MINIOS_LIB_PKCS7_RSA_MAX_EXPONENT_BYTES = 8;
constexpr u64 MINIOS_LIB_PKCS7_RSA_PUBLIC_EXPONENT_MIN = 3;
constexpr u8 MINIOS_LIB_PKCS7_RSA_EM_PADDING_BYTE = 0xff;
constexpr usize MINIOS_LIB_PKCS7_RSA_EM_MIN_PADDING = 8;
constexpr usize MINIOS_LIB_PKCS7_SHA256_DIGEST_INFO_BYTES = 19;
constexpr usize MINIOS_LIB_PKCS7_SHA512_DIGEST_INFO_BYTES = 19;
constexpr u8 MINIOS_LIB_PKCS7_SHA256_DIGEST_INFO[MINIOS_LIB_PKCS7_SHA256_DIGEST_INFO_BYTES] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
};
constexpr u8 MINIOS_LIB_PKCS7_SHA512_DIGEST_INFO[MINIOS_LIB_PKCS7_SHA512_DIGEST_INFO_BYTES] = {
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
};

constexpr u8 MINIOS_LIB_PKCS7_OID_RSA_ENCRYPTION[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
constexpr u8 MINIOS_LIB_PKCS7_OID_SHA256_WITH_RSA[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b};
constexpr u8 MINIOS_LIB_PKCS7_OID_SHA512_WITH_RSA[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d};
constexpr u8 MINIOS_LIB_PKCS7_OID_SHA256[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
constexpr u8 MINIOS_LIB_PKCS7_OID_SHA512[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03};
constexpr u8 MINIOS_LIB_PKCS7_OID_SIGNED_DATA[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02};
constexpr u8 MINIOS_LIB_PKCS7_OID_DATA[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01};
constexpr u8 MINIOS_LIB_PKCS7_OID_MESSAGE_DIGEST[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04};
constexpr u8 MINIOS_LIB_PKCS7_OID_CONTENT_TYPE[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03};
constexpr u8 MINIOS_LIB_PKCS7_OID_EC_PUBLIC_KEY[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
constexpr u8 MINIOS_LIB_PKCS7_OID_PRIME256V1[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP384R1[] = {0x2b, 0x81, 0x04, 0x00, 0x22};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP521R1[] = {0x2b, 0x81, 0x04, 0x00, 0x23};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP256K1[] = {0x2b, 0x81, 0x04, 0x00, 0x0a};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP256R1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP384R1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP512R1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP160R1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x01};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP192R1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x03};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP224R1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x05};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP320R1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x09};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP160T1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x02};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP192T1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x04};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP224T1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x06};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP256T1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x08};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP320T1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0a};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP384T1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0c};
constexpr u8 MINIOS_LIB_PKCS7_OID_BRAINPOOLP512T1[] = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0e};
constexpr u8 MINIOS_LIB_PKCS7_OID_PRIME192V1[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x01};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP192K1[] = {0x2b, 0x81, 0x04, 0x00, 0x1f};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP224R1[] = {0x2b, 0x81, 0x04, 0x00, 0x21};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP224K1[] = {0x2b, 0x81, 0x04, 0x00, 0x20};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP112R1[] = {0x2b, 0x81, 0x04, 0x00, 0x06};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP112R2[] = {0x2b, 0x81, 0x04, 0x00, 0x07};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP128R1[] = {0x2b, 0x81, 0x04, 0x00, 0x1c};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP128R2[] = {0x2b, 0x81, 0x04, 0x00, 0x1d};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP160K1[] = {0x2b, 0x81, 0x04, 0x00, 0x09};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP160R1[] = {0x2b, 0x81, 0x04, 0x00, 0x08};
constexpr u8 MINIOS_LIB_PKCS7_OID_SECP160R2[] = {0x2b, 0x81, 0x04, 0x00, 0x1e};
constexpr u8 MINIOS_LIB_PKCS7_OID_PRIME192V2[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x02};
constexpr u8 MINIOS_LIB_PKCS7_OID_PRIME192V3[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x03};
constexpr u8 MINIOS_LIB_PKCS7_OID_PRIME239V1[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x04};
constexpr u8 MINIOS_LIB_PKCS7_OID_PRIME239V2[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x05};
constexpr u8 MINIOS_LIB_PKCS7_OID_PRIME239V3[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x06};
constexpr u8 MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA256[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
constexpr u8 MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA512[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04};
constexpr u8 MINIOS_LIB_PKCS7_OID_RSASSA_PSS[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a};
constexpr u8 MINIOS_LIB_PKCS7_OID_MGF1[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08};
constexpr u8 MINIOS_LIB_PKCS7_OID_ED25519[] = {0x2b, 0x65, 0x70};
constexpr usize MINIOS_LIB_PKCS7_ED25519_LIMBS = 8;
constexpr usize MINIOS_LIB_PKCS7_ED25519_KEY_BYTES = 32;
constexpr usize MINIOS_LIB_PKCS7_ED25519_SIGNATURE_BYTES = 64;
constexpr usize MINIOS_LIB_PKCS7_ED25519_HASH_LIMBS = 16;
constexpr u32 MINIOS_LIB_PKCS7_ED25519_PRIME[8] = {0xffffffedU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
                                                   0xffffffffU, 0xffffffffU, 0xffffffffU, 0x7fffffffU};
constexpr u32 MINIOS_LIB_PKCS7_ED25519_D[8] = {0x135978a3U, 0x75eb4dcaU, 0x4141d8abU, 0x00700a4dU,
                                               0x7779e898U, 0x8cc74079U, 0x2b6ffe73U, 0x52036ceeU};
constexpr u32 MINIOS_LIB_PKCS7_ED25519_SQRT_M1[8] = {0x4a0ea0b0U, 0xc4ee1b27U, 0xad2fe478U, 0x2f431806U,
                                                     0x3dfbd7a7U, 0x2b4d0099U, 0x4fc1df0bU, 0x2b832480U};
constexpr u32 MINIOS_LIB_PKCS7_ED25519_ORDER[8] = {0x5cf5d3edU, 0x5812631aU, 0xa2f79cd6U, 0x14def9deU,
                                                   0x00000000U, 0x00000000U, 0x00000000U, 0x10000000U};
constexpr u32 MINIOS_LIB_PKCS7_ED25519_BX[8] = {0x8f25d51aU, 0xc9562d60U, 0x9525a7b2U, 0x692cc760U,
                                                0xfdd6dc5cU, 0xc0a4e231U, 0xcd6e53feU, 0x216936d3U};
constexpr u32 MINIOS_LIB_PKCS7_ED25519_BY[8] = {0x66666658U, 0x66666666U, 0x66666666U, 0x66666666U,
                                                0x66666666U, 0x66666666U, 0x66666666U, 0x66666666U};
constexpr u32 MINIOS_LIB_PKCS7_ED25519_SQRT_EXP[8] = {0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
                                                      0xffffffffU, 0xffffffffU, 0xffffffffU, 0x0fffffffU};
constexpr u32 MINIOS_LIB_PKCS7_PSS_DEFAULT_SALT_LENGTH = 20;
constexpr u32 MINIOS_LIB_PKCS7_PSS_TRAILER_FIELD = 1;
constexpr u8 MINIOS_LIB_PKCS7_PSS_TRAILER_BYTE = 0xbc;
constexpr usize MINIOS_LIB_PKCS7_EC_MAX_LIMBS = 17;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP160_ORDER_LIMBS = 6;
constexpr usize MINIOS_LIB_PKCS7_EC_P256_LIMBS = 8;
constexpr usize MINIOS_LIB_PKCS7_EC_P384_LIMBS = 12;
constexpr usize MINIOS_LIB_PKCS7_EC_P521_LIMBS = 17;
constexpr usize MINIOS_LIB_PKCS7_EC_P256_COORD_BYTES = 32;
constexpr usize MINIOS_LIB_PKCS7_EC_P384_COORD_BYTES = 48;
constexpr usize MINIOS_LIB_PKCS7_EC_P521_COORD_BYTES = 66;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP256K1_LIMBS = 8;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP256K1_COORD_BYTES = 32;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP256R1_LIMBS = 8;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP384R1_LIMBS = 12;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP256R1_COORD_BYTES = 32;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP384R1_COORD_BYTES = 48;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP512R1_LIMBS = 16;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP512R1_COORD_BYTES = 64;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP160R1_LIMBS = 5;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP160R1_COORD_BYTES = 20;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP192R1_LIMBS = 6;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP192R1_COORD_BYTES = 24;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP224R1_LIMBS = 7;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP224R1_COORD_BYTES = 28;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP320R1_LIMBS = 10;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP320R1_COORD_BYTES = 40;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP160T1_LIMBS = 5;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP160T1_COORD_BYTES = 20;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP192T1_LIMBS = 6;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP192T1_COORD_BYTES = 24;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP224T1_LIMBS = 7;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP224T1_COORD_BYTES = 28;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP256T1_LIMBS = 8;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP256T1_COORD_BYTES = 32;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP320T1_LIMBS = 10;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP320T1_COORD_BYTES = 40;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP384T1_LIMBS = 12;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP384T1_COORD_BYTES = 48;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP512T1_LIMBS = 16;
constexpr usize MINIOS_LIB_PKCS7_EC_BRAINPOOLP512T1_COORD_BYTES = 64;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME192V1_LIMBS = 6;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME192V1_COORD_BYTES = 24;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP192K1_LIMBS = 6;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP192K1_COORD_BYTES = 24;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP224R1_LIMBS = 7;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP224R1_COORD_BYTES = 28;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP224K1_LIMBS = 7;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP224K1_COORD_BYTES = 28;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP224K1_ORDER_LIMBS = 8;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP112R1_LIMBS = 4;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP112R1_COORD_BYTES = 14;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP112R2_LIMBS = 4;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP112R2_COORD_BYTES = 14;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP128R1_LIMBS = 4;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP128R1_COORD_BYTES = 16;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP128R2_LIMBS = 4;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP128R2_COORD_BYTES = 16;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP160K1_LIMBS = 5;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP160K1_COORD_BYTES = 20;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP160R1_LIMBS = 5;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP160R1_COORD_BYTES = 20;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP160R2_LIMBS = 5;
constexpr usize MINIOS_LIB_PKCS7_EC_SECP160R2_COORD_BYTES = 20;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME192V2_LIMBS = 6;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME192V2_COORD_BYTES = 24;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME192V3_LIMBS = 6;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME192V3_COORD_BYTES = 24;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME239V1_LIMBS = 8;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME239V1_COORD_BYTES = 30;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME239V2_LIMBS = 8;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME239V2_COORD_BYTES = 30;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME239V3_LIMBS = 8;
constexpr usize MINIOS_LIB_PKCS7_EC_PRIME239V3_COORD_BYTES = 30;
constexpr usize MINIOS_LIB_PKCS7_EC_UNCOMPRESSED_PREFIX = 0x04;
constexpr usize MINIOS_LIB_PKCS7_EC_COMPRESSED_EVEN_PREFIX = 0x02;
constexpr usize MINIOS_LIB_PKCS7_EC_COMPRESSED_ODD_PREFIX = 0x03;
constexpr u32 MINIOS_LIB_PKCS7_EC_SQRT_DIVISOR_SHIFT = 2;
constexpr u32 MINIOS_LIB_PKCS7_EC_PRIME_MOD4_MASK = 3U;
constexpr u32 MINIOS_LIB_PKCS7_EC_PRIME_MOD4_ONE = 1U;
constexpr u32 MINIOS_LIB_PKCS7_EC_BITS_PER_LIMB = 32U;
constexpr u32 MINIOS_LIB_PKCS7_EC_TONELLI_ATTEMPT_LIMIT = 64U;
constexpr u32 MINIOS_LIB_PKCS7_EC_TONELLI_FIRST_NON_RESIDUE = 2U;
constexpr u32 MINIOS_LIB_PKCS7_EC_ONE[MINIOS_LIB_PKCS7_EC_MAX_LIMBS] = {1};
constexpr u32 MINIOS_LIB_PKCS7_PRIME256V1_PRIME[8] = {0xffffffffU, 0xffffffffU, 0xffffffffU, 0x00000000U,
                                                      0x00000000U, 0x00000000U, 0x00000001U, 0xffffffffU};
constexpr u32 MINIOS_LIB_PKCS7_PRIME256V1_A[8] = {0xfffffffcU, 0xffffffffU, 0xffffffffU, 0x00000000U,
                                                  0x00000000U, 0x00000000U, 0x00000001U, 0xffffffffU};
constexpr u32 MINIOS_LIB_PKCS7_PRIME256V1_B[8] = {0x27d2604bU, 0x3bce3c3eU, 0xcc53b0f6U, 0x651d06b0U,
                                                  0x769886bcU, 0xb3ebbd55U, 0xaa3a93e7U, 0x5ac635d8U};
constexpr u32 MINIOS_LIB_PKCS7_PRIME256V1_ORDER[8] = {0xfc632551U, 0xf3b9cac2U, 0xa7179e84U, 0xbce6faadU,
                                                      0xffffffffU, 0xffffffffU, 0x00000000U, 0xffffffffU};
constexpr u32 MINIOS_LIB_PKCS7_PRIME256V1_GX[8] = {0xd898c296U, 0xf4a13945U, 0x2deb33a0U, 0x77037d81U,
                                                   0x63a440f2U, 0xf8bce6e5U, 0xe12c4247U, 0x6b17d1f2U};
constexpr u32 MINIOS_LIB_PKCS7_PRIME256V1_GY[8] = {0x37bf51f5U, 0xcbb64068U, 0x6b315eceU, 0x2bce3357U,
                                                   0x7c0f9e16U, 0x8ee7eb4aU, 0xfe1a7f9bU, 0x4fe342e2U};
constexpr u32 MINIOS_LIB_PKCS7_SECP384R1_PRIME[12] = {0xffffffffU, 0x00000000U, 0x00000000U, 0xffffffffU,
                                                      0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
                                                      0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU};
constexpr u32 MINIOS_LIB_PKCS7_SECP384R1_A[12] = {0xfffffffcU, 0x00000000U, 0x00000000U, 0xffffffffU,
                                                  0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
                                                  0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU};
constexpr u32 MINIOS_LIB_PKCS7_SECP384R1_B[12] = {0xd3ec2aefU, 0x2a85c8edU, 0x8a2ed19dU, 0xc656398dU,
                                                  0x5013875aU, 0x0314088fU, 0xfe814112U, 0x181d9c6eU,
                                                  0xe3f82d19U, 0x988e056bU, 0xe23ee7e4U, 0xb3312fa7U};
constexpr u32 MINIOS_LIB_PKCS7_SECP384R1_ORDER[12] = {0xccc52973U, 0xecec196aU, 0x48b0a77aU, 0x581a0db2U,
                                                      0xf4372ddfU, 0xc7634d81U, 0xffffffffU, 0xffffffffU,
                                                      0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU};
constexpr u32 MINIOS_LIB_PKCS7_SECP384R1_GX[12] = {0x72760ab7U, 0x3a545e38U, 0xbf55296cU, 0x5502f25dU,
                                                   0x82542a38U, 0x59f741e0U, 0x8ba79b98U, 0x6e1d3b62U,
                                                   0xf320ad74U, 0x8eb1c71eU, 0xbe8b0537U, 0xaa87ca22U};
constexpr u32 MINIOS_LIB_PKCS7_SECP384R1_GY[12] = {0x90ea0e5fU, 0x7a431d7cU, 0x1d7e819dU, 0x0a60b1ceU,
                                                   0xb5f0b8c0U, 0xe9da3113U, 0x289a147cU, 0xf8f41dbdU,
                                                   0x9292dc29U, 0x5d9e98bfU, 0x96262c6fU, 0x3617de4aU};
constexpr u32 MINIOS_LIB_PKCS7_SECP521R1_PRIME[17] = {
    0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
    0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0x000001ffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP521R1_A[17] = {
    0xfffffffcU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
    0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0x000001ffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP521R1_B[17] = {
    0x6b503f00U, 0xef451fd4U, 0x3d2c34f1U, 0x3573df88U, 0x3bb1bf07U, 0x1652c0bdU, 0xec7e937bU, 0x56193951U, 0x8ef109e1U,
    0xb8b48991U, 0x99b315f3U, 0xa2da725bU, 0xb68540eeU, 0x929a21a0U, 0x8e1c9a1fU, 0x953eb961U, 0x00000051U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP521R1_ORDER[17] = {
    0x91386409U, 0xbb6fb71eU, 0x899c47aeU, 0x3bb5c9b8U, 0xf709a5d0U, 0x7fcc0148U, 0xbf2f966bU, 0x51868783U, 0xfffffffaU,
    0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0x000001ffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP521R1_GX[17] = {
    0xc2e5bd66U, 0xf97e7e31U, 0x856a429bU, 0x3348b3c1U, 0xa2ffa8deU, 0xfe1dc127U, 0xefe75928U, 0xa14b5e77U, 0x6b4d3dbaU,
    0xf828af60U, 0x053fb521U, 0x9c648139U, 0x2395b442U, 0x9e3ecb66U, 0x0404e9cdU, 0x858e06b7U, 0x000000c6U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP521R1_GY[17] = {
    0x9fd16650U, 0x88be9476U, 0xa272c240U, 0x353c7086U, 0x3fad0761U, 0xc550b901U, 0x5ef42640U, 0x97ee7299U, 0x273e662cU,
    0x17afbd17U, 0x579b4468U, 0x98f54449U, 0x2c7d1bd9U, 0x5c8a5fb4U, 0x9a3bc004U, 0x39296a78U, 0x00000118U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP256K1_PRIME[8] = {
    0xfffffc2fU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP256K1_A[8] = {0, 0, 0, 0, 0, 0, 0, 0};
constexpr u32 MINIOS_LIB_PKCS7_SECP256K1_B[8] = {7, 0, 0, 0, 0, 0, 0, 0};
constexpr u32 MINIOS_LIB_PKCS7_SECP256K1_ORDER[8] = {
    0xd0364141U, 0xbfd25e8cU, 0xaf48a03bU, 0xbaaedce6U, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP256K1_GX[8] = {
    0x16f81798U, 0x59f2815bU, 0x2dce28d9U, 0x029bfcdbU, 0xce870b07U, 0x55a06295U, 0xf9dcbbacU, 0x79be667eU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP256K1_GY[8] = {
    0xfb10d4b8U, 0x9c47d08fU, 0xa6855419U, 0xfd17b448U, 0x0e1108a8U, 0x5da4fbfcU, 0x26a3c465U, 0x483ada77U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256R1_PRIME[8] = {
    0x1f6e5377U, 0x2013481dU, 0xd5262028U, 0x6e3bf623U, 0x9d838d72U, 0x3e660a90U, 0xa1eea9bcU, 0xa9fb57dbU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256R1_A[8] = {
    0xf330b5d9U, 0xe94a4b44U, 0x26dc5c6cU, 0xfb8055c1U, 0x417affe7U, 0xeef67530U, 0xfc2c3057U, 0x7d5a0975U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256R1_B[8] = {
    0xff8c07b6U, 0x6bccdc18U, 0x5cf7e1ceU, 0x95841629U, 0xbbd77cbfU, 0xf330b5d9U, 0xe94a4b44U, 0x26dc5c6cU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256R1_ORDER[8] = {
    0x974856a7U, 0x901e0e82U, 0xb561a6f7U, 0x8c397aa3U, 0x9d838d71U, 0x3e660a90U, 0xa1eea9bcU, 0xa9fb57dbU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256R1_GX[8] = {
    0x9ace3262U, 0x3a4453bdU, 0xe3bd23c2U, 0xb9de27e1U, 0xfc81b7afU, 0x2c4b482fU, 0xcb7e57cbU, 0x8bd2aeb9U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256R1_GY[8] = {
    0x2f046997U, 0x5c1d54c7U, 0x2ded8e54U, 0xc2774513U, 0x14611dc9U, 0x97f8461aU, 0xc3dac4fdU, 0x547ef835U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384R1_PRIME[12] = {
    0x3107ec53U, 0x87470013U, 0x901d1a71U, 0xacd3a729U, 0x7fb71123U, 0x12b1da19U,
    0xed5456b4U, 0x152f7109U, 0x50e641dfU, 0x0f5d6f7eU, 0xa3386d28U, 0x8cb91e82U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384R1_A[12] = {
    0x22ce2826U, 0x04a8c7ddU, 0x503ad4ebU, 0x8aa5814aU, 0xba91f90fU, 0x139165efU,
    0x4fb22787U, 0xc2bea28eU, 0xce05afa0U, 0x3c72080aU, 0x3d8c150cU, 0x7bc382c6U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384R1_B[12] = {
    0xfa504c11U, 0x3ab78696U, 0x95dbc994U, 0x7cb43902U, 0x3eeb62d5U, 0x2e880ea5U,
    0x07dcd2a6U, 0x2fb77de1U, 0x16f0447cU, 0x8b39b554U, 0x22ce2826U, 0x04a8c7ddU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384R1_ORDER[12] = {
    0xe9046565U, 0x3b883202U, 0x6b7fc310U, 0xcf3ab6afU, 0xac0425a7U, 0x1f166e6cU,
    0xed5456b3U, 0x152f7109U, 0x50e641dfU, 0x0f5d6f7eU, 0xa3386d28U, 0x8cb91e82U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384R1_GX[12] = {
    0x47d4af1eU, 0xef87b2e2U, 0x36d646aaU, 0xe826e034U, 0x0cbd10e8U, 0xdb7fcafeU,
    0x7ef14fe3U, 0x8847a3e7U, 0xb7c13f6bU, 0xa2a63a81U, 0x68cf45ffU, 0x1d1c64f0U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384R1_GY[12] = {
    0x263c5315U, 0x42820341U, 0x77918111U, 0x0e464621U, 0xf9912928U, 0xe19c054fU,
    0xfeec5864U, 0x62b70b29U, 0x95cfd552U, 0x5cb1eb8eU, 0x20f9c2a4U, 0x8abe1d75U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512R1_PRIME[16] = {
    0x583a48f3U, 0x28aa6056U, 0x2d82c685U, 0x2881ff2fU, 0xe6a380e6U, 0xaecda12aU, 0x9bc66842U, 0x7d4d9b00U,
    0x70330871U, 0xd6639ccaU, 0xb3c9d20eU, 0xcb308db3U, 0x33c9fc07U, 0x3fd4e6aeU, 0xdbe9c48bU, 0xaadd9db8U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512R1_A[16] = {
    0x77fc94caU, 0xe7c1ac4dU, 0x2bf2c7b9U, 0x7f1117a7U, 0x8b9ac8b5U, 0x0a2ef1c9U, 0xa8253aa1U, 0x2ded5d5aU,
    0xea9863bcU, 0xa83441caU, 0x3df91610U, 0x94cbdd8dU, 0xac234cc5U, 0xe2327145U, 0x8b603b89U, 0x7830a331U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512R1_B[16] = {
    0x8016f723U, 0x2809bd63U, 0x5ebae5ddU, 0x984050b7U, 0xdc083e67U, 0x77fc94caU, 0xe7c1ac4dU, 0x2bf2c7b9U,
    0x7f1117a7U, 0x8b9ac8b5U, 0x0a2ef1c9U, 0xa8253aa1U, 0x2ded5d5aU, 0xea9863bcU, 0xa83441caU, 0x3df91610U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512R1_ORDER[16] = {
    0x9ca90069U, 0xb5879682U, 0x085ddaddU, 0x1db1d381U, 0x7fac1047U, 0x41866119U, 0x4ca92619U, 0x553e5c41U,
    0x70330870U, 0xd6639ccaU, 0xb3c9d20eU, 0xcb308db3U, 0x33c9fc07U, 0x3fd4e6aeU, 0xdbe9c48bU, 0xaadd9db8U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512R1_GX[16] = {
    0xbcb9f822U, 0x8b352209U, 0x406a5e68U, 0x7c6d5047U, 0x93b97d5fU, 0x50d1687bU, 0xe2d0d48dU, 0xff3b1f78U,
    0xf4d0098eU, 0xb43b62eeU, 0xb5d916c1U, 0x85ed9f70U, 0x9c4c6a93U, 0x5a21322eU, 0xd82ed964U, 0x81aee4bdU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512R1_GY[16] = {
    0x3ad80892U, 0x78cd1e0fU, 0xa8f05406U, 0xd1ca2b2fU, 0x8a2763aeU, 0x5bca4bd8U, 0x4a5f485eU, 0xb2dcde49U,
    0x881f8111U, 0xa000c55bU, 0x24a57b1aU, 0xf209f700U, 0xcf7822fdU, 0xc0eabfa9U, 0x566332ecU, 0x7dde385dU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160R1_PRIME[5] = {
    0x9515620fU, 0x95b3d813U, 0x60dfc7adU, 0x737059dcU, 0xe95e4a5fU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160R1_A[5] = {
    0xe8f7c300U, 0xda745d97U, 0xe2be61baU, 0xa280eb74U, 0x340e7be2U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160R1_B[5] = {
    0xd8675e58U, 0xbdec95c8U, 0x134faa2dU, 0x95423412U, 0x1e589a85U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160R1_ORDER[5] = {
    0x9e60fc09U, 0xd4502940U, 0x60df5991U, 0x737059dcU, 0xe95e4a5fU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160R1_GX[5] = {
    0xbdbcdbc3U, 0x31eb5af7U, 0x62938c46U, 0xea3f6a4fU, 0xbed5af16U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160R1_GY[5] = {
    0x16da6321U, 0x669c9763U, 0x38f94741U, 0x7a1a8ec3U, 0x1667cb47U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192R1_PRIME[6] = {
    0xe1a86297U, 0x8fce476dU, 0x93d18db7U, 0xa7a34630U, 0x932a36cdU, 0xc302f41dU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192R1_A[6] = {
    0xc69a28efU, 0xcae040e5U, 0xfe8685c1U, 0x9c39c031U, 0x76b1e0e1U, 0x6a911740U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192R1_B[6] = {
    0x6fbf25c9U, 0xca7ef414U, 0x4f4496bcU, 0xdc721d04U, 0x7c28cca3U, 0x469a28efU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192R1_ORDER[6] = {
    0x9ac4acc1U, 0x5be8f102U, 0x9e9e916bU, 0xa7a3462fU, 0x932a36cdU, 0xc302f41dU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192R1_GX[6] = {
    0x53375fd6U, 0x0a2f5c48U, 0x6cb0f090U, 0x53b033c5U, 0xaab6a487U, 0xc0a0647eU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192R1_GY[6] = {
    0xfa299b8fU, 0xe6773fa2U, 0xc1490002U, 0x8b5f4828U, 0x6abd5bb8U, 0x14b69086U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224R1_PRIME[7] = {
    0x7ec8c0ffU, 0x97da89f5U, 0xb09f0757U, 0x75d1d787U, 0x2a183025U, 0x26436686U, 0xd7c134aaU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224R1_A[7] = {
    0xcad29f43U, 0xb0042a59U, 0x4e182ad8U, 0xc1530b51U, 0x299803a6U, 0xa9ce6c1cU, 0x68a5e62cU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224R1_B[7] = {
    0x386c400bU, 0x66dbb372U, 0x3e2135d2U, 0xa92369e3U, 0x870713b1U, 0xcfe44138U, 0x2580f63cU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224R1_ORDER[7] = {
    0xa5a7939fU, 0x6ddebca3U, 0xd116bc4bU, 0x75d0fb98U, 0x2a183025U, 0x26436686U, 0xd7c134aaU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224R1_GX[7] = {
    0xee12c07dU, 0x4c1e6efdU, 0x9e4ce317U, 0xa87dc68cU, 0x340823b2U, 0x2c7e5cf4U, 0x0d9029adU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224R1_GY[7] = {
    0x761402cdU, 0xcaa3f6d3U, 0x354b9e99U, 0x4ecdac24U, 0x24c6b89eU, 0x72c0726fU, 0x58aa56f7U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320R1_PRIME[10] = {
    0xf1b32e27U, 0xfcd412b1U, 0x7893ec28U, 0x4f92b9ecU, 0xf6f40defU,
    0xf98fcfa6U, 0xd201e065U, 0xe13c785eU, 0x36bc4fb7U, 0xd35e4720U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320R1_A[10] = {
    0x7d860eb4U, 0x92f375a9U, 0x85ffa9f4U, 0x66190eb0U, 0xf5eb79daU,
    0xa2a73513U, 0x6d3f3bb8U, 0x83ccebd4U, 0x8fbab0f8U, 0x3ee30b56U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320R1_B[10] = {
    0x8fb1f1a6U, 0x6f5eb4acU, 0x88453981U, 0xcc31dccdU, 0x9554b49aU,
    0xe13f4134U, 0x40688a6fU, 0xd3ad1986U, 0x9dfdbc42U, 0x52088394U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320R1_ORDER[10] = {
    0x44c59311U, 0x8691555bU, 0xee8658e9U, 0x2d482ec7U, 0xb68f12a3U,
    0xf98fcfa5U, 0xd201e065U, 0xe13c785eU, 0x36bc4fb7U, 0xd35e4720U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320R1_GX[10] = {
    0x39e20611U, 0x10af8d0dU, 0x10a599c7U, 0xe7871e2aU, 0x0a087eb6U,
    0xf20137d1U, 0x8ee5bfe6U, 0x5289bcc4U, 0xfb53d8b8U, 0x43bd7e9aU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320R1_GY[10] = {
    0x692e8ee1U, 0xd35245d1U, 0xaaac6ac7U, 0xa9c77877U, 0x117182eaU,
    0x0743ffedU, 0x7f77275eU, 0xab409324U, 0x45ec1cc8U, 0x14fdd055U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160T1_PRIME[5] = {
    0x9515620fU, 0x95b3d813U, 0x60dfc7adU, 0x737059dcU, 0xe95e4a5fU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160T1_A[5] = {
    0x9515620cU, 0x95b3d813U, 0x60dfc7adU, 0x737059dcU, 0xe95e4a5fU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160T1_B[5] = {
    0x5c55f380U, 0x7daa7a0bU, 0x51ed2c4dU, 0xae535b7bU, 0x7a556b6dU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160T1_ORDER[5] = {
    0x9e60fc09U, 0xd4502940U, 0x60df5991U, 0x737059dcU, 0xe95e4a5fU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160T1_GX[5] = {
    0x65ff2378U, 0xeb05acc2U, 0x397e64baU, 0x9b34efc1U, 0xb199b13bU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP160T1_GY[5] = {
    0x52c9e0adU, 0x24437721U, 0xf0991b84U, 0x7c7c1961U, 0xadd6718bU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192T1_PRIME[6] = {
    0xe1a86297U, 0x8fce476dU, 0x93d18db7U, 0xa7a34630U, 0x932a36cdU, 0xc302f41dU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192T1_A[6] = {
    0xe1a86294U, 0x8fce476dU, 0x93d18db7U, 0xa7a34630U, 0x932a36cdU, 0xc302f41dU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192T1_B[6] = {
    0x27897b79U, 0xfb68542eU, 0x3b35bec2U, 0x68f9deb4U, 0xec78681eU, 0x13d56ffaU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192T1_ORDER[6] = {
    0x9ac4acc1U, 0x5be8f102U, 0x9e9e916bU, 0xa7a3462fU, 0x932a36cdU, 0xc302f41dU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192T1_GX[6] = {
    0xf4618129U, 0x2c446af6U, 0xbbf43fa7U, 0x282e1fe7U, 0x82f63c30U, 0x3ae9e58cU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP192T1_GY[6] = {
    0x7ccc01c9U, 0xb7e5b3deU, 0x449d0084U, 0x902ab5caU, 0x67c2223aU, 0x097e2c56U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224T1_PRIME[7] = {
    0x7ec8c0ffU, 0x97da89f5U, 0xb09f0757U, 0x75d1d787U, 0x2a183025U, 0x26436686U, 0xd7c134aaU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224T1_A[7] = {
    0x7ec8c0fcU, 0x97da89f5U, 0xb09f0757U, 0x75d1d787U, 0x2a183025U, 0x26436686U, 0xd7c134aaU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224T1_B[7] = {
    0x8a60888dU, 0xb3bb64f1U, 0x0da14c08U, 0x0ced1ed2U, 0xef271bf6U, 0x4104cd7bU, 0x4b337d93U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224T1_ORDER[7] = {
    0xa5a7939fU, 0x6ddebca3U, 0xd116bc4bU, 0x75d0fb98U, 0x2a183025U, 0x26436686U, 0xd7c134aaU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224T1_GX[7] = {
    0x29b4d580U, 0x8ac0c760U, 0xcb49f892U, 0xfe14762eU, 0x96424e7fU, 0xce25ff38U, 0x6ab1e344U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP224T1_GY[7] = {
    0x1a46db4cU, 0x1c6abd5fU, 0x41c8cc0dU, 0x7c0d4b1eU, 0xd23f3f4dU, 0x143e568cU, 0x0374e9f5U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256T1_PRIME[8] = {
    0x1f6e5377U, 0x2013481dU, 0xd5262028U, 0x6e3bf623U, 0x9d838d72U, 0x3e660a90U, 0xa1eea9bcU, 0xa9fb57dbU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256T1_A[8] = {
    0x1f6e5374U, 0x2013481dU, 0xd5262028U, 0x6e3bf623U, 0x9d838d72U, 0x3e660a90U, 0xa1eea9bcU, 0xa9fb57dbU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256T1_B[8] = {
    0xfee92b04U, 0x6ae58101U, 0xaf2f4925U, 0xbf93ebc4U, 0x3d0b76b7U, 0xfe66a773U, 0x30d84ea4U, 0x662c61c4U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256T1_ORDER[8] = {
    0x974856a7U, 0x901e0e82U, 0xb561a6f7U, 0x8c397aa3U, 0x9d838d71U, 0x3e660a90U, 0xa1eea9bcU, 0xa9fb57dbU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256T1_GX[8] = {
    0x2e1305f4U, 0x79a19156U, 0x7aafbc2bU, 0xafa142c4U, 0x3a656149U, 0x732213b2U, 0xc1cfe7b7U, 0xa3e8eb3cU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP256T1_GY[8] = {
    0x5b25c9beU, 0x1dabe8f3U, 0x39d02700U, 0x69bcb6deU, 0x4644417eU, 0x7f7b22e1U, 0x3439c56dU, 0x2d996c82U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320T1_PRIME[10] = {
    0xf1b32e27U, 0xfcd412b1U, 0x7893ec28U, 0x4f92b9ecU, 0xf6f40defU,
    0xf98fcfa6U, 0xd201e065U, 0xe13c785eU, 0x36bc4fb7U, 0xd35e4720U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320T1_A[10] = {
    0xf1b32e24U, 0xfcd412b1U, 0x7893ec28U, 0x4f92b9ecU, 0xf6f40defU,
    0xf98fcfa6U, 0xd201e065U, 0xe13c785eU, 0x36bc4fb7U, 0xd35e4720U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320T1_B[10] = {
    0x22340353U, 0xb5b4fef4U, 0xb8a547ceU, 0x80aaf77fU, 0x7ed27c67U,
    0x064c19f2U, 0xdb782013U, 0x60b3d147U, 0x38eb1ed5U, 0xa7f561e0U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320T1_ORDER[10] = {
    0x44c59311U, 0x8691555bU, 0xee8658e9U, 0x2d482ec7U, 0xb68f12a3U,
    0xf98fcfa5U, 0xd201e065U, 0xe13c785eU, 0x36bc4fb7U, 0xd35e4720U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320T1_GX[10] = {
    0xa21bed52U, 0x3357f624U, 0xcc136fffU, 0x7ee07868U, 0x6c4f09cbU,
    0x3408ab10U, 0x90010f81U, 0x4d3e7d49U, 0x01afc6fbU, 0x925be9fbU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP320T1_GY[10] = {
    0x5fb0d2c3U, 0x1b9bc045U, 0x9d1ee71bU, 0x42a5a098U, 0xa0b077adU,
    0xee084e58U, 0x7abb30ebU, 0x6671dbefU, 0x27483ebfU, 0x63ba3a7aU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384T1_PRIME[12] = {
    0x3107ec53U, 0x87470013U, 0x901d1a71U, 0xacd3a729U, 0x7fb71123U, 0x12b1da19U,
    0xed5456b4U, 0x152f7109U, 0x50e641dfU, 0x0f5d6f7eU, 0xa3386d28U, 0x8cb91e82U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384T1_A[12] = {
    0x3107ec50U, 0x87470013U, 0x901d1a71U, 0xacd3a729U, 0x7fb71123U, 0x12b1da19U,
    0xed5456b4U, 0x152f7109U, 0x50e641dfU, 0x0f5d6f7eU, 0xa3386d28U, 0x8cb91e82U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384T1_B[12] = {
    0x33b471eeU, 0xed70355aU, 0x3b88805cU, 0x2074aa26U, 0x756dce1dU, 0x4b1abd11U,
    0x8ccdc64eU, 0x4b9346edU, 0x47910f8cU, 0xd826dba6U, 0xa7bda81bU, 0x7f519eadU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384T1_ORDER[12] = {
    0xe9046565U, 0x3b883202U, 0x6b7fc310U, 0xcf3ab6afU, 0xac0425a7U, 0x1f166e6cU,
    0xed5456b3U, 0x152f7109U, 0x50e641dfU, 0x0f5d6f7eU, 0xa3386d28U, 0x8cb91e82U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384T1_GX[12] = {
    0x418808ccU, 0xd8d0aa2fU, 0x946a5f54U, 0xc4ff191bU, 0x462aabffU, 0x2476fecdU,
    0xebd65317U, 0x9b80ab12U, 0x35f72a81U, 0xf2afcd72U, 0x2db9a306U, 0x18de98b0U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP384T1_GY[12] = {
    0x9e582928U, 0x2675bf5bU, 0x4dc2b291U, 0x46940858U, 0xa208ccfeU, 0x3b88f2b6U,
    0x5b7a1fcaU, 0x747f9347U, 0x755ad336U, 0xa114afd2U, 0x62d30651U, 0x25ab0569U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512T1_PRIME[16] = {
    0x583a48f3U, 0x28aa6056U, 0x2d82c685U, 0x2881ff2fU, 0xe6a380e6U, 0xaecda12aU, 0x9bc66842U, 0x7d4d9b00U,
    0x70330871U, 0xd6639ccaU, 0xb3c9d20eU, 0xcb308db3U, 0x33c9fc07U, 0x3fd4e6aeU, 0xdbe9c48bU, 0xaadd9db8U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512T1_A[16] = {
    0x583a48f0U, 0x28aa6056U, 0x2d82c685U, 0x2881ff2fU, 0xe6a380e6U, 0xaecda12aU, 0x9bc66842U, 0x7d4d9b00U,
    0x70330871U, 0xd6639ccaU, 0xb3c9d20eU, 0xcb308db3U, 0x33c9fc07U, 0x3fd4e6aeU, 0xdbe9c48bU, 0xaadd9db8U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512T1_B[16] = {
    0x1867423eU, 0x180ea257U, 0x65763689U, 0xc22553b4U, 0xf2dae145U, 0xf6450085U, 0x04976540U, 0x2bcdfa23U,
    0xec3e36a6U, 0x7897504bU, 0xcb498152U, 0x21f70c0bU, 0x6884eae3U, 0x6e1890e4U, 0x441cfab7U, 0x7cbbbcf9U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512T1_ORDER[16] = {
    0x9ca90069U, 0xb5879682U, 0x085ddaddU, 0x1db1d381U, 0x7fac1047U, 0x41866119U, 0x4ca92619U, 0x553e5c41U,
    0x70330870U, 0xd6639ccaU, 0xb3c9d20eU, 0xcb308db3U, 0x33c9fc07U, 0x3fd4e6aeU, 0xdbe9c48bU, 0xaadd9db8U,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512T1_GX[16] = {
    0xfa9035daU, 0x1baa2696U, 0xe26f06b5U, 0xf7a3f25fU, 0xd6943a64U, 0x99aa77a7U, 0x5cdb3ea4U, 0x82ba5173U,
    0x39c0313dU, 0x9db1758dU, 0x58c56ddeU, 0xba858424U, 0xcbc2a6feU, 0xb9c1ba06U, 0x12788717U, 0x640ece5cU,
};
constexpr u32 MINIOS_LIB_PKCS7_BRAINPOOLP512T1_GY[16] = {
    0x00f8b332U, 0xe198b61eU, 0x6dbb8bacU, 0x306ecff9U, 0xdf86a627U, 0xd71df2daU, 0xbeef216bU, 0xd9932184U,
    0xae03cee9U, 0x1131159cU, 0xb71634c0U, 0xbb4e3019U, 0x6c84ace1U, 0xa2c89237U, 0x95f5af0fU, 0x5b534bd5U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V1_PRIME[6] = {
    0xffffffffU, 0xffffffffU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V1_A[6] = {
    0xfffffffcU, 0xffffffffU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V1_B[6] = {
    0xc146b9b1U, 0xfeb8deecU, 0x72243049U, 0x0fa7e9abU, 0xe59c80e7U, 0x64210519U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V1_ORDER[6] = {
    0xb4d22831U, 0x146bc9b1U, 0x99def836U, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V1_GX[6] = {
    0x82ff1012U, 0xf4ff0afdU, 0x43a18800U, 0x7cbf20ebU, 0xb03090f6U, 0x188da80eU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V1_GY[6] = {
    0x1e794811U, 0x73f977a1U, 0x6b24cdd5U, 0x631011edU, 0xffc8da78U, 0x07192b95U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP192K1_PRIME[6] = {
    0xffffee37U, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP192K1_A[6] = {
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP192K1_B[6] = {
    0x00000003U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP192K1_ORDER[6] = {
    0x74defd8dU, 0x0f69466aU, 0x26f2fc17U, 0xfffffffeU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP192K1_GX[6] = {
    0xeae06c7dU, 0x1da5d1b1U, 0x80b7f434U, 0x26b07d02U, 0xc057e9aeU, 0xdb4ff10eU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP192K1_GY[6] = {
    0xd95e2f9dU, 0x4082aa88U, 0x15be8634U, 0x844163d0U, 0x9c5628a7U, 0x9b2f2f6dU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R1_PRIME[4] = {
    0xbead208bU,
    0x5e668076U,
    0x2abf62e3U,
    0x0000db7cU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R1_A[4] = {
    0xbead2088U,
    0x5e668076U,
    0x2abf62e3U,
    0x0000db7cU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R1_B[4] = {
    0x11702b22U,
    0x16eede89U,
    0xf8ba0439U,
    0x0000659eU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R1_ORDER[4] = {
    0xac6561c5U,
    0x5e7628dfU,
    0x2abf62e3U,
    0x0000db7cU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R1_GX[4] = {
    0xf9c2f098U,
    0x5ee76b55U,
    0x7239995aU,
    0x00000948U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R1_GY[4] = {
    0x0ff77500U,
    0xc0a23e0eU,
    0xe5af8724U,
    0x0000a89cU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R2_PRIME[4] = {
    0xbead208bU,
    0x5e668076U,
    0x2abf62e3U,
    0x0000db7cU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R2_A[4] = {
    0x5c0ef02cU,
    0x8a0aaaf6U,
    0xc24c05f3U,
    0x00006127U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R2_B[4] = {
    0x4c85d709U,
    0xed74fcc3U,
    0xf1815db5U,
    0x000051deU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R2_ORDER[4] = {
    0x0520d04bU,
    0xd7597ca1U,
    0x0aafd8b8U,
    0x000036dfU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R2_GX[4] = {
    0xd0928643U,
    0xb4e1649dU,
    0x0ab5e892U,
    0x00004ba3U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP112R2_GY[4] = {
    0x6e956e97U,
    0x3747def3U,
    0x46f5882eU,
    0x0000adcdU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R1_PRIME[4] = {
    0xffffffffU,
    0xffffffffU,
    0xffffffffU,
    0xfffffffdU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R1_A[4] = {
    0xfffffffcU,
    0xffffffffU,
    0xffffffffU,
    0xfffffffdU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R1_B[4] = {
    0x2cee5ed3U,
    0xd824993cU,
    0x1079f43dU,
    0xe87579c1U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R1_ORDER[4] = {
    0x9038a115U,
    0x75a30d1bU,
    0x00000000U,
    0xfffffffeU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R1_GX[4] = {
    0xa52c5b86U,
    0x0c28607cU,
    0x8b899b2dU,
    0x161ff752U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R1_GY[4] = {
    0xdded7a83U,
    0xc02da292U,
    0x5bafeb13U,
    0xcf5ac839U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R2_PRIME[4] = {
    0xffffffffU,
    0xffffffffU,
    0xffffffffU,
    0xfffffffdU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R2_A[4] = {
    0xbff9aee1U,
    0xbf59cc9bU,
    0xd1b3bbfeU,
    0xd6031998U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R2_B[4] = {
    0xbb6d8a5dU,
    0xdc2c6558U,
    0x80d02919U,
    0x5eeefca3U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R2_ORDER[4] = {
    0x0613b5a3U,
    0xbe002472U,
    0x7fffffffU,
    0x3fffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R2_GX[4] = {
    0xcdebc140U,
    0xe6fb32a7U,
    0x5e572983U,
    0x7b6aa5d8U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP128R2_GY[4] = {
    0x5fc34b44U,
    0x7106fe80U,
    0x894d3aeeU,
    0x27b6916aU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160K1_PRIME[5] = {
    0xffffac73U, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160K1_A[5] = {
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160K1_B[5] = {
    0x00000007U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160K1_ORDER[6] = {
    0xca16b6b3U, 0x16dfab9aU, 0x0001b8faU, 0x00000000U, 0x00000000U, 0x00000001U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160K1_GX[5] = {
    0xdd4d7ebbU, 0x3036f4f5U, 0xa4019e76U, 0xe37aa192U, 0x3b4c382cU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160K1_GY[5] = {
    0xf03c4feeU, 0x531733c3U, 0x6bc28286U, 0x318fdcedU, 0x938cf935U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R1_PRIME[5] = {
    0x7fffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R1_A[5] = {
    0x7ffffffcU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R1_B[5] = {
    0xc565fa45U, 0x81d4d4adU, 0x65acf89fU, 0x54bd7a8bU, 0x1c97befcU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R1_ORDER[6] = {
    0xca752257U, 0xf927aed3U, 0x0001f4c8U, 0x00000000U, 0x00000000U, 0x00000001U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R1_GX[5] = {
    0x13cbfc82U, 0x68c38bb9U, 0x46646989U, 0x8ef57328U, 0x4a96b568U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R1_GY[5] = {
    0x7ac5fb32U, 0x04235137U, 0x59dcc912U, 0x3168947dU, 0x23a62855U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R2_PRIME[5] = {
    0xffffac73U, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R2_A[5] = {
    0xffffac70U, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R2_B[5] = {
    0xf50388baU, 0x04664d5aU, 0xab572749U, 0xfb59eb8bU, 0xb4e134d3U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R2_ORDER[6] = {
    0xf3a1a16bU, 0xe786a818U, 0x0000351eU, 0x00000000U, 0x00000000U, 0x00000001U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R2_GX[5] = {
    0x3144ce6dU, 0x30f7199dU, 0x1f4ff11bU, 0x293a117eU, 0x52dcb034U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP160R2_GY[5] = {
    0xa7d43f2eU, 0xf9982cfeU, 0xe071fa0dU, 0xe331f296U, 0xfeaffef2U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V2_PRIME[6] = {
    0xffffffffU, 0xffffffffU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V2_A[6] = {
    0xfffffffcU, 0xffffffffU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V2_B[6] = {
    0x1668d953U, 0x0c393aa2U, 0x64a4e598U, 0xe49c0d63U, 0xb95c6b25U, 0xcc22d6dfU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V2_ORDER[6] = {
    0x48d8dd31U, 0xdc804186U, 0x5fb1a724U, 0xfffffffeU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V2_GX[6] = {
    0x6f48034aU, 0xc072ad69U, 0xcfe9c989U, 0xf2de7769U, 0xe1497842U, 0xeea2bae7U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V2_GY[6] = {
    0x70b2de15U, 0xb0847de9U, 0x083df2f2U, 0x672bb82aU, 0x69b6ec7aU, 0x6574d11dU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V3_PRIME[6] = {
    0xffffffffU, 0xffffffffU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V3_A[6] = {
    0xfffffffcU, 0xffffffffU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V3_B[6] = {
    0x6bd56916U, 0xa7d46225U, 0xccc94760U, 0xa7423daeU, 0x395a05caU, 0x22123dc2U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V3_ORDER[6] = {
    0xf640ec13U, 0xc83f4294U, 0x7a62d031U, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V3_GX[6] = {
    0x228f1896U, 0x8b4aee8eU, 0x588dce2bU, 0xa1783716U, 0x00c65a1dU, 0x7d297781U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME192V3_GY[6] = {
    0x48a943b0U, 0x978aca76U, 0x6a6dc8f9U, 0x4b49dcb6U, 0x63733733U, 0x38a90f22U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V1_PRIME[8] = {
    0xffffffffU, 0x00007fffU, 0x80000000U, 0xffffffffU, 0xffff7fffU, 0xffffffffU, 0xffffffffU, 0x00007fffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V1_A[8] = {
    0xfffffffcU, 0x00007fffU, 0x80000000U, 0xffffffffU, 0xffff7fffU, 0xffffffffU, 0xffffffffU, 0x00007fffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V1_B[8] = {
    0xc2942c0aU, 0x37796185U, 0x2fb27d1dU, 0xca71a9dbU, 0x54921475U, 0x8941d0d6U, 0x6c3bdcf1U, 0x00006b01U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V1_ORDER[8] = {
    0x88909d0bU, 0xfbd15226U, 0x9f5d9071U, 0xff9e5e9aU, 0xffff7fffU, 0xffffffffU, 0xffffffffU, 0x00007fffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V1_GX[8] = {
    0x3cb9aaafU, 0x27fbbd3bU, 0x58573d3fU, 0xf905c3d3U, 0xb8642bedU, 0x816ccc33U, 0x963cdca8U, 0x00000ffaU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V1_GY[8] = {
    0x7b02f1aeU, 0x6b39fccbU, 0x6818ce22U, 0xa04654b3U, 0x54ca530bU, 0x5dae6e40U, 0xe8e4e90aU, 0x00007debU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V2_PRIME[8] = {
    0xffffffffU, 0x00007fffU, 0x80000000U, 0xffffffffU, 0xffff7fffU, 0xffffffffU, 0xffffffffU, 0x00007fffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V2_A[8] = {
    0xfffffffcU, 0x00007fffU, 0x80000000U, 0xffffffffU, 0xffff7fffU, 0xffffffffU, 0xffffffffU, 0x00007fffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V2_B[8] = {
    0x8c832f2cU, 0x8c7ae84cU, 0xb94ba003U, 0x9c3fee58U, 0x0d99f024U, 0x6cbbfed5U, 0xab683257U, 0x0000617fU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V2_ORDER[8] = {
    0xbc582063U, 0x14c03821U, 0x594377d4U, 0x00cfa7e8U, 0xffff8000U, 0xffffffffU, 0xffffffffU, 0x00007fffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V2_GX[8] = {
    0x87b830e7U, 0x57a0eafdU, 0xdcf2f357U, 0x26296a3cU, 0x21bb5e9eU, 0x705120c9U, 0x09d98727U, 0x000038afU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V2_GY[8] = {
    0xff8be4baU, 0xf460237dU, 0xb555de6eU, 0xb081329fU, 0xa0fc01d9U, 0x0ec7206dU, 0x25e4dbeaU, 0x00005b01U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V3_PRIME[8] = {
    0xffffffffU, 0x00007fffU, 0x80000000U, 0xffffffffU, 0xffff7fffU, 0xffffffffU, 0xffffffffU, 0x00007fffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V3_A[8] = {
    0xfffffffcU, 0x00007fffU, 0x80000000U, 0xffffffffU, 0xffff7fffU, 0xffffffffU, 0xffffffffU, 0x00007fffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V3_B[8] = {
    0x15ab6d3eU, 0x8717d9baU, 0x0102d498U, 0x50a30c25U, 0xcb03d6a7U, 0x6654b1f4U, 0x05fa2a30U, 0x00002557U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V3_ORDER[8] = {
    0x46526551U, 0x7c3c4321U, 0x41b3a605U, 0xff975debU, 0xffff7fffU, 0xffffffffU, 0xffffffffU, 0x00007fffU,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V3_GX[8] = {
    0x505fe95aU, 0xf854b1c9U, 0xd0e660bbU, 0xc6d94853U, 0x5c949aa2U, 0x92cfcf00U, 0xae8e18bbU, 0x00006768U,
};
constexpr u32 MINIOS_LIB_PKCS7_PRIME239V3_GY[8] = {
    0xe3ed6cf3U, 0x8499af18U, 0xe48b6e81U, 0x6f3b6fcfU, 0x552bad22U, 0x0c06bc1dU, 0xe6898f39U, 0x00001607U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224R1_PRIME[7] = {
    0x00000001U, 0x00000000U, 0x00000000U, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224R1_A[7] = {
    0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224R1_B[7] = {
    0x2355ffb4U, 0x270b3943U, 0xd7bfd8baU, 0x5044b0b7U, 0xf5413256U, 0x0c04b3abU, 0xb4050a85U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224R1_ORDER[7] = {
    0x5c5c2a3dU, 0x13dd2945U, 0xe0b8f03eU, 0xffff16a2U, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224R1_GX[7] = {
    0x115c1d21U, 0x343280d6U, 0x56c21122U, 0x4a03c1d3U, 0x321390b9U, 0x6bb4bf7fU, 0xb70e0cbdU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224R1_GY[7] = {
    0x85007e34U, 0x44d58199U, 0x5a074764U, 0xcd4375a0U, 0x4c22dfe6U, 0xb5f723fbU, 0xbd376388U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224K1_PRIME[7] = {
    0xffffe56dU, 0xfffffffeU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224K1_A[7] = {
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224K1_B[7] = {
    0x00000005U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224K1_ORDER[8] = {
    0x769fb1f7U, 0xcaf0a971U, 0xd2ec6184U, 0x0001dce8U, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000001U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224K1_GX[7] = {
    0xb6b7a45cU, 0x0f7e650eU, 0xe47075a9U, 0x69a467e9U, 0x30fc28a1U, 0x4df099dfU, 0xa1455b33U,
};
constexpr u32 MINIOS_LIB_PKCS7_SECP224K1_GY[7] = {
    0x556d61a5U, 0xe2ca4bdbU, 0xc0b0bd59U, 0xf7e319f7U, 0x82cafbd6U, 0x7fba3442U, 0x7e089fedU,
};
constexpr u32 MINIOS_LIB_PKCS7_RSA_MONTGOMERY_ONE[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS] = {1};

struct DerTlv {
    u8 tag = 0;
    const u8* value = nullptr;
    usize length = 0;
    const u8* raw = nullptr;
    usize raw_length = 0;
};

struct DerCursor {
    const u8* data = nullptr;
    usize size = 0;
    usize offset = 0;

    bool empty() const { return this->offset >= this->size; }
};

struct DerSlice {
    const u8* data = nullptr;
    usize size = 0;
};

enum class HashAlgorithm : u8 {
    MINIOS_LIB_PKCS7_HASH_NONE = 0,
    MINIOS_LIB_PKCS7_HASH_SHA256 = 1,
    MINIOS_LIB_PKCS7_HASH_SHA512 = 2,
};

struct HashValue {
    u8 bytes[MINIOS_LIB_PKCS7_MAX_HASH_BYTES]{};
    usize size = 0;
};

enum class KeyKind : u8 {
    MINIOS_LIB_PKCS7_KEY_NONE = 0,
    MINIOS_LIB_PKCS7_KEY_RSA = 1,
    MINIOS_LIB_PKCS7_KEY_EC_P256 = 2,
    MINIOS_LIB_PKCS7_KEY_EC_P384 = 3,
    MINIOS_LIB_PKCS7_KEY_ED25519 = 4,
    MINIOS_LIB_PKCS7_KEY_EC_P521 = 5,
    MINIOS_LIB_PKCS7_KEY_EC_SECP256K1 = 6,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256R1 = 7,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384R1 = 8,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512R1 = 9,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160R1 = 10,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192R1 = 11,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224R1 = 12,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320R1 = 13,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160T1 = 14,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192T1 = 15,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224T1 = 16,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256T1 = 17,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320T1 = 18,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384T1 = 19,
    MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512T1 = 20,
    MINIOS_LIB_PKCS7_KEY_EC_P192 = 21,
    MINIOS_LIB_PKCS7_KEY_EC_SECP192K1 = 22,
    MINIOS_LIB_PKCS7_KEY_EC_SECP112R1 = 23,
    MINIOS_LIB_PKCS7_KEY_EC_SECP112R2 = 24,
    MINIOS_LIB_PKCS7_KEY_EC_SECP128R1 = 25,
    MINIOS_LIB_PKCS7_KEY_EC_SECP128R2 = 26,
    MINIOS_LIB_PKCS7_KEY_EC_SECP160K1 = 27,
    MINIOS_LIB_PKCS7_KEY_EC_SECP160R1 = 28,
    MINIOS_LIB_PKCS7_KEY_EC_SECP160R2 = 29,
    MINIOS_LIB_PKCS7_KEY_EC_PRIME192V2 = 30,
    MINIOS_LIB_PKCS7_KEY_EC_PRIME192V3 = 31,
    MINIOS_LIB_PKCS7_KEY_EC_PRIME239V1 = 32,
    MINIOS_LIB_PKCS7_KEY_EC_PRIME239V2 = 33,
    MINIOS_LIB_PKCS7_KEY_EC_PRIME239V3 = 34,
    MINIOS_LIB_PKCS7_KEY_EC_P224 = 35,
    MINIOS_LIB_PKCS7_KEY_EC_SECP224K1 = 36,
};

enum class SignatureScheme : u8 {
    MINIOS_LIB_PKCS7_SIGNATURE_NONE = 0,
    MINIOS_LIB_PKCS7_SIGNATURE_RSA = 1,
    MINIOS_LIB_PKCS7_SIGNATURE_ECDSA = 2,
    MINIOS_LIB_PKCS7_SIGNATURE_RSA_PSS = 3,
    MINIOS_LIB_PKCS7_SIGNATURE_ED25519 = 4,
};

enum class PssParamsResult : u8 {
    MINIOS_LIB_PKCS7_PSS_OK,
    MINIOS_LIB_PKCS7_PSS_MALFORMED,
    MINIOS_LIB_PKCS7_PSS_UNSUPPORTED,
};

struct EcElement {
    u32 values[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
};

struct EcAffinePoint {
    EcElement x;
    EcElement y;
};

struct EcJacobianPoint {
    EcElement x;
    EcElement y;
    EcElement z;
    bool infinity = true;
};

struct EcModContext {
    const u32* modulus = nullptr;
    usize limbs = 0;
    u32 n0inv = 0;
    u32 r2[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
};

struct EcCurve {
    usize limbs = 0;
    usize coordinate_bytes = 0;
    const u32* prime = nullptr;
    const u32* a = nullptr;
    const u32* b = nullptr;
    const u32* order = nullptr;
    const u32* gx = nullptr;
    const u32* gy = nullptr;
    usize order_limbs = 0;
};
struct EdPoint {
    EcElement x;
    EcElement y;
    EcElement z;
    EcElement t;
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_P256 = {
    MINIOS_LIB_PKCS7_EC_P256_LIMBS, MINIOS_LIB_PKCS7_EC_P256_COORD_BYTES, MINIOS_LIB_PKCS7_PRIME256V1_PRIME,
    MINIOS_LIB_PKCS7_PRIME256V1_A,  MINIOS_LIB_PKCS7_PRIME256V1_B,        MINIOS_LIB_PKCS7_PRIME256V1_ORDER,
    MINIOS_LIB_PKCS7_PRIME256V1_GX, MINIOS_LIB_PKCS7_PRIME256V1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_P384 = {
    MINIOS_LIB_PKCS7_EC_P384_LIMBS, MINIOS_LIB_PKCS7_EC_P384_COORD_BYTES, MINIOS_LIB_PKCS7_SECP384R1_PRIME,
    MINIOS_LIB_PKCS7_SECP384R1_A,   MINIOS_LIB_PKCS7_SECP384R1_B,         MINIOS_LIB_PKCS7_SECP384R1_ORDER,
    MINIOS_LIB_PKCS7_SECP384R1_GX,  MINIOS_LIB_PKCS7_SECP384R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_P521 = {
    MINIOS_LIB_PKCS7_EC_P521_LIMBS, MINIOS_LIB_PKCS7_EC_P521_COORD_BYTES, MINIOS_LIB_PKCS7_SECP521R1_PRIME,
    MINIOS_LIB_PKCS7_SECP521R1_A,   MINIOS_LIB_PKCS7_SECP521R1_B,         MINIOS_LIB_PKCS7_SECP521R1_ORDER,
    MINIOS_LIB_PKCS7_SECP521R1_GX,  MINIOS_LIB_PKCS7_SECP521R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_SECP256K1 = {
    MINIOS_LIB_PKCS7_EC_SECP256K1_LIMBS, MINIOS_LIB_PKCS7_EC_SECP256K1_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP256K1_PRIME,    MINIOS_LIB_PKCS7_SECP256K1_A,
    MINIOS_LIB_PKCS7_SECP256K1_B,        MINIOS_LIB_PKCS7_SECP256K1_ORDER,
    MINIOS_LIB_PKCS7_SECP256K1_GX,       MINIOS_LIB_PKCS7_SECP256K1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP256R1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP256R1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP256R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP256R1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP256R1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP256R1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP256R1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP256R1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP256R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP384R1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP384R1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP384R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP384R1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP384R1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP384R1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP384R1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP384R1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP384R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP512R1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP512R1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP512R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP512R1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP512R1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP512R1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP512R1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP512R1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP512R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP160R1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP160R1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP160R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP160R1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP160R1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP160R1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP160R1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP160R1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP160R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP192R1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP192R1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP192R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP192R1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP192R1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP192R1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP192R1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP192R1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP192R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP224R1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP224R1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP224R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP224R1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP224R1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP224R1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP224R1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP224R1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP224R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP320R1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP320R1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP320R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP320R1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP320R1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP320R1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP320R1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP320R1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP320R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP160T1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP160T1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP160T1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP160T1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP160T1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP160T1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP160T1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP160T1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP160T1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP192T1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP192T1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP192T1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP192T1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP192T1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP192T1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP192T1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP192T1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP192T1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP224T1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP224T1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP224T1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP224T1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP224T1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP224T1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP224T1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP224T1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP224T1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP256T1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP256T1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP256T1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP256T1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP256T1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP256T1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP256T1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP256T1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP256T1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP320T1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP320T1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP320T1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP320T1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP320T1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP320T1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP320T1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP320T1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP320T1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP384T1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP384T1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP384T1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP384T1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP384T1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP384T1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP384T1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP384T1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP384T1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP512T1 = {
    MINIOS_LIB_PKCS7_EC_BRAINPOOLP512T1_LIMBS, MINIOS_LIB_PKCS7_EC_BRAINPOOLP512T1_COORD_BYTES,
    MINIOS_LIB_PKCS7_BRAINPOOLP512T1_PRIME,    MINIOS_LIB_PKCS7_BRAINPOOLP512T1_A,
    MINIOS_LIB_PKCS7_BRAINPOOLP512T1_B,        MINIOS_LIB_PKCS7_BRAINPOOLP512T1_ORDER,
    MINIOS_LIB_PKCS7_BRAINPOOLP512T1_GX,       MINIOS_LIB_PKCS7_BRAINPOOLP512T1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_P192 = {
    MINIOS_LIB_PKCS7_EC_PRIME192V1_LIMBS, MINIOS_LIB_PKCS7_EC_PRIME192V1_COORD_BYTES,
    MINIOS_LIB_PKCS7_PRIME192V1_PRIME,    MINIOS_LIB_PKCS7_PRIME192V1_A,
    MINIOS_LIB_PKCS7_PRIME192V1_B,        MINIOS_LIB_PKCS7_PRIME192V1_ORDER,
    MINIOS_LIB_PKCS7_PRIME192V1_GX,       MINIOS_LIB_PKCS7_PRIME192V1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_SECP192K1 = {
    MINIOS_LIB_PKCS7_EC_SECP192K1_LIMBS, MINIOS_LIB_PKCS7_EC_SECP192K1_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP192K1_PRIME,    MINIOS_LIB_PKCS7_SECP192K1_A,
    MINIOS_LIB_PKCS7_SECP192K1_B,        MINIOS_LIB_PKCS7_SECP192K1_ORDER,
    MINIOS_LIB_PKCS7_SECP192K1_GX,       MINIOS_LIB_PKCS7_SECP192K1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_SECP112R1 = {
    MINIOS_LIB_PKCS7_EC_SECP112R1_LIMBS, MINIOS_LIB_PKCS7_EC_SECP112R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP112R1_PRIME,    MINIOS_LIB_PKCS7_SECP112R1_A,
    MINIOS_LIB_PKCS7_SECP112R1_B,        MINIOS_LIB_PKCS7_SECP112R1_ORDER,
    MINIOS_LIB_PKCS7_SECP112R1_GX,       MINIOS_LIB_PKCS7_SECP112R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_SECP112R2 = {
    MINIOS_LIB_PKCS7_EC_SECP112R2_LIMBS, MINIOS_LIB_PKCS7_EC_SECP112R2_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP112R2_PRIME,    MINIOS_LIB_PKCS7_SECP112R2_A,
    MINIOS_LIB_PKCS7_SECP112R2_B,        MINIOS_LIB_PKCS7_SECP112R2_ORDER,
    MINIOS_LIB_PKCS7_SECP112R2_GX,       MINIOS_LIB_PKCS7_SECP112R2_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_SECP128R1 = {
    MINIOS_LIB_PKCS7_EC_SECP128R1_LIMBS, MINIOS_LIB_PKCS7_EC_SECP128R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP128R1_PRIME,    MINIOS_LIB_PKCS7_SECP128R1_A,
    MINIOS_LIB_PKCS7_SECP128R1_B,        MINIOS_LIB_PKCS7_SECP128R1_ORDER,
    MINIOS_LIB_PKCS7_SECP128R1_GX,       MINIOS_LIB_PKCS7_SECP128R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_SECP128R2 = {
    MINIOS_LIB_PKCS7_EC_SECP128R2_LIMBS, MINIOS_LIB_PKCS7_EC_SECP128R2_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP128R2_PRIME,    MINIOS_LIB_PKCS7_SECP128R2_A,
    MINIOS_LIB_PKCS7_SECP128R2_B,        MINIOS_LIB_PKCS7_SECP128R2_ORDER,
    MINIOS_LIB_PKCS7_SECP128R2_GX,       MINIOS_LIB_PKCS7_SECP128R2_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_SECP160K1 = {
    MINIOS_LIB_PKCS7_EC_SECP160K1_LIMBS,
    MINIOS_LIB_PKCS7_EC_SECP160K1_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP160K1_PRIME,
    MINIOS_LIB_PKCS7_SECP160K1_A,
    MINIOS_LIB_PKCS7_SECP160K1_B,
    MINIOS_LIB_PKCS7_SECP160K1_ORDER,
    MINIOS_LIB_PKCS7_SECP160K1_GX,
    MINIOS_LIB_PKCS7_SECP160K1_GY,
    MINIOS_LIB_PKCS7_EC_SECP160_ORDER_LIMBS,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_SECP160R1 = {
    MINIOS_LIB_PKCS7_EC_SECP160R1_LIMBS,
    MINIOS_LIB_PKCS7_EC_SECP160R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP160R1_PRIME,
    MINIOS_LIB_PKCS7_SECP160R1_A,
    MINIOS_LIB_PKCS7_SECP160R1_B,
    MINIOS_LIB_PKCS7_SECP160R1_ORDER,
    MINIOS_LIB_PKCS7_SECP160R1_GX,
    MINIOS_LIB_PKCS7_SECP160R1_GY,
    MINIOS_LIB_PKCS7_EC_SECP160_ORDER_LIMBS,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_SECP160R2 = {
    MINIOS_LIB_PKCS7_EC_SECP160R2_LIMBS,
    MINIOS_LIB_PKCS7_EC_SECP160R2_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP160R2_PRIME,
    MINIOS_LIB_PKCS7_SECP160R2_A,
    MINIOS_LIB_PKCS7_SECP160R2_B,
    MINIOS_LIB_PKCS7_SECP160R2_ORDER,
    MINIOS_LIB_PKCS7_SECP160R2_GX,
    MINIOS_LIB_PKCS7_SECP160R2_GY,
    MINIOS_LIB_PKCS7_EC_SECP160_ORDER_LIMBS,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_PRIME192V2 = {
    MINIOS_LIB_PKCS7_EC_PRIME192V2_LIMBS, MINIOS_LIB_PKCS7_EC_PRIME192V2_COORD_BYTES,
    MINIOS_LIB_PKCS7_PRIME192V2_PRIME,    MINIOS_LIB_PKCS7_PRIME192V2_A,
    MINIOS_LIB_PKCS7_PRIME192V2_B,        MINIOS_LIB_PKCS7_PRIME192V2_ORDER,
    MINIOS_LIB_PKCS7_PRIME192V2_GX,       MINIOS_LIB_PKCS7_PRIME192V2_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_PRIME192V3 = {
    MINIOS_LIB_PKCS7_EC_PRIME192V3_LIMBS, MINIOS_LIB_PKCS7_EC_PRIME192V3_COORD_BYTES,
    MINIOS_LIB_PKCS7_PRIME192V3_PRIME,    MINIOS_LIB_PKCS7_PRIME192V3_A,
    MINIOS_LIB_PKCS7_PRIME192V3_B,        MINIOS_LIB_PKCS7_PRIME192V3_ORDER,
    MINIOS_LIB_PKCS7_PRIME192V3_GX,       MINIOS_LIB_PKCS7_PRIME192V3_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_PRIME239V1 = {
    MINIOS_LIB_PKCS7_EC_PRIME239V1_LIMBS, MINIOS_LIB_PKCS7_EC_PRIME239V1_COORD_BYTES,
    MINIOS_LIB_PKCS7_PRIME239V1_PRIME,    MINIOS_LIB_PKCS7_PRIME239V1_A,
    MINIOS_LIB_PKCS7_PRIME239V1_B,        MINIOS_LIB_PKCS7_PRIME239V1_ORDER,
    MINIOS_LIB_PKCS7_PRIME239V1_GX,       MINIOS_LIB_PKCS7_PRIME239V1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_PRIME239V2 = {
    MINIOS_LIB_PKCS7_EC_PRIME239V2_LIMBS, MINIOS_LIB_PKCS7_EC_PRIME239V2_COORD_BYTES,
    MINIOS_LIB_PKCS7_PRIME239V2_PRIME,    MINIOS_LIB_PKCS7_PRIME239V2_A,
    MINIOS_LIB_PKCS7_PRIME239V2_B,        MINIOS_LIB_PKCS7_PRIME239V2_ORDER,
    MINIOS_LIB_PKCS7_PRIME239V2_GX,       MINIOS_LIB_PKCS7_PRIME239V2_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_PRIME239V3 = {
    MINIOS_LIB_PKCS7_EC_PRIME239V3_LIMBS, MINIOS_LIB_PKCS7_EC_PRIME239V3_COORD_BYTES,
    MINIOS_LIB_PKCS7_PRIME239V3_PRIME,    MINIOS_LIB_PKCS7_PRIME239V3_A,
    MINIOS_LIB_PKCS7_PRIME239V3_B,        MINIOS_LIB_PKCS7_PRIME239V3_ORDER,
    MINIOS_LIB_PKCS7_PRIME239V3_GX,       MINIOS_LIB_PKCS7_PRIME239V3_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_P224 = {
    MINIOS_LIB_PKCS7_EC_SECP224R1_LIMBS, MINIOS_LIB_PKCS7_EC_SECP224R1_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP224R1_PRIME,    MINIOS_LIB_PKCS7_SECP224R1_A,
    MINIOS_LIB_PKCS7_SECP224R1_B,        MINIOS_LIB_PKCS7_SECP224R1_ORDER,
    MINIOS_LIB_PKCS7_SECP224R1_GX,       MINIOS_LIB_PKCS7_SECP224R1_GY,
};
constexpr EcCurve MINIOS_LIB_PKCS7_CURVE_SECP224K1 = {
    MINIOS_LIB_PKCS7_EC_SECP224K1_LIMBS,
    MINIOS_LIB_PKCS7_EC_SECP224K1_COORD_BYTES,
    MINIOS_LIB_PKCS7_SECP224K1_PRIME,
    MINIOS_LIB_PKCS7_SECP224K1_A,
    MINIOS_LIB_PKCS7_SECP224K1_B,
    MINIOS_LIB_PKCS7_SECP224K1_ORDER,
    MINIOS_LIB_PKCS7_SECP224K1_GX,
    MINIOS_LIB_PKCS7_SECP224K1_GY,
    MINIOS_LIB_PKCS7_EC_SECP224K1_ORDER_LIMBS,
};
constexpr u32 MINIOS_LIB_PKCS7_EC_TWO[MINIOS_LIB_PKCS7_EC_MAX_LIMBS] = {2};

struct X509Info {
    const u8* issuer = nullptr;
    usize issuer_length = 0;
    const u8* subject = nullptr;
    usize subject_length = 0;
    const u8* serial = nullptr;
    usize serial_length = 0;
    const u8* spki = nullptr;
    usize spki_length = 0;
    const u8* tbs = nullptr;
    usize tbs_length = 0;
    const u8* signature_algorithm = nullptr;
    usize signature_algorithm_length = 0;
    const u8* signature_value = nullptr;
    usize signature_value_length = 0;
    KeyKind kind = KeyKind::MINIOS_LIB_PKCS7_KEY_NONE;
    const u8* modulus = nullptr;
    usize modulus_length = 0;
    const u8* exponent = nullptr;
    usize exponent_length = 0;
    const u8* ec_point = nullptr;
    usize ec_point_length = 0;
    i32 path_length = MINIOS_LIB_PKCS7_CERT_PATH_LEN_UNLIMITED;
    bool is_ca = false;
    bool has_basic_constraints = false;
};

struct CrlInfo {
    const u8* issuer = nullptr;
    usize issuer_length = 0;
    const u8* tbs = nullptr;
    usize tbs_length = 0;
    const u8* signature_algorithm = nullptr;
    usize signature_algorithm_length = 0;
    const u8* signature_value = nullptr;
    usize signature_value_length = 0;
    const u8* revoked_entries = nullptr;
    usize revoked_entries_length = 0;
    bool has_revoked_entries = false;
};

struct SignerIdentifier {
    const u8* issuer = nullptr;
    usize issuer_length = 0;
    const u8* serial = nullptr;
    usize serial_length = 0;
};

struct SignedAttrsInfo {
    bool present = false;
    DerTlv tlv{};
};

enum class RsaVerifyResult : u8 {
    MINIOS_LIB_PKCS7_RSA_OK,
    MINIOS_LIB_PKCS7_RSA_MALFORMED,
    MINIOS_LIB_PKCS7_RSA_MISMATCH,
};
enum class EcdsaVerifyResult : u8 {
    MINIOS_LIB_PKCS7_ECDSA_OK,
    MINIOS_LIB_PKCS7_ECDSA_MALFORMED,
    MINIOS_LIB_PKCS7_ECDSA_MISMATCH,
};

enum class Ed25519VerifyResult : u8 {
    MINIOS_LIB_PKCS7_ED25519_OK,
    MINIOS_LIB_PKCS7_ED25519_MALFORMED,
    MINIOS_LIB_PKCS7_ED25519_MISMATCH,
};

enum class CertificateSignatureResult : u8 {
    MINIOS_LIB_PKCS7_CERT_SIGNATURE_OK,
    MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED,
    MINIOS_LIB_PKCS7_CERT_SIGNATURE_MISMATCH,
    MINIOS_LIB_PKCS7_CERT_SIGNATURE_UNSUPPORTED,
};

enum class CertificateIssuerResult : u8 {
    MINIOS_LIB_PKCS7_CERT_ISSUER_OK,
    MINIOS_LIB_PKCS7_CERT_ISSUER_NOT_ISSUER,
    MINIOS_LIB_PKCS7_CERT_ISSUER_CA_INVALID,
    MINIOS_LIB_PKCS7_CERT_ISSUER_BAD_SIGNATURE,
    MINIOS_LIB_PKCS7_CERT_ISSUER_UNSUPPORTED,
};

enum class RevocationCheckResult : u8 {
    MINIOS_LIB_PKCS7_REVOCATION_OK,
    MINIOS_LIB_PKCS7_REVOCATION_REVOKED,
    MINIOS_LIB_PKCS7_REVOCATION_INVALID,
    MINIOS_LIB_PKCS7_REVOCATION_UNSUPPORTED,
};

enum class CrlSerialResult : u8 {
    MINIOS_LIB_PKCS7_CRL_SERIAL_NOT_FOUND,
    MINIOS_LIB_PKCS7_CRL_SERIAL_FOUND,
    MINIOS_LIB_PKCS7_CRL_SERIAL_MALFORMED,
};

bool oid_matches(const DerTlv& tlv, const u8* oid, usize oid_length) {
    if (tlv.tag != MINIOS_LIB_PKCS7_TAG_OID) {
        return false;
    }
    if (tlv.length != oid_length) {
        return false;
    }
    return memcmp(tlv.value, oid, oid_length) == 0;
}

bool cursor_read(DerCursor& cursor, DerTlv& out) {
    if (cursor.offset >= cursor.size) {
        return false;
    }
    const auto start = cursor.offset;
    const auto* const base = cursor.data;
    const auto tag = base[start];
    if ((tag & MINIOS_LIB_PKCS7_HIGH_TAG_MASK) == MINIOS_LIB_PKCS7_HIGH_TAG_MASK) {
        return false;
    }
    auto pos = start + 1;
    if (pos >= cursor.size) {
        return false;
    }
    const auto length_byte = base[pos];
    ++pos;
    usize length = 0;
    if ((length_byte & MINIOS_LIB_PKCS7_LENGTH_LONG_FLAG) == 0) {
        length = length_byte;
    } else {
        const auto count = static_cast<usize>(length_byte & MINIOS_LIB_PKCS7_LENGTH_LOW_MASK);
        if (count == 0) {
            return false;
        }
        if (count > MINIOS_LIB_PKCS7_LENGTH_MAX_BYTES) {
            return false;
        }
        if (count > cursor.size - pos) {
            return false;
        }
        for (usize i = 0; i < count; ++i) {
            const auto shift = (count - 1 - i) * 8;
            length |= static_cast<usize>(base[pos + i]) << shift;
        }
        pos += count;
    }
    if (length > cursor.size - pos) {
        return false;
    }
    out.tag = tag;
    out.value = base + pos;
    out.length = length;
    out.raw = base + start;
    out.raw_length = (pos - start) + length;
    cursor.offset = pos + length;
    return true;
}

bool cursor_expect(DerCursor& cursor, u8 tag, DerTlv& out) {
    if (!cursor_read(cursor, out)) {
        return false;
    }
    return out.tag == tag;
}

bool cursor_skip_optional_null(DerCursor& cursor) {
    if (cursor.empty()) {
        return true;
    }
    const auto saved = cursor.offset;
    DerTlv param{};
    if (!cursor_read(cursor, param)) {
        cursor.offset = saved;
        return false;
    }
    if (param.tag == MINIOS_LIB_PKCS7_TAG_NULL) {
        if (param.length != 0) {
            cursor.offset = saved;
            return false;
        }
        return true;
    }
    cursor.offset = saved;
    return false;
}

bool parse_hash_algorithm(DerCursor& cursor, HashAlgorithm& algorithm, const u8*& oid, usize& oid_length) {
    DerTlv sequence{};
    if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, sequence)) {
        return false;
    }
    DerCursor inner{sequence.value, sequence.length, 0};
    DerTlv oid_tlv{};
    if (!cursor_expect(inner, MINIOS_LIB_PKCS7_TAG_OID, oid_tlv)) {
        return false;
    }
    algorithm = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE;
    if (oid_matches(oid_tlv, MINIOS_LIB_PKCS7_OID_SHA256, sizeof(MINIOS_LIB_PKCS7_OID_SHA256))) {
        algorithm = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256;
    } else if (oid_matches(oid_tlv, MINIOS_LIB_PKCS7_OID_SHA512, sizeof(MINIOS_LIB_PKCS7_OID_SHA512))) {
        algorithm = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA512;
    }
    oid = oid_tlv.value;
    oid_length = oid_tlv.length;
    if (!inner.empty()) {
        if (!cursor_skip_optional_null(inner)) {
            return false;
        }
    }
    return inner.empty();
}

void hash_init(HashAlgorithm algorithm, Sha256Context& sha256, Sha512Context& sha512) {
    if (algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256) {
        sha256_init(sha256);
    } else {
        sha512_init(sha512);
    }
}

void hash_update(HashAlgorithm algorithm, Sha256Context& sha256, Sha512Context& sha512, const u8* data, usize length) {
    if (algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256) {
        sha256_update(sha256, data, length);
    } else {
        sha512_update(sha512, data, length);
    }
}

void hash_final(HashAlgorithm algorithm, Sha256Context& sha256, Sha512Context& sha512, HashValue& out) {
    out = {};
    if (algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256) {
        sha256_final(sha256, out.bytes);
        out.size = MINIOS_LIB_PKCS7_HASH_SHA256_BYTES;
    } else {
        sha512_final(sha512, out.bytes);
        out.size = MINIOS_LIB_PKCS7_HASH_SHA512_BYTES;
    }
}

HashValue hash_data(HashAlgorithm algorithm, const u8* data, usize length) {
    Sha256Context sha256{};
    Sha512Context sha512{};
    HashValue out{};
    hash_init(algorithm, sha256, sha512);
    if (length) {
        hash_update(algorithm, sha256, sha512, data, length);
    }
    hash_final(algorithm, sha256, sha512, out);
    return out;
}

bool hash_signed_attrs(HashAlgorithm algorithm, const DerTlv& attrs, HashValue& out) {
    if (attrs.tag != MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
        return false;
    }
    const auto header_length = attrs.raw_length - attrs.length;
    if (header_length == 0) {
        return false;
    }
    Sha256Context sha256{};
    Sha512Context sha512{};
    hash_init(algorithm, sha256, sha512);
    const u8 set_tag = MINIOS_LIB_PKCS7_TAG_SET_REPLACEMENT;
    hash_update(algorithm, sha256, sha512, &set_tag, 1);
    if (header_length > 1) {
        hash_update(algorithm, sha256, sha512, attrs.raw + 1, header_length - 1);
    }
    hash_update(algorithm, sha256, sha512, attrs.value, attrs.length);
    hash_final(algorithm, sha256, sha512, out);
    return true;
}

bool parse_rsa_public_key(DerCursor& spki, X509Info& out) {
    DerTlv bit_string{};
    if (!cursor_expect(spki, MINIOS_LIB_PKCS7_TAG_BIT_STRING, bit_string)) {
        return false;
    }
    if (!spki.empty()) {
        return false;
    }
    if (bit_string.length < 2) {
        return false;
    }
    if (bit_string.value[0] != 0) {
        return false;
    }
    DerCursor key_bits{bit_string.value + 1, bit_string.length - 1, 0};
    DerTlv rsa_tlv{};
    if (!cursor_expect(key_bits, MINIOS_LIB_PKCS7_TAG_SEQUENCE, rsa_tlv)) {
        return false;
    }
    if (!key_bits.empty()) {
        return false;
    }
    DerCursor rsa{rsa_tlv.value, rsa_tlv.length, 0};
    DerTlv modulus{};
    DerTlv exponent{};
    if (!cursor_expect(rsa, MINIOS_LIB_PKCS7_TAG_INTEGER, modulus)) {
        return false;
    }
    if (!cursor_expect(rsa, MINIOS_LIB_PKCS7_TAG_INTEGER, exponent)) {
        return false;
    }
    if (!rsa.empty()) {
        return false;
    }
    if (!modulus.length || !exponent.length) {
        return false;
    }
    if (modulus.value[0] & 0x80U) {
        return false;
    }
    if (exponent.value[0] & 0x80U) {
        return false;
    }
    out.modulus = modulus.value;
    out.modulus_length = modulus.length;
    out.exponent = exponent.value;
    out.exponent_length = exponent.length;
    out.kind = KeyKind::MINIOS_LIB_PKCS7_KEY_RSA;
    return true;
}

bool parse_ec_public_key(DerCursor& spki, KeyKind kind, usize coordinate_bytes, X509Info& out) {
    DerTlv bit_string{};
    if (!cursor_expect(spki, MINIOS_LIB_PKCS7_TAG_BIT_STRING, bit_string)) {
        return false;
    }
    if (!spki.empty()) {
        return false;
    }
    if (bit_string.length < 2) {
        return false;
    }
    if (bit_string.value[0] != 0) {
        return false;
    }
    const auto* const point = bit_string.value + 1;
    const auto point_length = bit_string.length - 1;
    const auto uncompressed_length = 1 + 2 * coordinate_bytes;
    const auto compressed_length = 1 + coordinate_bytes;
    if (point_length == uncompressed_length) {
        if (point[0] != MINIOS_LIB_PKCS7_EC_UNCOMPRESSED_PREFIX) {
            return false;
        }
    } else if (point_length == compressed_length) {
        const auto compressed_even = point[0] == MINIOS_LIB_PKCS7_EC_COMPRESSED_EVEN_PREFIX;
        const auto compressed_odd = point[0] == MINIOS_LIB_PKCS7_EC_COMPRESSED_ODD_PREFIX;
        if (!compressed_even && !compressed_odd) {
            return false;
        }
    } else {
        return false;
    }
    out.ec_point = point;
    out.ec_point_length = point_length;
    out.kind = kind;
    return true;
}

bool parse_public_key(const DerTlv& spki_tlv, X509Info& out) {
    DerCursor spki{spki_tlv.value, spki_tlv.length, 0};
    DerTlv alg_tlv{};
    if (!cursor_expect(spki, MINIOS_LIB_PKCS7_TAG_SEQUENCE, alg_tlv)) {
        return false;
    }
    DerCursor alg{alg_tlv.value, alg_tlv.length, 0};
    DerTlv oid{};
    if (!cursor_expect(alg, MINIOS_LIB_PKCS7_TAG_OID, oid)) {
        return false;
    }
    if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_RSA_ENCRYPTION, sizeof(MINIOS_LIB_PKCS7_OID_RSA_ENCRYPTION))) {
        if (!alg.empty()) {
            if (!cursor_skip_optional_null(alg)) {
                return false;
            }
        }
        if (!alg.empty()) {
            return false;
        }
        return parse_rsa_public_key(spki, out);
    }
    if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_EC_PUBLIC_KEY, sizeof(MINIOS_LIB_PKCS7_OID_EC_PUBLIC_KEY))) {
        DerTlv curve_oid{};
        if (!cursor_expect(alg, MINIOS_LIB_PKCS7_TAG_OID, curve_oid)) {
            return false;
        }
        if (!alg.empty()) {
            return false;
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_PRIME256V1, sizeof(MINIOS_LIB_PKCS7_OID_PRIME256V1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P256,
                                       MINIOS_LIB_PKCS7_EC_P256_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP384R1, sizeof(MINIOS_LIB_PKCS7_OID_SECP384R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P384,
                                       MINIOS_LIB_PKCS7_EC_P384_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP521R1, sizeof(MINIOS_LIB_PKCS7_OID_SECP521R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P521,
                                       MINIOS_LIB_PKCS7_EC_P521_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP256K1, sizeof(MINIOS_LIB_PKCS7_OID_SECP256K1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP256K1,
                                       MINIOS_LIB_PKCS7_EC_SECP256K1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP256R1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP256R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256R1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP256R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP384R1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP384R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384R1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP384R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP512R1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP512R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512R1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP512R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP160R1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP160R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160R1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP160R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP192R1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP192R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192R1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP192R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP224R1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP224R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224R1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP224R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP320R1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP320R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320R1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP320R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP160T1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP160T1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160T1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP160T1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP192T1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP192T1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192T1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP192T1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP224T1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP224T1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224T1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP224T1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP256T1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP256T1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256T1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP256T1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP320T1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP320T1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320T1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP320T1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP384T1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP384T1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384T1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP384T1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_BRAINPOOLP512T1,
                        sizeof(MINIOS_LIB_PKCS7_OID_BRAINPOOLP512T1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512T1,
                                       MINIOS_LIB_PKCS7_EC_BRAINPOOLP512T1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_PRIME192V1, sizeof(MINIOS_LIB_PKCS7_OID_PRIME192V1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P192,
                                       MINIOS_LIB_PKCS7_EC_PRIME192V1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP192K1, sizeof(MINIOS_LIB_PKCS7_OID_SECP192K1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP192K1,
                                       MINIOS_LIB_PKCS7_EC_SECP192K1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP112R1, sizeof(MINIOS_LIB_PKCS7_OID_SECP112R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP112R1,
                                       MINIOS_LIB_PKCS7_EC_SECP112R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP112R2, sizeof(MINIOS_LIB_PKCS7_OID_SECP112R2))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP112R2,
                                       MINIOS_LIB_PKCS7_EC_SECP112R2_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP128R1, sizeof(MINIOS_LIB_PKCS7_OID_SECP128R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP128R1,
                                       MINIOS_LIB_PKCS7_EC_SECP128R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP128R2, sizeof(MINIOS_LIB_PKCS7_OID_SECP128R2))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP128R2,
                                       MINIOS_LIB_PKCS7_EC_SECP128R2_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP160K1, sizeof(MINIOS_LIB_PKCS7_OID_SECP160K1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160K1,
                                       MINIOS_LIB_PKCS7_EC_SECP160K1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP160R1, sizeof(MINIOS_LIB_PKCS7_OID_SECP160R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160R1,
                                       MINIOS_LIB_PKCS7_EC_SECP160R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP160R2, sizeof(MINIOS_LIB_PKCS7_OID_SECP160R2))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160R2,
                                       MINIOS_LIB_PKCS7_EC_SECP160R2_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_PRIME192V2, sizeof(MINIOS_LIB_PKCS7_OID_PRIME192V2))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME192V2,
                                       MINIOS_LIB_PKCS7_EC_PRIME192V2_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_PRIME192V3, sizeof(MINIOS_LIB_PKCS7_OID_PRIME192V3))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME192V3,
                                       MINIOS_LIB_PKCS7_EC_PRIME192V3_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_PRIME239V1, sizeof(MINIOS_LIB_PKCS7_OID_PRIME239V1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V1,
                                       MINIOS_LIB_PKCS7_EC_PRIME239V1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_PRIME239V2, sizeof(MINIOS_LIB_PKCS7_OID_PRIME239V2))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V2,
                                       MINIOS_LIB_PKCS7_EC_PRIME239V2_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_PRIME239V3, sizeof(MINIOS_LIB_PKCS7_OID_PRIME239V3))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V3,
                                       MINIOS_LIB_PKCS7_EC_PRIME239V3_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP224R1, sizeof(MINIOS_LIB_PKCS7_OID_SECP224R1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P224,
                                       MINIOS_LIB_PKCS7_EC_SECP224R1_COORD_BYTES, out);
        }
        if (oid_matches(curve_oid, MINIOS_LIB_PKCS7_OID_SECP224K1, sizeof(MINIOS_LIB_PKCS7_OID_SECP224K1))) {
            return parse_ec_public_key(spki, KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP224K1,
                                       MINIOS_LIB_PKCS7_EC_SECP224K1_COORD_BYTES, out);
        }
        return false;
    }
    if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_ED25519, sizeof(MINIOS_LIB_PKCS7_OID_ED25519))) {
        if (!alg.empty()) {
            return false;
        }
        DerTlv bit_string{};
        if (!cursor_expect(spki, MINIOS_LIB_PKCS7_TAG_BIT_STRING, bit_string) || !spki.empty()) {
            return false;
        }
        if (bit_string.length != 1 + MINIOS_LIB_PKCS7_ED25519_KEY_BYTES || bit_string.value[0] != 0) {
            return false;
        }
        out.ec_point = bit_string.value + 1;
        out.ec_point_length = MINIOS_LIB_PKCS7_ED25519_KEY_BYTES;
        out.kind = KeyKind::MINIOS_LIB_PKCS7_KEY_ED25519;
        return true;
    }
    return false;
}

bool parse_basic_constraints_value(const u8* data, usize length, X509Info& out) {
    DerCursor cursor{data, length, 0};
    DerTlv sequence{};
    if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, sequence) || !cursor.empty()) {
        return false;
    }
    DerCursor inner{sequence.value, sequence.length, 0};
    bool ca = false;
    i32 path_length = MINIOS_LIB_PKCS7_CERT_PATH_LEN_UNLIMITED;
    if (!inner.empty()) {
        DerTlv field{};
        if (!cursor_read(inner, field)) {
            return false;
        }
        if (field.tag == MINIOS_LIB_PKCS7_TAG_BOOLEAN) {
            if (field.length != 1) {
                return false;
            }
            ca = field.value[0] != 0;
            if (!inner.empty()) {
                if (!cursor_read(inner, field)) {
                    return false;
                }
                if (field.tag != MINIOS_LIB_PKCS7_TAG_INTEGER || !field.length) {
                    return false;
                }
                if (!ca) {
                    return false;
                }
                usize offset = 0;
                while (offset + 1 < field.length && field.value[offset] == 0) {
                    ++offset;
                }
                if ((field.value[offset] & 0x80U) != 0) {
                    return false;
                }
                const auto bytes = field.length - offset;
                if (bytes <= sizeof(u32)) {
                    u64 value = 0;
                    for (usize i = 0; i < bytes; ++i) {
                        value = (value << 8) | field.value[offset + i];
                    }
                    if (value <= MINIOS_LIB_PKCS7_MAX_CHAIN_DEPTH) {
                        path_length = static_cast<i32>(value);
                    }
                }
            }
        } else {
            return false;
        }
    }
    if (!inner.empty()) {
        return false;
    }
    out.is_ca = ca;
    out.path_length = path_length;
    out.has_basic_constraints = true;
    return true;
}

bool parse_x509_extensions(const DerTlv& extensions_tlv, X509Info& out) {
    DerCursor outer{extensions_tlv.value, extensions_tlv.length, 0};
    DerTlv sequence{};
    if (!cursor_expect(outer, MINIOS_LIB_PKCS7_TAG_SEQUENCE, sequence) || !outer.empty()) {
        return false;
    }
    DerCursor list{sequence.value, sequence.length, 0};
    while (!list.empty()) {
        DerTlv extension{};
        if (!cursor_expect(list, MINIOS_LIB_PKCS7_TAG_SEQUENCE, extension)) {
            return false;
        }
        DerCursor fields{extension.value, extension.length, 0};
        DerTlv oid{};
        if (!cursor_expect(fields, MINIOS_LIB_PKCS7_TAG_OID, oid)) {
            return false;
        }
        if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_BASIC_CONSTRAINTS, sizeof(MINIOS_LIB_PKCS7_OID_BASIC_CONSTRAINTS))) {
            if (out.has_basic_constraints) {
                return false;
            }
            if (!fields.empty()) {
                const auto saved = fields.offset;
                DerTlv critical{};
                if (!cursor_read(fields, critical)) {
                    return false;
                }
                if (critical.tag != MINIOS_LIB_PKCS7_TAG_BOOLEAN) {
                    fields.offset = saved;
                } else if (critical.length != 1) {
                    return false;
                }
            }
            DerTlv value{};
            if (!cursor_expect(fields, MINIOS_LIB_PKCS7_TAG_OCTET_STRING, value) || !fields.empty()) {
                return false;
            }
            if (!parse_basic_constraints_value(value.value, value.length, out)) {
                return false;
            }
        } else {
            while (!fields.empty()) {
                DerTlv skip{};
                if (!cursor_read(fields, skip)) {
                    return false;
                }
            }
        }
    }
    return true;
}

bool parse_x509(const u8* der, usize size, X509Info& out) {
    if (!der || !size) {
        return false;
    }
    DerCursor root_cursor{der, size, 0};
    DerTlv certificate{};
    if (!cursor_expect(root_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, certificate)) {
        return false;
    }
    if (!root_cursor.empty()) {
        return false;
    }
    DerCursor certificate_body{certificate.value, certificate.length, 0};
    DerTlv tbs{};
    DerTlv signature_algorithm{};
    DerTlv signature_value{};
    if (!cursor_expect(certificate_body, MINIOS_LIB_PKCS7_TAG_SEQUENCE, tbs)) {
        return false;
    }
    if (!cursor_expect(certificate_body, MINIOS_LIB_PKCS7_TAG_SEQUENCE, signature_algorithm)) {
        return false;
    }
    if (!cursor_expect(certificate_body, MINIOS_LIB_PKCS7_TAG_BIT_STRING, signature_value)) {
        return false;
    }
    if (!certificate_body.empty()) {
        return false;
    }
    out.tbs = tbs.raw;
    out.tbs_length = tbs.raw_length;
    out.signature_algorithm = signature_algorithm.value;
    out.signature_algorithm_length = signature_algorithm.length;
    out.signature_value = signature_value.value;
    out.signature_value_length = signature_value.length;
    DerCursor tbs_cursor{tbs.value, tbs.length, 0};
    DerTlv serial{};
    if (!cursor_read(tbs_cursor, serial)) {
        return false;
    }
    if (serial.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
        if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_INTEGER, serial)) {
            return false;
        }
    } else if (serial.tag != MINIOS_LIB_PKCS7_TAG_INTEGER) {
        return false;
    }
    DerTlv tbs_signature_algorithm{};
    if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, tbs_signature_algorithm)) {
        return false;
    }
    (void)tbs_signature_algorithm;
    DerTlv issuer{};
    if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, issuer)) {
        return false;
    }
    DerTlv validity{};
    if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, validity)) {
        return false;
    }
    DerTlv subject{};
    if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, subject)) {
        return false;
    }
    (void)validity;
    DerTlv spki{};
    if (!cursor_expect(tbs_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, spki)) {
        return false;
    }
    out.issuer = issuer.raw;
    out.issuer_length = issuer.raw_length;
    out.subject = subject.raw;
    out.subject_length = subject.raw_length;
    out.serial = serial.value;
    out.serial_length = serial.length;
    out.spki = spki.raw;
    out.spki_length = spki.raw_length;
    while (!tbs_cursor.empty()) {
        DerTlv extra{};
        if (!cursor_read(tbs_cursor, extra)) {
            return false;
        }
        if (extra.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_3) {
            if (!parse_x509_extensions(extra, out)) {
                return false;
            }
        }
    }
    if (!parse_public_key(spki, out)) {
        return false;
    }
    if (out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_RSA) {
        if (!out.modulus_length || !out.exponent_length) {
            return false;
        }
    } else {
        const auto known_public_key =
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P256 || out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P384 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P521 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP256K1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256R1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384R1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512R1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160R1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192R1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224R1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320R1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160T1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192T1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224T1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256T1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320T1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384T1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512T1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P192 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP192K1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP112R1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP112R2 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP128R1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP128R2 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160K1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160R1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160R2 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME192V2 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME192V3 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V1 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V2 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V3 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P224 ||
            out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP224K1 || out.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_ED25519;
        if (!known_public_key) {
            return false;
        }
        if (!out.ec_point_length) {
            return false;
        }
    }
    return true;
}

usize strip_integer_padding(const u8* data, usize length) {
    usize offset = 0;
    while (offset + 1 < length) {
        if (data[offset] != 0) {
            break;
        }
        ++offset;
    }
    return offset;
}

bool integers_equal(const u8* lhs, usize lhs_length, const u8* rhs, usize rhs_length) {
    if (!lhs || !rhs) {
        return false;
    }
    if (!lhs_length || !rhs_length) {
        return false;
    }
    const auto lhs_offset = strip_integer_padding(lhs, lhs_length);
    const auto rhs_offset = strip_integer_padding(rhs, rhs_length);
    if (lhs_length - lhs_offset != rhs_length - rhs_offset) {
        return false;
    }
    return memcmp(lhs + lhs_offset, rhs + rhs_offset, lhs_length - lhs_offset) == 0;
}

bool load_limbs(const u8* data, usize length, u32* out, usize max_limbs, usize& out_limbs, usize& significant_bytes) {
    if (!data || !length) {
        return false;
    }
    usize start = 0;
    while (start < length && data[start] == 0) {
        ++start;
    }
    if (start == length) {
        return false;
    }
    const auto bytes = length - start;
    if (bytes > max_limbs * (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8)) {
        return false;
    }
    const auto limbs = (bytes + (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8) - 1) / (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8);
    memset(out, 0, max_limbs * sizeof(u32));
    for (usize i = 0; i < bytes; ++i) {
        const auto byte = data[start + bytes - 1 - i];
        const auto limb_index = i / (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8);
        const auto shift = (i % (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8)) * 8;
        out[limb_index] |= static_cast<u32>(byte) << shift;
    }
    out_limbs = limbs;
    significant_bytes = bytes;
    return true;
}

bool load_exponent(const u8* data, usize length, u64& exponent) {
    if (!data || !length) {
        return false;
    }
    usize start = 0;
    while (start < length && data[start] == 0) {
        ++start;
    }
    if (start == length) {
        return false;
    }
    const auto bytes = length - start;
    if (bytes > MINIOS_LIB_PKCS7_RSA_MAX_EXPONENT_BYTES) {
        return false;
    }
    u64 value = 0;
    for (usize i = 0; i < bytes; ++i) {
        value = (value << 8) | static_cast<u64>(data[start + i]);
    }
    if (value < MINIOS_LIB_PKCS7_RSA_PUBLIC_EXPONENT_MIN) {
        return false;
    }
    exponent = value;
    return true;
}

bool limbs_greater_or_equal(const u32* lhs, const u32* rhs, usize count) {
    for (usize i = count; i > 0; --i) {
        const auto index = i - 1;
        if (lhs[index] > rhs[index]) {
            return true;
        }
        if (lhs[index] < rhs[index]) {
            return false;
        }
    }
    return true;
}

void limbs_subtract(u32* lhs, const u32* rhs, usize count) {
    u64 borrow = 0;
    for (usize i = 0; i < count; ++i) {
        const auto sub = static_cast<u64>(rhs[i]) + borrow;
        const auto value = static_cast<u64>(lhs[i]);
        borrow = value < sub ? 1 : 0;
        lhs[i] = static_cast<u32>(value - sub);
    }
}

u32 compute_n0inv(u32 modulus_low) {
    u32 inverse = 1;
    for (usize i = 0; i < 5; ++i) {
        inverse = inverse * (2U - modulus_low * inverse);
    }
    return 0U - inverse;
}

void montgomery_multiply(u32* out, const u32* lhs, const u32* rhs, const u32* modulus, usize limbs, u32 n0inv) {
    u64 temp[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS + 2]{};
    for (usize i = 0; i < limbs; ++i) {
        u64 carry = 0;
        for (usize j = 0; j < limbs; ++j) {
            const auto acc = temp[j] + static_cast<u64>(lhs[j]) * rhs[i] + carry;
            temp[j] = static_cast<u32>(acc);
            carry = acc >> MINIOS_LIB_PKCS7_RSA_LIMB_BITS;
        }
        auto acc = temp[limbs] + carry;
        temp[limbs] = static_cast<u32>(acc);
        temp[limbs + 1] = acc >> MINIOS_LIB_PKCS7_RSA_LIMB_BITS;

        const auto q = static_cast<u32>(static_cast<u32>(temp[0]) * n0inv);
        acc = temp[0] + static_cast<u64>(q) * modulus[0];
        carry = acc >> MINIOS_LIB_PKCS7_RSA_LIMB_BITS;
        for (usize j = 1; j < limbs; ++j) {
            acc = temp[j] + static_cast<u64>(q) * modulus[j] + carry;
            temp[j - 1] = static_cast<u32>(acc);
            carry = acc >> MINIOS_LIB_PKCS7_RSA_LIMB_BITS;
        }
        acc = temp[limbs] + carry;
        temp[limbs - 1] = static_cast<u32>(acc);
        carry = acc >> MINIOS_LIB_PKCS7_RSA_LIMB_BITS;
        temp[limbs] = temp[limbs + 1] + carry;
    }
    u32 result[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    for (usize i = 0; i < limbs; ++i) {
        result[i] = static_cast<u32>(temp[i]);
    }
    const auto high = temp[limbs] != 0;
    const auto need_subtract = high || limbs_greater_or_equal(result, modulus, limbs);
    if (need_subtract) {
        limbs_subtract(result, modulus, limbs);
    }
    memcpy(out, result, limbs * sizeof(u32));
}

void calculate_r2(u32* out, const u32* modulus, usize limbs) {
    memset(out, 0, limbs * sizeof(u32));
    out[0] = 1;
    const auto iterations = limbs * MINIOS_LIB_PKCS7_RSA_LIMB_BITS * 2;
    for (usize i = 0; i < iterations; ++i) {
        u32 carry = 0;
        for (usize j = 0; j < limbs; ++j) {
            const auto next = out[j] >> (MINIOS_LIB_PKCS7_RSA_LIMB_BITS - 1);
            out[j] = (out[j] << 1) | carry;
            carry = next;
        }
        const auto need_subtract = carry != 0 || limbs_greater_or_equal(out, modulus, limbs);
        if (need_subtract) {
            limbs_subtract(out, modulus, limbs);
        }
    }
}

bool montgomery_power(const u32* modulus, usize limbs, u32 n0inv, const u32* base, u64 exponent, u32* out) {
    if (!exponent) {
        return false;
    }
    u32 r2[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    u32 base_mont[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    u32 acc[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    calculate_r2(r2, modulus, limbs);
    montgomery_multiply(base_mont, base, r2, modulus, limbs, n0inv);
    montgomery_multiply(acc, MINIOS_LIB_PKCS7_RSA_MONTGOMERY_ONE, r2, modulus, limbs, n0inv);
    int top_bit = -1;
    for (int bit = 63; bit >= 0; --bit) {
        const auto mask = 1ULL << static_cast<usize>(bit);
        if ((exponent & mask) != 0) {
            top_bit = bit;
            break;
        }
    }
    if (top_bit < 0) {
        return false;
    }
    for (int bit = top_bit; bit >= 0; --bit) {
        montgomery_multiply(acc, acc, acc, modulus, limbs, n0inv);
        const auto mask = 1ULL << static_cast<usize>(bit);
        if ((exponent & mask) != 0) {
            montgomery_multiply(acc, acc, base_mont, modulus, limbs, n0inv);
        }
    }
    montgomery_multiply(out, acc, MINIOS_LIB_PKCS7_RSA_MONTGOMERY_ONE, modulus, limbs, n0inv);
    erase_bytes(base_mont, sizeof(base_mont));
    erase_bytes(acc, sizeof(acc));
    return true;
}

RsaVerifyResult rsa_verify_pkcs1_v15(const X509Info& key, const u8* signature, usize signature_length,
                                     const HashValue& digest, HashAlgorithm hash_algorithm) {
    if (!signature || !signature_length) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    if (!digest.size) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    u32 modulus[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    usize limbs = 0;
    usize modulus_bytes = 0;
    if (!load_limbs(key.modulus, key.modulus_length, modulus, MINIOS_LIB_PKCS7_RSA_MAX_LIMBS, limbs, modulus_bytes)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    const auto top_limb_bits =
        static_cast<usize>(MINIOS_LIB_PKCS7_RSA_LIMB_BITS) - static_cast<usize>(__builtin_clz(modulus[limbs - 1]));
    const auto modulus_bits = (limbs - 1) * MINIOS_LIB_PKCS7_RSA_LIMB_BITS + top_limb_bits;
    if (modulus_bits < MINIOS_LIB_PKCS7_RSA_MIN_BITS || modulus_bits > MINIOS_LIB_PKCS7_RSA_MAX_BITS) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    if ((modulus[0] & 1U) == 0) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    u64 exponent = 0;
    if (!load_exponent(key.exponent, key.exponent_length, exponent)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    if (signature_length > modulus_bytes) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    u32 base[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    usize base_limbs = 0;
    usize base_bytes = 0;
    if (!load_limbs(signature, signature_length, base, MINIOS_LIB_PKCS7_RSA_MAX_LIMBS, base_limbs, base_bytes)) {
        // 零签名（全部为零）不能通过 PKCS#1 填充检查。
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    if (base_limbs > limbs) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    if (limbs_greater_or_equal(base, modulus, limbs)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    const auto n0inv = compute_n0inv(modulus[0]);
    u32 recovered[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    if (!montgomery_power(modulus, limbs, n0inv, base, exponent, recovered)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    const auto recovered_total = limbs * (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8);
    const auto expected_offset = recovered_total - modulus_bytes;
    const auto* digest_info = hash_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256
                                  ? MINIOS_LIB_PKCS7_SHA256_DIGEST_INFO
                                  : MINIOS_LIB_PKCS7_SHA512_DIGEST_INFO;
    const auto digest_info_length = hash_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256
                                        ? MINIOS_LIB_PKCS7_SHA256_DIGEST_INFO_BYTES
                                        : MINIOS_LIB_PKCS7_SHA512_DIGEST_INFO_BYTES;
    const auto total_expected = digest_info_length + digest.size;
    if (modulus_bytes < total_expected + MINIOS_LIB_PKCS7_RSA_EM_MIN_PADDING + 3) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    const auto padding_end = recovered_total - total_expected - 1;
    const auto digest_info_start = padding_end + 1;
    u8 difference = 0;
    for (usize i = 0; i < recovered_total; ++i) {
        const auto limb_index = limbs - 1 - i / (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8);
        const auto shift = (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8 - 1 - i % (MINIOS_LIB_PKCS7_RSA_LIMB_BITS / 8)) * 8;
        const auto actual = static_cast<u8>(recovered[limb_index] >> shift);
        u8 expected_byte = 0;
        if (i == expected_offset + 1) {
            expected_byte = 1;
        } else if (i > expected_offset + 1 && i < padding_end) {
            expected_byte = MINIOS_LIB_PKCS7_RSA_EM_PADDING_BYTE;
        } else if (i >= digest_info_start && i < digest_info_start + digest_info_length) {
            expected_byte = digest_info[i - digest_info_start];
        } else if (i >= digest_info_start + digest_info_length) {
            expected_byte = digest.bytes[i - digest_info_start - digest_info_length];
        }
        difference |= actual ^ expected_byte;
    }
    if (difference != 0) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_OK;
}

u8 rsa_recovered_byte(const u32* limbs, usize limb_count, usize total_bytes, usize index) {
    if (index >= total_bytes) {
        return 0;
    }
    const auto limb_index = limb_count - 1 - index / sizeof(u32);
    const auto shift = (sizeof(u32) - 1 - index % sizeof(u32)) * 8;
    return static_cast<u8>(limbs[limb_index] >> shift);
}

bool mgf1_chunk(const u8* seed, usize seed_length, HashAlgorithm algorithm, u32 counter, u8* out, usize& out_length) {
    Sha256Context sha256{};
    Sha512Context sha512{};
    hash_init(algorithm, sha256, sha512);
    hash_update(algorithm, sha256, sha512, seed, seed_length);
    u8 counter_bytes[4]{};
    counter_bytes[0] = static_cast<u8>(counter >> 24);
    counter_bytes[1] = static_cast<u8>(counter >> 16);
    counter_bytes[2] = static_cast<u8>(counter >> 8);
    counter_bytes[3] = static_cast<u8>(counter);
    hash_update(algorithm, sha256, sha512, counter_bytes, sizeof(counter_bytes));
    HashValue value{};
    hash_final(algorithm, sha256, sha512, value);
    erase_bytes(&sha256, sizeof(sha256));
    erase_bytes(&sha512, sizeof(sha512));
    if (value.size > MINIOS_LIB_PKCS7_MAX_HASH_BYTES) {
        erase_bytes(&value, sizeof(value));
        return false;
    }
    memcpy(out, value.bytes, value.size);
    out_length = value.size;
    erase_bytes(&value, sizeof(value));
    return true;
}

__attribute__((noinline)) RsaVerifyResult pss_check_em(const u32* recovered, usize limbs, usize modulus_bits,
                                                       const HashValue& digest, HashAlgorithm hash_algorithm,
                                                       u32 salt_length) {
    const auto hash_length = hash_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256
                                 ? MINIOS_LIB_PKCS7_HASH_SHA256_BYTES
                                 : MINIOS_LIB_PKCS7_HASH_SHA512_BYTES;
    const auto total_bytes = limbs * sizeof(u32);
    const auto em_length = (modulus_bits + 6) / 8;
    if (em_length < hash_length + salt_length + 2) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    const auto em_offset = total_bytes - em_length;
    for (usize i = 0; i < em_offset; ++i) {
        if (rsa_recovered_byte(recovered, limbs, total_bytes, i) != 0) {
            return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
        }
    }
    if (rsa_recovered_byte(recovered, limbs, total_bytes, total_bytes - 1) != MINIOS_LIB_PKCS7_PSS_TRAILER_BYTE) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    const auto db_length = em_length - hash_length - 1;
    const auto h_offset = em_offset + db_length;
    u8 h_value[MINIOS_LIB_PKCS7_MAX_HASH_BYTES]{};
    for (usize i = 0; i < hash_length; ++i) {
        h_value[i] = rsa_recovered_byte(recovered, limbs, total_bytes, h_offset + i);
    }
    const auto unused_bits = 8 * em_length - (modulus_bits - 1);
    const u8 top_mask = unused_bits == 0 ? static_cast<u8>(0) : static_cast<u8>(0xffU << (8 - unused_bits));
    const u8 top_clear_mask = static_cast<u8>(~top_mask);
    const auto first_masked = rsa_recovered_byte(recovered, limbs, total_bytes, em_offset);
    if ((first_masked & top_mask) != 0) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    const auto separator_index = db_length - salt_length - 1;
    Sha256Context sha256{};
    Sha512Context sha512{};
    hash_init(hash_algorithm, sha256, sha512);
    u8 zeroes[8]{};
    hash_update(hash_algorithm, sha256, sha512, zeroes, sizeof(zeroes));
    hash_update(hash_algorithm, sha256, sha512, digest.bytes, digest.size);
    usize db_index = 0;
    u32 counter = 0;
    while (db_index < db_length) {
        u8 mask[MINIOS_LIB_PKCS7_MAX_HASH_BYTES]{};
        usize mask_length = 0;
        if (!mgf1_chunk(h_value, hash_length, hash_algorithm, counter, mask, mask_length) || !mask_length) {
            return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
        }
        ++counter;
        for (usize i = 0; i < mask_length && db_index < db_length; ++i, ++db_index) {
            auto db =
                static_cast<u8>(rsa_recovered_byte(recovered, limbs, total_bytes, em_offset + db_index) ^ mask[i]);
            if (db_index == 0) {
                db &= top_clear_mask;
            }
            if (db_index < separator_index) {
                if (db != 0) {
                    return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
                }
            } else if (db_index == separator_index) {
                if (db != 1) {
                    return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
                }
            } else {
                hash_update(hash_algorithm, sha256, sha512, &db, 1);
            }
        }
    }
    HashValue computed{};
    hash_final(hash_algorithm, sha256, sha512, computed);
    if (computed.size != hash_length || memcmp(computed.bytes, h_value, hash_length) != 0) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_OK;
}

RsaVerifyResult rsa_verify_pss(const X509Info& key, const u8* signature, usize signature_length,
                               const HashValue& digest, HashAlgorithm hash_algorithm, u32 salt_length) {
    if (!signature || !signature_length) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    if (!digest.size) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    const auto hash_length = hash_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256
                                 ? MINIOS_LIB_PKCS7_HASH_SHA256_BYTES
                                 : MINIOS_LIB_PKCS7_HASH_SHA512_BYTES;
    if (digest.size != hash_length) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    u32 modulus[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    usize limbs = 0;
    usize modulus_bytes = 0;
    if (!load_limbs(key.modulus, key.modulus_length, modulus, MINIOS_LIB_PKCS7_RSA_MAX_LIMBS, limbs, modulus_bytes)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    const auto top_limb_bits =
        static_cast<usize>(MINIOS_LIB_PKCS7_RSA_LIMB_BITS) - static_cast<usize>(__builtin_clz(modulus[limbs - 1]));
    const auto modulus_bits = (limbs - 1) * MINIOS_LIB_PKCS7_RSA_LIMB_BITS + top_limb_bits;
    if (modulus_bits < MINIOS_LIB_PKCS7_RSA_MIN_BITS || modulus_bits > MINIOS_LIB_PKCS7_RSA_MAX_BITS) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    if ((modulus[0] & 1U) == 0) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    u64 exponent = 0;
    if (!load_exponent(key.exponent, key.exponent_length, exponent)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    if (signature_length > modulus_bytes) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    u32 base[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    usize base_limbs = 0;
    usize base_bytes = 0;
    if (!load_limbs(signature, signature_length, base, MINIOS_LIB_PKCS7_RSA_MAX_LIMBS, base_limbs, base_bytes)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH;
    }
    if (base_limbs > limbs || limbs_greater_or_equal(base, modulus, limbs)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    const auto n0inv = compute_n0inv(modulus[0]);
    u32 recovered[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    if (!montgomery_power(modulus, limbs, n0inv, base, exponent, recovered)) {
        return RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED;
    }
    return pss_check_em(recovered, limbs, modulus_bits, digest, hash_algorithm, salt_length);
}

bool ec_limbs_zero(const u32* value, usize limbs) {
    for (usize i = 0; i < limbs; ++i) {
        if (value[i] != 0) {
            return false;
        }
    }
    return true;
}

bool ec_limbs_less(const u32* lhs, const u32* rhs, usize limbs) {
    for (usize i = limbs; i > 0; --i) {
        const auto index = i - 1;
        if (lhs[index] < rhs[index]) {
            return true;
        }
        if (lhs[index] > rhs[index]) {
            return false;
        }
    }
    return false;
}

bool ec_limbs_equal(const u32* lhs, const u32* rhs, usize limbs) {
    for (usize i = 0; i < limbs; ++i) {
        if (lhs[i] != rhs[i]) {
            return false;
        }
    }
    return true;
}

void ec_copy_limbs(u32* out, const u32* in, usize limbs) {
    memset(out, 0, MINIOS_LIB_PKCS7_EC_MAX_LIMBS * sizeof(u32));
    memcpy(out, in, limbs * sizeof(u32));
}

bool load_unsigned_limbs(const u8* data, usize length, u32* out, usize max_limbs) {
    if (!data && length) {
        return false;
    }
    if (length > max_limbs * sizeof(u32)) {
        return false;
    }
    memset(out, 0, max_limbs * sizeof(u32));
    for (usize i = 0; i < length; ++i) {
        const auto value = data[length - 1 - i];
        out[i / sizeof(u32)] |= static_cast<u32>(value) << ((i % sizeof(u32)) * 8);
    }
    return true;
}

void ec_add_mod(u32* out, const u32* lhs, const u32* rhs, const u32* modulus, usize limbs) {
    u64 carry = 0;
    for (usize i = 0; i < limbs; ++i) {
        const auto sum = static_cast<u64>(lhs[i]) + rhs[i] + carry;
        out[i] = static_cast<u32>(sum);
        carry = sum >> 32;
    }
    if (carry || !ec_limbs_less(out, modulus, limbs)) {
        limbs_subtract(out, modulus, limbs);
    }
}

void ec_sub_mod(u32* out, const u32* lhs, const u32* rhs, const u32* modulus, usize limbs) {
    u64 borrow = 0;
    for (usize i = 0; i < limbs; ++i) {
        const auto sub = static_cast<u64>(rhs[i]) + borrow;
        const auto value = static_cast<u64>(lhs[i]);
        borrow = value < sub ? 1 : 0;
        out[i] = static_cast<u32>(value - sub);
    }
    if (borrow) {
        u64 carry = 0;
        for (usize i = 0; i < limbs; ++i) {
            const auto sum = static_cast<u64>(out[i]) + modulus[i] + carry;
            out[i] = static_cast<u32>(sum);
            carry = sum >> 32;
        }
    }
}

void ec_mod_context_init(EcModContext& context, const u32* modulus, usize limbs) {
    context.modulus = modulus;
    context.limbs = limbs;
    context.n0inv = compute_n0inv(modulus[0]);
    calculate_r2(context.r2, modulus, limbs);
}

void ec_mod_mul(u32* out, const u32* lhs, const u32* rhs, const EcModContext& context) {
    u32 lhs_mont[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    u32 rhs_mont[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    u32 product[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    montgomery_multiply(lhs_mont, lhs, context.r2, context.modulus, context.limbs, context.n0inv);
    montgomery_multiply(rhs_mont, rhs, context.r2, context.modulus, context.limbs, context.n0inv);
    montgomery_multiply(product, lhs_mont, rhs_mont, context.modulus, context.limbs, context.n0inv);
    montgomery_multiply(out, product, MINIOS_LIB_PKCS7_EC_ONE, context.modulus, context.limbs, context.n0inv);
}

void ec_mod_pow(u32* out, const u32* base, const u32* exponent, const EcModContext& context) {
    u32 base_mont[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    u32 accumulator[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    u32 temporary[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    montgomery_multiply(base_mont, base, context.r2, context.modulus, context.limbs, context.n0inv);
    montgomery_multiply(accumulator, MINIOS_LIB_PKCS7_EC_ONE, context.r2, context.modulus, context.limbs,
                        context.n0inv);
    int top_limb = -1;
    for (usize i = context.limbs; i > 0; --i) {
        if (exponent[i - 1] != 0) {
            top_limb = static_cast<int>(i - 1);
            break;
        }
    }
    if (top_limb < 0) {
        montgomery_multiply(out, accumulator, MINIOS_LIB_PKCS7_EC_ONE, context.modulus, context.limbs, context.n0inv);
        return;
    }
    for (int limb_index = top_limb; limb_index >= 0; --limb_index) {
        const auto value = exponent[limb_index];
        int top_bit = 31;
        if (limb_index == top_limb) {
            top_bit = 31 - __builtin_clz(value);
        }
        for (int bit = top_bit; bit >= 0; --bit) {
            montgomery_multiply(temporary, accumulator, accumulator, context.modulus, context.limbs, context.n0inv);
            memcpy(accumulator, temporary, MINIOS_LIB_PKCS7_EC_MAX_LIMBS * sizeof(u32));
            if ((value >> bit) & 1U) {
                montgomery_multiply(temporary, accumulator, base_mont, context.modulus, context.limbs, context.n0inv);
                memcpy(accumulator, temporary, MINIOS_LIB_PKCS7_EC_MAX_LIMBS * sizeof(u32));
            }
        }
    }
    montgomery_multiply(out, accumulator, MINIOS_LIB_PKCS7_EC_ONE, context.modulus, context.limbs, context.n0inv);
}

void ec_mod_inverse(u32* out, const u32* value, const EcModContext& context) {
    u32 exponent[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    ec_copy_limbs(exponent, context.modulus, context.limbs);
    limbs_subtract(exponent, MINIOS_LIB_PKCS7_EC_TWO, context.limbs);
    ec_mod_pow(out, value, exponent, context);
}

void ec_element_from_limbs(EcElement& out, const u32* limbs, usize count) {
    memset(out.values, 0, sizeof(out.values));
    memcpy(out.values, limbs, count * sizeof(u32));
}

void ec_field_mul(EcElement& out, const EcElement& lhs, const EcElement& rhs, const EcModContext& field) {
    u32 result[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    ec_mod_mul(result, lhs.values, rhs.values, field);
    memcpy(out.values, result, sizeof(out.values));
}

void ec_field_add(EcElement& out, const EcElement& lhs, const EcElement& rhs, const EcModContext& field) {
    u32 result[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    ec_add_mod(result, lhs.values, rhs.values, field.modulus, field.limbs);
    memcpy(out.values, result, sizeof(out.values));
}

void ec_field_sub(EcElement& out, const EcElement& lhs, const EcElement& rhs, const EcModContext& field) {
    u32 result[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    ec_sub_mod(result, lhs.values, rhs.values, field.modulus, field.limbs);
    memcpy(out.values, result, sizeof(out.values));
}

void ec_field_double(EcElement& out, const EcElement& value, const EcModContext& field) {
    ec_field_add(out, value, value, field);
}

EcJacobianPoint ec_point_double(const EcJacobianPoint& point, const EcCurve& curve, const EcModContext& field) {
    if (point.infinity || ec_limbs_zero(point.y.values, field.limbs)) {
        return {};
    }
    EcElement y2{};
    EcElement y4{};
    EcElement s{};
    EcElement m{};
    EcElement x2{};
    EcElement z2{};
    EcElement z4{};
    EcElement t{};
    EcElement x3{};
    EcElement y3{};
    EcElement z3{};
    EcElement curve_a{};
    ec_element_from_limbs(curve_a, curve.a, field.limbs);
    ec_field_mul(y2, point.y, point.y, field);
    ec_field_mul(s, point.x, y2, field);
    ec_field_double(s, s, field);
    ec_field_double(s, s, field);
    ec_field_mul(x2, point.x, point.x, field);
    ec_field_add(m, x2, x2, field);
    ec_field_add(m, m, x2, field);
    ec_field_mul(z2, point.z, point.z, field);
    ec_field_mul(z4, z2, z2, field);
    ec_field_mul(t, z4, curve_a, field);
    ec_field_add(m, m, t, field);
    ec_field_mul(t, m, m, field);
    ec_field_sub(x3, t, s, field);
    ec_field_sub(x3, x3, s, field);
    ec_field_sub(t, s, x3, field);
    ec_field_mul(t, m, t, field);
    ec_field_mul(y4, y2, y2, field);
    ec_field_double(y4, y4, field);
    ec_field_double(y4, y4, field);
    ec_field_double(y4, y4, field);
    ec_field_sub(y3, t, y4, field);
    ec_field_double(z3, point.y, field);
    ec_field_mul(z3, z3, point.z, field);
    EcJacobianPoint result{};
    result.x = x3;
    result.y = y3;
    result.z = z3;
    result.infinity = false;
    return result;
}

__attribute__((noinline)) EcJacobianPoint ec_point_add_mixed(const EcJacobianPoint& point, const EcAffinePoint& affine,
                                                             const EcCurve& curve, const EcModContext& field) {
    if (point.infinity) {
        EcJacobianPoint result{};
        result.x = affine.x;
        result.y = affine.y;
        result.z = {};
        result.z.values[0] = 1;
        result.infinity = false;
        return result;
    }
    EcElement z1z1{};
    EcElement u2{};
    EcElement s2{};
    EcElement h{};
    EcElement r{};
    EcElement hh{};
    EcElement hhh{};
    EcElement v{};
    EcElement t{};
    EcElement x3{};
    EcElement y3{};
    EcElement z3{};
    ec_field_mul(z1z1, point.z, point.z, field);
    ec_field_mul(u2, affine.x, z1z1, field);
    ec_field_mul(s2, affine.y, point.z, field);
    ec_field_mul(s2, s2, z1z1, field);
    ec_field_sub(h, u2, point.x, field);
    ec_field_sub(r, s2, point.y, field);
    if (ec_limbs_zero(h.values, field.limbs)) {
        if (ec_limbs_zero(r.values, field.limbs)) {
            return ec_point_double(point, curve, field);
        }
        return {};
    }
    ec_field_mul(hh, h, h, field);
    ec_field_mul(hhh, h, hh, field);
    ec_field_mul(v, point.x, hh, field);
    ec_field_mul(x3, r, r, field);
    ec_field_sub(x3, x3, hhh, field);
    ec_field_double(t, v, field);
    ec_field_sub(x3, x3, t, field);
    ec_field_sub(t, v, x3, field);
    ec_field_mul(y3, r, t, field);
    ec_field_mul(t, point.y, hhh, field);
    ec_field_sub(y3, y3, t, field);
    ec_field_mul(z3, point.z, h, field);
    EcJacobianPoint result{};
    result.x = x3;
    result.y = y3;
    result.z = z3;
    result.infinity = false;
    return result;
}

__attribute__((noinline)) bool ec_jacobian_to_affine(EcAffinePoint& out, const EcJacobianPoint& point,
                                                     const EcModContext& field) {
    if (point.infinity || ec_limbs_zero(point.z.values, field.limbs)) {
        return false;
    }
    EcElement z_inverse{};
    EcElement z_inverse2{};
    EcElement z_inverse3{};
    ec_mod_inverse(z_inverse.values, point.z.values, field);
    ec_field_mul(z_inverse2, z_inverse, z_inverse, field);
    ec_field_mul(z_inverse3, z_inverse2, z_inverse, field);
    ec_field_mul(out.x, point.x, z_inverse2, field);
    ec_field_mul(out.y, point.y, z_inverse3, field);
    return true;
}

__attribute__((noinline)) bool ec_scalar_multiply(EcAffinePoint& out, const u32* scalar, const EcAffinePoint& base,
                                                  const EcCurve& curve, const EcModContext& field) {
    int top_limb = -1;
    for (usize i = MINIOS_LIB_PKCS7_EC_MAX_LIMBS; i > 0; --i) {
        if (scalar[i - 1] != 0) {
            top_limb = static_cast<int>(i - 1);
            break;
        }
    }
    if (top_limb < 0) {
        return false;
    }
    EcJacobianPoint result{};
    result.infinity = true;
    for (int limb_index = top_limb; limb_index >= 0; --limb_index) {
        const auto value = scalar[limb_index];
        int top_bit = 31;
        if (limb_index == top_limb) {
            top_bit = 31 - __builtin_clz(value);
        }
        for (int bit = top_bit; bit >= 0; --bit) {
            result = ec_point_double(result, curve, field);
            if ((value >> bit) & 1U) {
                result = ec_point_add_mixed(result, base, curve, field);
            }
        }
    }
    return ec_jacobian_to_affine(out, result, field);
}

__attribute__((noinline)) bool ec_point_on_curve(const EcAffinePoint& point, const EcCurve& curve,
                                                 const EcModContext& field) {
    if (!ec_limbs_less(point.x.values, curve.prime, field.limbs) ||
        !ec_limbs_less(point.y.values, curve.prime, field.limbs)) {
        return false;
    }
    EcElement lhs{};
    EcElement x2{};
    EcElement x3{};
    EcElement ax{};
    EcElement rhs{};
    EcElement curve_a{};
    EcElement curve_b{};
    ec_element_from_limbs(curve_a, curve.a, field.limbs);
    ec_element_from_limbs(curve_b, curve.b, field.limbs);
    ec_field_mul(lhs, point.y, point.y, field);
    ec_field_mul(x2, point.x, point.x, field);
    ec_field_mul(x3, x2, point.x, field);
    ec_field_mul(ax, curve_a, point.x, field);
    ec_field_add(rhs, x3, ax, field);
    ec_field_add(rhs, rhs, curve_b, field);
    return ec_limbs_equal(lhs.values, rhs.values, field.limbs);
}

bool ec_sqrt_exponent(u32* out, const u32* prime, usize limbs) {
    memset(out, 0, MINIOS_LIB_PKCS7_EC_MAX_LIMBS * sizeof(u32));
    u64 carry = 1;
    for (usize i = 0; i < limbs; ++i) {
        const auto sum = static_cast<u64>(prime[i]) + carry;
        out[i] = static_cast<u32>(sum);
        carry = sum >> 32;
    }
    if (carry != 0) {
        return false;
    }
    u32 upper = 0;
    for (usize i = limbs; i > 0; --i) {
        const auto index = i - 1;
        const auto current = out[index];
        out[index] = (current >> MINIOS_LIB_PKCS7_EC_SQRT_DIVISOR_SHIFT) |
                     (upper << (32 - MINIOS_LIB_PKCS7_EC_SQRT_DIVISOR_SHIFT));
        upper = current & ((1U << MINIOS_LIB_PKCS7_EC_SQRT_DIVISOR_SHIFT) - 1U);
    }
    return upper == 0;
}

void ec_shift_right_one(u32* value, usize limbs) {
    u32 carry = 0;
    for (usize i = limbs; i > 0; --i) {
        const auto current = value[i - 1];
        value[i - 1] = (current >> 1U) | (carry << (MINIOS_LIB_PKCS7_EC_BITS_PER_LIMB - 1U));
        carry = current & 1U;
    }
}

void ec_increment_limbs(u32* value, usize limbs) {
    u64 carry = 1;
    for (usize i = 0; i < limbs; ++i) {
        const auto sum = static_cast<u64>(value[i]) + carry;
        value[i] = static_cast<u32>(sum);
        carry = sum >> MINIOS_LIB_PKCS7_EC_BITS_PER_LIMB;
        if (!carry) {
            return;
        }
    }
}

bool ec_tonelli_shanks_sqrt(EcElement& out, const EcElement& value, const EcCurve& curve, const EcModContext& field) {
    const auto limbs = field.limbs;
    u32 prime_minus_one[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    ec_copy_limbs(prime_minus_one, curve.prime, limbs);
    u32 one[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    one[0] = 1;
    limbs_subtract(prime_minus_one, one, limbs);
    u32 q[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    ec_copy_limbs(q, prime_minus_one, limbs);
    u32 s = 0;
    while ((q[0] & 1U) == 0) {
        ec_shift_right_one(q, limbs);
        ++s;
        if (s >= limbs * MINIOS_LIB_PKCS7_EC_BITS_PER_LIMB) {
            return false;
        }
    }
    u32 half_exp[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    ec_copy_limbs(half_exp, prime_minus_one, limbs);
    ec_shift_right_one(half_exp, limbs);
    EcElement non_residue{};
    non_residue.values[0] = MINIOS_LIB_PKCS7_EC_TONELLI_FIRST_NON_RESIDUE;
    bool found_non_residue = false;
    for (u32 attempt = 0; attempt < MINIOS_LIB_PKCS7_EC_TONELLI_ATTEMPT_LIMIT; ++attempt) {
        u32 legendre[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
        ec_mod_pow(legendre, non_residue.values, half_exp, field);
        if (ec_limbs_equal(legendre, prime_minus_one, limbs)) {
            found_non_residue = true;
            break;
        }
        ec_increment_limbs(non_residue.values, limbs);
    }
    if (!found_non_residue) {
        return false;
    }
    u32 q_plus_one_half[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    ec_copy_limbs(q_plus_one_half, q, limbs);
    ec_increment_limbs(q_plus_one_half, limbs);
    ec_shift_right_one(q_plus_one_half, limbs);
    EcElement c{};
    EcElement x{};
    EcElement t{};
    ec_mod_pow(c.values, non_residue.values, q, field);
    ec_mod_pow(x.values, value.values, q_plus_one_half, field);
    ec_mod_pow(t.values, value.values, q, field);
    u32 m = s;
    while (!ec_limbs_equal(t.values, one, limbs)) {
        EcElement temp = t;
        u32 i = 0;
        while (true) {
            ec_field_mul(temp, temp, temp, field);
            ++i;
            if (i >= m) {
                return false;
            }
            if (ec_limbs_equal(temp.values, one, limbs)) {
                break;
            }
        }
        EcElement b = c;
        for (u32 j = 0; j + i + 1 < m; ++j) {
            ec_field_mul(b, b, b, field);
        }
        ec_field_mul(x, x, b, field);
        EcElement b2{};
        ec_field_mul(b2, b, b, field);
        ec_field_mul(t, t, b2, field);
        c = b2;
        m = i;
    }
    out = x;
    return true;
}

__attribute__((noinline)) bool ec_decompress_public_point(const u8* encoded, const EcCurve& curve, EcAffinePoint& out) {
    const auto prefix = encoded[0];
    if (!load_unsigned_limbs(encoded + 1, curve.coordinate_bytes, out.x.values, MINIOS_LIB_PKCS7_EC_MAX_LIMBS)) {
        return false;
    }
    if (!ec_limbs_less(out.x.values, curve.prime, curve.limbs)) {
        return false;
    }
    EcModContext field{};
    ec_mod_context_init(field, curve.prime, curve.limbs);
    EcElement curve_a{};
    EcElement curve_b{};
    EcElement x2{};
    EcElement x3{};
    EcElement ax{};
    EcElement rhs{};
    EcElement y{};
    EcElement check{};
    ec_element_from_limbs(curve_a, curve.a, curve.limbs);
    ec_element_from_limbs(curve_b, curve.b, curve.limbs);
    ec_field_mul(x2, out.x, out.x, field);
    ec_field_mul(x3, x2, out.x, field);
    ec_field_mul(ax, curve_a, out.x, field);
    ec_field_add(rhs, x3, ax, field);
    ec_field_add(rhs, rhs, curve_b, field);
    if ((curve.prime[0] & MINIOS_LIB_PKCS7_EC_PRIME_MOD4_MASK) == MINIOS_LIB_PKCS7_EC_PRIME_MOD4_ONE) {
        if (!ec_tonelli_shanks_sqrt(y, rhs, curve, field)) {
            return false;
        }
    } else {
        u32 exponent[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
        if (!ec_sqrt_exponent(exponent, curve.prime, curve.limbs)) {
            return false;
        }
        ec_mod_pow(y.values, rhs.values, exponent, field);
    }
    ec_field_mul(check, y, y, field);
    if (!ec_limbs_equal(check.values, rhs.values, field.limbs)) {
        return false;
    }
    if (ec_limbs_zero(y.values, field.limbs)) {
        return false;
    }
    const auto want_odd = prefix == MINIOS_LIB_PKCS7_EC_COMPRESSED_ODD_PREFIX;
    const auto actual_odd = (y.values[0] & 1U) != 0;
    if (actual_odd != want_odd) {
        EcElement zero{};
        EcElement negated{};
        ec_field_sub(negated, zero, y, field);
        y = negated;
    }
    const auto final_odd = (y.values[0] & 1U) != 0;
    if (final_odd != want_odd) {
        return false;
    }
    out.y = y;
    return true;
}

bool ec_parse_public_point(const X509Info& key, EcAffinePoint& out, const EcCurve& curve) {
    if (!key.ec_point) {
        return false;
    }
    if (key.ec_point_length == 1 + 2 * curve.coordinate_bytes) {
        if (key.ec_point[0] != MINIOS_LIB_PKCS7_EC_UNCOMPRESSED_PREFIX) {
            return false;
        }
        if (!load_unsigned_limbs(key.ec_point + 1, curve.coordinate_bytes, out.x.values,
                                 MINIOS_LIB_PKCS7_EC_MAX_LIMBS)) {
            return false;
        }
        return load_unsigned_limbs(key.ec_point + 1 + curve.coordinate_bytes, curve.coordinate_bytes, out.y.values,
                                   MINIOS_LIB_PKCS7_EC_MAX_LIMBS);
    }
    if (key.ec_point_length != 1 + curve.coordinate_bytes) {
        return false;
    }
    const auto compressed_even = key.ec_point[0] == MINIOS_LIB_PKCS7_EC_COMPRESSED_EVEN_PREFIX;
    const auto compressed_odd = key.ec_point[0] == MINIOS_LIB_PKCS7_EC_COMPRESSED_ODD_PREFIX;
    if (!compressed_even && !compressed_odd) {
        return false;
    }
    return ec_decompress_public_point(key.ec_point, curve, out);
}

const EcCurve* ec_curve_for_key(KeyKind kind) {
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P256) {
        return &MINIOS_LIB_PKCS7_CURVE_P256;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P384) {
        return &MINIOS_LIB_PKCS7_CURVE_P384;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P521) {
        return &MINIOS_LIB_PKCS7_CURVE_P521;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP256K1) {
        return &MINIOS_LIB_PKCS7_CURVE_SECP256K1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256R1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP256R1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384R1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP384R1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512R1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP512R1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160R1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP160R1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192R1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP192R1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224R1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP224R1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320R1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP320R1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160T1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP160T1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192T1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP192T1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224T1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP224T1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256T1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP256T1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320T1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP320T1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384T1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP384T1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512T1) {
        return &MINIOS_LIB_PKCS7_CURVE_BRAINPOOLP512T1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P192) {
        return &MINIOS_LIB_PKCS7_CURVE_P192;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP192K1) {
        return &MINIOS_LIB_PKCS7_CURVE_SECP192K1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP112R1) {
        return &MINIOS_LIB_PKCS7_CURVE_SECP112R1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP112R2) {
        return &MINIOS_LIB_PKCS7_CURVE_SECP112R2;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP128R1) {
        return &MINIOS_LIB_PKCS7_CURVE_SECP128R1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP128R2) {
        return &MINIOS_LIB_PKCS7_CURVE_SECP128R2;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160K1) {
        return &MINIOS_LIB_PKCS7_CURVE_SECP160K1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160R1) {
        return &MINIOS_LIB_PKCS7_CURVE_SECP160R1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160R2) {
        return &MINIOS_LIB_PKCS7_CURVE_SECP160R2;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME192V2) {
        return &MINIOS_LIB_PKCS7_CURVE_PRIME192V2;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME192V3) {
        return &MINIOS_LIB_PKCS7_CURVE_PRIME192V3;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V1) {
        return &MINIOS_LIB_PKCS7_CURVE_PRIME239V1;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V2) {
        return &MINIOS_LIB_PKCS7_CURVE_PRIME239V2;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V3) {
        return &MINIOS_LIB_PKCS7_CURVE_PRIME239V3;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P224) {
        return &MINIOS_LIB_PKCS7_CURVE_P224;
    }
    if (kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP224K1) {
        return &MINIOS_LIB_PKCS7_CURVE_SECP224K1;
    }
    return nullptr;
}

usize ec_curve_order_limbs(const EcCurve& curve) {
    return curve.order_limbs ? curve.order_limbs : curve.limbs;
}

u32 ec_order_bit_length(const EcCurve& curve, usize limbs) {
    for (usize i = limbs; i > 0; --i) {
        const auto value = curve.order[i - 1];
        if (value) {
            return static_cast<u32>((i - 1) * 32 + (32 - __builtin_clz(value)));
        }
    }
    return 0;
}

void ec_shift_right_bits(u32* values, usize limbs, u32 shift) {
    if (!shift || shift >= limbs * 32) {
        if (shift) {
            memset(values, 0, limbs * sizeof(u32));
        }
        return;
    }
    const auto word_shift = static_cast<usize>(shift / 32);
    const auto bit_shift = shift % 32;
    u32 shifted[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    for (usize i = 0; i < limbs; ++i) {
        const auto source = i + word_shift;
        const auto low = source < limbs ? values[source] : 0;
        const auto next = source + 1 < limbs ? values[source + 1] : 0;
        shifted[i] = bit_shift ? ((low >> bit_shift) | (next << (32 - bit_shift))) : low;
    }
    memcpy(values, shifted, limbs * sizeof(u32));
}

bool ec_reduce_mod_order(u32* out, const u32* value, const EcCurve& curve, usize limbs) {
    ec_copy_limbs(out, value, limbs);
    for (usize i = 0; i < MINIOS_LIB_PKCS7_EC_MAX_LIMBS; ++i) {
        if (ec_limbs_less(out, curve.order, limbs)) {
            return true;
        }
        limbs_subtract(out, curve.order, limbs);
    }
    return ec_limbs_less(out, curve.order, limbs);
}

bool ec_parse_signature_integer(const DerTlv& tlv, u32* out, const EcCurve& curve, usize limbs) {
    if (tlv.tag != MINIOS_LIB_PKCS7_TAG_INTEGER || !tlv.length) {
        return false;
    }
    if (tlv.value[0] & 0x80U) {
        return false;
    }
    usize offset = 0;
    while (offset + 1 < tlv.length && tlv.value[offset] == 0) {
        ++offset;
    }
    if (!load_unsigned_limbs(tlv.value + offset, tlv.length - offset, out, MINIOS_LIB_PKCS7_EC_MAX_LIMBS)) {
        return false;
    }
    return !ec_limbs_zero(out, limbs) && ec_limbs_less(out, curve.order, limbs);
}

__attribute__((noinline)) EcdsaVerifyResult ecdsa_prepare_sum(const X509Info& key, const EcCurve& curve,
                                                              const EcModContext& field, const EcModContext& order,
                                                              const u8* signature, usize signature_length,
                                                              const HashValue& digest, u32* r_out,
                                                              EcAffinePoint& point1, EcAffinePoint& point2) {
    EcAffinePoint public_key{};
    if (!ec_parse_public_point(key, public_key, curve) || !ec_point_on_curve(public_key, curve, field)) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MALFORMED;
    }
    DerCursor root_cursor{signature, signature_length, 0};
    DerTlv signature_sequence{};
    if (!cursor_expect(root_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, signature_sequence) || !root_cursor.empty()) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MALFORMED;
    }
    DerCursor signature_cursor{signature_sequence.value, signature_sequence.length, 0};
    DerTlv r_tlv{};
    DerTlv s_tlv{};
    if (!cursor_expect(signature_cursor, MINIOS_LIB_PKCS7_TAG_INTEGER, r_tlv)) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MALFORMED;
    }
    if (!cursor_expect(signature_cursor, MINIOS_LIB_PKCS7_TAG_INTEGER, s_tlv)) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MALFORMED;
    }
    if (!signature_cursor.empty()) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MALFORMED;
    }
    u32 r[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    u32 s[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    const auto order_limbs = ec_curve_order_limbs(curve);
    if (!ec_parse_signature_integer(r_tlv, r, curve, order_limbs) ||
        !ec_parse_signature_integer(s_tlv, s, curve, order_limbs)) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MISMATCH;
    }
    memcpy(r_out, r, sizeof(r));
    const auto digest_bits = static_cast<u32>(digest.size) * 8;
    const auto order_bits = ec_order_bit_length(curve, order_limbs);
    const auto use_bits = order_bits < digest_bits ? order_bits : digest_bits;
    u32 z_value[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    if (!load_unsigned_limbs(digest.bytes, digest.size, z_value, MINIOS_LIB_PKCS7_EC_MAX_LIMBS)) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MISMATCH;
    }
    ec_shift_right_bits(z_value, MINIOS_LIB_PKCS7_EC_MAX_LIMBS, digest_bits - use_bits);
    u32 z[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    if (!ec_reduce_mod_order(z, z_value, curve, order_limbs)) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MISMATCH;
    }
    u32 s_inverse[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    ec_mod_inverse(s_inverse, s, order);
    u32 u1[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    u32 u2[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    ec_mod_mul(u1, z, s_inverse, order);
    ec_mod_mul(u2, r, s_inverse, order);
    EcAffinePoint generator{};
    ec_element_from_limbs(generator.x, curve.gx, curve.limbs);
    ec_element_from_limbs(generator.y, curve.gy, curve.limbs);
    if (!ec_scalar_multiply(point1, u1, generator, curve, field) ||
        !ec_scalar_multiply(point2, u2, public_key, curve, field)) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MISMATCH;
    }
    return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_OK;
}

EcdsaVerifyResult ecdsa_verify(const X509Info& key, const u8* signature, usize signature_length,
                               const HashValue& digest) {
    const auto* const curve = ec_curve_for_key(key.kind);
    if (!curve) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MALFORMED;
    }
    EcModContext field{};
    EcModContext order{};
    const auto order_limbs = ec_curve_order_limbs(*curve);
    ec_mod_context_init(field, curve->prime, curve->limbs);
    ec_mod_context_init(order, curve->order, order_limbs);
    u32 r[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    EcAffinePoint point1{};
    EcAffinePoint point2{};
    const auto prepared =
        ecdsa_prepare_sum(key, *curve, field, order, signature, signature_length, digest, r, point1, point2);
    if (prepared != EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_OK) {
        return prepared;
    }
    if (ec_limbs_equal(point1.x.values, point2.x.values, field.limbs) &&
        ec_limbs_equal(point1.y.values, point2.y.values, field.limbs)) {
        const auto same = ec_limbs_zero(point1.y.values, field.limbs);
        if (same) {
            return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MISMATCH;
        }
    }
    EcJacobianPoint sum_jacobian{};
    sum_jacobian.x = point1.x;
    sum_jacobian.y = point1.y;
    sum_jacobian.z.values[0] = 1;
    sum_jacobian.infinity = false;
    EcJacobianPoint accumulated = ec_point_add_mixed(sum_jacobian, point2, *curve, field);
    EcAffinePoint sum{};
    if (!ec_jacobian_to_affine(sum, accumulated, field)) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MISMATCH;
    }
    u32 v[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    if (!ec_reduce_mod_order(v, sum.x.values, *curve, order_limbs)) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MISMATCH;
    }
    if (!ec_limbs_equal(v, r, order_limbs)) {
        return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MISMATCH;
    }
    return EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_OK;
}
bool load_little_limbs(const u8* data, usize length, u32* out, usize max_limbs) {
    if (!data || length > max_limbs * sizeof(u32)) {
        return false;
    }
    memset(out, 0, max_limbs * sizeof(u32));
    for (usize i = 0; i < length; ++i) {
        out[i / sizeof(u32)] |= static_cast<u32>(data[i]) << ((i % sizeof(u32)) * 8);
    }
    return true;
}

bool ed_field_sqrt(EcElement& out, const EcElement& value, const EcModContext& field) {
    u32 candidate[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    u32 square[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    u32 product[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    EcElement sqrt_m1{};
    ec_element_from_limbs(sqrt_m1, MINIOS_LIB_PKCS7_ED25519_SQRT_M1, MINIOS_LIB_PKCS7_ED25519_LIMBS);
    ec_mod_pow(candidate, value.values, MINIOS_LIB_PKCS7_ED25519_SQRT_EXP, field);
    ec_mod_mul(square, candidate, candidate, field);
    if (!ec_limbs_equal(square, value.values, field.limbs)) {
        ec_mod_mul(product, candidate, sqrt_m1.values, field);
        ec_mod_mul(square, product, product, field);
        if (!ec_limbs_equal(square, value.values, field.limbs)) {
            return false;
        }
        memcpy(candidate, product, sizeof(product));
    }
    memset(out.values, 0, sizeof(out.values));
    memcpy(out.values, candidate, field.limbs * sizeof(u32));
    return true;
}

bool ed_decode_point(EdPoint& out, const u8* encoded, const EcModContext& field) {
    u8 y_bytes[MINIOS_LIB_PKCS7_ED25519_KEY_BYTES]{};
    memcpy(y_bytes, encoded, sizeof(y_bytes));
    const auto sign = static_cast<u8>((y_bytes[MINIOS_LIB_PKCS7_ED25519_KEY_BYTES - 1] >> 7) & 1U);
    y_bytes[MINIOS_LIB_PKCS7_ED25519_KEY_BYTES - 1] &= 0x7fU;
    EcElement y{};
    if (!load_little_limbs(y_bytes, sizeof(y_bytes), y.values, MINIOS_LIB_PKCS7_EC_MAX_LIMBS)) {
        return false;
    }
    if (!ec_limbs_less(y.values, MINIOS_LIB_PKCS7_ED25519_PRIME, field.limbs)) {
        return false;
    }
    EcElement one{};
    one.values[0] = 1;
    EcElement d{};
    ec_element_from_limbs(d, MINIOS_LIB_PKCS7_ED25519_D, field.limbs);
    EcElement y2{};
    EcElement numerator{};
    EcElement denominator{};
    EcElement denominator_inverse{};
    EcElement x2{};
    EcElement inverse_element{};
    ec_field_mul(y2, y, y, field);
    ec_field_sub(numerator, y2, one, field);
    ec_field_mul(denominator, d, y2, field);
    ec_field_add(denominator, denominator, one, field);
    ec_mod_inverse(denominator_inverse.values, denominator.values, field);
    memcpy(inverse_element.values, denominator_inverse.values, sizeof(inverse_element.values));
    ec_field_mul(x2, numerator, inverse_element, field);
    EcElement x{};
    if (!ed_field_sqrt(x, x2, field)) {
        return false;
    }
    if (ec_limbs_zero(x.values, field.limbs)) {
        if (sign != 0) {
            return false;
        }
    } else if ((x.values[0] & 1U) != sign) {
        EcElement zero{};
        EcElement negated{};
        ec_field_sub(negated, zero, x, field);
        x = negated;
    }
    out.x = x;
    out.y = y;
    out.z = one;
    ec_field_mul(out.t, x, y, field);
    return true;
}

void ed_point_add(EdPoint& out, const EdPoint& lhs, const EdPoint& rhs, const EcModContext& field, const EcElement& d) {
    EcElement a{};
    EcElement b{};
    EcElement c{};
    EcElement e{};
    EcElement f{};
    EcElement g{};
    EcElement h{};
    EcElement lhs_sum{};
    EcElement rhs_sum{};
    EcElement product{};
    ec_field_mul(a, lhs.x, rhs.x, field);
    ec_field_mul(b, lhs.y, rhs.y, field);
    ec_field_mul(c, lhs.t, rhs.t, field);
    ec_field_mul(c, c, d, field);
    ec_field_mul(product, lhs.z, rhs.z, field);
    ec_field_add(lhs_sum, lhs.x, lhs.y, field);
    ec_field_add(rhs_sum, rhs.x, rhs.y, field);
    ec_field_mul(e, lhs_sum, rhs_sum, field);
    ec_field_sub(e, e, a, field);
    ec_field_sub(e, e, b, field);
    ec_field_sub(f, product, c, field);
    ec_field_add(g, product, c, field);
    ec_field_add(h, b, a, field);
    ec_field_mul(out.x, e, f, field);
    ec_field_mul(out.y, g, h, field);
    ec_field_mul(out.t, e, h, field);
    ec_field_mul(out.z, f, g, field);
}

EdPoint ed_scalar_multiply(const u32* scalar, const EdPoint& base, const EcModContext& field, const EcElement& d) {
    EdPoint result{};
    result.y.values[0] = 1;
    result.z.values[0] = 1;
    int top_limb = -1;
    for (usize i = MINIOS_LIB_PKCS7_ED25519_LIMBS; i > 0; --i) {
        if (scalar[i - 1] != 0) {
            top_limb = static_cast<int>(i - 1);
            break;
        }
    }
    if (top_limb < 0) {
        return result;
    }
    for (int limb_index = top_limb; limb_index >= 0; --limb_index) {
        const auto value = scalar[limb_index];
        int top_bit = 31;
        if (limb_index == top_limb) {
            top_bit = 31 - __builtin_clz(value);
        }
        for (int bit = top_bit; bit >= 0; --bit) {
            ed_point_add(result, result, result, field, d);
            if ((value >> bit) & 1U) {
                ed_point_add(result, result, base, field, d);
            }
        }
    }
    return result;
}

bool ed_points_equal(const EdPoint& lhs, const EdPoint& rhs, const EcModContext& field) {
    EcElement lhs_x{};
    EcElement rhs_x{};
    EcElement lhs_y{};
    EcElement rhs_y{};
    ec_field_mul(lhs_x, lhs.x, rhs.z, field);
    ec_field_mul(rhs_x, rhs.x, lhs.z, field);
    ec_field_mul(lhs_y, lhs.y, rhs.z, field);
    ec_field_mul(rhs_y, rhs.y, lhs.z, field);
    return ec_limbs_equal(lhs_x.values, rhs_x.values, field.limbs) &&
           ec_limbs_equal(lhs_y.values, rhs_y.values, field.limbs);
}

bool ed_reduce_hash(u32* out, const u8* hash_bytes) {
    u32 hash_limbs[MINIOS_LIB_PKCS7_ED25519_HASH_LIMBS]{};
    if (!load_little_limbs(hash_bytes, MINIOS_LIB_PKCS7_ED25519_SIGNATURE_BYTES, hash_limbs,
                           MINIOS_LIB_PKCS7_ED25519_HASH_LIMBS)) {
        return false;
    }
    u32 remainder[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    for (int bit_index = static_cast<int>(MINIOS_LIB_PKCS7_ED25519_HASH_LIMBS * sizeof(u32) * 8) - 1; bit_index >= 0;
         --bit_index) {
        u32 carry = (hash_limbs[bit_index / 32] >> (bit_index % 32)) & 1U;
        for (usize i = 0; i < MINIOS_LIB_PKCS7_ED25519_LIMBS; ++i) {
            const auto next = remainder[i] >> 31;
            remainder[i] = (remainder[i] << 1) | carry;
            carry = next;
        }
        if (carry || !ec_limbs_less(remainder, MINIOS_LIB_PKCS7_ED25519_ORDER, MINIOS_LIB_PKCS7_ED25519_LIMBS)) {
            limbs_subtract(remainder, MINIOS_LIB_PKCS7_ED25519_ORDER, MINIOS_LIB_PKCS7_ED25519_LIMBS);
        }
    }
    memset(out, 0, MINIOS_LIB_PKCS7_EC_MAX_LIMBS * sizeof(u32));
    memcpy(out, remainder, MINIOS_LIB_PKCS7_ED25519_LIMBS * sizeof(u32));
    return true;
}

__attribute__((noinline)) bool ed25519_check_equation(const u32* s, const u32* k, const EdPoint& public_key,
                                                      const EdPoint& r_point, const EcModContext& field,
                                                      const EcElement& d) {
    EdPoint base{};
    ec_element_from_limbs(base.x, MINIOS_LIB_PKCS7_ED25519_BX, MINIOS_LIB_PKCS7_ED25519_LIMBS);
    ec_element_from_limbs(base.y, MINIOS_LIB_PKCS7_ED25519_BY, MINIOS_LIB_PKCS7_ED25519_LIMBS);
    base.z.values[0] = 1;
    ec_field_mul(base.t, base.x, base.y, field);
    const auto left = ed_scalar_multiply(s, base, field, d);
    const auto right_scalar = ed_scalar_multiply(k, public_key, field, d);
    EdPoint right{};
    ed_point_add(right, right_scalar, r_point, field, d);
    return ed_points_equal(left, right, field);
}

Ed25519VerifyResult ed25519_verify(const X509Info& key, const u8* message, usize message_length, const u8* signature,
                                   usize signature_length) {
    if (!key.ec_point || key.ec_point_length != MINIOS_LIB_PKCS7_ED25519_KEY_BYTES) {
        return Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MALFORMED;
    }
    if (!signature || signature_length != MINIOS_LIB_PKCS7_ED25519_SIGNATURE_BYTES) {
        return Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MALFORMED;
    }
    if (!message) {
        return Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MALFORMED;
    }
    EcModContext field{};
    ec_mod_context_init(field, MINIOS_LIB_PKCS7_ED25519_PRIME, MINIOS_LIB_PKCS7_ED25519_LIMBS);
    EcElement d{};
    ec_element_from_limbs(d, MINIOS_LIB_PKCS7_ED25519_D, MINIOS_LIB_PKCS7_ED25519_LIMBS);
    EdPoint public_key{};
    if (!ed_decode_point(public_key, key.ec_point, field)) {
        return Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MALFORMED;
    }
    EdPoint r_point{};
    if (!ed_decode_point(r_point, signature, field)) {
        return Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MISMATCH;
    }
    u32 s[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    if (!load_little_limbs(signature + MINIOS_LIB_PKCS7_ED25519_KEY_BYTES, MINIOS_LIB_PKCS7_ED25519_KEY_BYTES, s,
                           MINIOS_LIB_PKCS7_EC_MAX_LIMBS)) {
        return Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MALFORMED;
    }
    if (!ec_limbs_less(s, MINIOS_LIB_PKCS7_ED25519_ORDER, MINIOS_LIB_PKCS7_ED25519_LIMBS)) {
        return Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MISMATCH;
    }
    Sha512Context hash{};
    sha512_init(hash);
    sha512_update(hash, signature, MINIOS_LIB_PKCS7_ED25519_KEY_BYTES);
    sha512_update(hash, key.ec_point, MINIOS_LIB_PKCS7_ED25519_KEY_BYTES);
    sha512_update(hash, message, message_length);
    u8 hash_bytes[MINIOS_LIB_PKCS7_HASH_SHA512_BYTES]{};
    sha512_final(hash, hash_bytes);
    u32 k[MINIOS_LIB_PKCS7_EC_MAX_LIMBS]{};
    if (!ed_reduce_hash(k, hash_bytes)) {
        return Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MALFORMED;
    }
    if (!ed25519_check_equation(s, k, public_key, r_point, field, d)) {
        return Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MISMATCH;
    }
    return Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_OK;
}

bool parse_signer_identifier(const DerTlv& sid, SignerIdentifier& out) {
    if (sid.tag != MINIOS_LIB_PKCS7_TAG_SEQUENCE) {
        return false;
    }
    DerCursor cursor{sid.value, sid.length, 0};
    DerTlv issuer{};
    DerTlv serial{};
    if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, issuer)) {
        return false;
    }
    if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_INTEGER, serial)) {
        return false;
    }
    if (!cursor.empty()) {
        return false;
    }
    out.issuer = issuer.raw;
    out.issuer_length = issuer.raw_length;
    out.serial = serial.value;
    out.serial_length = serial.length;
    return true;
}

bool certificate_matches_issuer_serial(const X509Info& cert, const SignerIdentifier& sid) {
    if (cert.issuer_length != sid.issuer_length) {
        return false;
    }
    if (memcmp(cert.issuer, sid.issuer, cert.issuer_length) != 0) {
        return false;
    }
    return integers_equal(cert.serial, cert.serial_length, sid.serial, sid.serial_length);
}

bool find_included_signer(const Pkcs7Certificate* certs, usize count, const SignerIdentifier& sid, X509Info& signer) {
    for (usize i = 0; i < count; ++i) {
        X509Info candidate{};
        if (!parse_x509(certs[i].der, certs[i].size, candidate)) {
            continue;
        }
        if (certificate_matches_issuer_serial(candidate, sid)) {
            signer = candidate;
            return true;
        }
    }
    return false;
}

bool spki_matches(const X509Info& lhs, const X509Info& rhs) {
    if (lhs.spki_length != rhs.spki_length) {
        return false;
    }
    return memcmp(lhs.spki, rhs.spki, lhs.spki_length) == 0;
}

bool trusted_matches_spki(const Pkcs7Certificate* trusted, usize trusted_count, const X509Info& signer) {
    for (usize i = 0; i < trusted_count; ++i) {
        X509Info candidate{};
        if (!parse_x509(trusted[i].der, trusted[i].size, candidate)) {
            continue;
        }
        if (spki_matches(candidate, signer)) {
            return true;
        }
    }
    return false;
}

bool find_trusted_signer(const Pkcs7Certificate* trusted, usize trusted_count, const SignerIdentifier& sid,
                         X509Info& signer) {
    for (usize i = 0; i < trusted_count; ++i) {
        X509Info candidate{};
        if (!parse_x509(trusted[i].der, trusted[i].size, candidate)) {
            continue;
        }
        if (certificate_matches_issuer_serial(candidate, sid)) {
            signer = candidate;
            return true;
        }
    }
    return false;
}

bool parse_digest_algorithm_set(const DerTlv& set_tlv, const u8* oid, usize oid_length) {
    if (set_tlv.tag != MINIOS_LIB_PKCS7_TAG_SET) {
        return false;
    }
    DerCursor cursor{set_tlv.value, set_tlv.length, 0};
    bool found = false;
    while (!cursor.empty()) {
        DerTlv alg_tlv{};
        if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, alg_tlv)) {
            return false;
        }
        DerCursor alg{alg_tlv.value, alg_tlv.length, 0};
        DerTlv oid_tlv{};
        if (!cursor_expect(alg, MINIOS_LIB_PKCS7_TAG_OID, oid_tlv)) {
            return false;
        }
        if (oid_matches(oid_tlv, oid, oid_length)) {
            found = true;
        }
        if (!alg.empty()) {
            if (!cursor_skip_optional_null(alg)) {
                return false;
            }
        }
        if (!alg.empty()) {
            return false;
        }
    }
    return found;
}

Pkcs7Result parse_signed_attributes(HashAlgorithm algorithm, const DerTlv& attrs, const HashValue& content_digest) {
    if (attrs.tag != MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor cursor{attrs.value, attrs.length, 0};
    bool message_digest_seen = false;
    while (!cursor.empty()) {
        DerTlv attribute{};
        if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, attribute)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        DerCursor attr_cursor{attribute.value, attribute.length, 0};
        DerTlv oid{};
        if (!cursor_expect(attr_cursor, MINIOS_LIB_PKCS7_TAG_OID, oid)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        DerTlv values{};
        if (!cursor_expect(attr_cursor, MINIOS_LIB_PKCS7_TAG_SET, values)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (!attr_cursor.empty()) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_MESSAGE_DIGEST, sizeof(MINIOS_LIB_PKCS7_OID_MESSAGE_DIGEST))) {
            DerCursor vc{values.value, values.length, 0};
            DerTlv digest{};
            if (!cursor_expect(vc, MINIOS_LIB_PKCS7_TAG_OCTET_STRING, digest)) {
                return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
            }
            if (!vc.empty()) {
                return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
            }
            if (digest.length != content_digest.size) {
                return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_BAD_SIGNATURE;
            }
            if (memcmp(digest.value, content_digest.bytes, digest.length) != 0) {
                return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_BAD_SIGNATURE;
            }
            message_digest_seen = true;
        } else if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_CONTENT_TYPE, sizeof(MINIOS_LIB_PKCS7_OID_CONTENT_TYPE))) {
            DerCursor vc{values.value, values.length, 0};
            DerTlv content_oid{};
            if (!cursor_expect(vc, MINIOS_LIB_PKCS7_TAG_OID, content_oid)) {
                return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
            }
            if (!vc.empty()) {
                return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
            }
            if (!oid_matches(content_oid, MINIOS_LIB_PKCS7_OID_DATA, sizeof(MINIOS_LIB_PKCS7_OID_DATA))) {
                return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
            }
        }
        (void)algorithm;
    }
    return message_digest_seen ? Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK
                               : Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
}

bool parse_algorithm_identifier_with_params(const DerTlv& alg_tlv, const u8*& oid, usize& oid_length, DerTlv& parameter,
                                            bool& has_parameter) {
    if (alg_tlv.tag != MINIOS_LIB_PKCS7_TAG_SEQUENCE) {
        return false;
    }
    DerCursor alg{alg_tlv.value, alg_tlv.length, 0};
    DerTlv oid_tlv{};
    if (!cursor_expect(alg, MINIOS_LIB_PKCS7_TAG_OID, oid_tlv)) {
        return false;
    }
    oid = oid_tlv.value;
    oid_length = oid_tlv.length;
    has_parameter = false;
    if (!alg.empty()) {
        if (!cursor_read(alg, parameter)) {
            return false;
        }
        has_parameter = true;
    }
    return alg.empty();
}

bool parse_pss_integer(const DerTlv& wrapper, u32& value) {
    if (wrapper.tag != MINIOS_LIB_PKCS7_TAG_CONTEXT_2 && wrapper.tag != MINIOS_LIB_PKCS7_TAG_CONTEXT_3) {
        return false;
    }
    DerCursor cursor{wrapper.value, wrapper.length, 0};
    DerTlv integer{};
    if (!cursor_expect(cursor, MINIOS_LIB_PKCS7_TAG_INTEGER, integer) || !cursor.empty()) {
        return false;
    }
    if (!integer.length || integer.length > sizeof(u32)) {
        return false;
    }
    if ((integer.value[0] & 0x80U) != 0) {
        return false;
    }
    u64 parsed = 0;
    for (usize i = 0; i < integer.length; ++i) {
        parsed = (parsed << 8) | integer.value[i];
    }
    if (parsed > UINT32_MAX) {
        return false;
    }
    value = static_cast<u32>(parsed);
    return true;
}

PssParamsResult parse_pss_params(const DerTlv& parameter, HashAlgorithm digest_algorithm, u32& salt_length) {
    if (parameter.tag != MINIOS_LIB_PKCS7_TAG_SEQUENCE) {
        return PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED;
    }
    DerCursor params{parameter.value, parameter.length, 0};
    HashAlgorithm hash_algorithm = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE;
    HashAlgorithm mgf_hash_algorithm = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE;
    salt_length = MINIOS_LIB_PKCS7_PSS_DEFAULT_SALT_LENGTH;
    u32 trailer_field = MINIOS_LIB_PKCS7_PSS_TRAILER_FIELD;
    u8 last_tag = 0;
    while (!params.empty()) {
        DerTlv field{};
        if (!cursor_read(params, field)) {
            return PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED;
        }
        const auto valid_tag =
            field.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_0 || field.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_1 ||
            field.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_2 || field.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_3;
        if (!valid_tag) {
            return PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED;
        }
        if (field.tag <= last_tag) {
            return PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED;
        }
        last_tag = field.tag;
        if (field.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
            DerCursor inner{field.value, field.length, 0};
            const u8* oid = nullptr;
            usize oid_length = 0;
            HashAlgorithm parsed = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE;
            if (!parse_hash_algorithm(inner, parsed, oid, oid_length) || !inner.empty()) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED;
            }
            if (parsed == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_UNSUPPORTED;
            }
            hash_algorithm = parsed;
        } else if (field.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_1) {
            DerCursor inner{field.value, field.length, 0};
            DerTlv mgf_algorithm{};
            if (!cursor_expect(inner, MINIOS_LIB_PKCS7_TAG_SEQUENCE, mgf_algorithm) || !inner.empty()) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED;
            }
            const u8* oid = nullptr;
            usize oid_length = 0;
            DerTlv mgf_parameter{};
            bool has_mgf_parameter = false;
            if (!parse_algorithm_identifier_with_params(mgf_algorithm, oid, oid_length, mgf_parameter,
                                                        has_mgf_parameter)) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED;
            }
            if (oid_length != sizeof(MINIOS_LIB_PKCS7_OID_MGF1) ||
                memcmp(oid, MINIOS_LIB_PKCS7_OID_MGF1, oid_length) != 0) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_UNSUPPORTED;
            }
            if (!has_mgf_parameter) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_UNSUPPORTED;
            }
            DerCursor hash_cursor{mgf_parameter.raw, mgf_parameter.raw_length, 0};
            const u8* hash_oid = nullptr;
            usize hash_oid_length = 0;
            HashAlgorithm parsed = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE;
            if (!parse_hash_algorithm(hash_cursor, parsed, hash_oid, hash_oid_length) || !hash_cursor.empty()) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED;
            }
            if (parsed == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_UNSUPPORTED;
            }
            mgf_hash_algorithm = parsed;
        } else if (field.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_2) {
            if (!parse_pss_integer(field, salt_length)) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED;
            }
        } else {
            if (!parse_pss_integer(field, trailer_field)) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED;
            }
            if (trailer_field != MINIOS_LIB_PKCS7_PSS_TRAILER_FIELD) {
                return PssParamsResult::MINIOS_LIB_PKCS7_PSS_UNSUPPORTED;
            }
        }
    }
    if (hash_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE) {
        return PssParamsResult::MINIOS_LIB_PKCS7_PSS_UNSUPPORTED;
    }
    if (mgf_hash_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE) {
        return PssParamsResult::MINIOS_LIB_PKCS7_PSS_UNSUPPORTED;
    }
    if (hash_algorithm != digest_algorithm || mgf_hash_algorithm != hash_algorithm) {
        return PssParamsResult::MINIOS_LIB_PKCS7_PSS_UNSUPPORTED;
    }
    return PssParamsResult::MINIOS_LIB_PKCS7_PSS_OK;
}
bool crl_time_tag(u8 tag) {
    return tag == MINIOS_LIB_PKCS7_TAG_UTC_TIME || tag == MINIOS_LIB_PKCS7_TAG_GENERALIZED_TIME;
}

bool parse_crl(const u8* der, usize size, CrlInfo& out) {
    if (!der || !size) {
        return false;
    }
    DerCursor root{der, size, 0};
    DerTlv certificate_list{};
    if (!cursor_expect(root, MINIOS_LIB_PKCS7_TAG_SEQUENCE, certificate_list) || !root.empty()) {
        return false;
    }
    DerCursor body{certificate_list.value, certificate_list.length, 0};
    DerTlv tbs{};
    DerTlv signature_algorithm{};
    DerTlv signature_value{};
    if (!cursor_expect(body, MINIOS_LIB_PKCS7_TAG_SEQUENCE, tbs)) {
        return false;
    }
    if (!cursor_expect(body, MINIOS_LIB_PKCS7_TAG_SEQUENCE, signature_algorithm)) {
        return false;
    }
    if (!cursor_expect(body, MINIOS_LIB_PKCS7_TAG_BIT_STRING, signature_value) || !body.empty()) {
        return false;
    }
    out.tbs = tbs.raw;
    out.tbs_length = tbs.raw_length;
    out.signature_algorithm = signature_algorithm.value;
    out.signature_algorithm_length = signature_algorithm.length;
    out.signature_value = signature_value.value;
    out.signature_value_length = signature_value.length;
    DerCursor fields{tbs.value, tbs.length, 0};
    DerTlv field{};
    if (!cursor_read(fields, field)) {
        return false;
    }
    if (field.tag == MINIOS_LIB_PKCS7_TAG_INTEGER) {
        if (!cursor_read(fields, field)) {
            return false;
        }
    }
    if (field.tag != MINIOS_LIB_PKCS7_TAG_SEQUENCE) {
        return false;
    }
    if (!cursor_expect(fields, MINIOS_LIB_PKCS7_TAG_SEQUENCE, field)) {
        return false;
    }
    out.issuer = field.raw;
    out.issuer_length = field.raw_length;
    if (!cursor_read(fields, field)) {
        return false;
    }
    if (!crl_time_tag(field.tag)) {
        return false;
    }
    if (!fields.empty()) {
        const auto saved = fields.offset;
        if (!cursor_read(fields, field)) {
            return false;
        }
        if (!crl_time_tag(field.tag)) {
            fields.offset = saved;
        }
    }
    if (!fields.empty()) {
        const auto saved = fields.offset;
        if (!cursor_read(fields, field)) {
            return false;
        }
        if (field.tag == MINIOS_LIB_PKCS7_TAG_SEQUENCE) {
            out.revoked_entries = field.value;
            out.revoked_entries_length = field.length;
            out.has_revoked_entries = true;
        } else if (field.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
            fields.offset = saved;
        } else {
            return false;
        }
    }
    while (!fields.empty()) {
        DerTlv extension{};
        if (!cursor_read(fields, extension) || extension.tag != MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
            return false;
        }
    }
    return true;
}

CrlSerialResult crl_contains_serial(const CrlInfo& crl, const X509Info& certificate) {
    if (!crl.has_revoked_entries) {
        return CrlSerialResult::MINIOS_LIB_PKCS7_CRL_SERIAL_NOT_FOUND;
    }
    DerCursor entries{crl.revoked_entries, crl.revoked_entries_length, 0};
    while (!entries.empty()) {
        DerTlv entry{};
        if (!cursor_expect(entries, MINIOS_LIB_PKCS7_TAG_SEQUENCE, entry)) {
            return CrlSerialResult::MINIOS_LIB_PKCS7_CRL_SERIAL_MALFORMED;
        }
        DerCursor fields{entry.value, entry.length, 0};
        DerTlv serial{};
        if (!cursor_expect(fields, MINIOS_LIB_PKCS7_TAG_INTEGER, serial)) {
            return CrlSerialResult::MINIOS_LIB_PKCS7_CRL_SERIAL_MALFORMED;
        }
        DerTlv revocation_date{};
        if (!cursor_read(fields, revocation_date) || !crl_time_tag(revocation_date.tag)) {
            return CrlSerialResult::MINIOS_LIB_PKCS7_CRL_SERIAL_MALFORMED;
        }
        while (!fields.empty()) {
            DerTlv extra{};
            if (!cursor_read(fields, extra)) {
                return CrlSerialResult::MINIOS_LIB_PKCS7_CRL_SERIAL_MALFORMED;
            }
        }
        if (integers_equal(certificate.serial, certificate.serial_length, serial.value, serial.length)) {
            return CrlSerialResult::MINIOS_LIB_PKCS7_CRL_SERIAL_FOUND;
        }
    }
    return CrlSerialResult::MINIOS_LIB_PKCS7_CRL_SERIAL_NOT_FOUND;
}

CertificateSignatureResult verify_signature_block(const u8* signature_algorithm, usize algorithm_length,
                                                  const u8* signature_value, usize signature_value_length,
                                                  const u8* tbs, usize tbs_length, const X509Info& issuer) {
    if (!tbs || !tbs_length) {
        return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
    }
    if (!signature_algorithm || !signature_value) {
        return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
    }
    if (signature_value_length < 2 || signature_value[0] != 0) {
        return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
    }
    DerCursor alg{signature_algorithm, algorithm_length, 0};
    DerTlv oid{};
    if (!cursor_expect(alg, MINIOS_LIB_PKCS7_TAG_OID, oid)) {
        return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
    }
    DerTlv parameter{};
    bool has_parameter = false;
    if (!alg.empty()) {
        if (!cursor_read(alg, parameter)) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
        }
        has_parameter = true;
    }
    if (!alg.empty()) {
        return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
    }
    const auto plain_parameter =
        !has_parameter || (parameter.tag == MINIOS_LIB_PKCS7_TAG_NULL && parameter.length == 0);
    const auto* const signature = signature_value + 1;
    const auto signature_length = signature_value_length - 1;
    if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_SHA256_WITH_RSA, sizeof(MINIOS_LIB_PKCS7_OID_SHA256_WITH_RSA)) ||
        oid_matches(oid, MINIOS_LIB_PKCS7_OID_SHA512_WITH_RSA, sizeof(MINIOS_LIB_PKCS7_OID_SHA512_WITH_RSA))) {
        if (!plain_parameter) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
        }
        if (issuer.kind != KeyKind::MINIOS_LIB_PKCS7_KEY_RSA) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MISMATCH;
        }
        const auto sha256 =
            oid_matches(oid, MINIOS_LIB_PKCS7_OID_SHA256_WITH_RSA, sizeof(MINIOS_LIB_PKCS7_OID_SHA256_WITH_RSA));
        const auto algorithm =
            sha256 ? HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256 : HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA512;
        const auto digest = hash_data(algorithm, tbs, tbs_length);
        const auto result = rsa_verify_pkcs1_v15(issuer, signature, signature_length, digest, algorithm);
        if (result == RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_OK) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_OK;
        }
        if (result == RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
        }
        return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MISMATCH;
    }
    if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA256, sizeof(MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA256)) ||
        oid_matches(oid, MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA512, sizeof(MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA512))) {
        if (!plain_parameter) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
        }
        const auto issuer_is_ecdsa = issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P256 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P384 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P521 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP256K1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256R1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384R1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512R1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160R1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192R1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224R1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320R1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160T1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192T1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224T1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256T1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320T1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384T1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512T1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P192 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP192K1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP112R1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP112R2 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP128R1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP128R2 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160K1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160R1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160R2 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME192V2 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME192V3 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V1 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V2 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V3 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P224 ||
                                     issuer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP224K1;
        if (!issuer_is_ecdsa) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MISMATCH;
        }
        const auto sha256 =
            oid_matches(oid, MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA256, sizeof(MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA256));
        const auto algorithm =
            sha256 ? HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256 : HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA512;
        const auto digest = hash_data(algorithm, tbs, tbs_length);
        const auto result = ecdsa_verify(issuer, signature, signature_length, digest);
        if (result == EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_OK) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_OK;
        }
        if (result == EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MALFORMED) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
        }
        return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MISMATCH;
    }
    if (oid_matches(oid, MINIOS_LIB_PKCS7_OID_ED25519, sizeof(MINIOS_LIB_PKCS7_OID_ED25519))) {
        if (!plain_parameter) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
        }
        if (issuer.kind != KeyKind::MINIOS_LIB_PKCS7_KEY_ED25519) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MISMATCH;
        }
        const auto result = ed25519_verify(issuer, tbs, tbs_length, signature, signature_length);
        if (result == Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_OK) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_OK;
        }
        if (result == Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MALFORMED) {
            return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MALFORMED;
        }
        return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_MISMATCH;
    }
    return CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_UNSUPPORTED;
}

CertificateSignatureResult verify_certificate_signature(const X509Info& child, const X509Info& issuer) {
    return verify_signature_block(child.signature_algorithm, child.signature_algorithm_length, child.signature_value,
                                  child.signature_value_length, child.tbs, child.tbs_length, issuer);
}

CertificateSignatureResult verify_crl_signature(const CrlInfo& crl, const X509Info& issuer) {
    return verify_signature_block(crl.signature_algorithm, crl.signature_algorithm_length, crl.signature_value,
                                  crl.signature_value_length, crl.tbs, crl.tbs_length, issuer);
}

RevocationCheckResult check_certificate_revocation(const Pkcs7Certificate* crls, usize crl_count, const X509Info& child,
                                                   const X509Info& issuer) {
    if (!crls || !crl_count) {
        return RevocationCheckResult::MINIOS_LIB_PKCS7_REVOCATION_OK;
    }
    bool matching_crl = false;
    bool valid_crl = false;
    bool saw_invalid = false;
    bool saw_unsupported = false;
    for (usize i = 0; i < crl_count; ++i) {
        CrlInfo info{};
        if (!parse_crl(crls[i].der, crls[i].size, info)) {
            return RevocationCheckResult::MINIOS_LIB_PKCS7_REVOCATION_INVALID;
        }
        if (info.issuer_length != child.issuer_length) {
            continue;
        }
        if (memcmp(info.issuer, child.issuer, info.issuer_length) != 0) {
            continue;
        }
        matching_crl = true;
        const auto signature = verify_crl_signature(info, issuer);
        if (signature == CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_UNSUPPORTED) {
            saw_unsupported = true;
            continue;
        }
        if (signature != CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_OK) {
            saw_invalid = true;
            continue;
        }
        valid_crl = true;
        const auto serial = crl_contains_serial(info, child);
        if (serial == CrlSerialResult::MINIOS_LIB_PKCS7_CRL_SERIAL_FOUND) {
            return RevocationCheckResult::MINIOS_LIB_PKCS7_REVOCATION_REVOKED;
        }
        if (serial == CrlSerialResult::MINIOS_LIB_PKCS7_CRL_SERIAL_MALFORMED) {
            saw_invalid = true;
        }
    }
    if (!matching_crl) {
        return RevocationCheckResult::MINIOS_LIB_PKCS7_REVOCATION_OK;
    }
    if (saw_invalid) {
        return RevocationCheckResult::MINIOS_LIB_PKCS7_REVOCATION_INVALID;
    }
    if (valid_crl) {
        return RevocationCheckResult::MINIOS_LIB_PKCS7_REVOCATION_OK;
    }
    if (saw_unsupported) {
        return RevocationCheckResult::MINIOS_LIB_PKCS7_REVOCATION_UNSUPPORTED;
    }
    return RevocationCheckResult::MINIOS_LIB_PKCS7_REVOCATION_INVALID;
}

bool certificate_names_match(const X509Info& child, const X509Info& issuer) {
    if (child.issuer_length != issuer.subject_length) {
        return false;
    }
    return memcmp(child.issuer, issuer.subject, child.issuer_length) == 0;
}

bool certificate_is_same(const X509Info& lhs, const X509Info& rhs) {
    if (!spki_matches(lhs, rhs)) {
        return false;
    }
    if (lhs.issuer_length != rhs.issuer_length) {
        return false;
    }
    if (memcmp(lhs.issuer, rhs.issuer, lhs.issuer_length) != 0) {
        return false;
    }
    return integers_equal(lhs.serial, lhs.serial_length, rhs.serial, rhs.serial_length);
}

CertificateIssuerResult validate_certificate_issuer(const Pkcs7Certificate* crls, usize crl_count,
                                                    const X509Info& child, const X509Info& issuer, usize ca_below) {
    if (!certificate_names_match(child, issuer)) {
        return CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_NOT_ISSUER;
    }
    if (!issuer.is_ca) {
        return CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_CA_INVALID;
    }
    if (issuer.path_length >= 0 && ca_below > static_cast<usize>(issuer.path_length)) {
        return CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_CA_INVALID;
    }
    const auto signature = verify_certificate_signature(child, issuer);
    if (signature == CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_UNSUPPORTED) {
        return CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_UNSUPPORTED;
    }
    if (signature != CertificateSignatureResult::MINIOS_LIB_PKCS7_CERT_SIGNATURE_OK) {
        return CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_BAD_SIGNATURE;
    }
    const auto revocation = check_certificate_revocation(crls, crl_count, child, issuer);
    if (revocation == RevocationCheckResult::MINIOS_LIB_PKCS7_REVOCATION_OK) {
        return CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_OK;
    }
    if (revocation == RevocationCheckResult::MINIOS_LIB_PKCS7_REVOCATION_UNSUPPORTED) {
        return CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_UNSUPPORTED;
    }
    return CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_BAD_SIGNATURE;
}

__attribute__((noinline)) Pkcs7Result verify_certificate_chain(const Pkcs7Certificate* included, usize included_count,
                                                               const Pkcs7Certificate* trusted, usize trusted_count,
                                                               const Pkcs7Certificate* crls, usize crl_count,
                                                               const X509Info& current, usize ca_below, usize depth,
                                                               u32 used_included_mask) {
    bool saw_unsupported = false;
    bool saw_unknown = false;
    bool saw_invalid = false;
    for (usize i = 0; i < included_count; ++i) {
        if ((used_included_mask & (1U << i)) != 0) {
            continue;
        }
        X509Info candidate{};
        if (!parse_x509(included[i].der, included[i].size, candidate)) {
            continue;
        }
        if (certificate_is_same(candidate, current)) {
            continue;
        }
        const auto validation = validate_certificate_issuer(crls, crl_count, current, candidate, ca_below);
        if (validation == CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_NOT_ISSUER) {
            continue;
        }
        if (validation == CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_UNSUPPORTED) {
            saw_unsupported = true;
            continue;
        }
        if (validation != CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_OK) {
            saw_invalid = true;
            continue;
        }
        if (trusted_matches_spki(trusted, trusted_count, candidate)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK;
        }
        if (depth >= MINIOS_LIB_PKCS7_MAX_CHAIN_DEPTH) {
            saw_invalid = true;
            continue;
        }
        const auto nested =
            verify_certificate_chain(included, included_count, trusted, trusted_count, crls, crl_count, candidate,
                                     ca_below + 1, depth + 1, used_included_mask | (1U << i));
        if (nested == Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK;
        }
        if (nested == Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED) {
            saw_unsupported = true;
        } else if (nested == Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNKNOWN_KEY) {
            saw_unknown = true;
        } else {
            saw_invalid = true;
        }
    }
    for (usize i = 0; i < trusted_count; ++i) {
        X509Info candidate{};
        if (!parse_x509(trusted[i].der, trusted[i].size, candidate)) {
            continue;
        }
        const auto validation = validate_certificate_issuer(crls, crl_count, current, candidate, ca_below);
        if (validation == CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_NOT_ISSUER) {
            continue;
        }
        if (validation == CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_UNSUPPORTED) {
            saw_unsupported = true;
            continue;
        }
        if (validation != CertificateIssuerResult::MINIOS_LIB_PKCS7_CERT_ISSUER_OK) {
            saw_invalid = true;
            continue;
        }
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK;
    }
    if (saw_unsupported) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    if (saw_unknown) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNKNOWN_KEY;
    }
    if (saw_invalid) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_BAD_SIGNATURE;
    }
    return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNKNOWN_KEY;
}

}  // namespace

namespace {
constexpr usize MINIOS_LIB_PKCS7_RSA_ENCRYPT_MIN_BITS = 2048;
constexpr usize MINIOS_LIB_PKCS7_RSA_PKCS1_HEADER_BYTES = 2;
constexpr usize MINIOS_LIB_PKCS7_RSA_PKCS1_OVERHEAD_BYTES =
    MINIOS_LIB_PKCS7_RSA_PKCS1_HEADER_BYTES + MINIOS_LIB_PKCS7_RSA_EM_MIN_PADDING + 1;
constexpr usize MINIOS_LIB_PKCS7_RSA_OAEP_OVERHEAD_BYTES =
    1 + MINIOS_LIB_HASH_SHA256_BYTES + MINIOS_LIB_HASH_SHA256_BYTES + 1;
static_assert(MINIOS_LIB_PKCS7_RSA_MAX_BITS == MINIOS_LIB_PKCS7_SIGNATURE_LIMIT * __CHAR_BIT__);

bool rsa_limits(const X509Info& key, PublicKeyProfile profile, PublicKeyLimits& out) {
    using enum PublicKeyEncoding;
    u32 modulus[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    usize limbs = 0;
    usize bytes = 0;
    if (!load_limbs(key.modulus, key.modulus_length, modulus, MINIOS_LIB_PKCS7_RSA_MAX_LIMBS, limbs, bytes)) {
        return false;
    }
    u64 exponent = 0;
    if (!load_exponent(key.exponent, key.exponent_length, exponent) || !(exponent & 1)) {
        return false;
    }
    const auto bits = limbs * MINIOS_LIB_PKCS7_RSA_LIMB_BITS - static_cast<usize>(__builtin_clz(modulus[limbs - 1]));
    if (bits < MINIOS_LIB_PKCS7_RSA_MIN_BITS || !(modulus[0] & 1)) {
        return false;
    }
    const auto pkcs1_encrypt = profile.encoding == MINIOS_LIB_PKCS7_ENCODING_PKCS1 && !profile.digest_bytes;
    const auto oaep_encrypt =
        profile.encoding == MINIOS_LIB_PKCS7_ENCODING_OAEP && profile.digest_bytes == MINIOS_LIB_HASH_SHA256_BYTES;
    if (pkcs1_encrypt || oaep_encrypt) {
        if (bits < MINIOS_LIB_PKCS7_RSA_ENCRYPT_MIN_BITS) {
            return false;
        }
        const auto overhead =
            oaep_encrypt ? MINIOS_LIB_PKCS7_RSA_OAEP_OVERHEAD_BYTES : MINIOS_LIB_PKCS7_RSA_PKCS1_OVERHEAD_BYTES;
        out = {static_cast<u32>(bits), 0, 0, static_cast<u16>(bytes), static_cast<u16>(bytes - overhead)};
        return true;
    }
    if (profile.encoding != MINIOS_LIB_PKCS7_ENCODING_PKCS1 && profile.encoding != MINIOS_LIB_PKCS7_ENCODING_PSS) {
        return false;
    }
    if (profile.digest_bytes != MINIOS_LIB_HASH_SHA256_BYTES && profile.digest_bytes != MINIOS_LIB_HASH_SHA512_BYTES) {
        return false;
    }
    if (profile.encoding == MINIOS_LIB_PKCS7_ENCODING_PSS) {
        constexpr usize MINIOS_LIB_PKCS7_PSS_FIXED_BYTES = 2;
        const auto encoded = (bits - 1 + __CHAR_BIT__ - 1) / __CHAR_BIT__;
        if (encoded < profile.digest_bytes + profile.digest_bytes + MINIOS_LIB_PKCS7_PSS_FIXED_BYTES) {
            return false;
        }
    }
    out = {static_cast<u32>(bits), static_cast<u16>(profile.digest_bytes), static_cast<u16>(bytes)};
    return true;
}

bool certificate_limits(Pkcs7Certificate certificate, PublicKeyProfile profile, X509Info& key, PublicKeyLimits& out) {
    if (!certificate.der || !certificate.size) {
        return false;
    }
    if (certificate.size > MINIOS_LIB_PKCS7_MAX_CERT_BYTES || !parse_x509(certificate.der, certificate.size, key)) {
        return false;
    }
    if (key.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_RSA) {
        return rsa_limits(key, profile, out);
    }
    if (key.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_ED25519) {
        if (profile.encoding != PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_RAW || profile.digest_bytes) {
            return false;
        }
        out = {MINIOS_LIB_PKCS7_ED25519_KEY_BYTES * __CHAR_BIT__, MINIOS_LIB_PKCS7_MESSAGE_LIMIT,
               MINIOS_LIB_PKCS7_ED25519_SIGNATURE_BYTES};
        return true;
    }
    const auto* const curve = ec_curve_for_key(key.kind);
    if (!curve || profile.encoding != PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_X962) {
        return false;
    }
    const auto sha2 =
        profile.digest_bytes == MINIOS_LIB_HASH_SHA256_BYTES || profile.digest_bytes == MINIOS_LIB_HASH_SHA512_BYTES;
    if (!sha2 && profile.digest_bytes != MINIOS_LIB_HASH_SHA384_BYTES) {
        return false;
    }
    // Two positive DER INTEGERs. A byte-aligned order can need a leading
    // sign byte. Only the outer SEQUENCE may require a long-form length.
    constexpr usize MINIOS_LIB_PKCS7_DER_HEADER_BYTES = 2;
    const auto order_bits = ec_order_bit_length(*curve, ec_curve_order_limbs(*curve));
    const auto scalar = order_bits / __CHAR_BIT__ + 1 + MINIOS_LIB_PKCS7_DER_HEADER_BYTES;
    const auto body = scalar + scalar;
    const auto total = body + MINIOS_LIB_PKCS7_DER_HEADER_BYTES + (body >= MINIOS_LIB_PKCS7_LENGTH_LONG_FLAG);
    const auto leading = static_cast<usize>(__builtin_clz(curve->prime[curve->limbs - 1]));
    const auto bits = curve->limbs * sizeof(u32) * __CHAR_BIT__ - leading;
    out = {static_cast<u32>(bits), static_cast<u16>(profile.digest_bytes), static_cast<u16>(total)};
    return true;
}
}  // namespace

bool public_key_limits(Pkcs7Certificate certificate, PublicKeyProfile profile, PublicKeyLimits& out) {
    X509Info key{};
    return certificate_limits(certificate, profile, key, out);
}

bool verify_signature(Pkcs7Certificate certificate, PublicKeyProfile profile, const u8* data, usize length,
                      const u8* signature, usize signature_bytes) {
    if (!data || !signature) {
        return false;
    }
    X509Info key{};
    PublicKeyLimits limits{};
    if (!certificate_limits(certificate, profile, key, limits) || !limits.signature_bytes) {
        return false;
    }
    if (length > limits.data_bytes || signature_bytes > limits.signature_bytes) {
        return false;
    }
    if (profile.encoding == PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_RAW) {
        return ed25519_verify(key, data, length, signature, signature_bytes) ==
               Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_OK;
    }
    HashValue digest{};
    if (length != profile.digest_bytes || length > sizeof(digest.bytes)) {
        return false;
    }
    memcpy(digest.bytes, data, length);
    digest.size = length;
    if (profile.encoding == PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_X962) {
        return ecdsa_verify(key, signature, signature_bytes, digest) == EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_OK;
    }
    if (signature_bytes != limits.signature_bytes) {
        return false;
    }
    const auto algorithm = length == MINIOS_LIB_HASH_SHA256_BYTES ? HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256
                                                                  : HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA512;
    const auto result =
        profile.encoding == PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_PKCS1
            ? rsa_verify_pkcs1_v15(key, signature, signature_bytes, digest, algorithm)
            : rsa_verify_pss(key, signature, signature_bytes, digest, algorithm, static_cast<u32>(length));
    return result == RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_OK;
}

namespace {
// RFC 8017 §7.1.1. The two MGF1 applications use disjoint source and
// destination ranges in the encoded message.
bool oaep_mask(u8* target, usize bytes, const u8* seed, usize seed_bytes) {
    u32 counter = 0;
    while (bytes) {
        u8 mask[MINIOS_LIB_PKCS7_MAX_HASH_BYTES]{};
        usize count = 0;
        if (!mgf1_chunk(seed, seed_bytes, HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256, counter, mask, count) ||
            !count) {
            return false;
        }
        const auto chunk = count < bytes ? count : bytes;
        for (usize i = 0; i < chunk; ++i) {
            target[i] ^= mask[i];
        }
        erase_bytes(mask, sizeof(mask));
        target += chunk;
        bytes -= chunk;
        ++counter;
    }
    return true;
}

bool pad_oaep(u8* block, usize bytes, const u8* data, usize length, EncryptionRandom random) {
    auto* const seed = block + 1;
    auto* const db = seed + MINIOS_LIB_HASH_SHA256_BYTES;
    const auto db_bytes = bytes - 1 - MINIOS_LIB_HASH_SHA256_BYTES;
    if (!random(seed, MINIOS_LIB_HASH_SHA256_BYTES)) {
        return false;
    }
    const auto label = hash_data(HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256, nullptr, 0);
    memcpy(db, label.bytes, label.size);
    db[db_bytes - length - 1] = 1;
    if (length) {
        memcpy(db + db_bytes - length, data, length);
    }
    if (!oaep_mask(db, db_bytes, seed, MINIOS_LIB_HASH_SHA256_BYTES)) {
        return false;
    }
    return oaep_mask(seed, MINIOS_LIB_HASH_SHA256_BYTES, db, db_bytes);
}

// RFC 8017 §7.2.1. Reject zero octets instead of biasing the padding.
// Bound the number of draws even if the random provider is defective.
bool pad_pkcs1(u8* block, usize bytes, const u8* data, usize length, EncryptionRandom random) {
    constexpr u8 MINIOS_LIB_PKCS7_RSA_ENCRYPT_BLOCK_TYPE = 2;
    constexpr usize MINIOS_LIB_PKCS7_RSA_PADDING_BATCH_BYTES = 64;
    constexpr usize MINIOS_LIB_PKCS7_RSA_PADDING_BATCH_LIMIT = 16;
    block[1] = MINIOS_LIB_PKCS7_RSA_ENCRYPT_BLOCK_TYPE;
    const auto end = bytes - length - 1;
    auto offset = MINIOS_LIB_PKCS7_RSA_PKCS1_HEADER_BYTES;
    for (usize batch = 0; batch < MINIOS_LIB_PKCS7_RSA_PADDING_BATCH_LIMIT && offset < end; ++batch) {
        u8 sample[MINIOS_LIB_PKCS7_RSA_PADDING_BATCH_BYTES]{};
        if (!random(sample, sizeof(sample))) {
            erase_bytes(sample, sizeof(sample));
            return false;
        }
        for (const auto byte : sample) {
            if (byte && offset < end) {
                block[offset] = byte;
                ++offset;
            }
        }
        erase_bytes(sample, sizeof(sample));
    }
    if (offset != end) {
        return false;
    }
    if (length) {
        memcpy(block + end + 1, data, length);
    }
    return true;
}

bool encrypt_block(const X509Info& key, const u8* block, usize bytes, u8* ciphertext) {
    u32 modulus[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    usize limbs = 0;
    usize significant = 0;
    u64 exponent = 0;
    if (!load_limbs(key.modulus, key.modulus_length, modulus, MINIOS_LIB_PKCS7_RSA_MAX_LIMBS, limbs, significant) ||
        !load_exponent(key.exponent, key.exponent_length, exponent)) {
        return false;
    }
    // Both encodings start with zero, so the representative is smaller
    // than a modulus with this many significant octets.
    if (bytes != significant || block[0]) {
        return false;
    }
    u32 value[MINIOS_LIB_PKCS7_RSA_MAX_LIMBS]{};
    usize used = 0;
    const auto loaded = load_limbs(block, bytes, value, MINIOS_LIB_PKCS7_RSA_MAX_LIMBS, used, significant);
    const auto ok = loaded && montgomery_power(modulus, limbs, compute_n0inv(modulus[0]), value, exponent, value);
    if (ok) {
        const auto total = limbs * sizeof(u32);
        for (usize i = 0; i < bytes; ++i) {
            ciphertext[i] = rsa_recovered_byte(value, limbs, total, total - bytes + i);
        }
    }
    erase_bytes(value, sizeof(value));
    return ok;
}
}  // namespace

bool rsa_encrypt(Pkcs7Certificate certificate, PublicKeyProfile profile, const u8* data, usize length, u8* ciphertext,
                 usize capacity, EncryptionRandom random) {
    if (!random || !ciphertext) {
        return false;
    }
    if (length && !data) {
        return false;
    }
    X509Info key{};
    PublicKeyLimits limits{};
    if (!certificate_limits(certificate, profile, key, limits) || !limits.encrypted_bytes) {
        return false;
    }
    if (length > limits.plaintext_bytes || capacity < limits.encrypted_bytes) {
        return false;
    }
    u8 block[MINIOS_LIB_PKCS7_SIGNATURE_LIMIT]{};
    const auto padded = profile.encoding == PublicKeyEncoding::MINIOS_LIB_PKCS7_ENCODING_OAEP
                            ? pad_oaep(block, limits.encrypted_bytes, data, length, random)
                            : pad_pkcs1(block, limits.encrypted_bytes, data, length, random);
    const auto ok = padded && encrypt_block(key, block, limits.encrypted_bytes, ciphertext);
    erase_bytes(block, sizeof(block));
    return ok;
}

bool pkcs7_validate_certificate(const u8* der, usize size) {
    if (!der || !size) {
        return false;
    }
    if (size > MINIOS_LIB_PKCS7_MAX_CERT_BYTES) {
        return false;
    }
    X509Info info{};
    return parse_x509(der, size, info);
}

Pkcs7Result pkcs7_verify_detached(const u8* content, usize content_size, const u8* signature, usize signature_size,
                                  const Pkcs7Certificate* trusted, usize trusted_count) {
    if (!content || !signature) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!signature_size) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!trusted || !trusted_count) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNKNOWN_KEY;
    }
    if (trusted_count > MINIOS_LIB_PKCS7_MAX_TRUSTED_CERTS) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    DerCursor outer_cursor{signature, signature_size, 0};
    DerTlv outer{};
    if (!cursor_expect(outer_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, outer)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!outer_cursor.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor content_info{outer.value, outer.length, 0};
    DerTlv content_type{};
    if (!cursor_expect(content_info, MINIOS_LIB_PKCS7_TAG_OID, content_type)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!oid_matches(content_type, MINIOS_LIB_PKCS7_OID_SIGNED_DATA, sizeof(MINIOS_LIB_PKCS7_OID_SIGNED_DATA))) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    DerTlv signed_wrapper{};
    if (!cursor_expect(content_info, MINIOS_LIB_PKCS7_TAG_CONTEXT_0, signed_wrapper)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!content_info.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor wrapped{signed_wrapper.value, signed_wrapper.length, 0};
    DerTlv signed_data{};
    if (!cursor_expect(wrapped, MINIOS_LIB_PKCS7_TAG_SEQUENCE, signed_data)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!wrapped.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor sd{signed_data.value, signed_data.length, 0};
    DerTlv version{};
    if (!cursor_expect(sd, MINIOS_LIB_PKCS7_TAG_INTEGER, version)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerTlv digest_algorithms{};
    if (!cursor_expect(sd, MINIOS_LIB_PKCS7_TAG_SET, digest_algorithms)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerTlv encap{};
    if (!cursor_expect(sd, MINIOS_LIB_PKCS7_TAG_SEQUENCE, encap)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor encap_cursor{encap.value, encap.length, 0};
    DerTlv encap_type{};
    if (!cursor_expect(encap_cursor, MINIOS_LIB_PKCS7_TAG_OID, encap_type)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!oid_matches(encap_type, MINIOS_LIB_PKCS7_OID_DATA, sizeof(MINIOS_LIB_PKCS7_OID_DATA))) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    if (!encap_cursor.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }

    Pkcs7Certificate included[MINIOS_LIB_PKCS7_MAX_INCLUDED_CERTS]{};
    usize included_count = 0;
    Pkcs7Certificate crls[MINIOS_LIB_PKCS7_MAX_INCLUDED_CRLS]{};
    usize crl_count = 0;
    DerTlv signer_infos{};
    bool have_signer_infos = false;
    while (!sd.empty()) {
        DerTlv next{};
        if (!cursor_read(sd, next)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (next.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
            DerCursor cert_cursor{next.value, next.length, 0};
            while (!cert_cursor.empty()) {
                DerTlv cert_tlv{};
                if (!cursor_expect(cert_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, cert_tlv)) {
                    return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
                }
                if (included_count >= MINIOS_LIB_PKCS7_MAX_INCLUDED_CERTS) {
                    return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
                }
                included[included_count].der = cert_tlv.raw;
                included[included_count].size = cert_tlv.raw_length;
                ++included_count;
            }
        } else if (next.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_1) {
            DerCursor crl_cursor{next.value, next.length, 0};
            while (!crl_cursor.empty()) {
                DerTlv crl_tlv{};
                if (!cursor_expect(crl_cursor, MINIOS_LIB_PKCS7_TAG_SEQUENCE, crl_tlv)) {
                    return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
                }
                if (crl_count >= MINIOS_LIB_PKCS7_MAX_INCLUDED_CRLS) {
                    return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
                }
                crls[crl_count].der = crl_tlv.raw;
                crls[crl_count].size = crl_tlv.raw_length;
                ++crl_count;
            }
        } else if (next.tag == MINIOS_LIB_PKCS7_TAG_SET) {
            signer_infos = next;
            have_signer_infos = true;
            break;
        } else {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
    }
    if (!have_signer_infos || !sd.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerCursor signer_set{signer_infos.value, signer_infos.length, 0};
    DerTlv signer_info{};
    if (!cursor_expect(signer_set, MINIOS_LIB_PKCS7_TAG_SEQUENCE, signer_info)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!signer_set.empty()) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    DerCursor si{signer_info.value, signer_info.length, 0};
    DerTlv signer_version{};
    if (!cursor_expect(si, MINIOS_LIB_PKCS7_TAG_INTEGER, signer_version)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerTlv sid_tlv{};
    if (!cursor_read(si, sid_tlv)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    SignerIdentifier sid{};
    if (!parse_signer_identifier(sid_tlv, sid)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    HashAlgorithm digest_algorithm = HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE;
    const u8* digest_oid = nullptr;
    usize digest_oid_length = 0;
    if (!parse_hash_algorithm(si, digest_algorithm, digest_oid, digest_oid_length)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (digest_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_NONE) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    if (!parse_digest_algorithm_set(digest_algorithms, digest_oid, digest_oid_length)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    DerTlv next{};
    if (!cursor_read(si, next)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    SignedAttrsInfo signed_attrs{};
    if (next.tag == MINIOS_LIB_PKCS7_TAG_CONTEXT_0) {
        signed_attrs.present = true;
        signed_attrs.tlv = next;
        if (!cursor_read(si, next)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
    }
    const u8* sig_alg_oid = nullptr;
    usize sig_alg_oid_length = 0;
    DerTlv sig_alg_parameter{};
    bool has_sig_alg_parameter = false;
    if (!parse_algorithm_identifier_with_params(next, sig_alg_oid, sig_alg_oid_length, sig_alg_parameter,
                                                has_sig_alg_parameter)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    SignatureScheme signature_scheme = SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_NONE;
    u32 pss_salt_length = MINIOS_LIB_PKCS7_PSS_DEFAULT_SALT_LENGTH;
    const auto oid_is = [&](const u8* oid, usize length) {
        return sig_alg_oid_length == length && memcmp(sig_alg_oid, oid, length) == 0;
    };
    const auto plain_parameter =
        !has_sig_alg_parameter || (sig_alg_parameter.tag == MINIOS_LIB_PKCS7_TAG_NULL && sig_alg_parameter.length == 0);
    if (oid_is(MINIOS_LIB_PKCS7_OID_RSA_ENCRYPTION, sizeof(MINIOS_LIB_PKCS7_OID_RSA_ENCRYPTION))) {
        if (!plain_parameter) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        signature_scheme = SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_RSA;
    } else if (oid_is(MINIOS_LIB_PKCS7_OID_RSASSA_PSS, sizeof(MINIOS_LIB_PKCS7_OID_RSASSA_PSS))) {
        if (!has_sig_alg_parameter) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
        }
        const auto parsed = parse_pss_params(sig_alg_parameter, digest_algorithm, pss_salt_length);
        if (parsed == PssParamsResult::MINIOS_LIB_PKCS7_PSS_MALFORMED) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (parsed == PssParamsResult::MINIOS_LIB_PKCS7_PSS_UNSUPPORTED) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
        }
        signature_scheme = SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_RSA_PSS;
    } else if (oid_is(MINIOS_LIB_PKCS7_OID_ED25519, sizeof(MINIOS_LIB_PKCS7_OID_ED25519))) {
        if (!plain_parameter) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (digest_algorithm != HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA512) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
        }
        signature_scheme = SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_ED25519;
    } else if (!plain_parameter) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    } else {
        const auto sha256 = digest_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA256;
        const auto sha512 = digest_algorithm == HashAlgorithm::MINIOS_LIB_PKCS7_HASH_SHA512;
        const auto rsa_with_hash =
            (sha256 && oid_is(MINIOS_LIB_PKCS7_OID_SHA256_WITH_RSA, sizeof(MINIOS_LIB_PKCS7_OID_SHA256_WITH_RSA))) ||
            (sha512 && oid_is(MINIOS_LIB_PKCS7_OID_SHA512_WITH_RSA, sizeof(MINIOS_LIB_PKCS7_OID_SHA512_WITH_RSA)));
        const auto ecdsa_with_hash =
            (sha256 &&
             oid_is(MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA256, sizeof(MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA256))) ||
            (sha512 && oid_is(MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA512, sizeof(MINIOS_LIB_PKCS7_OID_ECDSA_WITH_SHA512)));
        if (rsa_with_hash) {
            signature_scheme = SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_RSA;
        }
        if (ecdsa_with_hash) {
            signature_scheme = SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_ECDSA;
        }
    }
    if (signature_scheme == SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_NONE) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    DerTlv signature_value{};
    if (!cursor_expect(si, MINIOS_LIB_PKCS7_TAG_OCTET_STRING, signature_value)) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (!si.empty()) {
        DerTlv unsigned_attrs{};
        if (!cursor_expect(si, MINIOS_LIB_PKCS7_TAG_CONTEXT_1, unsigned_attrs)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (!si.empty()) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
    }
    const auto content_digest = hash_data(digest_algorithm, content, content_size);
    HashValue signed_digest = content_digest;
    if (signed_attrs.present) {
        const auto attrs_result = parse_signed_attributes(digest_algorithm, signed_attrs.tlv, content_digest);
        if (attrs_result != Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK) {
            return attrs_result;
        }
        if (!hash_signed_attrs(digest_algorithm, signed_attrs.tlv, signed_digest)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
    }
    X509Info signer{};
    bool resolved = false;
    if (included_count) {
        if (find_included_signer(included, included_count, sid, signer)) {
            if (!trusted_matches_spki(trusted, trusted_count, signer)) {
                const auto chain = verify_certificate_chain(included, included_count, trusted, trusted_count, crls,
                                                            crl_count, signer, 0, 0, 0);
                if (chain != Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK) {
                    return chain;
                }
            }
            resolved = true;
        }
    }
    if (!resolved) {
        if (!find_trusted_signer(trusted, trusted_count, sid, signer)) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNKNOWN_KEY;
        }
    }
    if (signature_scheme == SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_ED25519) {
        if (signer.kind != KeyKind::MINIOS_LIB_PKCS7_KEY_ED25519) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
        }
        usize message_length = content_size;
        const u8* message = content;
        u8* owned_message = nullptr;
        if (signed_attrs.present) {
            const auto raw_length = signed_attrs.tlv.raw_length;
            if (!signed_attrs.tlv.raw || raw_length < 1) {
                return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
            }
            owned_message = new u8[raw_length]();
            if (!owned_message) {
                return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
            }
            memcpy(owned_message, signed_attrs.tlv.raw, raw_length);
            owned_message[0] = MINIOS_LIB_PKCS7_TAG_SET_REPLACEMENT;
            message = owned_message;
            message_length = raw_length;
        }
        const auto ed_result =
            ed25519_verify(signer, message, message_length, signature_value.value, signature_value.length);
        delete[] owned_message;
        if (ed_result == Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MALFORMED) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (ed_result == Ed25519VerifyResult::MINIOS_LIB_PKCS7_ED25519_MISMATCH) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_BAD_SIGNATURE;
        }
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK;
    }
    if (signature_scheme == SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_RSA ||
        signature_scheme == SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_RSA_PSS) {
        if (signer.kind != KeyKind::MINIOS_LIB_PKCS7_KEY_RSA) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
        }
        const auto rsa_result = signature_scheme == SignatureScheme::MINIOS_LIB_PKCS7_SIGNATURE_RSA
                                    ? rsa_verify_pkcs1_v15(signer, signature_value.value, signature_value.length,
                                                           signed_digest, digest_algorithm)
                                    : rsa_verify_pss(signer, signature_value.value, signature_value.length,
                                                     signed_digest, digest_algorithm, pss_salt_length);
        if (rsa_result == RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MALFORMED) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
        }
        if (rsa_result == RsaVerifyResult::MINIOS_LIB_PKCS7_RSA_MISMATCH) {
            return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_BAD_SIGNATURE;
        }
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK;
    }
    const auto signer_is_ecdsa = signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P256 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P384 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P521 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP256K1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256R1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384R1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512R1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160R1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192R1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224R1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320R1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP160T1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP192T1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP224T1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP256T1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP320T1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP384T1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_BRAINPOOLP512T1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P192 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP192K1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP112R1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP112R2 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP128R1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP128R2 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160K1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160R1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP160R2 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME192V2 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME192V3 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V1 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V2 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_PRIME239V3 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_P224 ||
                                 signer.kind == KeyKind::MINIOS_LIB_PKCS7_KEY_EC_SECP224K1;
    if (!signer_is_ecdsa) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_UNSUPPORTED;
    }
    const auto ecdsa_result = ecdsa_verify(signer, signature_value.value, signature_value.length, signed_digest);
    if (ecdsa_result == EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MALFORMED) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_MALFORMED;
    }
    if (ecdsa_result == EcdsaVerifyResult::MINIOS_LIB_PKCS7_ECDSA_MISMATCH) {
        return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_BAD_SIGNATURE;
    }
    return Pkcs7Result::MINIOS_LIB_PKCS7_RESULT_OK;
}

}  // namespace lib
