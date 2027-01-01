#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <lib/endian.hpp>
#include <lib/list.hpp>
#include <lib/string.hpp>
#include <net/ipsec.hpp>
#include <net/pfkey.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace net::pfkey {
namespace {

constexpr usize MINIOS_NET_PFKEY_ALIGN_BYTES = 8;
constexpr usize MINIOS_NET_PFKEY_HEADER_BYTES = 16;
constexpr usize MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES = 768;
constexpr usize MINIOS_NET_PFKEY_INPUT_MESSAGE_BYTES = 4096;
constexpr usize MINIOS_NET_PFKEY_QUEUE_LIMIT = 64;
constexpr usize MINIOS_NET_PFKEY_ADDRESS_BYTES = 16;
constexpr usize MINIOS_NET_PFKEY_ADDRESS_EXT_BYTES = 40;
constexpr usize MINIOS_NET_PFKEY_ADDRESS_EXT_WORDS = 5;
constexpr usize MINIOS_NET_PFKEY_ADDRESS_EXT_BYTES_IPV4 = 24;
constexpr usize MINIOS_NET_PFKEY_ADDRESS_EXT_WORDS_IPV4 = 3;
constexpr usize MINIOS_NET_PFKEY_SA_EXT_BYTES = 16;
constexpr usize MINIOS_NET_PFKEY_SA_EXT_WORDS = 2;
constexpr usize MINIOS_NET_PFKEY_LIFETIME_EXT_BYTES = 32;
constexpr usize MINIOS_NET_PFKEY_LIFETIME_EXT_WORDS = 4;
constexpr usize MINIOS_NET_PFKEY_KEY_EXT_BYTES = 8;
constexpr usize MINIOS_NET_PFKEY_POLICY_EXT_BYTES = 16;
constexpr usize MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES = 16;
constexpr usize MINIOS_NET_PFKEY_SA2_EXT_BYTES = 16;
constexpr usize MINIOS_NET_PFKEY_SA2_EXT_WORDS = 2;
constexpr usize MINIOS_NET_PFKEY_AUTH_KEY_MIN_BYTES = 12;
constexpr usize MINIOS_NET_PFKEY_AUTH_TRUNC_BYTES = 16;
constexpr usize MINIOS_NET_PFKEY_AUTH_ALGORITHM_COUNT = 3;
constexpr usize MINIOS_NET_PFKEY_PREFIX_MAX_BITS = 128;
constexpr usize MINIOS_NET_PFKEY_PREFIX_MAX_BITS_IPV4 = 32;
constexpr u8 MINIOS_NET_PFKEY_BITS_PER_BYTE = 8;
constexpr u8 MINIOS_NET_PFKEY_AF_INET = 2;
constexpr u8 MINIOS_NET_PFKEY_AF_INET6 = 10;
constexpr u8 MINIOS_NET_PFKEY_REPLAY_WINDOW_MAX = 64;
constexpr u8 MINIOS_NET_PFKEY_VERSION_V2 = 2;
constexpr u8 MINIOS_NET_PFKEY_ERRNO_EINVAL = 22;
constexpr u8 MINIOS_NET_PFKEY_ERRNO_MAX = 255;
constexpr u16 MINIOS_NET_PFKEY_EXT_MAX = 26;
constexpr u16 MINIOS_NET_PFKEY_EXT_COUNT = 27;
constexpr u16 MINIOS_NET_PFKEY_SADB_RESERVED = 0;
constexpr u16 MINIOS_NET_PFKEY_SADB_GETSPI = 1;
constexpr u16 MINIOS_NET_PFKEY_SADB_UPDATE = 2;
constexpr u16 MINIOS_NET_PFKEY_SADB_ADD = 3;
constexpr u16 MINIOS_NET_PFKEY_SADB_DELETE = 4;
constexpr u16 MINIOS_NET_PFKEY_SADB_GET = 5;
constexpr u16 MINIOS_NET_PFKEY_SADB_ACQUIRE = 6;
constexpr u16 MINIOS_NET_PFKEY_SADB_REGISTER = 7;
constexpr u16 MINIOS_NET_PFKEY_SADB_EXPIRE = 8;
constexpr u16 MINIOS_NET_PFKEY_SADB_FLUSH = 9;
constexpr u16 MINIOS_NET_PFKEY_SADB_DUMP = 10;
constexpr u16 MINIOS_NET_PFKEY_SADB_X_SPDUPDATE = 13;
constexpr u16 MINIOS_NET_PFKEY_SADB_X_SPDADD = 14;
constexpr u16 MINIOS_NET_PFKEY_SADB_X_SPDDELETE = 15;
constexpr u16 MINIOS_NET_PFKEY_SADB_X_SPDGET = 16;
constexpr u16 MINIOS_NET_PFKEY_SADB_X_SPDDUMP = 18;
constexpr u16 MINIOS_NET_PFKEY_SADB_X_SPDFLUSH = 19;
constexpr u16 MINIOS_NET_PFKEY_SADB_X_SPDEXPIRE = 21;
constexpr u16 MINIOS_NET_PFKEY_SADB_X_SPDDELETE2 = 22;
constexpr u16 MINIOS_NET_PFKEY_SADB_X_NAT_T_NEW_MAPPING = 23;
constexpr u16 MINIOS_NET_PFKEY_SADB_X_MIGRATE = 24;
constexpr u16 MINIOS_NET_PFKEY_SADB_MAX = 24;
constexpr u8 MINIOS_NET_PFKEY_SATYPE_UNSPEC = 0;
constexpr u8 MINIOS_NET_PFKEY_SATYPE_AH = 2;
constexpr u8 MINIOS_NET_PFKEY_SATYPE_ESP = 3;
constexpr u16 MINIOS_NET_PFKEY_EXT_SA = 1;
constexpr u16 MINIOS_NET_PFKEY_EXT_LIFETIME_CURRENT = 2;
constexpr u16 MINIOS_NET_PFKEY_EXT_LIFETIME_HARD = 3;
constexpr u16 MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT = 4;
constexpr u16 MINIOS_NET_PFKEY_EXT_ADDRESS_SRC = 5;
constexpr u16 MINIOS_NET_PFKEY_EXT_ADDRESS_DST = 6;
constexpr u16 MINIOS_NET_PFKEY_EXT_KEY_AUTH = 8;
constexpr u16 MINIOS_NET_PFKEY_EXT_KEY_ENCRYPT = 9;
constexpr u16 MINIOS_NET_PFKEY_EXT_SUPPORTED_AUTH = 14;
constexpr u16 MINIOS_NET_PFKEY_EXT_SUPPORTED_ENCRYPT = 15;
constexpr u16 MINIOS_NET_PFKEY_EXT_SPIRANGE = 16;
constexpr u16 MINIOS_NET_PFKEY_EXT_POLICY = 18;
constexpr u16 MINIOS_NET_PFKEY_EXT_NAT_T_TYPE = 20;
constexpr u16 MINIOS_NET_PFKEY_EXT_NAT_T_SPORT = 21;
constexpr u16 MINIOS_NET_PFKEY_EXT_NAT_T_DPORT = 22;
constexpr u16 MINIOS_NET_PFKEY_EXT_NAT_T_OA = 23;
constexpr u16 MINIOS_NET_PFKEY_EXT_KMADDRESS = 25;
constexpr u16 MINIOS_NET_PFKEY_EXT_SA2 = 19;
constexpr u8 MINIOS_NET_PFKEY_SASTATE_LARVAL = 0;
constexpr u8 MINIOS_NET_PFKEY_SASTATE_MATURE = 1;
constexpr u8 MINIOS_NET_PFKEY_SASTATE_DYING = 2;
constexpr u8 MINIOS_NET_PFKEY_SASTATE_DEAD = 3;
constexpr u8 MINIOS_NET_PFKEY_AALG_SHA2_256HMAC = 5;
constexpr u8 MINIOS_NET_PFKEY_AALG_SHA2_384HMAC = 6;
constexpr u8 MINIOS_NET_PFKEY_AALG_SHA2_512HMAC = 7;
constexpr u8 MINIOS_NET_PFKEY_EALG_AESCBC = 12;
constexpr u8 MINIOS_NET_PFKEY_EALG_AESCBC_IV_BYTES = 16;
constexpr u8 MINIOS_NET_PFKEY_EALG_AESCTR = 13;
constexpr u8 MINIOS_NET_PFKEY_EALG_AESCTR_IV_BYTES = 8;
constexpr u8 MINIOS_NET_PFKEY_EALG_GCM_ICV8 = 18;
constexpr u8 MINIOS_NET_PFKEY_EALG_GCM_ICV12 = 19;
constexpr u8 MINIOS_NET_PFKEY_EALG_GCM_ICV16 = 20;
constexpr u8 MINIOS_NET_PFKEY_GCM_TAG_BASE_BYTES = 8;
constexpr u8 MINIOS_NET_PFKEY_GCM_TAG_STEP_BYTES = 4;
constexpr u16 MINIOS_NET_PFKEY_ALG_CTR_MIN_BITS = 160;
constexpr u16 MINIOS_NET_PFKEY_ALG_CTR_MAX_BITS = 288;
constexpr u16 MINIOS_NET_PFKEY_ALG_AUTH_MIN_BITS = 96;
constexpr u16 MINIOS_NET_PFKEY_ALG_AUTH_MAX_BITS = 512;
constexpr u16 MINIOS_NET_PFKEY_ALG_CRYPT_MIN_BITS = 128;
constexpr u16 MINIOS_NET_PFKEY_ALG_CRYPT_MAX_BITS = 256;
constexpr usize MINIOS_NET_PFKEY_SUPPORTED_EXT_BYTES = 8;
constexpr usize MINIOS_NET_PFKEY_NAT_T_TYPE_EXT_BYTES = 8;
constexpr usize MINIOS_NET_PFKEY_NAT_T_TYPE_EXT_WORDS = 1;
constexpr usize MINIOS_NET_PFKEY_NAT_T_PORT_EXT_BYTES = 8;
constexpr usize MINIOS_NET_PFKEY_NAT_T_PORT_EXT_WORDS = 1;
constexpr usize MINIOS_NET_PFKEY_ALG_EXT_BYTES = 8;
constexpr usize MINIOS_NET_PFKEY_SPIRANGE_EXT_BYTES = 16;
constexpr u32 MINIOS_NET_PFKEY_SPI_DEFAULT_MIN = 0x00000100U;
constexpr u32 MINIOS_NET_PFKEY_SPI_DEFAULT_MAX = 0x0FFFFFFFU;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_MODE_TRANSPORT = 1;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_MODE_TUNNEL = 2;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_MODE_BEET = 3;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_MODE_IPTFS = 4;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_DIR_INBOUND = 1;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_DIR_OUTBOUND = 2;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_DIR_FWD = 3;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_DIR_MAX = 4;
constexpr u16 MINIOS_NET_PFKEY_IPSEC_POLICY_DISCARD = 0;
constexpr u16 MINIOS_NET_PFKEY_IPSEC_POLICY_NONE = 1;
constexpr u16 MINIOS_NET_PFKEY_IPSEC_POLICY_IPSEC = 2;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_LEVEL_DEFAULT = 0;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_LEVEL_REQUIRE = 2;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_LEVEL_USE = 1;
constexpr u8 MINIOS_NET_PFKEY_IPSEC_LEVEL_UNIQUE = 3;
constexpr u8 MINIOS_NET_PFKEY_PROTOCOL_TCP = 6;
constexpr u8 MINIOS_NET_PFKEY_PROTOCOL_UDP = 17;
constexpr u8 MINIOS_NET_PFKEY_PROTOCOL_ANY = 255;
constexpr u16 MINIOS_NET_PFKEY_PORT_ANY = 0;
constexpr i64 MINIOS_NET_PFKEY_ERR_EPERM = -1;
constexpr i64 MINIOS_NET_PFKEY_ERR_ENOENT = -2;
constexpr i64 MINIOS_NET_PFKEY_ERR_ESRCH = -3;
constexpr i64 MINIOS_NET_PFKEY_ERR_ENOMEM = -12;
constexpr i64 MINIOS_NET_PFKEY_ERR_EINVAL = -22;
constexpr i64 MINIOS_NET_PFKEY_ERR_EMSGSIZE = -90;
constexpr i64 MINIOS_NET_PFKEY_ERR_EPROTONOSUPPORT = -93;
constexpr i64 MINIOS_NET_PFKEY_ERR_EOPNOTSUPP = -95;
constexpr i64 MINIOS_NET_PFKEY_ERR_EAFNOSUPPORT = -97;
constexpr i64 MINIOS_NET_PFKEY_ERR_ENOBUFS = -105;
constexpr u32 MINIOS_NET_PFKEY_EXT_MASK_STATE_WRITE =
    (1U << MINIOS_NET_PFKEY_EXT_SA) | (1U << MINIOS_NET_PFKEY_EXT_LIFETIME_HARD) |
    (1U << MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT) | (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_SRC) |
    (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_DST) | (1U << MINIOS_NET_PFKEY_EXT_KEY_AUTH) |
    (1U << MINIOS_NET_PFKEY_EXT_KEY_ENCRYPT) | (1U << MINIOS_NET_PFKEY_EXT_SA2) |
    (1U << MINIOS_NET_PFKEY_EXT_NAT_T_TYPE) | (1U << MINIOS_NET_PFKEY_EXT_NAT_T_SPORT) |
    (1U << MINIOS_NET_PFKEY_EXT_NAT_T_DPORT) | (1U << MINIOS_NET_PFKEY_EXT_NAT_T_OA);
constexpr u32 MINIOS_NET_PFKEY_EXT_MASK_STATE_LOOKUP = (1U << MINIOS_NET_PFKEY_EXT_SA) |
                                                       (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_SRC) |
                                                       (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_DST);
constexpr u32 MINIOS_NET_PFKEY_EXT_MASK_STATE_GETSPI =
    (1U << MINIOS_NET_PFKEY_EXT_SA) | (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_SRC) |
    (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_DST) | (1U << MINIOS_NET_PFKEY_EXT_SA2) | (1U << MINIOS_NET_PFKEY_EXT_SPIRANGE);
constexpr u32 MINIOS_NET_PFKEY_EXT_MASK_STATE_MIGRATE =
    (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_SRC) | (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_DST) |
    (1U << MINIOS_NET_PFKEY_EXT_POLICY) | (1U << MINIOS_NET_PFKEY_EXT_KMADDRESS);
constexpr u32 MINIOS_NET_PFKEY_EXT_MASK_POLICY_WRITE =
    (1U << MINIOS_NET_PFKEY_EXT_LIFETIME_HARD) | (1U << MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT) |
    (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_SRC) | (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_DST) |
    (1U << MINIOS_NET_PFKEY_EXT_POLICY);
constexpr u32 MINIOS_NET_PFKEY_EXT_MASK_POLICY_DELETE = (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_SRC) |
                                                        (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_DST) |
                                                        (1U << MINIOS_NET_PFKEY_EXT_POLICY);
constexpr u32 MINIOS_NET_PFKEY_EXT_MASK_POLICY_GET = (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_SRC) |
                                                     (1U << MINIOS_NET_PFKEY_EXT_ADDRESS_DST) |
                                                     (1U << MINIOS_NET_PFKEY_EXT_POLICY);

struct __attribute__((packed)) SadbMessage {
    u8 version;
    u8 type;
    u8 error_code;
    u8 satype;
    u16 length;
    u16 reserved;
    u32 sequence;
    u32 pid;
};
static_assert(sizeof(SadbMessage) == MINIOS_NET_PFKEY_HEADER_BYTES);

struct __attribute__((packed)) SadbSa {
    u16 length;
    u16 ext_type;
    u32 spi;
    u8 replay;
    u8 state;
    u8 auth;
    u8 encrypt;
    u32 flags;
};
static_assert(sizeof(SadbSa) == MINIOS_NET_PFKEY_SA_EXT_BYTES);

struct __attribute__((packed)) SadbLifetime {
    u16 length;
    u16 ext_type;
    u32 allocations;
    u64 bytes;
    u64 add_time;
    u64 use_time;
};
static_assert(sizeof(SadbLifetime) == MINIOS_NET_PFKEY_LIFETIME_EXT_BYTES);

struct __attribute__((packed)) SadbAddress {
    u16 length;
    u16 ext_type;
    u8 protocol;
    u8 prefix_len;
    u16 reserved;
};
static_assert(sizeof(SadbAddress) == 8);

struct __attribute__((packed)) SadbSockaddrIn6 {
    u16 family;
    u16 port;
    u32 flowinfo;
    u8 address[MINIOS_NET_PFKEY_ADDRESS_BYTES];
    u32 scope_id;
};
static_assert(sizeof(SadbSockaddrIn6) == 28);

struct __attribute__((packed)) SadbAddressWithSockaddr {
    SadbAddress address;
    SadbSockaddrIn6 socket;
    u8 padding[4];
};
static_assert(sizeof(SadbAddressWithSockaddr) == MINIOS_NET_PFKEY_ADDRESS_EXT_BYTES);

struct __attribute__((packed)) SadbSockaddrIn {
    u16 family;
    u16 port;
    u8 address[4];
    u8 padding[8];
};
static_assert(sizeof(SadbSockaddrIn) == 16);

struct __attribute__((packed)) SadbAddressWithSockaddrIn {
    SadbAddress address;
    SadbSockaddrIn socket;
};
static_assert(sizeof(SadbAddressWithSockaddrIn) == MINIOS_NET_PFKEY_ADDRESS_EXT_BYTES_IPV4);

struct __attribute__((packed)) SadbKey {
    u16 length;
    u16 ext_type;
    u16 bits;
    u16 reserved;
};
static_assert(sizeof(SadbKey) == MINIOS_NET_PFKEY_KEY_EXT_BYTES);

struct __attribute__((packed)) SadbXSa2 {
    u16 length;
    u16 ext_type;
    u8 mode;
    u8 reserved1;
    u16 reserved2;
    u32 sequence;
    u32 reqid;
};
static_assert(sizeof(SadbXSa2) == MINIOS_NET_PFKEY_SA2_EXT_BYTES);

struct __attribute__((packed)) SadbXPolicy {
    u16 length;
    u16 ext_type;
    u16 policy_type;
    u8 direction;
    u8 reserved;
    u32 id;
    u32 priority;
};
static_assert(sizeof(SadbXPolicy) == MINIOS_NET_PFKEY_POLICY_EXT_BYTES);

struct __attribute__((packed)) SadbXIpsecRequest {
    u16 length;
    u16 protocol;
    u8 mode;
    u8 level;
    u16 reserved1;
    u32 reqid;
    u32 reserved2;
};
static_assert(sizeof(SadbXIpsecRequest) == MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES);

struct __attribute__((packed)) SadbSupported {
    u16 length;
    u16 ext_type;
    u32 reserved;
};
static_assert(sizeof(SadbSupported) == MINIOS_NET_PFKEY_SUPPORTED_EXT_BYTES);

struct __attribute__((packed)) SadbXNatTPort {
    u16 length;
    u16 ext_type;
    u16 port;
    u16 reserved;
};
static_assert(sizeof(SadbXNatTPort) == MINIOS_NET_PFKEY_NAT_T_PORT_EXT_BYTES);

struct __attribute__((packed)) SadbXNatTType {
    u16 length;
    u16 ext_type;
    u8 type;
    u8 reserved[3];
};
static_assert(sizeof(SadbXNatTType) == MINIOS_NET_PFKEY_NAT_T_TYPE_EXT_BYTES);

struct __attribute__((packed)) SadbAlg {
    u8 id;
    u8 ivlen;
    u16 minbits;
    u16 maxbits;
    u16 reserved;
};
static_assert(sizeof(SadbAlg) == MINIOS_NET_PFKEY_ALG_EXT_BYTES);

struct __attribute__((packed)) SadbSpirange {
    u16 length;
    u16 ext_type;
    u32 min_spi;
    u32 max_spi;
    u32 reserved;
};
static_assert(sizeof(SadbSpirange) == MINIOS_NET_PFKEY_SPIRANGE_EXT_BYTES);

struct __attribute__((packed)) SadbXKmaddress {
    u16 length;
    u16 ext_type;
    u32 reserved;
};
static_assert(sizeof(SadbXKmaddress) == 8);
constexpr usize MINIOS_NET_PFKEY_KMADDRESS_HEADER_BYTES = 8;
constexpr usize MINIOS_NET_PFKEY_SOCKADDR_PAIR_ENTRIES = 2;
constexpr usize MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV4_BYTES =
    sizeof(SadbSockaddrIn) * MINIOS_NET_PFKEY_SOCKADDR_PAIR_ENTRIES;
constexpr usize MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV6_BYTES =
    sizeof(SadbSockaddrIn6) * MINIOS_NET_PFKEY_SOCKADDR_PAIR_ENTRIES;
constexpr usize MINIOS_NET_PFKEY_MIGRATE_REQUEST_BYTES =
    MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES + MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV6_BYTES;
constexpr usize MINIOS_NET_PFKEY_POLICY_EXT_MAX_BYTES =
    MINIOS_NET_PFKEY_POLICY_EXT_BYTES + MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES * MINIOS_NET_PFKEY_MIGRATE_REQUEST_BYTES;
constexpr usize MINIOS_NET_PFKEY_MIGRATE_MESSAGE_BYTES =
    MINIOS_NET_PFKEY_HEADER_BYTES + MINIOS_NET_PFKEY_SOCKADDR_PAIR_ENTRIES * MINIOS_NET_PFKEY_ADDRESS_EXT_BYTES +
    (MINIOS_NET_PFKEY_KMADDRESS_HEADER_BYTES + MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV6_BYTES) +
    MINIOS_NET_PFKEY_POLICY_EXT_BYTES +
    MINIOS_NET_IPSEC_MIGRATE_MAX_BUNDLES * MINIOS_NET_PFKEY_SOCKADDR_PAIR_ENTRIES *
        (MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES + MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV6_BYTES);
constexpr usize MINIOS_NET_PFKEY_MESSAGE_CAPACITY_BYTES = MINIOS_NET_PFKEY_MIGRATE_MESSAGE_BYTES;

struct PfkeyMessage {
    lib::ListHead link{};
    usize length = 0;
    u8 data[MINIOS_NET_PFKEY_MESSAGE_CAPACITY_BYTES]{};

    PfkeyMessage() { this->link.init(); }
};

struct PfkeySocket {
    sync::IrqSpinLock lock;
    sched::WaitQueueHead wq;
    lib::ListHead queue{};
    lib::ListHead registry_link{};
    usize queued = 0;
    u8 registered_mask = 0;

    PfkeySocket() {
        this->queue.init();
        this->registry_link.init();
        this->wq.init("pfkey");
    }
};

sync::IrqSpinLock g_pfkey_registry_lock;
lib::ListHead g_pfkey_sockets;

struct ParsedExtensions {
    const u8* data[MINIOS_NET_PFKEY_EXT_COUNT]{};
    usize length[MINIOS_NET_PFKEY_EXT_COUNT]{};
    bool present[MINIOS_NET_PFKEY_EXT_COUNT]{};
};

struct ParsedAddress {
    u8 address[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
    u8 family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    u8 protocol = 0;
    u8 prefix_len = 0;
    u16 port = 0;
};

struct ParsedMigrate {
    IpsecMigrateRequest request{};
    bool kmaddress_present = false;
    u32 kmaddress_reserved = 0;
    u8 kmaddress_local[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
    u8 kmaddress_remote[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
};

u16 swap_bytes16(u16 value) {
    return static_cast<u16>((value >> 8U) | (value << 8U));
}

u16 read_u16(const void* data) {
    u16 value = 0;
    memcpy(&value, data, sizeof(value));
    return value;
}

constexpr usize align_up(usize length) {
    return (length + MINIOS_NET_PFKEY_ALIGN_BYTES - 1) & ~(MINIOS_NET_PFKEY_ALIGN_BYTES - 1);
}

bool append_bytes(u8* buffer, usize capacity, usize& used, const void* data, usize length) {
    const auto padded = align_up(length);
    if (used + padded > capacity) {
        return false;
    }
    memcpy(buffer + used, data, length);
    for (usize i = length; i < padded; ++i) {
        buffer[used + i] = 0;
    }
    used += padded;
    return true;
}

void fill_header(u8* buffer, u16 type, u8 satype, u32 sequence, u32 pid, usize used) {
    SadbMessage header{};
    header.version = MINIOS_NET_PFKEY_VERSION_V2;
    header.type = static_cast<u8>(type);
    header.error_code = 0;
    header.satype = satype;
    header.length = static_cast<u16>(used / MINIOS_NET_PFKEY_ALIGN_BYTES);
    header.reserved = 0;
    header.sequence = sequence;
    header.pid = pid;
    memcpy(buffer, &header, sizeof(header));
}

bool current_has_net_admin() {
    auto* const task = sched::current();
    if (!task) {
        return false;
    }
    if (!task->process) {
        return false;
    }
    return proc::userns::capable(task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_NET_ADMIN);
}

bool enqueue_message(PfkeySocket& socket, const u8* data, usize length) {
    if (!length || length > MINIOS_NET_PFKEY_MESSAGE_CAPACITY_BYTES) {
        return false;
    }
    auto* const message = new PfkeyMessage();
    if (!message) {
        return false;
    }
    message->length = length;
    memcpy(message->data, data, length);
    bool queued = false;
    {
        sync::IrqLockGuard guard(socket.lock);
        if (socket.queued < MINIOS_NET_PFKEY_QUEUE_LIMIT) {
            socket.queue.push_back(&message->link);
            ++socket.queued;
            queued = true;
        }
    }
    if (!queued) {
        delete message;
        return false;
    }
    socket.wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
    return true;
}

bool emit_base_message(PfkeySocket& socket, const SadbMessage& request, u16 type, u8 satype, u32 sequence,
                       u8 error_code) {
    SadbMessage reply{};
    reply.version = MINIOS_NET_PFKEY_VERSION_V2;
    reply.type = static_cast<u8>(type);
    reply.error_code = error_code;
    reply.satype = satype;
    reply.length = MINIOS_NET_PFKEY_HEADER_BYTES / MINIOS_NET_PFKEY_ALIGN_BYTES;
    reply.reserved = 0;
    reply.sequence = sequence;
    reply.pid = request.pid;
    u8 buffer[MINIOS_NET_PFKEY_HEADER_BYTES]{};
    memcpy(buffer, &reply, sizeof(reply));
    return enqueue_message(socket, buffer, sizeof(buffer));
}

bool emit_error_message(PfkeySocket& socket, const SadbMessage& request, i64 error) {
    if (error >= 0) {
        return emit_base_message(socket, request, request.type, request.satype, request.sequence,
                                 MINIOS_NET_PFKEY_ERRNO_EINVAL);
    }
    const auto magnitude = static_cast<u64>(-error);
    auto code = static_cast<u8>(MINIOS_NET_PFKEY_ERRNO_MAX);
    if (magnitude <= MINIOS_NET_PFKEY_ERRNO_MAX) {
        code = static_cast<u8>(magnitude);
    } else {
        code = MINIOS_NET_PFKEY_ERRNO_EINVAL;
    }
    return emit_base_message(socket, request, request.type, request.satype, request.sequence, code);
}

u8 satype_from_protocol(u8 protocol) {
    if (protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
        return MINIOS_NET_PFKEY_SATYPE_AH;
    }
    if (protocol == MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return MINIOS_NET_PFKEY_SATYPE_ESP;
    }
    return MINIOS_NET_PFKEY_SATYPE_UNSPEC;
}

bool protocol_from_satype(u8 satype, u8& protocol) {
    if (satype == MINIOS_NET_PFKEY_SATYPE_AH) {
        protocol = MINIOS_NET_IPSEC_PROTOCOL_AH;
        return true;
    }
    if (satype == MINIOS_NET_PFKEY_SATYPE_ESP) {
        protocol = MINIOS_NET_IPSEC_PROTOCOL_ESP;
        return true;
    }
    return false;
}

u8 satype_bit(u8 satype) {
    if (satype == MINIOS_NET_PFKEY_SATYPE_AH) {
        return 1;
    }
    if (satype == MINIOS_NET_PFKEY_SATYPE_ESP) {
        return 2;
    }
    return 0;
}

bool satype_supported(u8 satype) {
    return satype == MINIOS_NET_PFKEY_SATYPE_AH || satype == MINIOS_NET_PFKEY_SATYPE_ESP;
}

i64 check_allowed_extensions(const ParsedExtensions& extensions, u32 allowed_mask) {
    for (u16 type = 1; type <= MINIOS_NET_PFKEY_EXT_MAX; ++type) {
        if (!extensions.present[type]) {
            continue;
        }
        if ((allowed_mask & (1U << type)) == 0) {
            return MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
        }
    }
    return 0;
}

i64 parse_extensions(const u8* data, usize length, ParsedExtensions& out) {
    usize offset = 0;
    while (offset < length) {
        if (length - offset < MINIOS_NET_PFKEY_ALIGN_BYTES) {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
        const auto words = static_cast<usize>(read_u16(data + offset));
        const auto type = read_u16(data + offset + 2);
        if (!words) {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
        if (type == MINIOS_NET_PFKEY_SADB_RESERVED) {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
        const auto bytes = words * MINIOS_NET_PFKEY_ALIGN_BYTES;
        if (bytes > length - offset) {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
        if (type <= MINIOS_NET_PFKEY_EXT_MAX) {
            if (out.present[type]) {
                return MINIOS_NET_PFKEY_ERR_EINVAL;
            }
            out.data[type] = data + offset;
            out.length[type] = bytes;
            out.present[type] = true;
        }
        offset += bytes;
    }
    return 0;
}

u64 lifetime_packets_limit(u32 value) {
    if (value == 0 || value == UINT32_MAX) {
        return MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    }
    return value;
}

u64 lifetime_u64_limit(u64 value) {
    if (value == 0 || value == UINT64_MAX) {
        return MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    }
    return value;
}

bool parse_lifetime_extension(const u8* data, usize length, u64& packets, u64& bytes, u64& add_seconds,
                              u64& use_seconds, i64& error) {
    error = 0;
    if (length < MINIOS_NET_PFKEY_LIFETIME_EXT_BYTES) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    SadbLifetime lifetime{};
    memcpy(&lifetime, data, sizeof(lifetime));
    packets = lifetime_packets_limit(lifetime.allocations);
    bytes = lifetime_u64_limit(lifetime.bytes);
    add_seconds = lifetime_u64_limit(lifetime.add_time);
    use_seconds = lifetime_u64_limit(lifetime.use_time);
    return true;
}

bool parse_state_lifetimes(const ParsedExtensions& extensions, IpsecStateSnapshot& out, i64& error) {
    error = 0;
    const bool has_hard = extensions.present[MINIOS_NET_PFKEY_EXT_LIFETIME_HARD];
    const bool has_soft = extensions.present[MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT];
    if (has_hard != has_soft) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (!has_hard) {
        return true;
    }
    if (!parse_lifetime_extension(extensions.data[MINIOS_NET_PFKEY_EXT_LIFETIME_HARD],
                                  extensions.length[MINIOS_NET_PFKEY_EXT_LIFETIME_HARD], out.hard_packet_limit,
                                  out.hard_byte_limit, out.hard_add_expires_seconds, out.hard_use_expires_seconds,
                                  error)) {
        return false;
    }
    if (!parse_lifetime_extension(extensions.data[MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT],
                                  extensions.length[MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT], out.soft_packet_limit,
                                  out.soft_byte_limit, out.soft_add_expires_seconds, out.soft_use_expires_seconds,
                                  error)) {
        return false;
    }
    return true;
}

bool parse_policy_lifetimes(const ParsedExtensions& extensions, IpsecPolicySnapshot& out, i64& error) {
    error = 0;
    if (extensions.present[MINIOS_NET_PFKEY_EXT_LIFETIME_HARD]) {
        if (!parse_lifetime_extension(extensions.data[MINIOS_NET_PFKEY_EXT_LIFETIME_HARD],
                                      extensions.length[MINIOS_NET_PFKEY_EXT_LIFETIME_HARD], out.hard_packet_limit,
                                      out.hard_byte_limit, out.hard_add_expires_seconds, out.hard_use_expires_seconds,
                                      error)) {
            return false;
        }
    }
    if (extensions.present[MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT]) {
        if (!parse_lifetime_extension(extensions.data[MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT],
                                      extensions.length[MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT], out.soft_packet_limit,
                                      out.soft_byte_limit, out.soft_add_expires_seconds, out.soft_use_expires_seconds,
                                      error)) {
            return false;
        }
    }
    return true;
}

bool parse_address_extension(const u8* data, usize length, ParsedAddress& out, i64& error) {
    error = 0;
    out = {};
    if (length == MINIOS_NET_PFKEY_ADDRESS_EXT_BYTES) {
        SadbAddressWithSockaddr extension{};
        memcpy(&extension, data, sizeof(extension));
        if (extension.socket.family != MINIOS_NET_PFKEY_AF_INET6) {
            error = MINIOS_NET_PFKEY_ERR_EAFNOSUPPORT;
            return false;
        }
        if (extension.address.prefix_len > MINIOS_NET_PFKEY_PREFIX_MAX_BITS) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        out.family = MINIOS_NET_IPSEC_FAMILY_IPV6;
        out.protocol = extension.address.protocol;
        out.prefix_len = extension.address.prefix_len;
        out.port = swap_bytes16(extension.socket.port);
        memcpy(out.address, extension.socket.address, sizeof(out.address));
        return true;
    }
    if (length != MINIOS_NET_PFKEY_ADDRESS_EXT_BYTES_IPV4) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    SadbAddressWithSockaddrIn extension{};
    memcpy(&extension, data, sizeof(extension));
    if (extension.socket.family != MINIOS_NET_PFKEY_AF_INET) {
        error = MINIOS_NET_PFKEY_ERR_EAFNOSUPPORT;
        return false;
    }
    if (extension.address.prefix_len > MINIOS_NET_PFKEY_PREFIX_MAX_BITS_IPV4) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    out.family = MINIOS_NET_IPSEC_FAMILY_IPV4;
    out.protocol = extension.address.protocol;
    out.prefix_len = extension.address.prefix_len;
    out.port = swap_bytes16(extension.socket.port);
    memcpy(out.address, extension.socket.address, 4);
    return true;
}

bool parse_sockaddr_pair(const u8* data, usize length, u8& family, u8 source[MINIOS_NET_PFKEY_ADDRESS_BYTES],
                         u8 destination[MINIOS_NET_PFKEY_ADDRESS_BYTES], i64& error) {
    error = 0;
    if (!data || length < sizeof(SadbSockaddrIn)) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    u16 first_family = 0;
    memcpy(&first_family, data, sizeof(first_family));
    if (first_family == MINIOS_NET_PFKEY_AF_INET) {
        if (length < sizeof(SadbSockaddrIn) * 2) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        u16 second_family = 0;
        memcpy(&second_family, data + sizeof(SadbSockaddrIn), sizeof(second_family));
        if (second_family != MINIOS_NET_PFKEY_AF_INET) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        family = MINIOS_NET_IPSEC_FAMILY_IPV4;
        memset(source, 0, MINIOS_NET_PFKEY_ADDRESS_BYTES);
        memset(destination, 0, MINIOS_NET_PFKEY_ADDRESS_BYTES);
        memcpy(source, data + 4, 4);
        memcpy(destination, data + sizeof(SadbSockaddrIn) + 4, 4);
        return true;
    }
    if (first_family == MINIOS_NET_PFKEY_AF_INET6) {
        if (length < sizeof(SadbSockaddrIn6) * 2) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        u16 second_family = 0;
        memcpy(&second_family, data + sizeof(SadbSockaddrIn6), sizeof(second_family));
        if (second_family != MINIOS_NET_PFKEY_AF_INET6) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        family = MINIOS_NET_IPSEC_FAMILY_IPV6;
        memcpy(source, data + 8, MINIOS_NET_PFKEY_ADDRESS_BYTES);
        memcpy(destination, data + sizeof(SadbSockaddrIn6) + 8, MINIOS_NET_PFKEY_ADDRESS_BYTES);
        return true;
    }
    error = MINIOS_NET_PFKEY_ERR_EAFNOSUPPORT;
    return false;
}

bool parse_key_extension(const u8* data, usize length, u8* key, usize capacity, u8& key_length, i64& error) {
    error = 0;
    if (length < MINIOS_NET_PFKEY_KEY_EXT_BYTES) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    SadbKey header{};
    memcpy(&header, data, sizeof(header));
    if (!header.bits) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if ((header.bits % MINIOS_NET_PFKEY_BITS_PER_BYTE) != 0) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    const auto bytes = static_cast<usize>(header.bits / MINIOS_NET_PFKEY_BITS_PER_BYTE);
    if (bytes > capacity) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (length < MINIOS_NET_PFKEY_KEY_EXT_BYTES + bytes) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    memcpy(key, data + MINIOS_NET_PFKEY_KEY_EXT_BYTES, bytes);
    key_length = static_cast<u8>(bytes);
    return true;
}

bool parse_policy_extension_header(const u8* data, usize length, SadbXPolicy& policy, i64& error) {
    error = 0;
    if (length < MINIOS_NET_PFKEY_POLICY_EXT_BYTES) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    memcpy(&policy, data, sizeof(policy));
    const auto declared_bytes = static_cast<usize>(policy.length) * MINIOS_NET_PFKEY_ALIGN_BYTES;
    if (declared_bytes < MINIOS_NET_PFKEY_POLICY_EXT_BYTES) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (declared_bytes > length) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    return true;
}

bool map_policy_direction(u8 direction, u8& engine_direction, i64& error) {
    error = 0;
    if (direction == MINIOS_NET_PFKEY_IPSEC_DIR_INBOUND) {
        engine_direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_IN;
        return true;
    }
    if (direction == MINIOS_NET_PFKEY_IPSEC_DIR_OUTBOUND) {
        engine_direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT;
        return true;
    }
    if (direction == MINIOS_NET_PFKEY_IPSEC_DIR_FWD) {
        engine_direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD;
        return true;
    }
    if (direction == 0) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (direction < MINIOS_NET_PFKEY_IPSEC_DIR_MAX) {
        error = MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
        return false;
    }
    error = MINIOS_NET_PFKEY_ERR_EINVAL;
    return false;
}

u8 normalize_policy_protocol(u8 protocol) {
    if (protocol == MINIOS_NET_PFKEY_PROTOCOL_ANY) {
        return 0;
    }
    return protocol;
}

u8 pfkey_policy_protocol(u8 protocol) {
    if (protocol == 0) {
        return MINIOS_NET_PFKEY_PROTOCOL_ANY;
    }
    return protocol;
}

u8 pfkey_policy_direction(u8 direction) {
    if (direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_IN) {
        return MINIOS_NET_PFKEY_IPSEC_DIR_INBOUND;
    }
    if (direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD) {
        return MINIOS_NET_PFKEY_IPSEC_DIR_FWD;
    }
    return MINIOS_NET_PFKEY_IPSEC_DIR_OUTBOUND;
}

bool parse_policy_selector(const ParsedExtensions& extensions, u8 direction, IpsecPolicySnapshot& out, i64& error) {
    error = 0;
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_ADDRESS_DST]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    ParsedAddress source{};
    ParsedAddress destination{};
    if (!parse_address_extension(extensions.data[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC],
                                 extensions.length[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC], source, error)) {
        return false;
    }
    if (!parse_address_extension(extensions.data[MINIOS_NET_PFKEY_EXT_ADDRESS_DST],
                                 extensions.length[MINIOS_NET_PFKEY_EXT_ADDRESS_DST], destination, error)) {
        return false;
    }
    if (source.family != destination.family) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    out.used = true;
    out.family = source.family;
    out.direction = direction;
    memcpy(out.source, source.address, sizeof(out.source));
    memcpy(out.destination, destination.address, sizeof(out.destination));
    out.source_prefix = source.prefix_len;
    out.destination_prefix = destination.prefix_len;
    out.protocol = normalize_policy_protocol(destination.protocol);
    out.source_port = source.port;
    out.destination_port = destination.port;
    if (out.source_port == MINIOS_NET_PFKEY_PORT_ANY && out.destination_port == MINIOS_NET_PFKEY_PORT_ANY) {
        return true;
    }
    if (out.protocol == MINIOS_NET_PFKEY_PROTOCOL_TCP) {
        return true;
    }
    if (out.protocol != MINIOS_NET_PFKEY_PROTOCOL_UDP) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    return true;
}

bool parse_policy_request(const ParsedExtensions& extensions, IpsecPolicySnapshot& out, i64& error) {
    error = check_allowed_extensions(extensions, MINIOS_NET_PFKEY_EXT_MASK_POLICY_WRITE);
    if (error < 0) {
        return false;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_POLICY]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    SadbXPolicy policy{};
    if (!parse_policy_extension_header(extensions.data[MINIOS_NET_PFKEY_EXT_POLICY],
                                       extensions.length[MINIOS_NET_PFKEY_EXT_POLICY], policy, error)) {
        return false;
    }
    if (policy.policy_type > MINIOS_NET_PFKEY_IPSEC_POLICY_IPSEC) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    u8 direction = 0;
    if (!map_policy_direction(policy.direction, direction, error)) {
        return false;
    }
    out = {};
    if (!parse_policy_selector(extensions, direction, out, error)) {
        return false;
    }
    if (!parse_policy_lifetimes(extensions, out, error)) {
        return false;
    }
    out.priority = policy.priority;
    if (policy.policy_type == MINIOS_NET_PFKEY_IPSEC_POLICY_DISCARD) {
        out.action = MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK;
    } else if (policy.policy_type == MINIOS_NET_PFKEY_IPSEC_POLICY_NONE) {
        out.action = MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW;
    } else {
        out.action = MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC;
        const auto policy_bytes = extensions.length[MINIOS_NET_PFKEY_EXT_POLICY];
        const auto declared_bytes = static_cast<usize>(policy.length) * MINIOS_NET_PFKEY_ALIGN_BYTES;
        if (declared_bytes != policy_bytes) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        const auto requests_bytes = declared_bytes - MINIOS_NET_PFKEY_POLICY_EXT_BYTES;
        if (requests_bytes < MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        const auto* const requests = extensions.data[MINIOS_NET_PFKEY_EXT_POLICY] + MINIOS_NET_PFKEY_POLICY_EXT_BYTES;
        usize offset = 0;
        usize count = 0;
        while (offset < requests_bytes) {
            if (count >= MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES) {
                error = MINIOS_NET_PFKEY_ERR_EINVAL;
                return false;
            }
            if (requests_bytes - offset < MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES) {
                error = MINIOS_NET_PFKEY_ERR_EINVAL;
                return false;
            }
            SadbXIpsecRequest request{};
            memcpy(&request, requests + offset, sizeof(request));
            if (request.length < MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES) {
                error = MINIOS_NET_PFKEY_ERR_EINVAL;
                return false;
            }
            const auto request_bytes = static_cast<usize>(request.length);
            if (request_bytes > requests_bytes - offset || (request_bytes % MINIOS_NET_PFKEY_ALIGN_BYTES) != 0) {
                error = MINIOS_NET_PFKEY_ERR_EINVAL;
                return false;
            }
            if (request.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && request.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
                error = MINIOS_NET_PFKEY_ERR_EPROTONOSUPPORT;
                return false;
            }
            u8 mode = 0;
            if (request.mode == MINIOS_NET_PFKEY_IPSEC_MODE_TUNNEL) {
                mode = MINIOS_NET_IPSEC_MODE_TUNNEL;
            } else if (request.mode == MINIOS_NET_PFKEY_IPSEC_MODE_TRANSPORT) {
                mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
            } else {
                error = MINIOS_NET_PFKEY_ERR_EINVAL;
                return false;
            }
            if (request.level == MINIOS_NET_PFKEY_IPSEC_LEVEL_USE ||
                request.level == MINIOS_NET_PFKEY_IPSEC_LEVEL_UNIQUE) {
                error = MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
                return false;
            }
            if (request.level != MINIOS_NET_PFKEY_IPSEC_LEVEL_DEFAULT &&
                request.level != MINIOS_NET_PFKEY_IPSEC_LEVEL_REQUIRE) {
                error = MINIOS_NET_PFKEY_ERR_EINVAL;
                return false;
            }
            auto& entry = out.templates[count];
            entry = {};
            entry.protocol = static_cast<u8>(request.protocol);
            entry.mode = mode;
            entry.reqid = request.reqid;
            if (request_bytes > MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES) {
                u8 template_family = 0;
                u8 template_source[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
                u8 template_destination[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
                if (!parse_sockaddr_pair(requests + offset + MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES,
                                         request_bytes - MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES, template_family,
                                         template_source, template_destination, error)) {
                    return false;
                }
                if (template_family != out.family) {
                    error = MINIOS_NET_PFKEY_ERR_EINVAL;
                    return false;
                }
                memcpy(entry.source, template_source, sizeof(entry.source));
                memcpy(entry.destination, template_destination, sizeof(entry.destination));
            }
            ++count;
            offset += request_bytes;
        }
        if (offset != requests_bytes || count == 0) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        out.template_count = count;
    }
    return true;
}

bool pfkey_auth_algorithm(u8 algorithm_id, u8& internal) {
    if (algorithm_id == MINIOS_NET_PFKEY_AALG_SHA2_256HMAC) {
        internal = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256;
        return true;
    }
    if (algorithm_id == MINIOS_NET_PFKEY_AALG_SHA2_384HMAC) {
        internal = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384;
        return true;
    }
    if (algorithm_id == MINIOS_NET_PFKEY_AALG_SHA2_512HMAC) {
        internal = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA512;
        return true;
    }
    return false;
}

u8 pfkey_auth_algorithm_id(u8 algorithm) {
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384) {
        return MINIOS_NET_PFKEY_AALG_SHA2_384HMAC;
    }
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA512) {
        return MINIOS_NET_PFKEY_AALG_SHA2_512HMAC;
    }
    return MINIOS_NET_PFKEY_AALG_SHA2_256HMAC;
}

bool parse_state_request(const SadbMessage& header, const ParsedExtensions& extensions, IpsecStateSnapshot& out,
                         i64& error) {
    error = check_allowed_extensions(extensions, MINIOS_NET_PFKEY_EXT_MASK_STATE_WRITE);
    if (error < 0) {
        return false;
    }
    u8 protocol = 0;
    if (!protocol_from_satype(header.satype, protocol)) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_SA]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_ADDRESS_DST]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (extensions.length[MINIOS_NET_PFKEY_EXT_SA] < MINIOS_NET_PFKEY_SA_EXT_BYTES) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    SadbSa association{};
    memcpy(&association, extensions.data[MINIOS_NET_PFKEY_EXT_SA], sizeof(association));
    if (association.flags != 0) {
        error = MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
        return false;
    }
    if (association.replay > MINIOS_NET_PFKEY_REPLAY_WINDOW_MAX) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    const auto gcm =
        association.encrypt >= MINIOS_NET_PFKEY_EALG_GCM_ICV8 && association.encrypt <= MINIOS_NET_PFKEY_EALG_GCM_ICV16;
    u8 auth_algorithm = 0;
    if (gcm) {
        if (association.auth || extensions.present[MINIOS_NET_PFKEY_EXT_KEY_AUTH]) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
    } else if (!pfkey_auth_algorithm(association.auth, auth_algorithm)) {
        error = MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
        return false;
    }
    if (protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
        if (association.encrypt != 0) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        if (extensions.present[MINIOS_NET_PFKEY_EXT_KEY_ENCRYPT]) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
    } else {
        const auto separate_auth =
            association.encrypt == MINIOS_NET_PFKEY_EALG_AESCBC || association.encrypt == MINIOS_NET_PFKEY_EALG_AESCTR;
        if (!separate_auth && !gcm) {
            error = MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
            return false;
        }
        if (!extensions.present[MINIOS_NET_PFKEY_EXT_KEY_ENCRYPT]) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
    }
    if (!gcm && !extensions.present[MINIOS_NET_PFKEY_EXT_KEY_AUTH]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    ParsedAddress source{};
    ParsedAddress destination{};
    if (!parse_address_extension(extensions.data[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC],
                                 extensions.length[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC], source, error)) {
        return false;
    }
    if (!parse_address_extension(extensions.data[MINIOS_NET_PFKEY_EXT_ADDRESS_DST],
                                 extensions.length[MINIOS_NET_PFKEY_EXT_ADDRESS_DST], destination, error)) {
        return false;
    }
    if (source.family != destination.family) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    u8 auth_key[MINIOS_NET_IPSEC_KEY_MAX_BYTES]{};
    u8 auth_key_length = 0;
    if (!gcm) {
        if (!parse_key_extension(extensions.data[MINIOS_NET_PFKEY_EXT_KEY_AUTH],
                                 extensions.length[MINIOS_NET_PFKEY_EXT_KEY_AUTH], auth_key, sizeof(auth_key),
                                 auth_key_length, error)) {
            return false;
        }
        if (auth_key_length < MINIOS_NET_PFKEY_AUTH_KEY_MIN_BYTES) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
    }
    u8 crypt_key[MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES]{};
    u8 crypt_key_length = 0;
    auto cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC;
    if (gcm) {
        cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM;
    } else if (association.encrypt == MINIOS_NET_PFKEY_EALG_AESCTR) {
        cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CTR;
    }
    if (protocol == MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        if (!parse_key_extension(extensions.data[MINIOS_NET_PFKEY_EXT_KEY_ENCRYPT],
                                 extensions.length[MINIOS_NET_PFKEY_EXT_KEY_ENCRYPT], crypt_key, sizeof(crypt_key),
                                 crypt_key_length, error)) {
            return false;
        }
        if (!ipsec_valid_crypt_key(cipher, crypt_key_length)) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
    }
    u8 mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
    if (extensions.present[MINIOS_NET_PFKEY_EXT_SA2]) {
        if (extensions.length[MINIOS_NET_PFKEY_EXT_SA2] < MINIOS_NET_PFKEY_SA2_EXT_BYTES) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        SadbXSa2 sa2{};
        memcpy(&sa2, extensions.data[MINIOS_NET_PFKEY_EXT_SA2], sizeof(sa2));
        if (sa2.mode == 0 || sa2.mode == MINIOS_NET_PFKEY_IPSEC_MODE_TRANSPORT) {
            mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
        } else if (sa2.mode == MINIOS_NET_PFKEY_IPSEC_MODE_TUNNEL) {
            mode = MINIOS_NET_IPSEC_MODE_TUNNEL;
        } else if (sa2.mode == MINIOS_NET_PFKEY_IPSEC_MODE_BEET || sa2.mode == MINIOS_NET_PFKEY_IPSEC_MODE_IPTFS) {
            error = MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
            return false;
        } else {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        if (sa2.reqid != 0 || sa2.sequence != 0) {
            error = MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
            return false;
        }
    }
    IpsecEncapTemplate encap{};
    const bool has_nat_type = extensions.present[MINIOS_NET_PFKEY_EXT_NAT_T_TYPE];
    if (!has_nat_type) {
        if (extensions.present[MINIOS_NET_PFKEY_EXT_NAT_T_SPORT]) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        if (extensions.present[MINIOS_NET_PFKEY_EXT_NAT_T_DPORT]) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        if (extensions.present[MINIOS_NET_PFKEY_EXT_NAT_T_OA]) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
    }
    if (has_nat_type) {
        if (extensions.length[MINIOS_NET_PFKEY_EXT_NAT_T_TYPE] < MINIOS_NET_PFKEY_NAT_T_TYPE_EXT_BYTES) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        SadbXNatTType nat_type{};
        memcpy(&nat_type, extensions.data[MINIOS_NET_PFKEY_EXT_NAT_T_TYPE], sizeof(nat_type));
        if (nat_type.type != MINIOS_NET_IPSEC_ENCAP_TYPE_UDP_ESPINUDP) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        encap.present = true;
        encap.type = nat_type.type;
        if (extensions.present[MINIOS_NET_PFKEY_EXT_NAT_T_SPORT]) {
            if (extensions.length[MINIOS_NET_PFKEY_EXT_NAT_T_SPORT] < MINIOS_NET_PFKEY_NAT_T_PORT_EXT_BYTES) {
                error = MINIOS_NET_PFKEY_ERR_EINVAL;
                return false;
            }
            SadbXNatTPort port{};
            memcpy(&port, extensions.data[MINIOS_NET_PFKEY_EXT_NAT_T_SPORT], sizeof(port));
            encap.source_port = swap_bytes16(port.port);
        }
        if (extensions.present[MINIOS_NET_PFKEY_EXT_NAT_T_DPORT]) {
            if (extensions.length[MINIOS_NET_PFKEY_EXT_NAT_T_DPORT] < MINIOS_NET_PFKEY_NAT_T_PORT_EXT_BYTES) {
                error = MINIOS_NET_PFKEY_ERR_EINVAL;
                return false;
            }
            SadbXNatTPort port{};
            memcpy(&port, extensions.data[MINIOS_NET_PFKEY_EXT_NAT_T_DPORT], sizeof(port));
            encap.destination_port = swap_bytes16(port.port);
        }
        if (extensions.present[MINIOS_NET_PFKEY_EXT_NAT_T_OA]) {
            ParsedAddress original{};
            if (!parse_address_extension(extensions.data[MINIOS_NET_PFKEY_EXT_NAT_T_OA],
                                         extensions.length[MINIOS_NET_PFKEY_EXT_NAT_T_OA], original, error)) {
                return false;
            }
            if (original.family != source.family) {
                error = MINIOS_NET_PFKEY_ERR_EINVAL;
                return false;
            }
            memcpy(encap.original_address, original.address, sizeof(encap.original_address));
        }
    }
    out = {};
    if (!parse_state_lifetimes(extensions, out, error)) {
        return false;
    }
    out.used = true;
    out.family = source.family;
    out.protocol = protocol;
    memcpy(out.source, source.address, sizeof(out.source));
    memcpy(out.destination, destination.address, sizeof(out.destination));
    out.encap = encap;
    out.spi = lib::bswap32(association.spi);
    out.auth_algorithm = auth_algorithm;
    memcpy(out.auth_key, auth_key, sizeof(out.auth_key));
    out.auth_key_length = auth_key_length;
    out.auth_trunc_length = static_cast<u8>(MINIOS_NET_PFKEY_AUTH_TRUNC_BYTES);
    if (gcm) {
        out.auth_trunc_length = static_cast<u8>(MINIOS_NET_PFKEY_GCM_TAG_BASE_BYTES +
                                                (association.encrypt - MINIOS_NET_PFKEY_EALG_GCM_ICV8) *
                                                    MINIOS_NET_PFKEY_GCM_TAG_STEP_BYTES);
    }
    memcpy(out.crypt_key, crypt_key, sizeof(out.crypt_key));
    out.crypt_key_length = crypt_key_length;
    out.cipher = cipher;
    out.mode = mode;
    if (mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
        memcpy(out.tunnel_source, source.address, sizeof(out.tunnel_source));
        memcpy(out.tunnel_destination, destination.address, sizeof(out.tunnel_destination));
    }
    out.esn = false;
    return true;
}

bool append_address(u8* buffer, usize capacity, usize& used, u16 type, u8 family, u8 protocol, u8 prefix_len, u16 port,
                    const u8 address[MINIOS_NET_PFKEY_ADDRESS_BYTES]) {
    if (family == MINIOS_NET_IPSEC_FAMILY_IPV4) {
        SadbAddressWithSockaddrIn extension{};
        extension.address.length = static_cast<u16>(MINIOS_NET_PFKEY_ADDRESS_EXT_WORDS_IPV4);
        extension.address.ext_type = type;
        extension.address.protocol = protocol;
        extension.address.prefix_len = prefix_len;
        extension.address.reserved = 0;
        extension.socket.family = MINIOS_NET_PFKEY_AF_INET;
        extension.socket.port = swap_bytes16(port);
        memcpy(extension.socket.address, address, 4);
        return append_bytes(buffer, capacity, used, &extension, sizeof(extension));
    }
    SadbAddressWithSockaddr extension{};
    extension.address.length = static_cast<u16>(MINIOS_NET_PFKEY_ADDRESS_EXT_WORDS);
    extension.address.ext_type = type;
    extension.address.protocol = protocol;
    extension.address.prefix_len = prefix_len;
    extension.address.reserved = 0;
    extension.socket.family = MINIOS_NET_PFKEY_AF_INET6;
    extension.socket.port = swap_bytes16(port);
    extension.socket.flowinfo = 0;
    memcpy(extension.socket.address, address, MINIOS_NET_PFKEY_ADDRESS_BYTES);
    extension.socket.scope_id = 0;
    return append_bytes(buffer, capacity, used, &extension, sizeof(extension));
}

bool append_supported(u8* buffer, usize capacity, usize& used, u16 type, const SadbAlg* algorithms, usize count) {
    if (!algorithms || count == 0) {
        return false;
    }
    const auto total_bytes = MINIOS_NET_PFKEY_SUPPORTED_EXT_BYTES + count * MINIOS_NET_PFKEY_ALG_EXT_BYTES;
    SadbSupported supported{};
    supported.length = static_cast<u16>(total_bytes / MINIOS_NET_PFKEY_ALIGN_BYTES);
    supported.ext_type = type;
    supported.reserved = 0;
    if (!append_bytes(buffer, capacity, used, &supported, sizeof(supported))) {
        return false;
    }
    for (usize i = 0; i < count; ++i) {
        if (!append_bytes(buffer, capacity, used, &algorithms[i], sizeof(algorithms[i]))) {
            return false;
        }
    }
    return true;
}

bool build_register_message(const SadbMessage& request, u8* buffer, usize capacity, usize& length) {
    if (!satype_supported(request.satype)) {
        return false;
    }
    usize used = MINIOS_NET_PFKEY_HEADER_BYTES;
    SadbAlg auth[MINIOS_NET_PFKEY_AUTH_ALGORITHM_COUNT]{};
    auth[0].id = MINIOS_NET_PFKEY_AALG_SHA2_256HMAC;
    auth[0].minbits = MINIOS_NET_PFKEY_ALG_AUTH_MIN_BITS;
    auth[0].maxbits = MINIOS_NET_PFKEY_ALG_AUTH_MAX_BITS;
    auth[1].id = MINIOS_NET_PFKEY_AALG_SHA2_384HMAC;
    auth[1].minbits = MINIOS_NET_PFKEY_ALG_AUTH_MIN_BITS;
    auth[1].maxbits = MINIOS_NET_PFKEY_ALG_AUTH_MAX_BITS;
    auth[2].id = MINIOS_NET_PFKEY_AALG_SHA2_512HMAC;
    auth[2].minbits = MINIOS_NET_PFKEY_ALG_AUTH_MIN_BITS;
    auth[2].maxbits = MINIOS_NET_PFKEY_ALG_AUTH_MAX_BITS;
    if (!append_supported(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_SUPPORTED_AUTH, auth,
                          MINIOS_NET_PFKEY_AUTH_ALGORITHM_COUNT)) {
        return false;
    }
    if (request.satype == MINIOS_NET_PFKEY_SATYPE_ESP) {
        constexpr SadbAlg MINIOS_NET_PFKEY_REGISTER_CIPHERS[] = {
            {MINIOS_NET_PFKEY_EALG_AESCBC, MINIOS_NET_PFKEY_EALG_AESCBC_IV_BYTES, MINIOS_NET_PFKEY_ALG_CRYPT_MIN_BITS,
             MINIOS_NET_PFKEY_ALG_CRYPT_MAX_BITS, 0},
            {MINIOS_NET_PFKEY_EALG_AESCTR, MINIOS_NET_PFKEY_EALG_AESCTR_IV_BYTES, MINIOS_NET_PFKEY_ALG_CTR_MIN_BITS,
             MINIOS_NET_PFKEY_ALG_CTR_MAX_BITS, 0},
            {MINIOS_NET_PFKEY_EALG_GCM_ICV8, MINIOS_NET_PFKEY_EALG_AESCTR_IV_BYTES, MINIOS_NET_PFKEY_ALG_CRYPT_MIN_BITS,
             MINIOS_NET_PFKEY_ALG_CRYPT_MAX_BITS, 0},
            {MINIOS_NET_PFKEY_EALG_GCM_ICV12, MINIOS_NET_PFKEY_EALG_AESCTR_IV_BYTES,
             MINIOS_NET_PFKEY_ALG_CRYPT_MIN_BITS, MINIOS_NET_PFKEY_ALG_CRYPT_MAX_BITS, 0},
            {MINIOS_NET_PFKEY_EALG_GCM_ICV16, MINIOS_NET_PFKEY_EALG_AESCTR_IV_BYTES,
             MINIOS_NET_PFKEY_ALG_CRYPT_MIN_BITS, MINIOS_NET_PFKEY_ALG_CRYPT_MAX_BITS, 0},
        };
        constexpr usize MINIOS_NET_PFKEY_REGISTER_CIPHER_COUNT =
            sizeof(MINIOS_NET_PFKEY_REGISTER_CIPHERS) / sizeof(SadbAlg);
        if (!append_supported(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_SUPPORTED_ENCRYPT,
                              MINIOS_NET_PFKEY_REGISTER_CIPHERS, MINIOS_NET_PFKEY_REGISTER_CIPHER_COUNT)) {
            return false;
        }
    }
    fill_header(buffer, MINIOS_NET_PFKEY_SADB_REGISTER, request.satype, request.sequence, request.pid, used);
    length = used;
    return true;
}

u32 encode_lifetime_packets(u64 value) {
    if (value == MINIOS_NET_IPSEC_LIFETIME_INFINITE) {
        return 0;
    }
    if (value >= UINT32_MAX) {
        return UINT32_MAX - 1;
    }
    return static_cast<u32>(value);
}

u64 encode_lifetime_u64(u64 value) {
    if (value == MINIOS_NET_IPSEC_LIFETIME_INFINITE) {
        return 0;
    }
    return value;
}

bool append_lifetime(u8* buffer, usize capacity, usize& used, u16 type, u64 packets, u64 bytes, u64 add_seconds,
                     u64 use_seconds) {
    SadbLifetime lifetime{};
    lifetime.length = static_cast<u16>(MINIOS_NET_PFKEY_LIFETIME_EXT_WORDS);
    lifetime.ext_type = type;
    lifetime.allocations = encode_lifetime_packets(packets);
    lifetime.bytes = encode_lifetime_u64(bytes);
    lifetime.add_time = encode_lifetime_u64(add_seconds);
    lifetime.use_time = encode_lifetime_u64(use_seconds);
    return append_bytes(buffer, capacity, used, &lifetime, sizeof(lifetime));
}

bool append_nat_t_port(u8* buffer, usize capacity, usize& used, u16 type, u16 port) {
    SadbXNatTPort extension{};
    extension.length = static_cast<u16>(MINIOS_NET_PFKEY_NAT_T_PORT_EXT_WORDS);
    extension.ext_type = type;
    extension.port = swap_bytes16(port);
    extension.reserved = 0;
    return append_bytes(buffer, capacity, used, &extension, sizeof(extension));
}

bool append_key(u8* buffer, usize capacity, usize& used, u16 type, const u8* key, u8 key_length) {
    if (!key_length) {
        return true;
    }
    SadbKey header{};
    header.length =
        static_cast<u16>((MINIOS_NET_PFKEY_KEY_EXT_BYTES + align_up(key_length)) / MINIOS_NET_PFKEY_ALIGN_BYTES);
    header.ext_type = type;
    header.bits = static_cast<u16>(key_length) * MINIOS_NET_PFKEY_BITS_PER_BYTE;
    header.reserved = 0;
    if (!append_bytes(buffer, capacity, used, &header, sizeof(header))) {
        return false;
    }
    return append_bytes(buffer, capacity, used, key, key_length);
}

bool append_sa2(u8* buffer, usize capacity, usize& used, u8 engine_mode) {
    SadbXSa2 sa2{};
    sa2.length = static_cast<u16>(MINIOS_NET_PFKEY_SA2_EXT_WORDS);
    sa2.ext_type = MINIOS_NET_PFKEY_EXT_SA2;
    sa2.mode = engine_mode == MINIOS_NET_IPSEC_MODE_TUNNEL ? MINIOS_NET_PFKEY_IPSEC_MODE_TUNNEL
                                                           : MINIOS_NET_PFKEY_IPSEC_MODE_TRANSPORT;
    return append_bytes(buffer, capacity, used, &sa2, sizeof(sa2));
}

bool build_state_message(const IpsecStateSnapshot& state, u16 type, u8 satype, u32 sequence, u32 pid, bool include_keys,
                         u8* buffer, usize capacity, usize& length) {
    usize used = MINIOS_NET_PFKEY_HEADER_BYTES;
    SadbSa association{};
    association.length = static_cast<u16>(MINIOS_NET_PFKEY_SA_EXT_WORDS);
    association.ext_type = MINIOS_NET_PFKEY_EXT_SA;
    association.spi = lib::bswap32(state.spi);
    association.replay = MINIOS_NET_PFKEY_REPLAY_WINDOW_MAX;
    if (state.state == MINIOS_NET_IPSEC_STATE_LARVAL) {
        association.state = MINIOS_NET_PFKEY_SASTATE_LARVAL;
    } else if (state.state == MINIOS_NET_IPSEC_STATE_DYING) {
        association.state = MINIOS_NET_PFKEY_SASTATE_DYING;
    } else if (state.state == MINIOS_NET_IPSEC_STATE_DEAD) {
        association.state = MINIOS_NET_PFKEY_SASTATE_DEAD;
    } else {
        association.state = MINIOS_NET_PFKEY_SASTATE_MATURE;
    }
    association.auth = pfkey_auth_algorithm_id(state.auth_algorithm);
    if (state.cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM) {
        association.auth = 0;
        association.encrypt = static_cast<u8>(MINIOS_NET_PFKEY_EALG_GCM_ICV8 +
                                              (state.auth_trunc_length - MINIOS_NET_PFKEY_GCM_TAG_BASE_BYTES) /
                                                  MINIOS_NET_PFKEY_GCM_TAG_STEP_BYTES);
    } else if (state.protocol == MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        association.encrypt = state.cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CTR
                                  ? MINIOS_NET_PFKEY_EALG_AESCTR
                                  : MINIOS_NET_PFKEY_EALG_AESCBC;
    }
    association.flags = 0;
    if (!append_bytes(buffer, capacity, used, &association, sizeof(association))) {
        return false;
    }
    if (!append_lifetime(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_LIFETIME_HARD, state.hard_packet_limit,
                         state.hard_byte_limit, state.hard_add_expires_seconds, state.hard_use_expires_seconds)) {
        return false;
    }
    if (!append_lifetime(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT, state.soft_packet_limit,
                         state.soft_byte_limit, state.soft_add_expires_seconds, state.soft_use_expires_seconds)) {
        return false;
    }
    if (!append_lifetime(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_LIFETIME_CURRENT, state.current_packets,
                         state.current_bytes, state.add_time_seconds, state.use_time_seconds)) {
        return false;
    }
    const u8* source = state.source;
    if (state.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
        source = state.tunnel_source;
    }
    const auto full_prefix = state.family == MINIOS_NET_IPSEC_FAMILY_IPV4
                                 ? static_cast<u8>(MINIOS_NET_PFKEY_PREFIX_MAX_BITS_IPV4)
                                 : static_cast<u8>(MINIOS_NET_PFKEY_PREFIX_MAX_BITS);
    if (!append_address(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_ADDRESS_SRC, state.family, 0, full_prefix, 0,
                        source)) {
        return false;
    }
    if (!append_address(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_ADDRESS_DST, state.family, 0, full_prefix, 0,
                        state.destination)) {
        return false;
    }
    if (include_keys) {
        if (!append_key(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_KEY_AUTH, state.auth_key, state.auth_key_length)) {
            return false;
        }
        if (!append_key(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_KEY_ENCRYPT, state.crypt_key,
                        state.crypt_key_length)) {
            return false;
        }
    }
    if (!append_sa2(buffer, capacity, used, state.mode)) {
        return false;
    }
    if (state.encap.present) {
        SadbXNatTType nat_type{};
        nat_type.length = static_cast<u16>(MINIOS_NET_PFKEY_NAT_T_TYPE_EXT_WORDS);
        nat_type.ext_type = MINIOS_NET_PFKEY_EXT_NAT_T_TYPE;
        nat_type.type = state.encap.type;
        if (!append_bytes(buffer, capacity, used, &nat_type, sizeof(nat_type))) {
            return false;
        }
        if (!append_nat_t_port(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_NAT_T_SPORT, state.encap.source_port)) {
            return false;
        }
        if (!append_nat_t_port(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_NAT_T_DPORT,
                               state.encap.destination_port)) {
            return false;
        }
    }
    fill_header(buffer, type, satype, sequence, pid, used);
    length = used;
    return true;
}

bool build_mapping_message(const IpsecMappingEvent& event, u8* buffer, usize capacity, usize& length) {
    if (event.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return false;
    }
    if (event.family != MINIOS_NET_IPSEC_FAMILY_IPV4 && event.family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return false;
    }
    usize used = MINIOS_NET_PFKEY_HEADER_BYTES;
    SadbSa association{};
    association.length = static_cast<u16>(MINIOS_NET_PFKEY_SA_EXT_WORDS);
    association.ext_type = MINIOS_NET_PFKEY_EXT_SA;
    association.spi = lib::bswap32(event.spi);
    if (!append_bytes(buffer, capacity, used, &association, sizeof(association))) {
        return false;
    }
    const auto full_prefix = event.family == MINIOS_NET_IPSEC_FAMILY_IPV4
                                 ? static_cast<u8>(MINIOS_NET_PFKEY_PREFIX_MAX_BITS_IPV4)
                                 : static_cast<u8>(MINIOS_NET_PFKEY_PREFIX_MAX_BITS);
    if (!append_address(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_ADDRESS_SRC, event.family, 0, full_prefix, 0,
                        event.old_source)) {
        return false;
    }
    if (!append_nat_t_port(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_NAT_T_SPORT, event.old_source_port)) {
        return false;
    }
    if (!append_address(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_ADDRESS_DST, event.family, 0, full_prefix, 0,
                        event.new_source)) {
        return false;
    }
    if (!append_nat_t_port(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_NAT_T_DPORT, event.new_source_port)) {
        return false;
    }
    fill_header(buffer, MINIOS_NET_PFKEY_SADB_X_NAT_T_NEW_MAPPING, MINIOS_NET_PFKEY_SATYPE_ESP, 0, 0, used);
    length = used;
    return true;
}

bool pfkey_address_is_zero(const u8 address[MINIOS_NET_PFKEY_ADDRESS_BYTES]) {
    for (usize i = 0; i < MINIOS_NET_PFKEY_ADDRESS_BYTES; ++i) {
        if (address[i] != 0) {
            return false;
        }
    }
    return true;
}

usize write_sockaddr_pair(u8* out, u8 family, const u8 source[MINIOS_NET_PFKEY_ADDRESS_BYTES],
                          const u8 destination[MINIOS_NET_PFKEY_ADDRESS_BYTES]);

bool append_policy_extension(u8* buffer, usize capacity, usize& used, const IpsecPolicySnapshot& policy,
                             u32 policy_id) {
    u8 bytes[MINIOS_NET_PFKEY_POLICY_EXT_MAX_BYTES]{};
    SadbXPolicy extension{};
    extension.ext_type = MINIOS_NET_PFKEY_EXT_POLICY;
    if (policy.action == MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK) {
        extension.policy_type = MINIOS_NET_PFKEY_IPSEC_POLICY_DISCARD;
    } else if (policy.action == MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW) {
        extension.policy_type = MINIOS_NET_PFKEY_IPSEC_POLICY_NONE;
    } else {
        extension.policy_type = MINIOS_NET_PFKEY_IPSEC_POLICY_IPSEC;
    }
    extension.direction = pfkey_policy_direction(policy.direction);
    extension.reserved = 0;
    extension.id = policy_id;
    extension.priority = policy.priority;
    usize ext_bytes = MINIOS_NET_PFKEY_POLICY_EXT_BYTES;
    if (policy.action == MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC) {
        if (policy.template_count == 0 || policy.template_count > MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES) {
            return false;
        }
        for (usize i = 0; i < policy.template_count; ++i) {
            const auto& entry = policy.templates[i];
            const bool with_addresses =
                !pfkey_address_is_zero(entry.source) || !pfkey_address_is_zero(entry.destination);
            const auto pair_bytes = policy.family == MINIOS_NET_IPSEC_FAMILY_IPV4
                                        ? MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV4_BYTES
                                        : MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV6_BYTES;
            const auto request_bytes = with_addresses ? MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES + pair_bytes
                                                      : MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES;
            SadbXIpsecRequest request{};
            request.length = static_cast<u16>(request_bytes);
            request.protocol = entry.protocol;
            request.mode = entry.mode == MINIOS_NET_IPSEC_MODE_TUNNEL ? MINIOS_NET_PFKEY_IPSEC_MODE_TUNNEL
                                                                      : MINIOS_NET_PFKEY_IPSEC_MODE_TRANSPORT;
            request.level = MINIOS_NET_PFKEY_IPSEC_LEVEL_REQUIRE;
            request.reqid = entry.reqid;
            memcpy(bytes + ext_bytes, &request, sizeof(request));
            ext_bytes += MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES;
            if (with_addresses) {
                if (write_sockaddr_pair(bytes + ext_bytes, policy.family, entry.source, entry.destination) !=
                    pair_bytes) {
                    return false;
                }
                ext_bytes += pair_bytes;
            }
        }
        extension.length = static_cast<u16>(ext_bytes / MINIOS_NET_PFKEY_ALIGN_BYTES);
    } else {
        extension.length = static_cast<u16>(MINIOS_NET_PFKEY_POLICY_EXT_BYTES / MINIOS_NET_PFKEY_ALIGN_BYTES);
    }
    memcpy(bytes, &extension, sizeof(extension));
    return append_bytes(buffer, capacity, used, bytes, ext_bytes);
}

bool build_policy_message(const IpsecPolicySnapshot& policy, usize slot, u16 type, u32 sequence, u32 pid, u8* buffer,
                          usize capacity, usize& length) {
    if (policy.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH) {
        return false;
    }
    usize used = MINIOS_NET_PFKEY_HEADER_BYTES;
    const auto protocol = pfkey_policy_protocol(policy.protocol);
    if (!append_address(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_ADDRESS_SRC, policy.family, protocol,
                        policy.source_prefix, policy.source_port, policy.source)) {
        return false;
    }
    if (!append_address(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_ADDRESS_DST, policy.family, protocol,
                        policy.destination_prefix, policy.destination_port, policy.destination)) {
        return false;
    }
    if (!append_lifetime(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_LIFETIME_HARD, policy.hard_packet_limit,
                         policy.hard_byte_limit, policy.hard_add_expires_seconds, policy.hard_use_expires_seconds)) {
        return false;
    }
    if (!append_lifetime(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_LIFETIME_SOFT, policy.soft_packet_limit,
                         policy.soft_byte_limit, policy.soft_add_expires_seconds, policy.soft_use_expires_seconds)) {
        return false;
    }
    if (!append_lifetime(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_LIFETIME_CURRENT, policy.current_packets,
                         policy.current_bytes, policy.add_time_seconds, policy.use_time_seconds)) {
        return false;
    }
    if (!append_policy_extension(buffer, capacity, used, policy, static_cast<u32>(slot + 1))) {
        return false;
    }
    fill_header(buffer, type, MINIOS_NET_PFKEY_SATYPE_UNSPEC, sequence, pid, used);
    length = used;
    return true;
}

bool build_acquire_message(const IpsecPolicySnapshot& policy, u8* buffer, usize capacity, usize& length) {
    usize used = MINIOS_NET_PFKEY_HEADER_BYTES;
    const auto protocol = pfkey_policy_protocol(policy.protocol);
    if (!append_address(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_ADDRESS_SRC, policy.family, protocol,
                        policy.source_prefix, policy.source_port, policy.source)) {
        return false;
    }
    if (!append_address(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_ADDRESS_DST, policy.family, protocol,
                        policy.destination_prefix, policy.destination_port, policy.destination)) {
        return false;
    }
    if (!append_policy_extension(buffer, capacity, used, policy, 0)) {
        return false;
    }
    const auto acquire_protocol = policy.template_count != 0 ? policy.templates[0].protocol : 0;
    fill_header(buffer, MINIOS_NET_PFKEY_SADB_ACQUIRE, satype_from_protocol(acquire_protocol), 0, 0, used);
    length = used;
    return true;
}

bool find_state(u8 family, u8 protocol, const u8 destination[MINIOS_NET_PFKEY_ADDRESS_BYTES], u32 spi,
                IpsecStateSnapshot& out) {
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++slot) {
        IpsecStateSnapshot state{};
        if (!ipsec_state_snapshot(slot, state)) {
            continue;
        }
        if (state.family != family) {
            continue;
        }
        if (state.protocol != protocol || state.spi != spi) {
            continue;
        }
        if (memcmp(state.destination, destination, MINIOS_NET_PFKEY_ADDRESS_BYTES) != 0) {
            continue;
        }
        out = state;
        return true;
    }
    return false;
}

bool policy_selector_matches(const IpsecPolicySnapshot& policy, const IpsecPolicySnapshot& selector) {
    if (policy.family != selector.family) {
        return false;
    }
    if (policy.direction != selector.direction || policy.source_prefix != selector.source_prefix) {
        return false;
    }
    if (policy.destination_prefix != selector.destination_prefix || policy.protocol != selector.protocol) {
        return false;
    }
    if (policy.source_port != selector.source_port || policy.destination_port != selector.destination_port) {
        return false;
    }
    if (memcmp(policy.source, selector.source, MINIOS_NET_PFKEY_ADDRESS_BYTES) != 0) {
        return false;
    }
    return memcmp(policy.destination, selector.destination, MINIOS_NET_PFKEY_ADDRESS_BYTES) == 0;
}

bool find_policy_by_selector(const IpsecPolicySnapshot& selector, usize& slot, IpsecPolicySnapshot& out) {
    for (usize index = 0; index < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++index) {
        IpsecPolicySnapshot policy{};
        if (!ipsec_policy_snapshot(index, policy)) {
            continue;
        }
        if (!policy_selector_matches(policy, selector)) {
            continue;
        }
        slot = index;
        out = policy;
        return true;
    }
    return false;
}

bool state_lookup_from_extensions(const SadbMessage& header, const ParsedExtensions& extensions, u8& family,
                                  u8& protocol, u8 destination[MINIOS_NET_PFKEY_ADDRESS_BYTES], u32& spi, i64& error) {
    error = check_allowed_extensions(extensions, MINIOS_NET_PFKEY_EXT_MASK_STATE_LOOKUP);
    if (error < 0) {
        return false;
    }
    if (!protocol_from_satype(header.satype, protocol)) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_SA]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_ADDRESS_DST]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (extensions.length[MINIOS_NET_PFKEY_EXT_SA] < MINIOS_NET_PFKEY_SA_EXT_BYTES) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    SadbSa association{};
    memcpy(&association, extensions.data[MINIOS_NET_PFKEY_EXT_SA], sizeof(association));
    ParsedAddress source{};
    ParsedAddress destination_address{};
    if (!parse_address_extension(extensions.data[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC],
                                 extensions.length[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC], source, error)) {
        return false;
    }
    if (!parse_address_extension(extensions.data[MINIOS_NET_PFKEY_EXT_ADDRESS_DST],
                                 extensions.length[MINIOS_NET_PFKEY_EXT_ADDRESS_DST], destination_address, error)) {
        return false;
    }
    if (source.family != destination_address.family) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    family = source.family;
    memcpy(destination, destination_address.address, MINIOS_NET_PFKEY_ADDRESS_BYTES);
    spi = lib::bswap32(association.spi);
    return true;
}

bool parse_migrate_endpoint(const u8* data, usize available, SadbXIpsecRequest& request, u8& family,
                            u8 source[MINIOS_NET_PFKEY_ADDRESS_BYTES], u8 destination[MINIOS_NET_PFKEY_ADDRESS_BYTES],
                            usize& consumed, i64& error) {
    error = 0;
    if (available < MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    memcpy(&request, data, sizeof(request));
    const auto request_bytes = static_cast<usize>(request.length);
    if (request_bytes < MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES || request_bytes > available) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if ((request_bytes % MINIOS_NET_PFKEY_ALIGN_BYTES) != 0) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (!parse_sockaddr_pair(data + MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES,
                             request_bytes - MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES, family, source, destination,
                             error)) {
        return false;
    }
    consumed = request_bytes;
    return true;
}

bool parse_migrate_policy_pairs(const u8* data, usize bytes, u8 family, IpsecMigrateRequest& request, i64& error) {
    usize offset = 0;
    while (offset < bytes) {
        if (request.bundle_count >= MINIOS_NET_IPSEC_MIGRATE_MAX_BUNDLES) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        SadbXIpsecRequest first{};
        u8 old_family = 0;
        u8 old_source[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
        u8 old_destination[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
        usize first_bytes = 0;
        if (!parse_migrate_endpoint(data + offset, bytes - offset, first, old_family, old_source, old_destination,
                                    first_bytes, error)) {
            return false;
        }
        offset += first_bytes;
        if (offset >= bytes) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        SadbXIpsecRequest second{};
        u8 new_family = 0;
        u8 new_source[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
        u8 new_destination[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
        usize second_bytes = 0;
        if (!parse_migrate_endpoint(data + offset, bytes - offset, second, new_family, new_source, new_destination,
                                    second_bytes, error)) {
            return false;
        }
        offset += second_bytes;
        if (first.protocol != second.protocol || first.mode != second.mode) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        if (first.reqid != second.reqid) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        if (old_family != family || new_family != family) {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        if (first.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && first.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
            error = MINIOS_NET_PFKEY_ERR_EPROTONOSUPPORT;
            return false;
        }
        u8 mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
        if (first.mode == MINIOS_NET_PFKEY_IPSEC_MODE_TRANSPORT) {
            mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
        } else if (first.mode == MINIOS_NET_PFKEY_IPSEC_MODE_TUNNEL) {
            mode = MINIOS_NET_IPSEC_MODE_TUNNEL;
        } else {
            error = MINIOS_NET_PFKEY_ERR_EINVAL;
            return false;
        }
        auto& bundle = request.bundles[request.bundle_count];
        bundle = {};
        bundle.reqid = first.reqid;
        bundle.protocol = static_cast<u8>(first.protocol);
        bundle.mode = mode;
        memcpy(bundle.old_source, old_source, sizeof(bundle.old_source));
        memcpy(bundle.old_destination, old_destination, sizeof(bundle.old_destination));
        memcpy(bundle.new_source, new_source, sizeof(bundle.new_source));
        memcpy(bundle.new_destination, new_destination, sizeof(bundle.new_destination));
        ++request.bundle_count;
    }
    if (request.bundle_count == 0) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    return true;
}

bool parse_migrate_kmaddress(const ParsedExtensions& extensions, u8 family, ParsedMigrate& out, i64& error) {
    error = 0;
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_KMADDRESS]) {
        return true;
    }
    const auto km_bytes = extensions.length[MINIOS_NET_PFKEY_EXT_KMADDRESS];
    if (km_bytes < MINIOS_NET_PFKEY_KMADDRESS_HEADER_BYTES) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    SadbXKmaddress km{};
    memcpy(&km, extensions.data[MINIOS_NET_PFKEY_EXT_KMADDRESS], sizeof(km));
    if (static_cast<usize>(km.length) * MINIOS_NET_PFKEY_ALIGN_BYTES != km_bytes) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    u8 km_family = 0;
    u8 local[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
    u8 remote[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
    if (!parse_sockaddr_pair(extensions.data[MINIOS_NET_PFKEY_EXT_KMADDRESS] + MINIOS_NET_PFKEY_KMADDRESS_HEADER_BYTES,
                             km_bytes - MINIOS_NET_PFKEY_KMADDRESS_HEADER_BYTES, km_family, local, remote, error)) {
        return false;
    }
    if (km_family != family) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    out.kmaddress_present = true;
    out.kmaddress_reserved = km.reserved;
    memcpy(out.kmaddress_local, local, sizeof(out.kmaddress_local));
    memcpy(out.kmaddress_remote, remote, sizeof(out.kmaddress_remote));
    return true;
}

bool parse_migrate_request(const ParsedExtensions& extensions, ParsedMigrate& out, i64& error) {
    error = check_allowed_extensions(extensions, MINIOS_NET_PFKEY_EXT_MASK_STATE_MIGRATE);
    if (error < 0) {
        return false;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC] ||
        !extensions.present[MINIOS_NET_PFKEY_EXT_ADDRESS_DST]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_POLICY]) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    SadbXPolicy policy{};
    if (!parse_policy_extension_header(extensions.data[MINIOS_NET_PFKEY_EXT_POLICY],
                                       extensions.length[MINIOS_NET_PFKEY_EXT_POLICY], policy, error)) {
        return false;
    }
    if (policy.policy_type != MINIOS_NET_PFKEY_IPSEC_POLICY_IPSEC) {
        error = MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
        return false;
    }
    u8 direction = 0;
    if (!map_policy_direction(policy.direction, direction, error)) {
        return false;
    }
    IpsecPolicySnapshot selector{};
    if (!parse_policy_selector(extensions, direction, selector, error)) {
        return false;
    }
    const auto policy_bytes = extensions.length[MINIOS_NET_PFKEY_EXT_POLICY];
    const auto declared_bytes = static_cast<usize>(policy.length) * MINIOS_NET_PFKEY_ALIGN_BYTES;
    if (declared_bytes != policy_bytes) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    if (declared_bytes < MINIOS_NET_PFKEY_POLICY_EXT_BYTES + 2 * MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES) {
        error = MINIOS_NET_PFKEY_ERR_EINVAL;
        return false;
    }
    out = {};
    const auto* const requests = extensions.data[MINIOS_NET_PFKEY_EXT_POLICY] + MINIOS_NET_PFKEY_POLICY_EXT_BYTES;
    if (!parse_migrate_policy_pairs(requests, declared_bytes - MINIOS_NET_PFKEY_POLICY_EXT_BYTES, selector.family,
                                    out.request, error)) {
        return false;
    }
    if (!parse_migrate_kmaddress(extensions, selector.family, out, error)) {
        return false;
    }
    auto& request = out.request;
    request.family = selector.family;
    request.direction = selector.direction;
    memcpy(request.selector_source, selector.source, sizeof(request.selector_source));
    memcpy(request.selector_destination, selector.destination, sizeof(request.selector_destination));
    request.source_prefix = selector.source_prefix;
    request.destination_prefix = selector.destination_prefix;
    request.selector_protocol = selector.protocol;
    request.source_port = selector.source_port;
    request.destination_port = selector.destination_port;
    return true;
}

usize write_sockaddr_pair(u8* out, u8 family, const u8 source[MINIOS_NET_PFKEY_ADDRESS_BYTES],
                          const u8 destination[MINIOS_NET_PFKEY_ADDRESS_BYTES]) {
    if (family == MINIOS_NET_IPSEC_FAMILY_IPV4) {
        SadbSockaddrIn source_address{};
        source_address.family = MINIOS_NET_PFKEY_AF_INET;
        memcpy(source_address.address, source, 4);
        SadbSockaddrIn destination_address{};
        destination_address.family = MINIOS_NET_PFKEY_AF_INET;
        memcpy(destination_address.address, destination, 4);
        memcpy(out, &source_address, sizeof(source_address));
        memcpy(out + sizeof(source_address), &destination_address, sizeof(destination_address));
        return sizeof(source_address) + sizeof(destination_address);
    }
    SadbSockaddrIn6 source_address{};
    source_address.family = MINIOS_NET_PFKEY_AF_INET6;
    memcpy(source_address.address, source, MINIOS_NET_PFKEY_ADDRESS_BYTES);
    SadbSockaddrIn6 destination_address{};
    destination_address.family = MINIOS_NET_PFKEY_AF_INET6;
    memcpy(destination_address.address, destination, MINIOS_NET_PFKEY_ADDRESS_BYTES);
    memcpy(out, &source_address, sizeof(source_address));
    memcpy(out + sizeof(source_address), &destination_address, sizeof(destination_address));
    return sizeof(source_address) + sizeof(destination_address);
}

bool append_migrate_request(u8* buffer, usize capacity, usize& used, u8 family, u8 protocol, u8 mode, u32 reqid,
                            const u8 source[MINIOS_NET_PFKEY_ADDRESS_BYTES],
                            const u8 destination[MINIOS_NET_PFKEY_ADDRESS_BYTES]) {
    u8 bytes[MINIOS_NET_PFKEY_MIGRATE_REQUEST_BYTES]{};
    const auto pair_size = family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV4_BYTES
                                                                  : MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV6_BYTES;
    SadbXIpsecRequest request{};
    request.length = static_cast<u16>(MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES + pair_size);
    request.protocol = protocol;
    request.mode = mode;
    request.level = reqid != 0 ? MINIOS_NET_PFKEY_IPSEC_LEVEL_UNIQUE : MINIOS_NET_PFKEY_IPSEC_LEVEL_REQUIRE;
    request.reqid = reqid;
    memcpy(bytes, &request, sizeof(request));
    const auto written = write_sockaddr_pair(bytes + MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES, family, source, destination);
    if (written != pair_size) {
        return false;
    }
    return append_bytes(buffer, capacity, used, bytes, request.length);
}

bool append_migrate_policy(u8* buffer, usize capacity, usize& used, const IpsecMigrateRequest& request) {
    const auto pair_size = request.family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV4_BYTES
                                                                          : MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV6_BYTES;
    const auto request_bytes = MINIOS_NET_PFKEY_IPSEC_REQUEST_BYTES + pair_size;
    const auto total_requests = request.bundle_count * MINIOS_NET_PFKEY_SOCKADDR_PAIR_ENTRIES * request_bytes;
    SadbXPolicy policy{};
    policy.length =
        static_cast<u16>((MINIOS_NET_PFKEY_POLICY_EXT_BYTES + total_requests) / MINIOS_NET_PFKEY_ALIGN_BYTES);
    policy.ext_type = MINIOS_NET_PFKEY_EXT_POLICY;
    policy.policy_type = MINIOS_NET_PFKEY_IPSEC_POLICY_IPSEC;
    policy.direction = pfkey_policy_direction(request.direction);
    policy.id = 0;
    policy.priority = 0;
    if (!append_bytes(buffer, capacity, used, &policy, sizeof(policy))) {
        return false;
    }
    for (usize i = 0; i < request.bundle_count; ++i) {
        const auto& bundle = request.bundles[i];
        const auto mode = bundle.mode == MINIOS_NET_IPSEC_MODE_TUNNEL ? MINIOS_NET_PFKEY_IPSEC_MODE_TUNNEL
                                                                      : MINIOS_NET_PFKEY_IPSEC_MODE_TRANSPORT;
        if (!append_migrate_request(buffer, capacity, used, request.family, bundle.protocol, mode, bundle.reqid,
                                    bundle.old_source, bundle.old_destination)) {
            return false;
        }
        if (!append_migrate_request(buffer, capacity, used, request.family, bundle.protocol, mode, bundle.reqid,
                                    bundle.new_source, bundle.new_destination)) {
            return false;
        }
    }
    return true;
}

bool append_migrate_kmaddress(u8* buffer, usize capacity, usize& used, const ParsedMigrate& parsed) {
    const auto& request = parsed.request;
    if (!parsed.kmaddress_present) {
        return true;
    }
    u8 bytes[MINIOS_NET_PFKEY_KMADDRESS_HEADER_BYTES + MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV6_BYTES]{};
    const auto pair_size = request.family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV4_BYTES
                                                                          : MINIOS_NET_PFKEY_SOCKADDR_PAIR_IPV6_BYTES;
    SadbXKmaddress km{};
    km.length = static_cast<u16>((MINIOS_NET_PFKEY_KMADDRESS_HEADER_BYTES + pair_size) / MINIOS_NET_PFKEY_ALIGN_BYTES);
    km.ext_type = MINIOS_NET_PFKEY_EXT_KMADDRESS;
    km.reserved = parsed.kmaddress_reserved;
    memcpy(bytes, &km, sizeof(km));
    const auto written = write_sockaddr_pair(bytes + MINIOS_NET_PFKEY_KMADDRESS_HEADER_BYTES, request.family,
                                             parsed.kmaddress_local, parsed.kmaddress_remote);
    if (written != pair_size) {
        return false;
    }
    return append_bytes(buffer, capacity, used, bytes, MINIOS_NET_PFKEY_KMADDRESS_HEADER_BYTES + pair_size);
}

bool build_migrate_message(const ParsedMigrate& parsed, u8* buffer, usize capacity, usize& length) {
    const auto& request = parsed.request;
    if (request.bundle_count == 0 || request.bundle_count > MINIOS_NET_IPSEC_MIGRATE_MAX_BUNDLES) {
        return false;
    }
    usize used = MINIOS_NET_PFKEY_HEADER_BYTES;
    if (!append_migrate_kmaddress(buffer, capacity, used, parsed)) {
        return false;
    }
    const auto protocol = pfkey_policy_protocol(request.selector_protocol);
    if (!append_address(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_ADDRESS_SRC, request.family, protocol,
                        request.source_prefix, request.source_port, request.selector_source)) {
        return false;
    }
    if (!append_address(buffer, capacity, used, MINIOS_NET_PFKEY_EXT_ADDRESS_DST, request.family, protocol,
                        request.destination_prefix, request.destination_port, request.selector_destination)) {
        return false;
    }
    if (!append_migrate_policy(buffer, capacity, used, request)) {
        return false;
    }
    fill_header(buffer, MINIOS_NET_PFKEY_SADB_X_MIGRATE, satype_from_protocol(request.bundles[0].protocol), 0, 0, used);
    length = used;
    return true;
}

bool broadcast_migrate(const ParsedMigrate& parsed) {
    auto* const buffer = new u8[MINIOS_NET_PFKEY_MIGRATE_MESSAGE_BYTES];
    if (!buffer) {
        return false;
    }
    usize length = 0;
    bool delivered = false;
    if (build_migrate_message(parsed, buffer, MINIOS_NET_PFKEY_MIGRATE_MESSAGE_BYTES, length)) {
        sync::IrqLockGuard guard(g_pfkey_registry_lock);
        for (auto* node = g_pfkey_sockets.next; node != &g_pfkey_sockets; node = node->next) {
            auto* const socket = lib::container_of(node, &PfkeySocket::registry_link);
            if (enqueue_message(*socket, buffer, length)) {
                delivered = true;
            }
        }
    }
    delete[] buffer;
    return delivered;
}

__attribute__((noinline)) i64 process_migrate(PfkeySocket& socket, const SadbMessage& header,
                                              const ParsedExtensions& extensions) {
    (void)socket;
    (void)header;
    ParsedMigrate parsed{};
    i64 error = 0;
    if (!parse_migrate_request(extensions, parsed, error)) {
        return error;
    }
    const auto result = ipsec_migrate(parsed.request);
    if (result < 0) {
        return result;
    }
    (void)broadcast_migrate(parsed);
    return 0;
}

__attribute__((noinline)) i64 process_get_spi(PfkeySocket& socket, const SadbMessage& header,
                                              const ParsedExtensions& extensions) {
    i64 error = check_allowed_extensions(extensions, MINIOS_NET_PFKEY_EXT_MASK_STATE_GETSPI);
    if (error < 0) {
        return error;
    }
    u8 protocol = 0;
    if (!protocol_from_satype(header.satype, protocol)) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC] ||
        !extensions.present[MINIOS_NET_PFKEY_EXT_ADDRESS_DST]) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    ParsedAddress source{};
    ParsedAddress destination{};
    if (!parse_address_extension(extensions.data[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC],
                                 extensions.length[MINIOS_NET_PFKEY_EXT_ADDRESS_SRC], source, error)) {
        return error;
    }
    if (!parse_address_extension(extensions.data[MINIOS_NET_PFKEY_EXT_ADDRESS_DST],
                                 extensions.length[MINIOS_NET_PFKEY_EXT_ADDRESS_DST], destination, error)) {
        return error;
    }
    if (source.family != destination.family) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    IpsecStateSnapshot request{};
    request.used = true;
    request.family = source.family;
    request.protocol = protocol;
    memcpy(request.source, source.address, sizeof(request.source));
    memcpy(request.destination, destination.address, sizeof(request.destination));
    request.mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
    if (extensions.present[MINIOS_NET_PFKEY_EXT_SA]) {
        if (extensions.length[MINIOS_NET_PFKEY_EXT_SA] < MINIOS_NET_PFKEY_SA_EXT_BYTES) {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
        SadbSa association{};
        memcpy(&association, extensions.data[MINIOS_NET_PFKEY_EXT_SA], sizeof(association));
        request.spi = lib::bswap32(association.spi);
        if (association.replay > MINIOS_NET_PFKEY_REPLAY_WINDOW_MAX) {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
    }
    if (extensions.present[MINIOS_NET_PFKEY_EXT_SA2]) {
        if (extensions.length[MINIOS_NET_PFKEY_EXT_SA2] < MINIOS_NET_PFKEY_SA2_EXT_BYTES) {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
        SadbXSa2 sa2{};
        memcpy(&sa2, extensions.data[MINIOS_NET_PFKEY_EXT_SA2], sizeof(sa2));
        if (sa2.mode == 0 || sa2.mode == MINIOS_NET_PFKEY_IPSEC_MODE_TRANSPORT) {
            request.mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
        } else if (sa2.mode == MINIOS_NET_PFKEY_IPSEC_MODE_TUNNEL) {
            request.mode = MINIOS_NET_IPSEC_MODE_TUNNEL;
        } else if (sa2.mode == MINIOS_NET_PFKEY_IPSEC_MODE_BEET || sa2.mode == MINIOS_NET_PFKEY_IPSEC_MODE_IPTFS) {
            return MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
        } else {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
        if (sa2.reqid != 0 || sa2.sequence != 0) {
            return MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
        }
    }
    if (request.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
        memcpy(request.tunnel_source, request.source, sizeof(request.tunnel_source));
        memcpy(request.tunnel_destination, request.destination, sizeof(request.tunnel_destination));
    }
    u32 min_spi = MINIOS_NET_PFKEY_SPI_DEFAULT_MIN;
    u32 max_spi = MINIOS_NET_PFKEY_SPI_DEFAULT_MAX;
    if (extensions.present[MINIOS_NET_PFKEY_EXT_SPIRANGE]) {
        if (extensions.length[MINIOS_NET_PFKEY_EXT_SPIRANGE] < MINIOS_NET_PFKEY_SPIRANGE_EXT_BYTES) {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
        SadbSpirange range{};
        memcpy(&range, extensions.data[MINIOS_NET_PFKEY_EXT_SPIRANGE], sizeof(range));
        if (range.reserved != 0) {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
        min_spi = range.min_spi;
        max_spi = range.max_spi;
    }
    IpsecStateSnapshot allocated{};
    const auto allocated_result = ipsec_allocate_larval_state(request, min_spi, max_spi, allocated);
    if (allocated_result < 0) {
        if (allocated_result == MINIOS_NET_IPSEC_ERR_ENOENT) {
            return MINIOS_NET_PFKEY_ERR_ESRCH;
        }
        return allocated_result;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_state_message(allocated, MINIOS_NET_PFKEY_SADB_GETSPI, header.satype, header.sequence, header.pid, false,
                             buffer, sizeof(buffer), length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    if (!enqueue_message(socket, buffer, length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    return 0;
}

__attribute__((noinline)) i64 process_add_or_update_state(PfkeySocket& socket, const SadbMessage& header,
                                                          const ParsedExtensions& extensions) {
    IpsecStateSnapshot state{};
    i64 error = 0;
    if (!parse_state_request(header, extensions, state, error)) {
        return error;
    }
    const bool update_existing = header.type == MINIOS_NET_PFKEY_SADB_UPDATE;
    const auto result = ipsec_add_state(state, update_existing);
    if (result == MINIOS_NET_IPSEC_ERR_ENOENT) {
        return MINIOS_NET_PFKEY_ERR_ESRCH;
    }
    if (result < 0) {
        return result;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_state_message(state, header.type, satype_from_protocol(state.protocol), header.sequence, header.pid,
                             false, buffer, sizeof(buffer), length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    if (!enqueue_message(socket, buffer, length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    return 0;
}

__attribute__((noinline)) i64 process_get_state(PfkeySocket& socket, const SadbMessage& header,
                                                const ParsedExtensions& extensions) {
    u8 family = 0;
    u8 protocol = 0;
    u8 destination[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
    u32 spi = 0;
    i64 error = 0;
    if (!state_lookup_from_extensions(header, extensions, family, protocol, destination, spi, error)) {
        return error;
    }
    IpsecStateSnapshot state{};
    if (!find_state(family, protocol, destination, spi, state)) {
        return MINIOS_NET_PFKEY_ERR_ESRCH;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_state_message(state, MINIOS_NET_PFKEY_SADB_GET, satype_from_protocol(protocol), header.sequence,
                             header.pid, true, buffer, sizeof(buffer), length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    if (!enqueue_message(socket, buffer, length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    return 0;
}

__attribute__((noinline)) i64 process_delete_state(PfkeySocket& socket, const SadbMessage& header,
                                                   const ParsedExtensions& extensions) {
    u8 family = 0;
    u8 protocol = 0;
    u8 destination[MINIOS_NET_PFKEY_ADDRESS_BYTES]{};
    u32 spi = 0;
    i64 error = 0;
    if (!state_lookup_from_extensions(header, extensions, family, protocol, destination, spi, error)) {
        return error;
    }
    IpsecStateSnapshot state{};
    if (!find_state(family, protocol, destination, spi, state)) {
        return MINIOS_NET_PFKEY_ERR_ESRCH;
    }
    if (!ipsec_delete_state(family, protocol, destination, spi)) {
        return MINIOS_NET_PFKEY_ERR_ESRCH;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_state_message(state, MINIOS_NET_PFKEY_SADB_DELETE, satype_from_protocol(protocol), header.sequence,
                             header.pid, false, buffer, sizeof(buffer), length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    if (!enqueue_message(socket, buffer, length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    return 0;
}

__attribute__((noinline)) i64 process_flush_state(PfkeySocket& socket, const SadbMessage& header,
                                                  const ParsedExtensions& extensions, u8 protocol) {
    i64 error = check_allowed_extensions(extensions, 0);
    if (error < 0) {
        return error;
    }
    if (protocol != 0) {
        if (protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
            return MINIOS_NET_PFKEY_ERR_EINVAL;
        }
    }
    if (!ipsec_flush_states(protocol)) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    if (!emit_base_message(socket, header, MINIOS_NET_PFKEY_SADB_FLUSH, header.satype, header.sequence, 0)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    return 0;
}

__attribute__((noinline)) i64 process_dump_state(PfkeySocket& socket, const SadbMessage& header,
                                                 const ParsedExtensions& extensions, u8 protocol_filter) {
    i64 error = check_allowed_extensions(extensions, 0);
    if (error < 0) {
        return error;
    }
    usize total = 0;
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++slot) {
        IpsecStateSnapshot state{};
        if (!ipsec_state_snapshot(slot, state)) {
            continue;
        }
        if (protocol_filter != 0 && state.protocol != protocol_filter) {
            continue;
        }
        ++total;
    }
    if (!total) {
        if (!emit_base_message(socket, header, MINIOS_NET_PFKEY_SADB_DUMP, header.satype, 0, 0)) {
            return MINIOS_NET_PFKEY_ERR_ENOBUFS;
        }
        return 0;
    }
    usize index = 0;
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++slot) {
        IpsecStateSnapshot state{};
        if (!ipsec_state_snapshot(slot, state)) {
            continue;
        }
        if (protocol_filter != 0 && state.protocol != protocol_filter) {
            continue;
        }
        u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
        usize length = 0;
        ++index;
        const auto sequence = index == total ? 0U : static_cast<u32>(index);
        if (!build_state_message(state, MINIOS_NET_PFKEY_SADB_DUMP, satype_from_protocol(state.protocol), sequence,
                                 header.pid, true, buffer, sizeof(buffer), length)) {
            return MINIOS_NET_PFKEY_ERR_ENOBUFS;
        }
        if (!enqueue_message(socket, buffer, length)) {
            return MINIOS_NET_PFKEY_ERR_ENOBUFS;
        }
    }
    return 0;
}
__attribute__((noinline)) i64 process_add_or_update_policy(PfkeySocket& socket, const SadbMessage& header,
                                                           const ParsedExtensions& extensions) {
    IpsecPolicySnapshot policy{};
    i64 error = 0;
    if (!parse_policy_request(extensions, policy, error)) {
        return error;
    }
    usize slot = 0;
    const bool update_existing = header.type == MINIOS_NET_PFKEY_SADB_X_SPDUPDATE;
    const auto result = ipsec_store_policy(policy, update_existing, slot);
    if (result < 0) {
        return result;
    }
    IpsecPolicySnapshot stored{};
    if (!ipsec_policy_snapshot(slot, stored)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_policy_message(stored, slot, header.type, header.sequence, header.pid, buffer, sizeof(buffer), length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    if (!enqueue_message(socket, buffer, length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    return 0;
}

__attribute__((noinline)) i64 process_delete_policy_selector(PfkeySocket& socket, const SadbMessage& header,
                                                             const ParsedExtensions& extensions) {
    i64 error = check_allowed_extensions(extensions, MINIOS_NET_PFKEY_EXT_MASK_POLICY_DELETE);
    if (error < 0) {
        return error;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_POLICY]) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    SadbXPolicy policy{};
    if (!parse_policy_extension_header(extensions.data[MINIOS_NET_PFKEY_EXT_POLICY],
                                       extensions.length[MINIOS_NET_PFKEY_EXT_POLICY], policy, error)) {
        return error;
    }
    u8 direction = 0;
    if (!map_policy_direction(policy.direction, direction, error)) {
        return error;
    }
    IpsecPolicySnapshot selector{};
    if (!parse_policy_selector(extensions, direction, selector, error)) {
        return error;
    }
    usize slot = 0;
    IpsecPolicySnapshot removed{};
    if (!find_policy_by_selector(selector, slot, removed)) {
        return MINIOS_NET_PFKEY_ERR_ENOENT;
    }
    if (!ipsec_delete_policy_slot(slot)) {
        return MINIOS_NET_PFKEY_ERR_ENOENT;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_policy_message(removed, slot, MINIOS_NET_PFKEY_SADB_X_SPDDELETE, header.sequence, header.pid, buffer,
                              sizeof(buffer), length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    if (!enqueue_message(socket, buffer, length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    return 0;
}

__attribute__((noinline)) i64 process_delete_policy_by_id(PfkeySocket& socket, const SadbMessage& header,
                                                          const ParsedExtensions& extensions) {
    i64 error = check_allowed_extensions(extensions, (1U << MINIOS_NET_PFKEY_EXT_POLICY));
    if (error < 0) {
        return error;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_POLICY]) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    SadbXPolicy policy{};
    if (!parse_policy_extension_header(extensions.data[MINIOS_NET_PFKEY_EXT_POLICY],
                                       extensions.length[MINIOS_NET_PFKEY_EXT_POLICY], policy, error)) {
        return error;
    }
    if (!policy.id) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    const auto slot = static_cast<usize>(policy.id - 1);
    IpsecPolicySnapshot removed{};
    if (!ipsec_policy_snapshot(slot, removed)) {
        return MINIOS_NET_PFKEY_ERR_ENOENT;
    }
    if (removed.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH) {
        return MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
    }
    if (policy.direction != 0) {
        u8 direction = 0;
        if (!map_policy_direction(policy.direction, direction, error)) {
            return error;
        }
        if (removed.direction != direction) {
            return MINIOS_NET_PFKEY_ERR_ENOENT;
        }
    }
    if (!ipsec_delete_policy_slot(slot)) {
        return MINIOS_NET_PFKEY_ERR_ENOENT;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_policy_message(removed, slot, MINIOS_NET_PFKEY_SADB_X_SPDDELETE2, header.sequence, header.pid, buffer,
                              sizeof(buffer), length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    if (!enqueue_message(socket, buffer, length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    return 0;
}

__attribute__((noinline)) i64 process_get_policy(PfkeySocket& socket, const SadbMessage& header,
                                                 const ParsedExtensions& extensions) {
    i64 error = check_allowed_extensions(extensions, MINIOS_NET_PFKEY_EXT_MASK_POLICY_GET);
    if (error < 0) {
        return error;
    }
    if (!extensions.present[MINIOS_NET_PFKEY_EXT_POLICY]) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    SadbXPolicy policy{};
    if (!parse_policy_extension_header(extensions.data[MINIOS_NET_PFKEY_EXT_POLICY],
                                       extensions.length[MINIOS_NET_PFKEY_EXT_POLICY], policy, error)) {
        return error;
    }
    usize slot = 0;
    IpsecPolicySnapshot stored{};
    bool found = false;
    if (policy.id != 0) {
        const auto index = static_cast<usize>(policy.id - 1);
        if (!ipsec_policy_snapshot(index, stored)) {
            return MINIOS_NET_PFKEY_ERR_ENOENT;
        }
        if (stored.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH) {
            return MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
        }
        if (policy.direction != 0) {
            u8 direction = 0;
            if (!map_policy_direction(policy.direction, direction, error)) {
                return error;
            }
            if (stored.direction != direction) {
                return MINIOS_NET_PFKEY_ERR_ENOENT;
            }
        }
        slot = index;
        found = true;
    } else {
        u8 direction = 0;
        if (!map_policy_direction(policy.direction, direction, error)) {
            return error;
        }
        IpsecPolicySnapshot selector{};
        if (!parse_policy_selector(extensions, direction, selector, error)) {
            return error;
        }
        found = find_policy_by_selector(selector, slot, stored);
    }
    if (!found) {
        return MINIOS_NET_PFKEY_ERR_ENOENT;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_policy_message(stored, slot, MINIOS_NET_PFKEY_SADB_X_SPDGET, header.sequence, header.pid, buffer,
                              sizeof(buffer), length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    if (!enqueue_message(socket, buffer, length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    return 0;
}

__attribute__((noinline)) i64 process_dump_policy(PfkeySocket& socket, const SadbMessage& header,
                                                  const ParsedExtensions& extensions) {
    i64 error = check_allowed_extensions(extensions, 0);
    if (error < 0) {
        return error;
    }
    usize total = 0;
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++slot) {
        IpsecPolicySnapshot policy{};
        if (!ipsec_policy_snapshot(slot, policy)) {
            continue;
        }
        if (policy.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH) {
            continue;
        }
        ++total;
    }
    if (!total) {
        if (!emit_base_message(socket, header, MINIOS_NET_PFKEY_SADB_X_SPDDUMP, MINIOS_NET_PFKEY_SATYPE_UNSPEC, 0, 0)) {
            return MINIOS_NET_PFKEY_ERR_ENOBUFS;
        }
        return 0;
    }
    usize index = 0;
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++slot) {
        IpsecPolicySnapshot policy{};
        if (!ipsec_policy_snapshot(slot, policy)) {
            continue;
        }
        if (policy.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH) {
            continue;
        }
        u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
        usize length = 0;
        ++index;
        const auto sequence = index == total ? 0U : static_cast<u32>(index);
        if (!build_policy_message(policy, slot, MINIOS_NET_PFKEY_SADB_X_SPDDUMP, sequence, header.pid, buffer,
                                  sizeof(buffer), length)) {
            return MINIOS_NET_PFKEY_ERR_ENOBUFS;
        }
        if (!enqueue_message(socket, buffer, length)) {
            return MINIOS_NET_PFKEY_ERR_ENOBUFS;
        }
    }
    return 0;
}
__attribute__((noinline)) i64 process_flush_policy(PfkeySocket& socket, const SadbMessage& header,
                                                   const ParsedExtensions& extensions) {
    i64 error = check_allowed_extensions(extensions, 0);
    if (error < 0) {
        return error;
    }
    ipsec_flush_policies();
    if (!emit_base_message(socket, header, MINIOS_NET_PFKEY_SADB_X_SPDFLUSH, MINIOS_NET_PFKEY_SATYPE_UNSPEC,
                           header.sequence, 0)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    return 0;
}

__attribute__((noinline)) i64 process_register(PfkeySocket& socket, const SadbMessage& header,
                                               const ParsedExtensions& extensions) {
    const auto error = check_allowed_extensions(extensions, 0);
    if (error < 0) {
        return error;
    }
    if (!satype_supported(header.satype)) {
        return MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_register_message(header, buffer, sizeof(buffer), length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    if (!enqueue_message(socket, buffer, length)) {
        return MINIOS_NET_PFKEY_ERR_ENOBUFS;
    }
    const auto bit = satype_bit(header.satype);
    sync::IrqLockGuard guard(g_pfkey_registry_lock);
    socket.registered_mask = static_cast<u8>(socket.registered_mask | bit);
    return 0;
}

i64 process_message(PfkeySocket& socket, const u8* message, const SadbMessage& header) {
    ParsedExtensions extensions{};
    const auto total = static_cast<usize>(header.length) * MINIOS_NET_PFKEY_ALIGN_BYTES;
    const auto extensions_length = total - MINIOS_NET_PFKEY_HEADER_BYTES;
    const auto parsed = parse_extensions(message + MINIOS_NET_PFKEY_HEADER_BYTES, extensions_length, extensions);
    if (parsed < 0) {
        return parsed;
    }
    switch (header.type) {
        case MINIOS_NET_PFKEY_SADB_GETSPI: {
            return process_get_spi(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_ADD:
        case MINIOS_NET_PFKEY_SADB_UPDATE: {
            return process_add_or_update_state(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_DELETE: {
            return process_delete_state(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_GET: {
            return process_get_state(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_REGISTER: {
            return process_register(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_FLUSH: {
            u8 protocol = 0;
            if (header.satype == MINIOS_NET_PFKEY_SATYPE_UNSPEC) {
                protocol = 0;
            } else if (!protocol_from_satype(header.satype, protocol)) {
                return MINIOS_NET_PFKEY_ERR_EINVAL;
            }
            return process_flush_state(socket, header, extensions, protocol);
        }
        case MINIOS_NET_PFKEY_SADB_DUMP: {
            u8 protocol = 0;
            if (header.satype != MINIOS_NET_PFKEY_SATYPE_UNSPEC) {
                if (!protocol_from_satype(header.satype, protocol)) {
                    return MINIOS_NET_PFKEY_ERR_EINVAL;
                }
            }
            return process_dump_state(socket, header, extensions, protocol);
        }
        case MINIOS_NET_PFKEY_SADB_X_SPDADD:
        case MINIOS_NET_PFKEY_SADB_X_SPDUPDATE: {
            return process_add_or_update_policy(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_X_SPDDELETE: {
            return process_delete_policy_selector(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_X_SPDDELETE2: {
            return process_delete_policy_by_id(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_X_SPDGET: {
            return process_get_policy(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_X_SPDDUMP: {
            return process_dump_policy(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_X_SPDFLUSH: {
            return process_flush_policy(socket, header, extensions);
        }
        case MINIOS_NET_PFKEY_SADB_X_MIGRATE: {
            return process_migrate(socket, header, extensions);
        }
        default: {
            return MINIOS_NET_PFKEY_ERR_EOPNOTSUPP;
        }
    }
}

bool kernel_copy(vaddr_t dst, const void* src, usize length) {
    memcpy(reinterpret_cast<void*>(dst), src, length);
    return true;
}

isize fops_read(fs::File* file, void* buffer, usize length) {
    if (!file || !buffer) {
        return static_cast<isize>(MINIOS_NET_PFKEY_ERR_EINVAL);
    }
    const auto nonblocking = (file->flags & fs::MINIOS_FS_PIPE_NONBLOCK_MASK) != 0;
    return receive_into(*file, reinterpret_cast<vaddr_t>(buffer), length, kernel_copy, nonblocking);
}

isize fops_write(fs::File* file, const void* buffer, usize length) {
    if (!file || !buffer) {
        return static_cast<isize>(MINIOS_NET_PFKEY_ERR_EINVAL);
    }
    return static_cast<isize>(send(*file, buffer, length));
}

u32 fops_poll(fs::File* file, sched::WaitQueueHead** out_wq) {
    if (!file) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    return poll(*file, out_wq);
}

void fops_close(fs::File* file) {
    if (!file || !file->priv) {
        return;
    }
    auto* const socket = static_cast<PfkeySocket*>(file->priv);
    file->priv = nullptr;
    {
        sync::IrqLockGuard guard(g_pfkey_registry_lock);
        socket->registry_link.unlink();
        socket->registered_mask = 0;
    }
    while (!socket->queue.empty()) {
        auto* const node = socket->queue.pop_front();
        auto* const message = lib::container_of(node, &PfkeyMessage::link);
        delete message;
    }
    delete socket;
}

const fs::FileOps MINIOS_NET_PFKEY_FILE_OPS = {
    .read = fops_read,
    .write = fops_write,
    .poll = fops_poll,
    .sync = nullptr,
    .close = fops_close,
};

}  // namespace

bool notify_acquire(const IpsecPolicySnapshot& policy) {
    if (policy.action != MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC) {
        return false;
    }
    if (policy.template_count == 0) {
        return false;
    }
    const auto satype = satype_from_protocol(policy.templates[0].protocol);
    const auto bit = satype_bit(satype);
    if (!bit) {
        return false;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_acquire_message(policy, buffer, sizeof(buffer), length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_pfkey_registry_lock);
    for (auto* node = g_pfkey_sockets.next; node != &g_pfkey_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &PfkeySocket::registry_link);
        if ((socket->registered_mask & bit) == 0) {
            continue;
        }
        if (enqueue_message(*socket, buffer, length)) {
            delivered = true;
        }
    }
    return delivered;
}

bool notify_expire(const IpsecStateSnapshot& state, bool hard) {
    if (state.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && state.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return false;
    }
    const auto satype = satype_from_protocol(state.protocol);
    const auto bit = satype_bit(satype);
    if (!bit) {
        return false;
    }
    IpsecStateSnapshot expired = state;
    expired.state = hard ? MINIOS_NET_IPSEC_STATE_DEAD : MINIOS_NET_IPSEC_STATE_DYING;
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_state_message(expired, MINIOS_NET_PFKEY_SADB_EXPIRE, satype, 0, 0, false, buffer, sizeof(buffer),
                             length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_pfkey_registry_lock);
    for (auto* node = g_pfkey_sockets.next; node != &g_pfkey_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &PfkeySocket::registry_link);
        if ((socket->registered_mask & bit) == 0) {
            continue;
        }
        if (enqueue_message(*socket, buffer, length)) {
            delivered = true;
        }
    }
    return delivered;
}

bool notify_mapping(const IpsecMappingEvent& event) {
    if (event.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return false;
    }
    const auto bit = satype_bit(MINIOS_NET_PFKEY_SATYPE_ESP);
    if (!bit) {
        return false;
    }
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_mapping_message(event, buffer, sizeof(buffer), length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_pfkey_registry_lock);
    for (auto* node = g_pfkey_sockets.next; node != &g_pfkey_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &PfkeySocket::registry_link);
        if ((socket->registered_mask & bit) == 0) {
            continue;
        }
        if (enqueue_message(*socket, buffer, length)) {
            delivered = true;
        }
    }
    return delivered;
}

bool notify_policy_expire(const IpsecPolicySnapshot& policy, usize slot, bool hard) {
    (void)hard;
    u8 buffer[MINIOS_NET_PFKEY_OUTPUT_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_policy_message(policy, slot, MINIOS_NET_PFKEY_SADB_X_SPDEXPIRE, 0, 0, buffer, sizeof(buffer), length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_pfkey_registry_lock);
    for (auto* node = g_pfkey_sockets.next; node != &g_pfkey_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &PfkeySocket::registry_link);
        if (enqueue_message(*socket, buffer, length)) {
            delivered = true;
        }
    }
    return delivered;
}

fs::File* create(usize protocol, i64& error) {
    error = 0;
    if (!current_has_net_admin()) {
        error = MINIOS_NET_PFKEY_ERR_EPERM;
        return nullptr;
    }
    if (protocol != MINIOS_NET_PFKEY_SOCKET_PROTOCOL) {
        error = MINIOS_NET_PFKEY_ERR_EPROTONOSUPPORT;
        return nullptr;
    }
    auto* const socket = new PfkeySocket();
    if (!socket) {
        error = MINIOS_NET_PFKEY_ERR_ENOMEM;
        return nullptr;
    }
    auto* const file =
        fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE, &MINIOS_NET_PFKEY_FILE_OPS, socket);
    if (!file) {
        delete socket;
        error = MINIOS_NET_PFKEY_ERR_ENOMEM;
        return nullptr;
    }
    {
        sync::IrqLockGuard guard(g_pfkey_registry_lock);
        g_pfkey_sockets.push_back(&socket->registry_link);
    }
    return file;
}

bool is(const fs::File& file) {
    return file.fops == &MINIOS_NET_PFKEY_FILE_OPS;
}

i64 send(fs::File& file, const void* data, usize length) {
    if (!is(file) || !file.priv) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    if (!data || length < MINIOS_NET_PFKEY_HEADER_BYTES) {
        return MINIOS_NET_PFKEY_ERR_EMSGSIZE;
    }
    if (length > MINIOS_NET_PFKEY_INPUT_MESSAGE_BYTES) {
        return MINIOS_NET_PFKEY_ERR_EMSGSIZE;
    }
    if ((length % MINIOS_NET_PFKEY_ALIGN_BYTES) != 0) {
        return MINIOS_NET_PFKEY_ERR_EMSGSIZE;
    }
    SadbMessage header{};
    memcpy(&header, data, sizeof(header));
    if (header.version != MINIOS_NET_PFKEY_VERSION_V2) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    if (header.reserved != 0) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    if (header.type == MINIOS_NET_PFKEY_SADB_RESERVED || header.type > MINIOS_NET_PFKEY_SADB_MAX) {
        return MINIOS_NET_PFKEY_ERR_EINVAL;
    }
    if (header.length < MINIOS_NET_PFKEY_HEADER_BYTES / MINIOS_NET_PFKEY_ALIGN_BYTES) {
        return MINIOS_NET_PFKEY_ERR_EMSGSIZE;
    }
    if (static_cast<usize>(header.length) * MINIOS_NET_PFKEY_ALIGN_BYTES != length) {
        return MINIOS_NET_PFKEY_ERR_EMSGSIZE;
    }
    auto* const socket = static_cast<PfkeySocket*>(file.priv);
    const auto* const bytes = static_cast<const u8*>(data);
    const auto result = process_message(*socket, bytes, header);
    if (result < 0) {
        if (!emit_error_message(*socket, header, result)) {
            return MINIOS_NET_PFKEY_ERR_ENOBUFS;
        }
        return static_cast<i64>(length);
    }
    return static_cast<i64>(length);
}

isize receive_into(fs::File& file, vaddr_t dst, usize length, ReceiveCopy copy, bool nonblocking) {
    if (!is(file) || !file.priv) {
        return static_cast<isize>(MINIOS_NET_PFKEY_ERR_EINVAL);
    }
    auto* const socket = static_cast<PfkeySocket*>(file.priv);
    for (;;) {
        PfkeyMessage* message = nullptr;
        usize copied = 0;
        bool copy_failed = false;
        {
            sync::IrqLockGuard guard(socket->lock);
            if (!socket->queue.empty()) {
                auto* const node = socket->queue.next;
                message = lib::container_of(node, &PfkeyMessage::link);
                copied = length < message->length ? length : message->length;
                if (copied && !copy(dst, message->data, copied)) {
                    copy_failed = true;
                } else {
                    (void)socket->queue.pop_front();
                    --socket->queued;
                }
            }
        }
        if (message) {
            if (copy_failed) {
                return MINIOS_NET_PFKEY_RECEIVE_FAULT_RESULT;
            }
            delete message;
            return static_cast<isize>(copied);
        }
        if (nonblocking) {
            return MINIOS_NET_PFKEY_RECEIVE_RETRY_RESULT;
        }
        const auto ready = sched::wait_for_io(socket->wq, [&]() {
            sync::IrqLockGuard guard(socket->lock);
            return !socket->queue.empty();
        });
        if (!ready) {
            return MINIOS_NET_PFKEY_RECEIVE_INTERRUPTED_RESULT;
        }
    }
}

u32 poll(fs::File& file, sched::WaitQueueHead** out_wq) {
    if (!is(file) || !file.priv) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    auto* const socket = static_cast<PfkeySocket*>(file.priv);
    if (out_wq) {
        *out_wq = &socket->wq;
    }
    sync::IrqLockGuard guard(socket->lock);
    return socket->queue.empty() ? 0 : fs::MINIOS_FS_POLL_IN_MASK;
}

}  // namespace net::pfkey
