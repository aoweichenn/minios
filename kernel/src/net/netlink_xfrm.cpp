#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/crypto.hpp>
#include <lib/endian.hpp>
#include <lib/list.hpp>
#include <lib/string.hpp>
#include <net/ipsec.hpp>
#include <net/netlink_xfrm.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace net::netlink_xfrm {
namespace {

constexpr usize MINIOS_NET_NETLINK_XFRM_HEADER_BYTES = 16;
constexpr usize MINIOS_NET_NETLINK_XFRM_ERROR_BYTES = 20;
constexpr usize MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES = 4;
constexpr usize MINIOS_NET_NETLINK_XFRM_ALIGN_BYTES = 4;
constexpr usize MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES = 768;
constexpr usize MINIOS_NET_NETLINK_XFRM_QUEUE_LIMIT = 64;
constexpr usize MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES = 16;
constexpr usize MINIOS_NET_NETLINK_XFRM_ALG_NAME_BYTES = 64;
constexpr usize MINIOS_NET_NETLINK_XFRM_DONE_PAYLOAD_BYTES = 4;
constexpr usize MINIOS_NET_NETLINK_XFRM_SELECTOR_BYTES = 56;
constexpr usize MINIOS_NET_NETLINK_XFRM_ID_BYTES = 24;
constexpr usize MINIOS_NET_NETLINK_XFRM_LIFETIME_CFG_BYTES = 64;
constexpr usize MINIOS_NET_NETLINK_XFRM_LIFETIME_CUR_BYTES = 32;
constexpr usize MINIOS_NET_NETLINK_XFRM_STATS_BYTES = 12;
constexpr usize MINIOS_NET_NETLINK_XFRM_USERS_INFO_BYTES = 224;
constexpr usize MINIOS_NET_NETLINK_XFRM_USERS_ID_BYTES = 24;
constexpr usize MINIOS_NET_NETLINK_XFRM_USER_MAPPING_BYTES = 64;
constexpr usize MINIOS_NET_NETLINK_XFRM_USERSPI_INFO_BYTES = 232;
constexpr usize MINIOS_NET_NETLINK_XFRM_POLICY_INFO_BYTES = 168;
constexpr usize MINIOS_NET_NETLINK_XFRM_POLICY_ID_BYTES = 64;
constexpr usize MINIOS_NET_NETLINK_XFRM_TMPL_BYTES = 64;
constexpr usize MINIOS_NET_NETLINK_XFRM_ALGO_HEADER_BYTES = 68;
constexpr usize MINIOS_NET_NETLINK_XFRM_ALGO_AUTH_HEADER_BYTES = 72;
constexpr usize MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_HEADER_BYTES = 24;
constexpr usize MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_BMP_LEN = 2;
constexpr u32 MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_BMP_MAX = 64;
constexpr usize MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_BYTES =
    MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_HEADER_BYTES + MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_BMP_LEN * sizeof(u32);
constexpr usize MINIOS_NET_NETLINK_XFRM_USER_ACQUIRE_BYTES = 280;
constexpr usize MINIOS_NET_NETLINK_XFRM_USER_EXPIRE_BYTES = 232;
constexpr usize MINIOS_NET_NETLINK_XFRM_USERPOLICY_EXPIRE_BYTES = 176;
constexpr usize MINIOS_NET_NETLINK_XFRM_USER_MIGRATE_BYTES = 76;
constexpr usize MINIOS_NET_NETLINK_XFRM_USER_MIGRATE_STATE_BYTES = 132;
constexpr usize MINIOS_NET_NETLINK_XFRM_MARK_BYTES = 8;
constexpr usize MINIOS_NET_NETLINK_XFRM_USER_KMADDRESS_BYTES = 40;
constexpr usize MINIOS_NET_NETLINK_XFRM_ENCAP_BYTES = 24;
constexpr usize MINIOS_NET_NETLINK_XFRM_SEC_CTX_HEADER_BYTES = 8;
constexpr usize MINIOS_NET_NETLINK_XFRM_ADDRESS_FILTER_BYTES = 36;
constexpr usize MINIOS_NET_NETLINK_XFRM_SPD_HTHRESH_BYTES = 2;
constexpr usize MINIOS_NET_NETLINK_XFRM_POLICY_DEFAULT_BYTES = 3;
constexpr u8 MINIOS_NET_NETLINK_XFRM_USERPOLICY_BLOCK = 1;
constexpr u8 MINIOS_NET_NETLINK_XFRM_USERPOLICY_ACCEPT = 2;
constexpr usize MINIOS_NET_NETLINK_XFRM_POLICY_TYPE_BYTES = 6;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SAD_CNT = 1;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SAD_HINFO = 2;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_INFO = 1;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_HINFO = 2;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_IPV4_HTHRESH = 3;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_IPV6_HTHRESH = 4;
constexpr u32 MINIOS_NET_NETLINK_XFRM_HASH_BUCKETS = 1;
constexpr usize MINIOS_NET_NETLINK_XFRM_AEVENT_ID_BYTES = 48;
constexpr usize MINIOS_NET_NETLINK_XFRM_REPLAY_STATE_BYTES = 12;
constexpr usize MINIOS_NET_NETLINK_XFRM_FLUSH_BYTES = 1;
constexpr usize MINIOS_NET_NETLINK_XFRM_ATTR_TYPE_MASK = 0x3fff;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_NEWSA = 0x10;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_DELSA = 0x11;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_GETSA = 0x12;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_NEWPOLICY = 0x13;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_ALLOCSPI = 0x16;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_ACQUIRE = 0x17;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_EXPIRE = 0x18;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_UPDPOLICY = 0x19;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_UPDSA = 0x1a;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_POLEXPIRE = 0x1b;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_FLUSHSA = 0x1c;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_FLUSHPOLICY = 0x1d;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_NEWAE = 0x1e;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_GETAE = 0x1f;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_REPORT = 0x20;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_MIGRATE = 0x21;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_NEWSADINFO = 0x22;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_GETSADINFO = 0x23;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_NEWSPDINFO = 0x24;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_GETSPDINFO = 0x25;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_MAPPING = 0x26;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_SETDEFAULT = 0x27;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_GETDEFAULT = 0x28;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_MIGRATE_STATE = 0x29;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_DELPOLICY = 0x14;
constexpr u16 MINIOS_NET_NETLINK_XFRM_MSG_GETPOLICY = 0x15;
constexpr u16 MINIOS_NET_NETLINK_XFRM_NLMSG_ERROR = 0x2;
constexpr u16 MINIOS_NET_NETLINK_XFRM_NLMSG_DONE = 0x3;
constexpr u16 MINIOS_NET_NETLINK_XFRM_NLM_F_MULTI = 0x02;
constexpr u16 MINIOS_NET_NETLINK_XFRM_NLM_F_ACK = 0x04;
constexpr u16 MINIOS_NET_NETLINK_XFRM_NLM_F_ROOT = 0x100;
constexpr u16 MINIOS_NET_NETLINK_XFRM_NLM_F_MATCH = 0x200;
constexpr u16 MINIOS_NET_NETLINK_XFRM_NLM_F_EXCL = 0x200;
constexpr u16 MINIOS_NET_NETLINK_XFRM_NLM_F_DUMP =
    MINIOS_NET_NETLINK_XFRM_NLM_F_ROOT | MINIOS_NET_NETLINK_XFRM_NLM_F_MATCH;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_AUTH = 1;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_CRYPT = 2;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_ENCAP = 4;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_TMPL = 5;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SEC_CTX = 8;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_POLICY_TYPE = 16;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_MIGRATE = 17;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_AEAD = 18;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_KMADDRESS = 19;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_LTIME_VAL = 9;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_REPLAY_VAL = 10;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_REPLAY_THRESH = 11;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_ETIMER_THRESH = 12;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_AUTH_TRUNC = 20;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_MARK = 21;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_REPLAY_ESN_VAL = 23;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SA_EXTRA_FLAGS = 24;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_ADDRESS_FILTER = 26;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SET_MARK = 29;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SET_MARK_MASK = 30;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_MTIMER_THRESH = 32;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SA_DIR = 33;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_NAT_KEEPALIVE_INTERVAL = 34;
constexpr u16 MINIOS_NET_NETLINK_XFRM_AF_INET = 2;
constexpr u16 MINIOS_NET_NETLINK_XFRM_AF_INET6 = 10;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TRANSPORT = 0;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL = 1;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_IN = 0;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_OUT = 1;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_FWD = 2;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_ALLOW = 0;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_BLOCK = 1;
constexpr u16 MINIOS_NET_NETLINK_XFRM_XFRMA_SA_DIR_OUT = 2;
constexpr u8 MINIOS_NET_NETLINK_XFRM_STATE_ESN = 128;
constexpr u32 MINIOS_NET_NETLINK_XFRM_MIGRATE_STATE_CLEAR_OFFLOAD = 1U;
constexpr u32 MINIOS_NET_NETLINK_XFRM_MIGRATE_STATE_UPDATE_H2H_SEL = 1U << 1;
constexpr u32 MINIOS_NET_NETLINK_XFRM_MIGRATE_STATE_KNOWN_FLAGS =
    MINIOS_NET_NETLINK_XFRM_MIGRATE_STATE_CLEAR_OFFLOAD | MINIOS_NET_NETLINK_XFRM_MIGRATE_STATE_UPDATE_H2H_SEL;
constexpr u8 MINIOS_NET_NETLINK_XFRM_SHARE_ANY = 0;
constexpr u16 MINIOS_NET_NETLINK_XFRM_PORT_MASK_ANY = 0;
constexpr u16 MINIOS_NET_NETLINK_XFRM_PORT_MASK_EXACT = 0xffff;
constexpr u32 MINIOS_NET_NETLINK_XFRM_ALGO_MASK_ALL = 0xffffffffU;
constexpr u8 MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV4 = 32;
constexpr u8 MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV6 = 128;
constexpr u8 MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE = 8;
constexpr u16 MINIOS_NET_NETLINK_XFRM_AUTH_TRUNC_DEFAULT_BITS = 256;
constexpr u16 MINIOS_NET_NETLINK_XFRM_AUTH_TRUNC_MIN_BITS = 96;
constexpr u16 MINIOS_NET_NETLINK_XFRM_AUTH_TRUNC_MAX_BITS = 512;
constexpr u16 MINIOS_NET_NETLINK_XFRM_AUTH_TRUNC_STEP_BITS = 32;
constexpr u16 MINIOS_NET_NETLINK_XFRM_CRYPT_KEY_MIN_BITS = 128;
constexpr usize MINIOS_NET_NETLINK_XFRM_CRYPT_KEY_MAX_BITS = MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES * __CHAR_BIT__;
constexpr u32 MINIOS_NET_NETLINK_XFRM_REPLAY_WINDOW_MAX = 64;
constexpr u32 MINIOS_NET_NETLINK_XFRM_PORT_ID_BASE = 0x100000;
constexpr u32 MINIOS_NET_NETLINK_XFRM_SPI_DEFAULT_MIN = 0x00000100U;
constexpr u32 MINIOS_NET_NETLINK_XFRM_SPI_DEFAULT_MAX = 0x0FFFFFFFU;
constexpr i64 MINIOS_NET_NETLINK_XFRM_ERR_EPERM = -1;
constexpr i64 MINIOS_NET_NETLINK_XFRM_ERR_ENOENT = -2;
constexpr i64 MINIOS_NET_NETLINK_XFRM_ERR_EEXIST = -17;
constexpr i64 MINIOS_NET_NETLINK_XFRM_ERR_EINVAL = -22;
constexpr i64 MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP = -95;
constexpr i64 MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT = -93;
constexpr i64 MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT = -97;
constexpr i64 MINIOS_NET_NETLINK_XFRM_ERR_ENOBUFS = -105;
constexpr i64 MINIOS_NET_NETLINK_XFRM_ERR_ECONNREFUSED = -111;
constexpr char MINIOS_NET_NETLINK_XFRM_AUTH_SHA256_NAME[] = "hmac(sha256)";
constexpr char MINIOS_NET_NETLINK_XFRM_AUTH_SHA384_NAME[] = "hmac(sha384)";
constexpr char MINIOS_NET_NETLINK_XFRM_AUTH_SHA512_NAME[] = "hmac(sha512)";
constexpr char MINIOS_NET_NETLINK_XFRM_CRYPT_NAME[] = "cbc(aes)";
constexpr char MINIOS_NET_NETLINK_XFRM_CTR_NAME[] = "rfc3686(ctr(aes))";
constexpr char MINIOS_NET_NETLINK_XFRM_GCM_NAME[] = "rfc4106(gcm(aes))";

const char* auth_algorithm_name(u8 algorithm);

struct NetlinkHeader {
    u32 length;
    u16 type;
    u16 flags;
    u32 sequence;
    u32 pid;
};
static_assert(sizeof(NetlinkHeader) == MINIOS_NET_NETLINK_XFRM_HEADER_BYTES);

struct NetlinkError {
    i32 error;
    NetlinkHeader message;
};
static_assert(sizeof(NetlinkError) == MINIOS_NET_NETLINK_XFRM_ERROR_BYTES);

struct NetlinkAttr {
    u16 length;
    u16 type;
};
static_assert(sizeof(NetlinkAttr) == MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES);

struct XfrmAddress {
    u8 bytes[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES];
};
static_assert(sizeof(XfrmAddress) == MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES);

bool xfrm_family_to_ipsec(u16 family, u8& out) {
    if (family == MINIOS_NET_NETLINK_XFRM_AF_INET) {
        out = MINIOS_NET_IPSEC_FAMILY_IPV4;
        return true;
    }
    if (family == MINIOS_NET_NETLINK_XFRM_AF_INET6) {
        out = MINIOS_NET_IPSEC_FAMILY_IPV6;
        return true;
    }
    return false;
}

u16 ipsec_family_to_xfrm(u8 family) {
    if (family == MINIOS_NET_IPSEC_FAMILY_IPV4) {
        return MINIOS_NET_NETLINK_XFRM_AF_INET;
    }
    return MINIOS_NET_NETLINK_XFRM_AF_INET6;
}

void copy_xfrm_address(u8 family, const XfrmAddress& source, u8 destination[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]) {
    memset(destination, 0, MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES);
    if (family == MINIOS_NET_IPSEC_FAMILY_IPV4) {
        memcpy(destination, source.bytes, 4);
        return;
    }
    memcpy(destination, source.bytes, MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES);
}

void copy_to_xfrm_address(u8 family, const u8 source[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES], XfrmAddress& destination) {
    memset(destination.bytes, 0, MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES);
    if (family == MINIOS_NET_IPSEC_FAMILY_IPV4) {
        memcpy(destination.bytes, source, 4);
        return;
    }
    memcpy(destination.bytes, source, MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES);
}

bool template_addresses_are_zero(const u8* address) {
    for (usize i = 0; i < MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES; ++i) {
        if (address[i] != 0) {
            return false;
        }
    }
    return true;
}

struct XfrmId {
    XfrmAddress daddr;
    u32 spi;
    u8 proto;
    u8 reserved[3];
};
static_assert(sizeof(XfrmId) == MINIOS_NET_NETLINK_XFRM_ID_BYTES);

struct XfrmSelector {
    XfrmAddress daddr;
    XfrmAddress saddr;
    u16 dport;
    u16 dport_mask;
    u16 sport;
    u16 sport_mask;
    u16 family;
    u8 prefixlen_d;
    u8 prefixlen_s;
    u8 proto;
    u8 reserved[3];
    i32 ifindex;
    u32 user;
};
static_assert(sizeof(XfrmSelector) == MINIOS_NET_NETLINK_XFRM_SELECTOR_BYTES);

struct XfrmLifetimeCfg {
    u64 soft_byte_limit;
    u64 hard_byte_limit;
    u64 soft_packet_limit;
    u64 hard_packet_limit;
    u64 soft_add_expires_seconds;
    u64 hard_add_expires_seconds;
    u64 soft_use_expires_seconds;
    u64 hard_use_expires_seconds;
};
static_assert(sizeof(XfrmLifetimeCfg) == MINIOS_NET_NETLINK_XFRM_LIFETIME_CFG_BYTES);

struct XfrmLifetimeCur {
    u64 bytes;
    u64 packets;
    u64 add_time;
    u64 use_time;
};
static_assert(sizeof(XfrmLifetimeCur) == MINIOS_NET_NETLINK_XFRM_LIFETIME_CUR_BYTES);

struct XfrmStats {
    u32 replay_window;
    u32 replay;
    u32 integrity_failed;
};
static_assert(sizeof(XfrmStats) == MINIOS_NET_NETLINK_XFRM_STATS_BYTES);

struct XfrmUsersaInfo {
    XfrmSelector sel;
    XfrmId id;
    XfrmAddress saddr;
    XfrmLifetimeCfg lft;
    XfrmLifetimeCur curlft;
    XfrmStats stats;
    u32 seq;
    u32 reqid;
    u16 family;
    u8 mode;
    u8 replay_window;
    u8 flags;
    u8 reserved[7];
};
static_assert(sizeof(XfrmUsersaInfo) == MINIOS_NET_NETLINK_XFRM_USERS_INFO_BYTES);

struct XfrmUsersaId {
    XfrmAddress daddr;
    u32 spi;
    u16 family;
    u8 proto;
    u8 reserved;
};
static_assert(sizeof(XfrmUsersaId) == MINIOS_NET_NETLINK_XFRM_USERS_ID_BYTES);

struct XfrmUserMapping {
    XfrmUsersaId id;
    u32 reqid;
    XfrmAddress old_saddr;
    XfrmAddress new_saddr;
    u16 old_sport;
    u16 new_sport;
};
static_assert(sizeof(XfrmUserMapping) == MINIOS_NET_NETLINK_XFRM_USER_MAPPING_BYTES);

struct XfrmUserspiInfo {
    XfrmUsersaInfo info;
    u32 min_spi;
    u32 max_spi;
};
static_assert(sizeof(XfrmUserspiInfo) == MINIOS_NET_NETLINK_XFRM_USERSPI_INFO_BYTES);

struct XfrmUserpolicyInfo {
    XfrmSelector sel;
    XfrmLifetimeCfg lft;
    XfrmLifetimeCur curlft;
    u32 priority;
    u32 index;
    u8 dir;
    u8 action;
    u8 flags;
    u8 share;
    u8 reserved[4];
};
static_assert(sizeof(XfrmUserpolicyInfo) == MINIOS_NET_NETLINK_XFRM_POLICY_INFO_BYTES);

struct XfrmUserpolicyId {
    XfrmSelector sel;
    u32 index;
    u8 dir;
    u8 reserved[3];
};
static_assert(sizeof(XfrmUserpolicyId) == MINIOS_NET_NETLINK_XFRM_POLICY_ID_BYTES);

struct XfrmUserTmpl {
    XfrmId id;
    u16 family;
    u16 reserved;
    XfrmAddress saddr;
    u32 reqid;
    u8 mode;
    u8 share;
    u8 optional;
    u8 reserved2;
    u32 aalgos;
    u32 ealgos;
    u32 calgos;
};
static_assert(sizeof(XfrmUserTmpl) == MINIOS_NET_NETLINK_XFRM_TMPL_BYTES);

struct XfrmUserAcquire {
    XfrmId id;
    XfrmAddress saddr;
    XfrmSelector sel;
    XfrmUserpolicyInfo policy;
    u32 aalgos;
    u32 ealgos;
    u32 calgos;
    u32 seq;
};
static_assert(sizeof(XfrmUserAcquire) == MINIOS_NET_NETLINK_XFRM_USER_ACQUIRE_BYTES);

struct XfrmUserExpire {
    XfrmUsersaInfo state;
    u8 hard;
    u8 reserved[7];
};
static_assert(sizeof(XfrmUserExpire) == MINIOS_NET_NETLINK_XFRM_USER_EXPIRE_BYTES);

struct XfrmUserpolicyExpire {
    XfrmUserpolicyInfo pol;
    u8 hard;
    u8 reserved[7];
};
static_assert(sizeof(XfrmUserpolicyExpire) == MINIOS_NET_NETLINK_XFRM_USERPOLICY_EXPIRE_BYTES);

struct XfrmUserMigrate {
    XfrmAddress old_daddr;
    XfrmAddress old_saddr;
    XfrmAddress new_daddr;
    XfrmAddress new_saddr;
    u8 proto;
    u8 mode;
    u16 reserved;
    u32 reqid;
    u16 old_family;
    u16 new_family;
};
static_assert(sizeof(XfrmUserMigrate) == MINIOS_NET_NETLINK_XFRM_USER_MIGRATE_BYTES);

struct XfrmMark {
    u32 value;
    u32 mask;
};
static_assert(sizeof(XfrmMark) == MINIOS_NET_NETLINK_XFRM_MARK_BYTES);

struct XfrmEncapTmpl {
    u16 encap_type;
    u16 encap_sport;
    u16 encap_dport;
    u16 reserved;
    XfrmAddress encap_oa;
};
static_assert(sizeof(XfrmEncapTmpl) == MINIOS_NET_NETLINK_XFRM_ENCAP_BYTES);

struct XfrmUserSecCtx {
    u16 len;
    u16 exttype;
    u8 ctx_alg;
    u8 ctx_doi;
    u16 ctx_len;
};
static_assert(sizeof(XfrmUserSecCtx) == MINIOS_NET_NETLINK_XFRM_SEC_CTX_HEADER_BYTES);

struct XfrmUserMigrateState {
    XfrmUsersaId id;
    XfrmAddress new_daddr;
    XfrmAddress new_saddr;
    XfrmMark old_mark;
    XfrmSelector new_sel;
    u32 new_reqid;
    u32 flags;
    u16 new_family;
    u16 reserved;
};
static_assert(sizeof(XfrmUserMigrateState) == MINIOS_NET_NETLINK_XFRM_USER_MIGRATE_STATE_BYTES);

struct XfrmUserKmaddress {
    XfrmAddress local;
    XfrmAddress remote;
    u32 reserved;
    u16 family;
    u16 pad;
};
static_assert(sizeof(XfrmUserKmaddress) == MINIOS_NET_NETLINK_XFRM_USER_KMADDRESS_BYTES);

struct XfrmUserpolicyType {
    u8 type;
    u8 pad0;
    u16 reserved1;
    u8 reserved2;
    u8 pad1;
};
static_assert(sizeof(XfrmUserpolicyType) == MINIOS_NET_NETLINK_XFRM_POLICY_TYPE_BYTES);

struct XfrmuSadhinfo {
    u32 sadhcnt;
    u32 sadhmcnt;
};
static_assert(sizeof(XfrmuSadhinfo) == 8);

struct XfrmuSpdinfo {
    u32 incnt;
    u32 outcnt;
    u32 fwdcnt;
    u32 inscnt;
    u32 outscnt;
    u32 fwdscnt;
};
static_assert(sizeof(XfrmuSpdinfo) == 24);

struct XfrmuSpdhinfo {
    u32 spdhcnt;
    u32 spdhmcnt;
};
static_assert(sizeof(XfrmuSpdhinfo) == 8);

struct XfrmuSpdhthresh {
    u8 lbits;
    u8 rbits;
};
static_assert(sizeof(XfrmuSpdhthresh) == MINIOS_NET_NETLINK_XFRM_SPD_HTHRESH_BYTES);

struct XfrmAddressFilter {
    XfrmAddress saddr;
    XfrmAddress daddr;
    u16 family;
    u8 splen;
    u8 dplen;
};
static_assert(sizeof(XfrmAddressFilter) == MINIOS_NET_NETLINK_XFRM_ADDRESS_FILTER_BYTES);

struct XfrmUserpolicyDefault {
    u8 in;
    u8 fwd;
    u8 out;
};
static_assert(sizeof(XfrmUserpolicyDefault) == MINIOS_NET_NETLINK_XFRM_POLICY_DEFAULT_BYTES);

struct XfrmAeventId {
    XfrmUsersaId sa_id;
    XfrmAddress saddr;
    u32 flags;
    u32 reqid;
};
static_assert(sizeof(XfrmAeventId) == MINIOS_NET_NETLINK_XFRM_AEVENT_ID_BYTES);

struct XfrmReplayState {
    u32 oseq;
    u32 seq;
    u32 bitmap;
};
static_assert(sizeof(XfrmReplayState) == MINIOS_NET_NETLINK_XFRM_REPLAY_STATE_BYTES);

struct XfrmAlgoHeader {
    char name[MINIOS_NET_NETLINK_XFRM_ALG_NAME_BYTES];
    u32 key_length_bits;
};
static_assert(sizeof(XfrmAlgoHeader) == MINIOS_NET_NETLINK_XFRM_ALGO_HEADER_BYTES);

struct XfrmAlgoAuthHeader {
    char name[MINIOS_NET_NETLINK_XFRM_ALG_NAME_BYTES];
    u32 key_length_bits;
    u32 trunc_length_bits;
};
static_assert(sizeof(XfrmAlgoAuthHeader) == MINIOS_NET_NETLINK_XFRM_ALGO_AUTH_HEADER_BYTES);

struct XfrmAlgoAeadHeader {
    char name[MINIOS_NET_NETLINK_XFRM_ALG_NAME_BYTES];
    u32 key_length_bits;
    u32 icv_length_bits;
};
static_assert(sizeof(XfrmAlgoAeadHeader) == sizeof(XfrmAlgoAuthHeader));

struct XfrmReplayStateEsnHeader {
    u32 bmp_len;
    u32 oseq;
    u32 seq;
    u32 oseq_hi;
    u32 seq_hi;
    u32 replay_window;
    u32 bmp[MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_BMP_LEN];
};
static_assert(sizeof(XfrmReplayStateEsnHeader) == MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_BYTES);

struct NetlinkMessage {
    lib::ListHead link{};
    usize length = 0;
    u8 data[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};

    NetlinkMessage() { this->link.init(); }
};

struct NetlinkSocket {
    sync::IrqSpinLock lock;
    sched::WaitQueueHead wq;
    lib::ListHead queue{};
    lib::ListHead registry_link{};
    usize queued = 0;
    u32 pid = 0;
    u32 groups = 0;
    bool bound = false;

    NetlinkSocket() {
        this->queue.init();
        this->registry_link.init();
        this->wq.init("xfrmnl");
    }
};

sync::IrqSpinLock g_netlink_xfrm_registry_lock;
lib::ListHead g_netlink_xfrm_sockets;

lib::Atomic<u32> g_netlink_port_id{MINIOS_NET_NETLINK_XFRM_PORT_ID_BASE};

u16 swap16(u16 value) {
    return static_cast<u16>((value >> 8U) | (value << 8U));
}

u16 read_le16(const void* data) {
    u16 value = 0;
    memcpy(&value, data, sizeof(value));
    return value;
}

u32 read_le32(const void* data) {
    u32 value = 0;
    memcpy(&value, data, sizeof(value));
    return value;
}

constexpr usize align_up(usize length) {
    return (length + MINIOS_NET_NETLINK_XFRM_ALIGN_BYTES - 1) & ~(MINIOS_NET_NETLINK_XFRM_ALIGN_BYTES - 1);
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

bool append_raw_attr(u8* buffer, usize capacity, usize& used, u16 type, const void* payload, usize length) {
    if (used + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES > capacity) {
        return false;
    }
    NetlinkAttr attr{};
    attr.length = static_cast<u16>(MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES + length);
    attr.type = type;
    if (!append_bytes(buffer, capacity, used, &attr, sizeof(attr))) {
        return false;
    }
    return append_bytes(buffer, capacity, used, payload, length);
}

bool mark_wire_valid(const XfrmMark& mark) {
    return (mark.value & mark.mask) == mark.value;
}

bool parse_mark_attr(const u8* payload, usize length, IpsecMark& out) {
    if (length < sizeof(XfrmMark)) {
        return false;
    }
    XfrmMark mark{};
    memcpy(&mark, payload, sizeof(mark));
    if (!mark_wire_valid(mark)) {
        return false;
    }
    out = {};
    out.value = mark.value;
    out.mask = mark.mask;
    return true;
}

bool parse_encap_attr(const u8* payload, usize length, IpsecEncapTemplate& out) {
    if (length < sizeof(XfrmEncapTmpl)) {
        return false;
    }
    XfrmEncapTmpl encap{};
    memcpy(&encap, payload, sizeof(encap));
    if (encap.encap_type != MINIOS_NET_IPSEC_ENCAP_TYPE_UDP_ESPINUDP) {
        return false;
    }
    out = {};
    out.present = true;
    out.type = encap.encap_type;
    out.source_port = swap16(encap.encap_sport);
    out.destination_port = swap16(encap.encap_dport);
    memcpy(out.original_address, encap.encap_oa.bytes, sizeof(out.original_address));
    return true;
}

bool parse_sec_ctx_attr(const u8* payload, usize length, IpsecSecCtx& out) {
    if (length < sizeof(XfrmUserSecCtx)) {
        return false;
    }
    XfrmUserSecCtx context{};
    memcpy(&context, payload, sizeof(context));
    if (context.len > length) {
        return false;
    }
    if (context.len != sizeof(context) + context.ctx_len) {
        return false;
    }
    if (context.ctx_len > MINIOS_NET_IPSEC_SEC_CTX_MAX_BYTES) {
        return false;
    }
    out = {};
    out.present = true;
    out.algorithm = context.ctx_alg;
    out.doi = context.ctx_doi;
    out.length = static_cast<u8>(context.ctx_len);
    memcpy(out.data, payload + sizeof(context), context.ctx_len);
    return true;
}

bool append_mark_attr(u8* buffer, usize capacity, usize& used, const IpsecMark& mark) {
    if ((mark.value | mark.mask) == 0) {
        return true;
    }
    XfrmMark wire{};
    wire.value = mark.value;
    wire.mask = mark.mask;
    return append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_MARK, &wire, sizeof(wire));
}

bool append_encap_attr(u8* buffer, usize capacity, usize& used, const IpsecEncapTemplate& encap) {
    if (!encap.present) {
        return true;
    }
    XfrmEncapTmpl wire{};
    wire.encap_type = encap.type;
    wire.encap_sport = swap16(encap.source_port);
    wire.encap_dport = swap16(encap.destination_port);
    memcpy(wire.encap_oa.bytes, encap.original_address, sizeof(wire.encap_oa.bytes));
    return append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_ENCAP, &wire, sizeof(wire));
}

bool append_sec_ctx_attr(u8* buffer, usize capacity, usize& used, const IpsecSecCtx& context) {
    if (!context.present) {
        return true;
    }
    u8 payload[MINIOS_NET_NETLINK_XFRM_SEC_CTX_HEADER_BYTES + MINIOS_NET_IPSEC_SEC_CTX_MAX_BYTES]{};
    XfrmUserSecCtx header{};
    header.len = static_cast<u16>(MINIOS_NET_NETLINK_XFRM_SEC_CTX_HEADER_BYTES + context.length);
    header.exttype = MINIOS_NET_NETLINK_XFRM_XFRMA_SEC_CTX;
    header.ctx_alg = context.algorithm;
    header.ctx_doi = context.doi;
    header.ctx_len = context.length;
    memcpy(payload, &header, sizeof(header));
    memcpy(payload + sizeof(header), context.data, context.length);
    return append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SEC_CTX, payload, header.len);
}

bool append_set_mark_attrs(u8* buffer, usize capacity, usize& used, const IpsecMark& mark) {
    if ((mark.value | mark.mask) == 0) {
        return true;
    }
    const u32 value = mark.value;
    const u32 mask = mark.mask;
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SET_MARK, &value, sizeof(value))) {
        return false;
    }
    return append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SET_MARK_MASK, &mask, sizeof(mask));
}

i64 parse_mark_only_attributes(const u8* data, usize length, IpsecMark& mark, bool& mark_present) {
    usize offset = 0;
    while (offset < length) {
        if (length - offset < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES) {
            return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
        }
        const auto* const current = data + offset;
        const auto attribute_length = static_cast<usize>(read_le16(current));
        const auto attribute_type =
            static_cast<u16>(read_le16(current + 2)) & static_cast<u16>(MINIOS_NET_NETLINK_XFRM_ATTR_TYPE_MASK);
        if (attribute_length < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES || attribute_length > length - offset) {
            return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
        }
        const auto* const payload = current + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        const auto payload_length = attribute_length - MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        if (attribute_type != MINIOS_NET_NETLINK_XFRM_XFRMA_MARK) {
            return MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP;
        }
        if (mark_present || !parse_mark_attr(payload, payload_length, mark)) {
            return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
        }
        mark_present = true;
        offset += align_up(attribute_length);
    }
    if (offset != length) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
    }
    return 0;
}

i64 parse_policy_lookup_attributes(const u8* data, usize length, IpsecMark& mark, bool& mark_present,
                                   IpsecSecCtx& sec_ctx, bool& sec_ctx_present) {
    usize offset = 0;
    while (offset < length) {
        if (length - offset < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES) {
            return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
        }
        const auto* const current = data + offset;
        const auto attribute_length = static_cast<usize>(read_le16(current));
        const auto attribute_type =
            static_cast<u16>(read_le16(current + 2)) & static_cast<u16>(MINIOS_NET_NETLINK_XFRM_ATTR_TYPE_MASK);
        if (attribute_length < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES || attribute_length > length - offset) {
            return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
        }
        const auto* const payload = current + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        const auto payload_length = attribute_length - MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_MARK) {
            if (mark_present || !parse_mark_attr(payload, payload_length, mark)) {
                return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
            }
            mark_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SEC_CTX) {
            if (sec_ctx_present || !parse_sec_ctx_attr(payload, payload_length, sec_ctx)) {
                return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
            }
            sec_ctx_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_POLICY_TYPE) {
            if (payload_length < 1 || payload[0] != 0) {
                return MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP;
            }
        } else {
            return MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP;
        }
        offset += align_up(attribute_length);
    }
    if (offset != length) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
    }
    return 0;
}

bool name_equals(const char* stored, usize stored_capacity, const char* expected) {
    usize length = 0;
    while (length < stored_capacity && stored[length] != '\0') {
        ++length;
    }
    if (length == stored_capacity) {
        return false;
    }
    const auto expected_length = strlen(expected);
    if (length != expected_length) {
        return false;
    }
    return memcmp(stored, expected, length) == 0;
}

bool current_has_admin() {
    auto* const task = sched::current();
    if (!task) {
        return false;
    }
    if (!task->process) {
        return false;
    }
    return proc::userns::capable(task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
}

bool enqueue_message(NetlinkSocket& socket, const u8* data, usize length) {
    if (!length || length > MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES) {
        return false;
    }
    auto* const message = new NetlinkMessage();
    if (!message) {
        return false;
    }
    message->length = length;
    memcpy(message->data, data, length);
    bool queued = false;
    {
        sync::IrqLockGuard guard(socket.lock);
        if (socket.queued < MINIOS_NET_NETLINK_XFRM_QUEUE_LIMIT) {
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

bool emit_error(NetlinkSocket& socket, const NetlinkHeader& request, i32 error) {
    u8 buffer[align_up(sizeof(NetlinkHeader) + sizeof(NetlinkError))]{};
    usize used = 0;
    const auto total = sizeof(NetlinkHeader) + sizeof(NetlinkError);
    NetlinkHeader header{};
    header.length = static_cast<u32>(total);
    header.type = MINIOS_NET_NETLINK_XFRM_NLMSG_ERROR;
    header.flags = 0;
    header.sequence = request.sequence;
    header.pid = 0;
    NetlinkError body{};
    body.error = error;
    body.message = request;
    if (!append_bytes(buffer, sizeof(buffer), used, &header, sizeof(header))) {
        return false;
    }
    if (!append_bytes(buffer, sizeof(buffer), used, &body, sizeof(body))) {
        return false;
    }
    return enqueue_message(socket, buffer, used);
}

bool emit_ack(NetlinkSocket& socket, const NetlinkHeader& request) {
    return emit_error(socket, request, 0);
}

bool emit_done(NetlinkSocket& socket, const NetlinkHeader& request) {
    u8 buffer[align_up(sizeof(NetlinkHeader) + MINIOS_NET_NETLINK_XFRM_DONE_PAYLOAD_BYTES)]{};
    usize used = 0;
    NetlinkHeader header{};
    header.length = static_cast<u32>(sizeof(NetlinkHeader) + MINIOS_NET_NETLINK_XFRM_DONE_PAYLOAD_BYTES);
    header.type = MINIOS_NET_NETLINK_XFRM_NLMSG_DONE;
    header.flags = MINIOS_NET_NETLINK_XFRM_NLM_F_MULTI;
    header.sequence = request.sequence;
    header.pid = 0;
    const u32 done_value = 0;
    if (!append_bytes(buffer, sizeof(buffer), used, &header, sizeof(header))) {
        return false;
    }
    if (!append_bytes(buffer, sizeof(buffer), used, &done_value, sizeof(done_value))) {
        return false;
    }
    return enqueue_message(socket, buffer, used);
}

void fill_user_selector(const IpsecSelector& input, u8 fallback_family, XfrmSelector& out);

void fill_user_sa_info(XfrmUsersaInfo& info, const IpsecStateSnapshot& state) {
    info = {};
    fill_user_selector(state.selector, state.family, info.sel);
    info.id.spi = lib::bswap32(state.spi);
    info.id.proto = state.protocol;
    copy_to_xfrm_address(state.family, state.destination, info.id.daddr);
    const u8* const source = state.mode == MINIOS_NET_IPSEC_MODE_TUNNEL ? state.tunnel_source : state.source;
    copy_to_xfrm_address(state.family, source, info.saddr);
    info.lft.soft_byte_limit = state.soft_byte_limit;
    info.lft.hard_byte_limit = state.hard_byte_limit;
    info.lft.soft_packet_limit = state.soft_packet_limit;
    info.lft.hard_packet_limit = state.hard_packet_limit;
    info.lft.soft_add_expires_seconds = state.soft_add_expires_seconds;
    info.lft.hard_add_expires_seconds = state.hard_add_expires_seconds;
    info.lft.soft_use_expires_seconds = state.soft_use_expires_seconds;
    info.lft.hard_use_expires_seconds = state.hard_use_expires_seconds;
    info.curlft.bytes = state.current_bytes;
    info.curlft.packets = state.current_packets;
    info.curlft.add_time = state.add_time_seconds;
    info.curlft.use_time = state.use_time_seconds;
    info.reqid = state.reqid;
    info.family = ipsec_family_to_xfrm(state.family);
    info.mode = state.mode;
    info.replay_window = static_cast<u8>(MINIOS_NET_NETLINK_XFRM_REPLAY_WINDOW_MAX);
    if (state.esn) {
        info.flags = MINIOS_NET_NETLINK_XFRM_STATE_ESN;
    }
}

bool build_state_message(const IpsecStateSnapshot& state, u16 type, u16 flags, u32 sequence, u8* buffer, usize capacity,
                         usize& length) {
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    XfrmUsersaInfo info{};
    fill_user_sa_info(info, state);
    if (!append_bytes(buffer, capacity, used, &info, sizeof(info))) {
        return false;
    }
    if (state.auth_key_length) {
        XfrmAlgoAuthHeader auth{};
        const auto* const auth_name = auth_algorithm_name(state.auth_algorithm);
        memcpy(auth.name, auth_name, strlen(auth_name));
        auth.key_length_bits = static_cast<u32>(state.auth_key_length) * MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
        auth.trunc_length_bits = static_cast<u32>(state.auth_trunc_length) * MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
        const auto payload_length = sizeof(auth) + state.auth_key_length;
        if (used + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES + payload_length > capacity) {
            return false;
        }
        u8 payload[MINIOS_NET_NETLINK_XFRM_ALGO_AUTH_HEADER_BYTES + MINIOS_NET_IPSEC_KEY_MAX_BYTES]{};
        memcpy(payload, &auth, sizeof(auth));
        memcpy(payload + sizeof(auth), state.auth_key, state.auth_key_length);
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_AUTH_TRUNC, payload,
                             payload_length)) {
            return false;
        }
    }
    if (state.crypt_key_length && state.cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM) {
        XfrmAlgoAeadHeader aead{};
        memcpy(aead.name, MINIOS_NET_NETLINK_XFRM_GCM_NAME, sizeof(MINIOS_NET_NETLINK_XFRM_GCM_NAME));
        aead.key_length_bits = state.crypt_key_length * MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
        aead.icv_length_bits = state.auth_trunc_length * MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
        u8 payload[sizeof(aead) + MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES]{};
        memcpy(payload, &aead, sizeof(aead));
        memcpy(payload + sizeof(aead), state.crypt_key, state.crypt_key_length);
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_AEAD, payload,
                             sizeof(aead) + state.crypt_key_length)) {
            return false;
        }
    } else if (state.crypt_key_length) {
        XfrmAlgoHeader crypt{};
        const auto* const name = state.cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CTR
                                     ? MINIOS_NET_NETLINK_XFRM_CTR_NAME
                                     : MINIOS_NET_NETLINK_XFRM_CRYPT_NAME;
        memcpy(crypt.name, name, strlen(name));
        crypt.key_length_bits = static_cast<u32>(state.crypt_key_length) * MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
        u8 payload[MINIOS_NET_NETLINK_XFRM_ALGO_HEADER_BYTES + MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES]{};
        memcpy(payload, &crypt, sizeof(crypt));
        memcpy(payload + sizeof(crypt), state.crypt_key, state.crypt_key_length);
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_CRYPT, payload,
                             sizeof(crypt) + state.crypt_key_length)) {
            return false;
        }
    }
    if (state.esn) {
        XfrmReplayStateEsnHeader esn{};
        esn.bmp_len = MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_BMP_LEN;
        esn.replay_window = MINIOS_NET_NETLINK_XFRM_REPLAY_WINDOW_MAX;
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_REPLAY_ESN_VAL, &esn, sizeof(esn))) {
            return false;
        }
    }
    if (state.extra_flags != 0) {
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SA_EXTRA_FLAGS, &state.extra_flags,
                             sizeof(state.extra_flags))) {
            return false;
        }
    }
    if (!append_encap_attr(buffer, capacity, used, state.encap)) {
        return false;
    }
    if (!append_mark_attr(buffer, capacity, used, state.mark)) {
        return false;
    }
    if (!append_set_mark_attrs(buffer, capacity, used, state.set_mark)) {
        return false;
    }
    if (!append_sec_ctx_attr(buffer, capacity, used, state.sec_ctx)) {
        return false;
    }
    if (state.mapping_maxage != 0) {
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_MTIMER_THRESH, &state.mapping_maxage,
                             sizeof(state.mapping_maxage))) {
            return false;
        }
    }
    if (state.nat_keepalive_interval != 0) {
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_NAT_KEEPALIVE_INTERVAL,
                             &state.nat_keepalive_interval, sizeof(state.nat_keepalive_interval))) {
            return false;
        }
    }
    if (state.sa_dir != MINIOS_NET_IPSEC_SA_DIR_UNSPEC) {
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SA_DIR, &state.sa_dir,
                             sizeof(state.sa_dir))) {
            return false;
        }
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = type;
    header.flags = flags;
    header.sequence = sequence;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

void fill_selector(const IpsecPolicySnapshot& policy, XfrmSelector& sel) {
    sel = {};
    copy_to_xfrm_address(policy.family, policy.destination, sel.daddr);
    copy_to_xfrm_address(policy.family, policy.source, sel.saddr);
    if (policy.destination_port) {
        sel.dport = swap16(policy.destination_port);
        sel.dport_mask = MINIOS_NET_NETLINK_XFRM_PORT_MASK_EXACT;
    }
    if (policy.source_port) {
        sel.sport = swap16(policy.source_port);
        sel.sport_mask = MINIOS_NET_NETLINK_XFRM_PORT_MASK_EXACT;
    }
    sel.family = ipsec_family_to_xfrm(policy.family);
    sel.prefixlen_d = policy.destination_prefix;
    sel.prefixlen_s = policy.source_prefix;
    sel.proto = policy.protocol;
}

bool policy_direction_from_xfrm(u8 direction, u8& out) {
    if (direction == MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_IN) {
        out = MINIOS_NET_IPSEC_POLICY_DIRECTION_IN;
        return true;
    }
    if (direction == MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_OUT) {
        out = MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT;
        return true;
    }
    if (direction == MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_FWD) {
        out = MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD;
        return true;
    }
    return false;
}

u8 policy_direction_to_xfrm(u8 direction) {
    if (direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_IN) {
        return MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_IN;
    }
    if (direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD) {
        return MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_FWD;
    }
    return MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_OUT;
}

void fill_policy_info(const IpsecPolicySnapshot& policy, u32 index, XfrmUserpolicyInfo& info) {
    info = {};
    fill_selector(policy, info.sel);
    info.lft.soft_byte_limit = policy.soft_byte_limit;
    info.lft.hard_byte_limit = policy.hard_byte_limit;
    info.lft.soft_packet_limit = policy.soft_packet_limit;
    info.lft.hard_packet_limit = policy.hard_packet_limit;
    info.lft.soft_add_expires_seconds = policy.soft_add_expires_seconds;
    info.lft.hard_add_expires_seconds = policy.hard_add_expires_seconds;
    info.lft.soft_use_expires_seconds = policy.soft_use_expires_seconds;
    info.lft.hard_use_expires_seconds = policy.hard_use_expires_seconds;
    info.curlft.bytes = policy.current_bytes;
    info.curlft.packets = policy.current_packets;
    info.curlft.add_time = policy.add_time_seconds;
    info.curlft.use_time = policy.use_time_seconds;
    info.priority = policy.priority;
    info.index = index;
    info.dir = policy_direction_to_xfrm(policy.direction);
    if (policy.action == MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK) {
        info.action = MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_BLOCK;
    } else {
        info.action = MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_ALLOW;
    }
    info.share = MINIOS_NET_NETLINK_XFRM_SHARE_ANY;
}

bool append_policy_template_attr(u8* buffer, usize capacity, usize& used, const IpsecPolicySnapshot& policy) {
    if (policy.action != MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC) {
        return true;
    }
    if (policy.template_count == 0 || policy.template_count > MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES) {
        return false;
    }
    XfrmUserTmpl templates[MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES]{};
    for (usize i = 0; i < policy.template_count; ++i) {
        const auto& entry = policy.templates[i];
        auto& tmpl = templates[i];
        const bool missing_source = template_addresses_are_zero(entry.source);
        const bool missing_destination = template_addresses_are_zero(entry.destination);
        const u8* const source = missing_source ? policy.source : entry.source;
        const u8* const destination = missing_destination ? policy.destination : entry.destination;
        copy_to_xfrm_address(policy.family, destination, tmpl.id.daddr);
        tmpl.id.spi = lib::bswap32(entry.spi);
        tmpl.id.proto = entry.protocol;
        tmpl.family = ipsec_family_to_xfrm(policy.family);
        copy_to_xfrm_address(policy.family, source, tmpl.saddr);
        tmpl.reqid = entry.reqid;
        tmpl.mode = entry.mode == MINIOS_NET_IPSEC_MODE_TUNNEL ? MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL
                                                               : MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TRANSPORT;
        tmpl.share = MINIOS_NET_NETLINK_XFRM_SHARE_ANY;
        tmpl.aalgos = MINIOS_NET_NETLINK_XFRM_ALGO_MASK_ALL;
        tmpl.ealgos = MINIOS_NET_NETLINK_XFRM_ALGO_MASK_ALL;
        tmpl.calgos = MINIOS_NET_NETLINK_XFRM_ALGO_MASK_ALL;
    }
    return append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_TMPL, &templates[0],
                           sizeof(XfrmUserTmpl) * policy.template_count);
}

bool build_policy_message(const IpsecPolicySnapshot& policy, usize slot, u16 type, u16 flags, u32 sequence, u8* buffer,
                          usize capacity, usize& length) {
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    XfrmUserpolicyInfo info{};
    fill_policy_info(policy, static_cast<u32>(slot + 1), info);
    if (!append_bytes(buffer, capacity, used, &info, sizeof(info))) {
        return false;
    }
    if (!append_policy_template_attr(buffer, capacity, used, policy)) {
        return false;
    }
    if (!append_mark_attr(buffer, capacity, used, policy.mark)) {
        return false;
    }
    if (!append_sec_ctx_attr(buffer, capacity, used, policy.sec_ctx)) {
        return false;
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = type;
    header.flags = flags;
    header.sequence = sequence;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

bool build_policy_expire_message(const IpsecPolicySnapshot& policy, usize slot, bool hard, u8* buffer, usize capacity,
                                 usize& length) {
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    XfrmUserpolicyExpire expire{};
    fill_policy_info(policy, static_cast<u32>(slot + 1), expire.pol);
    expire.hard = hard ? 1 : 0;
    if (!append_bytes(buffer, capacity, used, &expire, sizeof(expire))) {
        return false;
    }
    if (!append_policy_template_attr(buffer, capacity, used, policy)) {
        return false;
    }
    if (!append_sec_ctx_attr(buffer, capacity, used, policy.sec_ctx)) {
        return false;
    }
    XfrmUserpolicyType policy_type{};
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_POLICY_TYPE, &policy_type,
                         sizeof(policy_type))) {
        return false;
    }
    if (!append_mark_attr(buffer, capacity, used, policy.mark)) {
        return false;
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = MINIOS_NET_NETLINK_XFRM_MSG_POLEXPIRE;
    header.flags = 0;
    header.sequence = 0;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

bool build_mapping_message(const IpsecMappingEvent& event, u8* buffer, usize capacity, usize& length) {
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    XfrmUserMapping mapping{};
    copy_to_xfrm_address(event.family, event.destination, mapping.id.daddr);
    mapping.id.spi = lib::bswap32(event.spi);
    mapping.id.family = ipsec_family_to_xfrm(event.family);
    mapping.id.proto = event.protocol;
    mapping.reqid = event.reqid;
    copy_to_xfrm_address(event.family, event.old_source, mapping.old_saddr);
    copy_to_xfrm_address(event.family, event.new_source, mapping.new_saddr);
    mapping.old_sport = swap16(event.old_source_port);
    mapping.new_sport = swap16(event.new_source_port);
    if (!append_bytes(buffer, capacity, used, &mapping, sizeof(mapping))) {
        return false;
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = MINIOS_NET_NETLINK_XFRM_MSG_MAPPING;
    header.flags = 0;
    header.sequence = 0;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

bool broadcast_mapping(const IpsecMappingEvent& event) {
    if (event.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return false;
    }
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_mapping_message(event, buffer, sizeof(buffer), length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_netlink_xfrm_registry_lock);
    for (auto* node = g_netlink_xfrm_sockets.next; node != &g_netlink_xfrm_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &NetlinkSocket::registry_link);
        if ((socket->groups & MINIOS_NET_NETLINK_XFRM_GROUP_MAPPING) == 0) {
            continue;
        }
        if (enqueue_message(*socket, buffer, length)) {
            delivered = true;
        }
    }
    return delivered;
}

bool broadcast_policy_expire(const IpsecPolicySnapshot& policy, usize slot, bool hard) {
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_policy_expire_message(policy, slot, hard, buffer, sizeof(buffer), length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_netlink_xfrm_registry_lock);
    for (auto* node = g_netlink_xfrm_sockets.next; node != &g_netlink_xfrm_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &NetlinkSocket::registry_link);
        if ((socket->groups & MINIOS_NET_NETLINK_XFRM_GROUP_EXPIRE) == 0) {
            continue;
        }
        if (enqueue_message(*socket, buffer, length)) {
            delivered = true;
        }
    }
    return delivered;
}

bool build_acquire_message(const IpsecPolicySnapshot& policy, u8* buffer, usize capacity, usize& length) {
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    XfrmUserAcquire acquire{};
    const u8* destination = policy.destination;
    const u8* source = policy.source;
    u8 protocol = 0;
    if (policy.template_count != 0) {
        const auto& entry = policy.templates[0];
        protocol = entry.protocol;
        if (!template_addresses_are_zero(entry.destination)) {
            destination = entry.destination;
        }
        if (!template_addresses_are_zero(entry.source)) {
            source = entry.source;
        }
    }
    copy_to_xfrm_address(policy.family, destination, acquire.id.daddr);
    acquire.id.proto = protocol;
    copy_to_xfrm_address(policy.family, source, acquire.saddr);
    fill_selector(policy, acquire.sel);
    fill_policy_info(policy, 0, acquire.policy);
    acquire.aalgos = MINIOS_NET_NETLINK_XFRM_ALGO_MASK_ALL;
    acquire.ealgos = MINIOS_NET_NETLINK_XFRM_ALGO_MASK_ALL;
    acquire.calgos = MINIOS_NET_NETLINK_XFRM_ALGO_MASK_ALL;
    if (!append_bytes(buffer, capacity, used, &acquire, sizeof(acquire))) {
        return false;
    }
    if (!append_sec_ctx_attr(buffer, capacity, used, policy.sec_ctx)) {
        return false;
    }
    if (!append_mark_attr(buffer, capacity, used, policy.mark)) {
        return false;
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = MINIOS_NET_NETLINK_XFRM_MSG_ACQUIRE;
    header.flags = 0;
    header.sequence = 0;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

bool build_expire_message(const IpsecStateSnapshot& state, bool hard, u8* buffer, usize capacity, usize& length) {
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    XfrmUserExpire expire{};
    fill_user_sa_info(expire.state, state);
    expire.hard = hard ? 1 : 0;
    if (!append_bytes(buffer, capacity, used, &expire, sizeof(expire))) {
        return false;
    }
    if (!append_mark_attr(buffer, capacity, used, state.mark)) {
        return false;
    }
    if (state.sa_dir != MINIOS_NET_IPSEC_SA_DIR_UNSPEC) {
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SA_DIR, &state.sa_dir,
                             sizeof(state.sa_dir))) {
            return false;
        }
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = MINIOS_NET_NETLINK_XFRM_MSG_EXPIRE;
    header.flags = 0;
    header.sequence = 0;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

void fill_lifetime_cur(const IpsecStateSnapshot& state, XfrmLifetimeCur& cur) {
    cur = {};
    cur.bytes = state.current_bytes;
    cur.packets = state.current_packets;
    cur.add_time = state.add_time_seconds;
    cur.use_time = state.use_time_seconds;
}

bool append_aevent_attrs(u8* buffer, usize capacity, usize& used, const IpsecStateSnapshot& state, u32 flags) {
    XfrmLifetimeCur cur{};
    fill_lifetime_cur(state, cur);
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_LTIME_VAL, &cur, sizeof(cur))) {
        return false;
    }
    XfrmReplayState replay{};
    replay.oseq = state.replay_oseq;
    replay.seq = state.replay_seq;
    replay.bitmap = state.replay_bitmap;
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_REPLAY_VAL, &replay, sizeof(replay))) {
        return false;
    }
    if ((flags & MINIOS_NET_NETLINK_XFRM_AE_RTHR) != 0) {
        const auto threshold = state.replay_threshold;
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_REPLAY_THRESH, &threshold,
                             sizeof(threshold))) {
            return false;
        }
    }
    if ((flags & MINIOS_NET_NETLINK_XFRM_AE_ETHR) != 0) {
        const auto threshold = state.event_timer_threshold;
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_ETIMER_THRESH, &threshold,
                             sizeof(threshold))) {
            return false;
        }
    }
    if (!append_mark_attr(buffer, capacity, used, state.mark)) {
        return false;
    }
    if (state.sa_dir != MINIOS_NET_IPSEC_SA_DIR_UNSPEC) {
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SA_DIR, &state.sa_dir,
                             sizeof(state.sa_dir))) {
            return false;
        }
    }
    return true;
}

bool build_aevent_message(const XfrmAeventId& id, const IpsecStateSnapshot& state, u32 header_flags, u32 sequence,
                          u8* buffer, usize capacity, usize& length) {
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    if (!append_bytes(buffer, capacity, used, &id, sizeof(id))) {
        return false;
    }
    if (!append_aevent_attrs(buffer, capacity, used, state, id.flags)) {
        return false;
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = MINIOS_NET_NETLINK_XFRM_MSG_NEWAE;
    header.flags = static_cast<u16>(header_flags);
    header.sequence = sequence;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

bool broadcast_aevent(const IpsecStateSnapshot& state, u32 flags) {
    XfrmAeventId event{};
    copy_to_xfrm_address(state.family, state.destination, event.sa_id.daddr);
    event.sa_id.spi = lib::bswap32(state.spi);
    event.sa_id.family = ipsec_family_to_xfrm(state.family);
    event.sa_id.proto = state.protocol;
    const u8* source = state.mode == MINIOS_NET_IPSEC_MODE_TUNNEL ? state.tunnel_source : state.source;
    copy_to_xfrm_address(state.family, source, event.saddr);
    event.flags = flags;
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_aevent_message(event, state, 0, 0, buffer, sizeof(buffer), length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_netlink_xfrm_registry_lock);
    for (auto* node = g_netlink_xfrm_sockets.next; node != &g_netlink_xfrm_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &NetlinkSocket::registry_link);
        if ((socket->groups & MINIOS_NET_NETLINK_XFRM_GROUP_AEVENTS) == 0) {
            continue;
        }
        if (enqueue_message(*socket, buffer, length)) {
            delivered = true;
        }
    }
    return delivered;
}

void fill_user_migrate_entry(u8 family, const IpsecMigrateBundle& bundle, XfrmUserMigrate& out) {
    out = {};
    copy_to_xfrm_address(family, bundle.old_destination, out.old_daddr);
    copy_to_xfrm_address(family, bundle.old_source, out.old_saddr);
    copy_to_xfrm_address(family, bundle.new_destination, out.new_daddr);
    copy_to_xfrm_address(family, bundle.new_source, out.new_saddr);
    out.proto = bundle.protocol;
    out.mode = bundle.mode == MINIOS_NET_IPSEC_MODE_TUNNEL ? MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL
                                                           : MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TRANSPORT;
    out.reserved = 0;
    out.reqid = bundle.reqid;
    out.old_family = ipsec_family_to_xfrm(family);
    out.new_family = ipsec_family_to_xfrm(family);
}

bool build_migrate_event(const XfrmUserpolicyId& policy_id, const IpsecMigrateRequest& request,
                         const XfrmUserKmaddress* kmaddress, bool has_kmaddress, u8* buffer, usize capacity,
                         usize& length) {
    if (request.bundle_count == 0 || request.bundle_count > MINIOS_NET_IPSEC_MIGRATE_MAX_BUNDLES) {
        return false;
    }
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    XfrmUserpolicyId id = policy_id;
    id.index = 0;
    if (!append_bytes(buffer, capacity, used, &id, sizeof(id))) {
        return false;
    }
    if (has_kmaddress && kmaddress) {
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_KMADDRESS, kmaddress,
                             sizeof(*kmaddress))) {
            return false;
        }
    }
    XfrmUserpolicyType policy_type{};
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_POLICY_TYPE, &policy_type,
                         sizeof(policy_type))) {
        return false;
    }
    for (usize i = 0; i < request.bundle_count; ++i) {
        XfrmUserMigrate entry{};
        fill_user_migrate_entry(request.family, request.bundles[i], entry);
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_MIGRATE, &entry, sizeof(entry))) {
            return false;
        }
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = MINIOS_NET_NETLINK_XFRM_MSG_MIGRATE;
    header.flags = 0;
    header.sequence = 0;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

bool broadcast_migrate(const XfrmUserpolicyId& policy_id, const IpsecMigrateRequest& request,
                       const XfrmUserKmaddress* kmaddress, bool has_kmaddress) {
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_migrate_event(policy_id, request, kmaddress, has_kmaddress, buffer, sizeof(buffer), length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_netlink_xfrm_registry_lock);
    for (auto* node = g_netlink_xfrm_sockets.next; node != &g_netlink_xfrm_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &NetlinkSocket::registry_link);
        if ((socket->groups & MINIOS_NET_NETLINK_XFRM_GROUP_MIGRATE) == 0) {
            continue;
        }
        if (enqueue_message(*socket, buffer, length)) {
            delivered = true;
        }
    }
    return delivered;
}

bool build_migrate_state_event(const XfrmUserMigrateState& entry, const IpsecStateSnapshot& state,
                               bool mark_attr_present, bool encap_attr_present, u32 sequence, u8* buffer,
                               usize capacity, usize& length) {
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    if (!append_bytes(buffer, capacity, used, &entry, sizeof(entry))) {
        return false;
    }
    if (state.encap.present) {
        if (!append_encap_attr(buffer, capacity, used, state.encap)) {
            return false;
        }
    } else if (encap_attr_present) {
        XfrmEncapTmpl removed{};
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_ENCAP, &removed, sizeof(removed))) {
            return false;
        }
    }
    if (mark_attr_present) {
        XfrmMark wire{};
        wire.value = state.mark.value;
        wire.mask = state.mark.mask;
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_MARK, &wire, sizeof(wire))) {
            return false;
        }
    }
    if (!append_set_mark_attrs(buffer, capacity, used, state.set_mark)) {
        return false;
    }
    if (state.mapping_maxage != 0) {
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_MTIMER_THRESH, &state.mapping_maxage,
                             sizeof(state.mapping_maxage))) {
            return false;
        }
    }
    if (state.nat_keepalive_interval != 0) {
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_NAT_KEEPALIVE_INTERVAL,
                             &state.nat_keepalive_interval, sizeof(state.nat_keepalive_interval))) {
            return false;
        }
    }
    if (state.sa_dir != MINIOS_NET_IPSEC_SA_DIR_UNSPEC) {
        if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SA_DIR, &state.sa_dir,
                             sizeof(state.sa_dir))) {
            return false;
        }
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = MINIOS_NET_NETLINK_XFRM_MSG_MIGRATE_STATE;
    header.flags = 0;
    header.sequence = sequence;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

bool broadcast_migrate_state(const XfrmUserMigrateState& entry, const IpsecStateSnapshot& state, bool mark_attr_present,
                             bool encap_attr_present, u32 sequence) {
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_migrate_state_event(entry, state, mark_attr_present, encap_attr_present, sequence, buffer,
                                   sizeof(buffer), length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_netlink_xfrm_registry_lock);
    for (auto* node = g_netlink_xfrm_sockets.next; node != &g_netlink_xfrm_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &NetlinkSocket::registry_link);
        if ((socket->groups & MINIOS_NET_NETLINK_XFRM_GROUP_MIGRATE) == 0) {
            continue;
        }
        if (enqueue_message(*socket, buffer, length)) {
            delivered = true;
        }
    }
    return delivered;
}

bool parse_port(const u16* port_value, u16 mask, u16& out) {
    if (mask == MINIOS_NET_NETLINK_XFRM_PORT_MASK_ANY) {
        out = 0;
        return true;
    }
    if (mask != MINIOS_NET_NETLINK_XFRM_PORT_MASK_EXACT) {
        return false;
    }
    out = swap16(*port_value);
    return true;
}

bool selector_prefixes_valid(u16 xfrm_family, u8 source_prefix, u8 destination_prefix) {
    if (xfrm_family == 0) {
        return true;
    }
    u8 family = 0;
    if (!xfrm_family_to_ipsec(xfrm_family, family)) {
        return false;
    }
    const auto prefix_max = family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV4
                                                                   : MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV6;
    return source_prefix <= prefix_max && destination_prefix <= prefix_max;
}

bool parse_state_selector(const XfrmSelector& input, u8 state_family, IpsecSelector& out) {
    if (input.family != 0) {
        if (!selector_prefixes_valid(input.family, input.prefixlen_s, input.prefixlen_d)) {
            return false;
        }
    }
    out = {};
    u8 effective_family = state_family;
    if (input.family == 0) {
        out.family = state_family;
    } else {
        if (!xfrm_family_to_ipsec(input.family, effective_family)) {
            return false;
        }
        out.family = effective_family;
    }
    if (input.family == 0) {
        const auto prefix_max = state_family == MINIOS_NET_IPSEC_FAMILY_IPV4
                                    ? MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV4
                                    : MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV6;
        if (input.prefixlen_s > prefix_max || input.prefixlen_d > prefix_max) {
            return false;
        }
    }
    copy_xfrm_address(effective_family, input.saddr, out.source);
    copy_xfrm_address(effective_family, input.daddr, out.destination);
    out.source_prefix = input.prefixlen_s;
    out.destination_prefix = input.prefixlen_d;
    out.protocol = input.proto;
    out.source_port = swap16(input.sport);
    out.source_port_mask = swap16(input.sport_mask);
    out.destination_port = swap16(input.dport);
    out.destination_port_mask = swap16(input.dport_mask);
    out.ifindex = input.ifindex;
    out.user = input.user;
    return true;
}

void parse_migrate_state_selector(const XfrmSelector& input, u8 new_family, IpsecSelector& out) {
    out = {};
    u8 effective_family = new_family;
    if (input.family != 0) {
        (void)xfrm_family_to_ipsec(input.family, effective_family);
        (void)xfrm_family_to_ipsec(input.family, out.family);
    }
    copy_xfrm_address(effective_family, input.saddr, out.source);
    copy_xfrm_address(effective_family, input.daddr, out.destination);
    out.source_prefix = input.prefixlen_s;
    out.destination_prefix = input.prefixlen_d;
    out.protocol = input.proto;
    out.source_port = swap16(input.sport);
    out.source_port_mask = swap16(input.sport_mask);
    out.destination_port = swap16(input.dport);
    out.destination_port_mask = swap16(input.dport_mask);
    out.ifindex = input.ifindex;
    out.user = input.user;
}

void fill_user_selector(const IpsecSelector& input, u8 fallback_family, XfrmSelector& out) {
    out = {};
    const auto effective_family = input.family ? input.family : fallback_family;
    if (input.family) {
        out.family = ipsec_family_to_xfrm(input.family);
    }
    copy_to_xfrm_address(effective_family, input.source, out.saddr);
    copy_to_xfrm_address(effective_family, input.destination, out.daddr);
    out.prefixlen_s = input.source_prefix;
    out.prefixlen_d = input.destination_prefix;
    out.proto = input.protocol;
    out.sport = swap16(input.source_port);
    out.sport_mask = swap16(input.source_port_mask);
    out.dport = swap16(input.destination_port);
    out.dport_mask = swap16(input.destination_port_mask);
    out.ifindex = input.ifindex;
    out.user = input.user;
}

bool prefix_matches(const u8* left, const u8* right, u8 bits) {
    const auto full_bytes = static_cast<usize>(bits / 8);
    if (full_bytes && memcmp(left, right, full_bytes) != 0) {
        return false;
    }
    const auto remaining = static_cast<u8>(bits % 8);
    if (remaining == 0) {
        return true;
    }
    const auto mask = static_cast<u8>(0xffU << (8 - remaining));
    return (left[full_bytes] & mask) == (right[full_bytes] & mask);
}

bool state_matches_address_filter(const IpsecStateSnapshot& state, const XfrmAddressFilter& filter, u8 family) {
    if (state.family != family) {
        return false;
    }
    u8 filter_source[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]{};
    u8 filter_destination[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]{};
    copy_xfrm_address(family, filter.saddr, filter_source);
    copy_xfrm_address(family, filter.daddr, filter_destination);
    if (!prefix_matches(filter_source, state.source, filter.splen)) {
        return false;
    }
    return prefix_matches(filter_destination, state.destination, filter.dplen);
}

bool ipsec_mark_equal(const IpsecMark& left, const IpsecMark& right) {
    return left.value == right.value && left.mask == right.mask;
}

bool ipsec_sec_ctx_equal(const IpsecSecCtx& left, const IpsecSecCtx& right) {
    if (left.present != right.present) {
        return false;
    }
    if (!left.present) {
        return true;
    }
    if (left.algorithm != right.algorithm || left.doi != right.doi) {
        return false;
    }
    if (left.length != right.length) {
        return false;
    }
    return memcmp(left.data, right.data, left.length) == 0;
}

bool selector_matches_policy(const XfrmSelector& sel, const IpsecPolicySnapshot& policy, const IpsecMark& mark,
                             const IpsecSecCtx& sec_ctx) {
    if (!ipsec_mark_equal(policy.mark, mark)) {
        return false;
    }
    if (!ipsec_sec_ctx_equal(policy.sec_ctx, sec_ctx)) {
        return false;
    }
    u8 family = 0;
    if (!xfrm_family_to_ipsec(sel.family, family)) {
        return false;
    }
    if (policy.family != family) {
        return false;
    }
    if (sel.prefixlen_s != policy.source_prefix || sel.prefixlen_d != policy.destination_prefix) {
        return false;
    }
    u8 source[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]{};
    u8 destination[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]{};
    copy_xfrm_address(family, sel.saddr, source);
    copy_xfrm_address(family, sel.daddr, destination);
    if (memcmp(source, policy.source, MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES) != 0) {
        return false;
    }
    if (memcmp(destination, policy.destination, MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES) != 0) {
        return false;
    }
    if (sel.proto != policy.protocol) {
        return false;
    }
    u16 sport = 0;
    u16 dport = 0;
    if (!parse_port(&sel.sport, sel.sport_mask, sport)) {
        return false;
    }
    if (!parse_port(&sel.dport, sel.dport_mask, dport)) {
        return false;
    }
    return sport == policy.source_port && dport == policy.destination_port;
}

bool state_exists(u8 family, u8 protocol, const u8 destination[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES], u32 spi,
                  const IpsecMark& mark) {
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++slot) {
        IpsecStateSnapshot snapshot{};
        if (!ipsec_state_snapshot(slot, snapshot)) {
            continue;
        }
        if (snapshot.family != family) {
            continue;
        }
        if (snapshot.protocol != protocol || snapshot.spi != spi) {
            continue;
        }
        if (!ipsec_mark_equal(snapshot.mark, mark)) {
            continue;
        }
        if (memcmp(snapshot.destination, destination, MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES) == 0) {
            return true;
        }
    }
    return false;
}

bool policy_exists(const XfrmSelector& sel, u8 direction, const IpsecMark& mark, const IpsecSecCtx& sec_ctx) {
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++slot) {
        IpsecPolicySnapshot policy{};
        if (!ipsec_policy_snapshot(slot, policy)) {
            continue;
        }
        if (policy.direction != direction) {
            continue;
        }
        if (selector_matches_policy(sel, policy, mark, sec_ctx)) {
            return true;
        }
    }
    return false;
}

const char* auth_algorithm_name(u8 algorithm) {
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384) {
        return MINIOS_NET_NETLINK_XFRM_AUTH_SHA384_NAME;
    }
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA512) {
        return MINIOS_NET_NETLINK_XFRM_AUTH_SHA512_NAME;
    }
    return MINIOS_NET_NETLINK_XFRM_AUTH_SHA256_NAME;
}

usize auth_algorithm_digest_bits(u8 algorithm) {
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384) {
        return MINIOS_NET_IPSEC_AUTH_HMAC_SHA384_BYTES * MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
    }
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA512) {
        return MINIOS_NET_IPSEC_AUTH_HMAC_SHA512_BYTES * MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
    }
    return MINIOS_NET_IPSEC_AUTH_HMAC_SHA256_BYTES * MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
}

bool parse_auth_algorithm_name(const char* name, usize name_capacity, u8& algorithm) {
    if (name_equals(name, name_capacity, MINIOS_NET_NETLINK_XFRM_AUTH_SHA256_NAME)) {
        algorithm = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256;
        return true;
    }
    if (name_equals(name, name_capacity, MINIOS_NET_NETLINK_XFRM_AUTH_SHA384_NAME)) {
        algorithm = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384;
        return true;
    }
    if (name_equals(name, name_capacity, MINIOS_NET_NETLINK_XFRM_AUTH_SHA512_NAME)) {
        algorithm = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA512;
        return true;
    }
    return false;
}

bool parse_auth_attr(const u8* payload, usize length, bool truncated, u8 auth_key[MINIOS_NET_IPSEC_KEY_MAX_BYTES],
                     u8& auth_key_length, u8& auth_trunc_length, u8& auth_algorithm) {
    if (!truncated) {
        if (length < sizeof(XfrmAlgoHeader)) {
            return false;
        }
        XfrmAlgoHeader header{};
        memcpy(&header, payload, sizeof(header));
        if (!parse_auth_algorithm_name(header.name, sizeof(header.name), auth_algorithm)) {
            return false;
        }
        if (header.key_length_bits % MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE) {
            return false;
        }
        const auto key_bytes = header.key_length_bits / MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
        if (key_bytes < 12 || key_bytes > MINIOS_NET_IPSEC_KEY_MAX_BYTES) {
            return false;
        }
        if (length < sizeof(header) + key_bytes) {
            return false;
        }
        auth_key_length = static_cast<u8>(key_bytes);
        auth_trunc_length = static_cast<u8>(MINIOS_NET_NETLINK_XFRM_AUTH_TRUNC_DEFAULT_BITS /
                                            MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE);
        if (auth_trunc_length >
            auth_algorithm_digest_bits(auth_algorithm) / MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE) {
            return false;
        }
        memcpy(auth_key, payload + sizeof(header), key_bytes);
        return true;
    }
    if (length < sizeof(XfrmAlgoAuthHeader)) {
        return false;
    }
    XfrmAlgoAuthHeader header{};
    memcpy(&header, payload, sizeof(header));
    if (!parse_auth_algorithm_name(header.name, sizeof(header.name), auth_algorithm)) {
        return false;
    }
    if (header.key_length_bits % MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE) {
        return false;
    }
    const auto key_bytes = header.key_length_bits / MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
    if (key_bytes < 12 || key_bytes > MINIOS_NET_IPSEC_KEY_MAX_BYTES) {
        return false;
    }
    if (length < sizeof(header) + key_bytes) {
        return false;
    }
    if (header.trunc_length_bits < MINIOS_NET_NETLINK_XFRM_AUTH_TRUNC_MIN_BITS) {
        return false;
    }
    if (header.trunc_length_bits > auth_algorithm_digest_bits(auth_algorithm)) {
        return false;
    }
    if (header.trunc_length_bits % MINIOS_NET_NETLINK_XFRM_AUTH_TRUNC_STEP_BITS) {
        return false;
    }
    auth_key_length = static_cast<u8>(key_bytes);
    auth_trunc_length = static_cast<u8>(header.trunc_length_bits / MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE);
    memcpy(auth_key, payload + sizeof(header), key_bytes);
    return true;
}

bool parse_crypt_attr(const u8* payload, usize length, u8 crypt_key[MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES],
                      u8& crypt_key_length, IpsecCipher& cipher) {
    if (length < sizeof(XfrmAlgoHeader)) {
        return false;
    }
    XfrmAlgoHeader header{};
    memcpy(&header, payload, sizeof(header));
    if (name_equals(header.name, sizeof(header.name), MINIOS_NET_NETLINK_XFRM_CTR_NAME)) {
        cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CTR;
    } else if (!name_equals(header.name, sizeof(header.name), MINIOS_NET_NETLINK_XFRM_CRYPT_NAME)) {
        return false;
    }
    if (header.key_length_bits < MINIOS_NET_NETLINK_XFRM_CRYPT_KEY_MIN_BITS ||
        header.key_length_bits > MINIOS_NET_NETLINK_XFRM_CRYPT_KEY_MAX_BITS) {
        return false;
    }
    if (header.key_length_bits % MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE) {
        return false;
    }
    const auto key_bytes = header.key_length_bits / MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
    if (length < sizeof(header) + key_bytes) {
        return false;
    }
    crypt_key_length = static_cast<u8>(key_bytes);
    memcpy(crypt_key, payload + sizeof(header), key_bytes);
    return true;
}

bool parse_aead_attr(const u8* payload, usize length, u8* key, u8& key_bytes, u8& tag_bytes) {
    XfrmAlgoAeadHeader aead{};
    if (length < sizeof(aead)) {
        return false;
    }
    memcpy(&aead, payload, sizeof(aead));
    if (!name_equals(aead.name, sizeof(aead.name), MINIOS_NET_NETLINK_XFRM_GCM_NAME)) {
        return false;
    }
    if ((aead.icv_length_bits | aead.key_length_bits) % MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE) {
        return false;
    }
    const auto bytes = aead.key_length_bits / MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
    const auto tag = aead.icv_length_bits / MINIOS_NET_NETLINK_XFRM_ALGO_BITS_PER_BYTE;
    if (length != sizeof(aead) + bytes || !ipsec_valid_crypt_key(IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM, bytes)) {
        return false;
    }
    if (!lib::EspGcmPacket::valid_tag_size(tag)) {
        return false;
    }
    memcpy(key, payload + sizeof(aead), bytes);
    key_bytes = static_cast<u8>(bytes);
    tag_bytes = static_cast<u8>(tag);
    return true;
}

bool process_new_state(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload, usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(XfrmUsersaInfo)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUsersaInfo info{};
    memcpy(&info, payload, sizeof(info));
    u8 family = 0;
    if (!xfrm_family_to_ipsec(info.family, family)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
    }
    if (info.mode != MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TRANSPORT &&
        info.mode != MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    if (info.flags != 0 && info.flags != MINIOS_NET_NETLINK_XFRM_STATE_ESN) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    if (info.replay_window > MINIOS_NET_NETLINK_XFRM_REPLAY_WINDOW_MAX) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    const auto protocol = info.id.proto;
    if (protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT));
    }
    if (info.sel.family != 0) {
        u8 selector_family = 0;
        if (!xfrm_family_to_ipsec(info.sel.family, selector_family)) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
        }
    }
    IpsecSelector selector{};
    if (!parse_state_selector(info.sel, family, selector)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    bool auth_present = false;
    bool crypt_present = false;
    bool esn_attribute_present = false;
    u8 auth_algorithm = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256;
    u8 auth_key[MINIOS_NET_IPSEC_KEY_MAX_BYTES]{};
    u8 auth_key_length = 0;
    u8 auth_trunc_length = 0;
    u8 crypt_key[MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES]{};
    u8 crypt_key_length = 0;
    auto cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC;
    auto replay_threshold = MINIOS_NET_IPSEC_DEFAULT_REPLAY_THRESHOLD;
    auto event_timer_threshold = MINIOS_NET_IPSEC_DEFAULT_EVENT_TIMER_THRESHOLD_SECONDS;
    u32 extra_flags = 0;
    u8 sa_dir = MINIOS_NET_IPSEC_SA_DIR_UNSPEC;
    IpsecMark mark{};
    bool mark_present = false;
    bool encap_present = false;
    IpsecEncapTemplate encap{};
    bool sec_ctx_present = false;
    IpsecSecCtx sec_ctx{};
    bool set_mark_present = false;
    bool set_mark_mask_present = false;
    IpsecMark set_mark{};
    bool mtimer_present = false;
    bool nat_keepalive_present = false;
    u32 mapping_maxage = 0;
    u32 nat_keepalive_interval = 0;
    const auto* const attributes = payload + sizeof(XfrmUsersaInfo);
    const auto attributes_length = payload_length - sizeof(XfrmUsersaInfo);
    usize attribute_offset = 0;
    while (attribute_offset < attributes_length) {
        if (attributes_length - attribute_offset < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const current = attributes + attribute_offset;
        const auto attribute_length = static_cast<usize>(read_le16(current));
        const auto attribute_type =
            static_cast<u16>(read_le16(current + 2)) & static_cast<u16>(MINIOS_NET_NETLINK_XFRM_ATTR_TYPE_MASK);
        if (attribute_length < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES ||
            attribute_length > attributes_length - attribute_offset) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const attribute_payload = current + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        const auto attribute_payload_length = attribute_length - MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_AUTH) {
            if (auth_present) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            if (!parse_auth_attr(attribute_payload, attribute_payload_length, false, auth_key, auth_key_length,
                                 auth_trunc_length, auth_algorithm)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            auth_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_AUTH_TRUNC) {
            if (auth_present) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            if (!parse_auth_attr(attribute_payload, attribute_payload_length, true, auth_key, auth_key_length,
                                 auth_trunc_length, auth_algorithm)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            auth_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_AEAD) {
            if (auth_present || crypt_present) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            if (!parse_aead_attr(attribute_payload, attribute_payload_length, crypt_key, crypt_key_length,
                                 auth_trunc_length)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM;
            auth_present = true;
            crypt_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_ALG_CRYPT) {
            if (crypt_present) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            if (!parse_crypt_attr(attribute_payload, attribute_payload_length, crypt_key, crypt_key_length, cipher)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT));
            }
            if (!ipsec_valid_crypt_key(cipher, crypt_key_length)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            crypt_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_REPLAY_ESN_VAL) {
            if (attribute_payload_length < MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_HEADER_BYTES) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            XfrmReplayStateEsnHeader esn{};
            memcpy(&esn, attribute_payload, sizeof(esn));
            if (esn.bmp_len == 0 || esn.bmp_len > MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_BMP_MAX) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            if (esn.replay_window > MINIOS_NET_NETLINK_XFRM_REPLAY_WINDOW_MAX) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            const auto required =
                MINIOS_NET_NETLINK_XFRM_REPLAY_ESN_HEADER_BYTES + static_cast<usize>(esn.bmp_len) * sizeof(u32);
            if (attribute_payload_length < required) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            esn_attribute_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_REPLAY_THRESH) {
            if (attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            replay_threshold = read_le32(attribute_payload);
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_ETIMER_THRESH) {
            if (attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            event_timer_threshold = read_le32(attribute_payload);
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SA_EXTRA_FLAGS) {
            if (attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            extra_flags = read_le32(attribute_payload);
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SA_DIR) {
            if (attribute_payload_length < 1) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            if (attribute_payload[0] > MINIOS_NET_NETLINK_XFRM_XFRMA_SA_DIR_OUT) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            sa_dir = attribute_payload[0];
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_MARK) {
            if (mark_present || !parse_mark_attr(attribute_payload, attribute_payload_length, mark)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            mark_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_ENCAP) {
            if (encap_present || !parse_encap_attr(attribute_payload, attribute_payload_length, encap)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            encap_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SEC_CTX) {
            if (sec_ctx_present || !parse_sec_ctx_attr(attribute_payload, attribute_payload_length, sec_ctx)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            sec_ctx_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SET_MARK) {
            if (set_mark_present || attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            set_mark.value = read_le32(attribute_payload);
            set_mark_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SET_MARK_MASK) {
            if (set_mark_mask_present || attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            set_mark.mask = read_le32(attribute_payload);
            set_mark_mask_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_MTIMER_THRESH) {
            if (mtimer_present || attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            mapping_maxage = read_le32(attribute_payload);
            mtimer_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_NAT_KEEPALIVE_INTERVAL) {
            if (nat_keepalive_present || attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            nat_keepalive_interval = read_le32(attribute_payload);
            nat_keepalive_present = true;
        } else {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
        }
        attribute_offset += align_up(attribute_length);
    }
    if (attribute_offset != attributes_length) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if (!auth_present) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if (protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
        if (crypt_present) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
    } else if (!crypt_present) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    const bool esn_requested = (info.flags & MINIOS_NET_NETLINK_XFRM_STATE_ESN) != 0;
    if (esn_requested != esn_attribute_present) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if (mtimer_present) {
        if (!encap_present || sa_dir == MINIOS_NET_NETLINK_XFRM_XFRMA_SA_DIR_OUT) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
    }
    if (set_mark_present) {
        if (!set_mark_mask_present) {
            set_mark.mask = UINT32_MAX;
        }
    } else {
        set_mark = {};
    }
    const auto spi = lib::bswap32(info.id.spi);
    u8 source[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]{};
    u8 destination[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]{};
    copy_xfrm_address(family, info.saddr, source);
    copy_xfrm_address(family, info.id.daddr, destination);
    const auto exists = state_exists(family, protocol, destination, spi, mark);
    bool update_existing = false;
    if (header.type == MINIOS_NET_NETLINK_XFRM_MSG_UPDSA) {
        if (!exists) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
        }
        update_existing = true;
    } else if (exists) {
        if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_EXCL) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EEXIST));
        }
        update_existing = true;
    }
    IpsecStateSnapshot state{};
    state.used = true;
    state.family = family;
    state.protocol = protocol;
    memcpy(state.source, source, sizeof(state.source));
    memcpy(state.destination, destination, sizeof(state.destination));
    state.selector = selector;
    state.reqid = info.reqid;
    state.sa_dir = sa_dir;
    state.mark = mark;
    state.encap = encap;
    state.sec_ctx = sec_ctx;
    state.set_mark = set_mark;
    state.mapping_maxage = mapping_maxage;
    state.nat_keepalive_interval = nat_keepalive_interval;
    state.spi = spi;
    memcpy(state.auth_key, auth_key, sizeof(state.auth_key));
    state.auth_key_length = auth_key_length;
    state.auth_trunc_length = auth_trunc_length;
    memcpy(state.crypt_key, crypt_key, sizeof(state.crypt_key));
    state.crypt_key_length = crypt_key_length;
    state.cipher = cipher;
    state.auth_algorithm = auth_algorithm;
    state.mode = info.mode == MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL ? MINIOS_NET_IPSEC_MODE_TUNNEL
                                                                       : MINIOS_NET_IPSEC_MODE_TRANSPORT;
    if (state.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
        memcpy(state.tunnel_source, state.source, sizeof(state.tunnel_source));
        memcpy(state.tunnel_destination, state.destination, sizeof(state.tunnel_destination));
    }
    state.esn = esn_requested;
    state.soft_byte_limit = info.lft.soft_byte_limit;
    state.hard_byte_limit = info.lft.hard_byte_limit;
    state.soft_packet_limit = info.lft.soft_packet_limit;
    state.hard_packet_limit = info.lft.hard_packet_limit;
    state.soft_add_expires_seconds = info.lft.soft_add_expires_seconds;
    state.hard_add_expires_seconds = info.lft.hard_add_expires_seconds;
    state.soft_use_expires_seconds = info.lft.soft_use_expires_seconds;
    state.hard_use_expires_seconds = info.lft.hard_use_expires_seconds;
    state.replay_threshold = replay_threshold;
    state.event_timer_threshold = event_timer_threshold;
    state.extra_flags = extra_flags;
    const auto applied = ipsec_add_state(state, update_existing);
    if (applied < 0) {
        return emit_error(socket, header, static_cast<i32>(applied));
    }
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

bool process_del_state(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload, usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(XfrmUsersaId)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUsersaId id{};
    memcpy(&id, payload, sizeof(id));
    u8 family = 0;
    if (!xfrm_family_to_ipsec(id.family, family)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
    }
    if (id.proto != MINIOS_NET_IPSEC_PROTOCOL_AH && id.proto != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT));
    }
    u8 destination[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]{};
    copy_xfrm_address(family, id.daddr, destination);
    IpsecMark mark{};
    bool mark_present = false;
    const auto mark_error = parse_mark_only_attributes(payload + sizeof(XfrmUsersaId),
                                                       payload_length - sizeof(XfrmUsersaId), mark, mark_present);
    if (mark_error < 0) {
        return emit_error(socket, header, static_cast<i32>(mark_error));
    }
    if (!ipsec_delete_state_exact(family, id.proto, destination, lib::bswap32(id.spi), mark)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
    }
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

__attribute__((noinline)) bool process_alloc_spi(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload,
                                                 usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(XfrmUserspiInfo)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUserspiInfo request{};
    memcpy(&request, payload, sizeof(request));
    u8 family = 0;
    if (!xfrm_family_to_ipsec(request.info.family, family)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
    }
    if (request.info.mode != MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TRANSPORT &&
        request.info.mode != MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    const auto protocol = request.info.id.proto;
    if (protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT));
    }
    if (request.info.sel.family != 0) {
        u8 selector_family = 0;
        if (!xfrm_family_to_ipsec(request.info.sel.family, selector_family)) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
        }
    }
    IpsecSelector selector{};
    if (!parse_state_selector(request.info.sel, family, selector)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    IpsecMark mark{};
    bool mark_present = false;
    const auto mark_error = parse_mark_only_attributes(payload + sizeof(XfrmUserspiInfo),
                                                       payload_length - sizeof(XfrmUserspiInfo), mark, mark_present);
    if (mark_error < 0) {
        return emit_error(socket, header, static_cast<i32>(mark_error));
    }
    IpsecStateSnapshot state{};
    state.used = true;
    state.family = family;
    state.protocol = protocol;
    state.mark = mark;
    copy_xfrm_address(family, request.info.saddr, state.source);
    copy_xfrm_address(family, request.info.id.daddr, state.destination);
    state.selector = selector;
    state.reqid = request.info.reqid;
    state.spi = lib::bswap32(request.info.id.spi);
    state.mode = request.info.mode == MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL ? MINIOS_NET_IPSEC_MODE_TUNNEL
                                                                               : MINIOS_NET_IPSEC_MODE_TRANSPORT;
    if (state.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
        memcpy(state.tunnel_source, state.source, sizeof(state.tunnel_source));
        memcpy(state.tunnel_destination, state.destination, sizeof(state.tunnel_destination));
    }
    auto min_spi = request.min_spi;
    auto max_spi = request.max_spi;
    if (min_spi == 0 && max_spi == 0) {
        min_spi = MINIOS_NET_NETLINK_XFRM_SPI_DEFAULT_MIN;
        max_spi = MINIOS_NET_NETLINK_XFRM_SPI_DEFAULT_MAX;
    }
    IpsecStateSnapshot allocated{};
    const auto result = ipsec_allocate_larval_state(state, min_spi, max_spi, allocated);
    if (result < 0) {
        return emit_error(socket, header, static_cast<i32>(result));
    }
    auto* const buffer = new u8[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    if (!buffer) {
        return false;
    }
    usize length = 0;
    if (!build_state_message(allocated, MINIOS_NET_NETLINK_XFRM_MSG_NEWSA, 0, header.sequence, buffer,
                             MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES, length)) {
        delete[] buffer;
        return false;
    }
    const auto queued = enqueue_message(socket, buffer, length);
    delete[] buffer;
    return queued;
}

__attribute__((noinline)) bool process_get_state(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload,
                                                 usize payload_length) {
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_DUMP) {
        bool filter_present = false;
        XfrmAddressFilter filter{};
        u8 filter_family = 0;
        usize attribute_offset = 0;
        while (attribute_offset < payload_length) {
            if (payload_length - attribute_offset < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            const auto* const current = payload + attribute_offset;
            const auto attribute_length = static_cast<usize>(read_le16(current));
            const auto attribute_type =
                static_cast<u16>(read_le16(current + 2)) & static_cast<u16>(MINIOS_NET_NETLINK_XFRM_ATTR_TYPE_MASK);
            if (attribute_length < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES ||
                attribute_length > payload_length - attribute_offset) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            const auto* const attribute_payload = current + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
            const auto attribute_payload_length = attribute_length - MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
            if (attribute_type != MINIOS_NET_NETLINK_XFRM_XFRMA_ADDRESS_FILTER) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
            }
            if (filter_present || attribute_payload_length < sizeof(XfrmAddressFilter)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            memcpy(&filter, attribute_payload, sizeof(filter));
            if (!xfrm_family_to_ipsec(filter.family, filter_family)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
            }
            const auto prefix_max = filter_family == MINIOS_NET_IPSEC_FAMILY_IPV4
                                        ? MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV4
                                        : MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV6;
            if (filter.splen > prefix_max || filter.dplen > prefix_max) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            filter_present = true;
            attribute_offset += align_up(attribute_length);
        }
        if (attribute_offset != payload_length) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++slot) {
            IpsecStateSnapshot state{};
            if (!ipsec_state_snapshot(slot, state)) {
                continue;
            }
            if (filter_present && !state_matches_address_filter(state, filter, filter_family)) {
                continue;
            }
            usize length = 0;
            if (!build_state_message(state, MINIOS_NET_NETLINK_XFRM_MSG_NEWSA, MINIOS_NET_NETLINK_XFRM_NLM_F_MULTI,
                                     header.sequence, buffer, sizeof(buffer), length)) {
                return false;
            }
            if (!enqueue_message(socket, buffer, length)) {
                return false;
            }
        }
        return emit_done(socket, header);
    }
    if (payload_length < sizeof(XfrmUsersaId)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUsersaId id{};
    memcpy(&id, payload, sizeof(id));
    u8 family = 0;
    if (!xfrm_family_to_ipsec(id.family, family)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
    }
    if (id.proto != MINIOS_NET_IPSEC_PROTOCOL_AH && id.proto != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT));
    }
    const auto spi = lib::bswap32(id.spi);
    u8 destination[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]{};
    copy_xfrm_address(family, id.daddr, destination);
    IpsecMark mark{};
    bool mark_present = false;
    const auto mark_error = parse_mark_only_attributes(payload + sizeof(XfrmUsersaId),
                                                       payload_length - sizeof(XfrmUsersaId), mark, mark_present);
    if (mark_error < 0) {
        return emit_error(socket, header, static_cast<i32>(mark_error));
    }
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++slot) {
        IpsecStateSnapshot state{};
        if (!ipsec_state_snapshot(slot, state)) {
            continue;
        }
        if (state.family != family) {
            continue;
        }
        if (state.protocol != id.proto || state.spi != spi) {
            continue;
        }
        if (!ipsec_mark_equal(state.mark, mark)) {
            continue;
        }
        if (memcmp(state.destination, destination, MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES) != 0) {
            continue;
        }
        usize length = 0;
        if (!build_state_message(state, MINIOS_NET_NETLINK_XFRM_MSG_NEWSA, 0, header.sequence, buffer, sizeof(buffer),
                                 length)) {
            return false;
        }
        return enqueue_message(socket, buffer, length);
    }
    return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
}

bool process_flush_state(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload, usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < MINIOS_NET_NETLINK_XFRM_FLUSH_BYTES) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if (!ipsec_flush_states(payload[0])) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

bool process_new_policy(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload, usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(XfrmUserpolicyInfo)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUserpolicyInfo info{};
    memcpy(&info, payload, sizeof(info));
    u8 family = 0;
    if (!xfrm_family_to_ipsec(info.sel.family, family)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
    }
    if (info.sel.ifindex != 0 || info.sel.user != 0) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    if (info.flags != 0 || info.share != MINIOS_NET_NETLINK_XFRM_SHARE_ANY) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    const auto prefix_max = family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV4
                                                                   : MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV6;
    if (info.sel.prefixlen_s > prefix_max || info.sel.prefixlen_d > prefix_max) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    u8 direction = 0;
    if (!policy_direction_from_xfrm(info.dir, direction)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    bool template_present = false;
    usize template_count = 0;
    IpsecPolicyTemplate templates[MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES]{};
    IpsecMark mark{};
    bool mark_present = false;
    IpsecSecCtx sec_ctx{};
    bool sec_ctx_present = false;
    const auto* const attributes = payload + sizeof(XfrmUserpolicyInfo);
    const auto attributes_length = payload_length - sizeof(XfrmUserpolicyInfo);
    usize attribute_offset = 0;
    while (attribute_offset < attributes_length) {
        if (attributes_length - attribute_offset < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const current = attributes + attribute_offset;
        const auto attribute_length = static_cast<usize>(read_le16(current));
        const auto attribute_type =
            static_cast<u16>(read_le16(current + 2)) & static_cast<u16>(MINIOS_NET_NETLINK_XFRM_ATTR_TYPE_MASK);
        if (attribute_length < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES ||
            attribute_length > attributes_length - attribute_offset) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const attribute_payload = current + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        const auto attribute_payload_length = attribute_length - MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_TMPL) {
            if (template_present) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
            }
            if (attribute_payload_length == 0 || (attribute_payload_length % sizeof(XfrmUserTmpl)) != 0) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            const auto count = attribute_payload_length / sizeof(XfrmUserTmpl);
            if (count > MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            for (usize i = 0; i < count; ++i) {
                XfrmUserTmpl tmpl{};
                memcpy(&tmpl, attribute_payload + i * sizeof(XfrmUserTmpl), sizeof(tmpl));
                u8 template_family = 0;
                if (!xfrm_family_to_ipsec(tmpl.family, template_family)) {
                    return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
                }
                if (template_family != family) {
                    return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
                }
                if (tmpl.mode != MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TRANSPORT &&
                    tmpl.mode != MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL) {
                    return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
                }
                if (tmpl.id.proto != MINIOS_NET_IPSEC_PROTOCOL_AH && tmpl.id.proto != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
                    return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT));
                }
                auto& entry = templates[i];
                entry = {};
                entry.protocol = tmpl.id.proto;
                entry.mode = tmpl.mode == MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL ? MINIOS_NET_IPSEC_MODE_TUNNEL
                                                                                   : MINIOS_NET_IPSEC_MODE_TRANSPORT;
                entry.reqid = tmpl.reqid;
                entry.spi = lib::bswap32(tmpl.id.spi);
                copy_xfrm_address(family, tmpl.saddr, entry.source);
                copy_xfrm_address(family, tmpl.id.daddr, entry.destination);
            }
            template_present = true;
            template_count = count;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_MARK) {
            if (mark_present || !parse_mark_attr(attribute_payload, attribute_payload_length, mark)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            mark_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SEC_CTX) {
            if (sec_ctx_present || !parse_sec_ctx_attr(attribute_payload, attribute_payload_length, sec_ctx)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            sec_ctx_present = true;
        } else {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
        }
        attribute_offset += align_up(attribute_length);
    }
    if (attribute_offset != attributes_length) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    u8 action = 0;
    if (info.action == MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_BLOCK) {
        if (template_present) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        action = MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK;
    } else if (info.action == MINIOS_NET_NETLINK_XFRM_XFRM_POLICY_ALLOW) {
        action = template_present ? MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC : MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW;
    } else {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    u16 source_port = 0;
    u16 destination_port = 0;
    if (!parse_port(&info.sel.sport, info.sel.sport_mask, source_port) ||
        !parse_port(&info.sel.dport, info.sel.dport_mask, destination_port)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    IpsecPolicySnapshot policy{};
    policy.used = true;
    policy.family = family;
    policy.direction = direction;
    copy_xfrm_address(family, info.sel.saddr, policy.source);
    copy_xfrm_address(family, info.sel.daddr, policy.destination);
    policy.source_prefix = info.sel.prefixlen_s;
    policy.destination_prefix = info.sel.prefixlen_d;
    policy.protocol = info.sel.proto;
    policy.source_port = source_port;
    policy.destination_port = destination_port;
    policy.action = action;
    policy.template_count = template_present ? template_count : 0;
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES; ++i) {
        policy.templates[i] = templates[i];
    }
    policy.priority = info.priority;
    policy.mark = mark;
    policy.sec_ctx = sec_ctx;
    policy.soft_byte_limit = info.lft.soft_byte_limit;
    policy.hard_byte_limit = info.lft.hard_byte_limit;
    policy.soft_packet_limit = info.lft.soft_packet_limit;
    policy.hard_packet_limit = info.lft.hard_packet_limit;
    policy.soft_add_expires_seconds = info.lft.soft_add_expires_seconds;
    policy.hard_add_expires_seconds = info.lft.hard_add_expires_seconds;
    policy.soft_use_expires_seconds = info.lft.soft_use_expires_seconds;
    policy.hard_use_expires_seconds = info.lft.hard_use_expires_seconds;
    const bool exists = policy_exists(info.sel, direction, policy.mark, policy.sec_ctx);
    if (header.type != MINIOS_NET_NETLINK_XFRM_MSG_UPDPOLICY && exists) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EEXIST));
    }
    usize slot = 0;
    const auto applied = ipsec_store_policy(policy, exists, slot);
    if (applied < 0) {
        return emit_error(socket, header, static_cast<i32>(applied));
    }
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

bool process_policy_expire(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload,
                           usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(XfrmUserpolicyExpire)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUserpolicyExpire request{};
    memcpy(&request, payload, sizeof(request));
    IpsecMark mark{};
    bool mark_present = false;
    IpsecSecCtx sec_ctx{};
    bool sec_ctx_present = false;
    const auto attr_error = parse_policy_lookup_attributes(payload + sizeof(XfrmUserpolicyExpire),
                                                           payload_length - sizeof(XfrmUserpolicyExpire), mark,
                                                           mark_present, sec_ctx, sec_ctx_present);
    if (attr_error < 0) {
        return emit_error(socket, header, static_cast<i32>(attr_error));
    }
    u8 direction = 0;
    if (!policy_direction_from_xfrm(request.pol.dir, direction)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    usize slot = MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES;
    IpsecPolicySnapshot policy{};
    if (request.pol.index != 0) {
        if (request.pol.index > MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
        }
        slot = static_cast<usize>(request.pol.index - 1);
        if (!ipsec_policy_snapshot(slot, policy)) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
        }
        if (policy.direction != direction) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
        }
        if (!ipsec_mark_equal(policy.mark, mark)) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
        }
    } else {
        if (request.pol.sel.ifindex != 0 || request.pol.sel.user != 0) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
        }
        u8 family = 0;
        if (!xfrm_family_to_ipsec(request.pol.sel.family, family)) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
        }
        const auto prefix_max = family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV4
                                                                       : MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV6;
        if (request.pol.sel.prefixlen_s > prefix_max || request.pol.sel.prefixlen_d > prefix_max) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        u16 source_port = 0;
        u16 destination_port = 0;
        if (!parse_port(&request.pol.sel.sport, request.pol.sel.sport_mask, source_port) ||
            !parse_port(&request.pol.sel.dport, request.pol.sel.dport_mask, destination_port)) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        for (usize index = 0; index < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++index) {
            IpsecPolicySnapshot candidate{};
            if (!ipsec_policy_snapshot(index, candidate)) {
                continue;
            }
            if (candidate.direction != direction) {
                continue;
            }
            if (selector_matches_policy(request.pol.sel, candidate, mark, sec_ctx)) {
                slot = index;
                policy = candidate;
                break;
            }
        }
        if (slot == MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
        }
    }
    const bool hard = request.hard != 0;
    if (hard) {
        if (!ipsec_delete_policy_slot(slot)) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
        }
    }
    (void)broadcast_policy_expire(policy, slot, hard);
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

bool process_del_policy(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload, usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(XfrmUserpolicyId)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUserpolicyId id{};
    memcpy(&id, payload, sizeof(id));
    IpsecMark mark{};
    bool mark_present = false;
    IpsecSecCtx sec_ctx{};
    bool sec_ctx_present = false;
    const auto attr_error =
        parse_policy_lookup_attributes(payload + sizeof(XfrmUserpolicyId), payload_length - sizeof(XfrmUserpolicyId),
                                       mark, mark_present, sec_ctx, sec_ctx_present);
    if (attr_error < 0) {
        return emit_error(socket, header, static_cast<i32>(attr_error));
    }
    u8 direction = 0;
    if (!policy_direction_from_xfrm(id.dir, direction)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    bool removed = false;
    if (id.index != 0) {
        const auto slot = static_cast<usize>(id.index - 1);
        IpsecPolicySnapshot policy{};
        if (ipsec_policy_snapshot(slot, policy)) {
            if (policy.direction == direction && ipsec_mark_equal(policy.mark, mark)) {
                removed = ipsec_delete_policy_slot(slot);
            }
        }
    } else {
        for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++slot) {
            IpsecPolicySnapshot policy{};
            if (!ipsec_policy_snapshot(slot, policy)) {
                continue;
            }
            if (policy.direction != direction) {
                continue;
            }
            if (!selector_matches_policy(id.sel, policy, mark, sec_ctx)) {
                continue;
            }
            removed = ipsec_delete_policy_slot(slot);
            break;
        }
    }
    if (!removed) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
    }
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

__attribute__((noinline)) bool process_get_policy(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload,
                                                  usize payload_length) {
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_DUMP) {
        for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++slot) {
            IpsecPolicySnapshot policy{};
            if (!ipsec_policy_snapshot(slot, policy)) {
                continue;
            }
            if (policy.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH) {
                continue;
            }
            usize length = 0;
            if (!build_policy_message(policy, slot, MINIOS_NET_NETLINK_XFRM_MSG_NEWPOLICY,
                                      MINIOS_NET_NETLINK_XFRM_NLM_F_MULTI, header.sequence, buffer, sizeof(buffer),
                                      length)) {
                return false;
            }
            if (!enqueue_message(socket, buffer, length)) {
                return false;
            }
        }
        return emit_done(socket, header);
    }
    if (payload_length < sizeof(XfrmUserpolicyId)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUserpolicyId id{};
    memcpy(&id, payload, sizeof(id));
    IpsecMark mark{};
    bool mark_present = false;
    IpsecSecCtx sec_ctx{};
    bool sec_ctx_present = false;
    const auto attr_error =
        parse_policy_lookup_attributes(payload + sizeof(XfrmUserpolicyId), payload_length - sizeof(XfrmUserpolicyId),
                                       mark, mark_present, sec_ctx, sec_ctx_present);
    if (attr_error < 0) {
        return emit_error(socket, header, static_cast<i32>(attr_error));
    }
    u8 direction = 0;
    if (!policy_direction_from_xfrm(id.dir, direction)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    if (id.index != 0) {
        const auto slot = static_cast<usize>(id.index - 1);
        IpsecPolicySnapshot policy{};
        if (!ipsec_policy_snapshot(slot, policy)) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
        }
        if (policy.direction != direction) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
        }
        if (!ipsec_mark_equal(policy.mark, mark)) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
        }
        usize length = 0;
        if (!build_policy_message(policy, slot, MINIOS_NET_NETLINK_XFRM_MSG_NEWPOLICY, 0, header.sequence, buffer,
                                  sizeof(buffer), length)) {
            return false;
        }
        return enqueue_message(socket, buffer, length);
    }
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++slot) {
        IpsecPolicySnapshot policy{};
        if (!ipsec_policy_snapshot(slot, policy)) {
            continue;
        }
        if (policy.direction != direction) {
            continue;
        }
        if (!selector_matches_policy(id.sel, policy, mark, sec_ctx)) {
            continue;
        }
        usize length = 0;
        if (!build_policy_message(policy, slot, MINIOS_NET_NETLINK_XFRM_MSG_NEWPOLICY, 0, header.sequence, buffer,
                                  sizeof(buffer), length)) {
            return false;
        }
        return enqueue_message(socket, buffer, length);
    }
    return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
}

bool process_flush_policy(NetlinkSocket& socket, const NetlinkHeader& header) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    ipsec_flush_policies();
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

bool process_new_ae(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload, usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(XfrmAeventId)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmAeventId id{};
    memcpy(&id, payload, sizeof(id));
    u8 family = 0;
    if (!xfrm_family_to_ipsec(id.sa_id.family, family)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
    }
    const auto protocol = id.sa_id.proto;
    if (protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT));
    }
    IpsecAeUpdate update{};
    IpsecMark mark{};
    bool mark_present = false;
    const auto* const attributes = payload + sizeof(XfrmAeventId);
    const auto attributes_length = payload_length - sizeof(XfrmAeventId);
    usize attribute_offset = 0;
    while (attribute_offset < attributes_length) {
        if (attributes_length - attribute_offset < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const current = attributes + attribute_offset;
        const auto attribute_length = static_cast<usize>(read_le16(current));
        const auto attribute_type =
            static_cast<u16>(read_le16(current + 2)) & static_cast<u16>(MINIOS_NET_NETLINK_XFRM_ATTR_TYPE_MASK);
        if (attribute_length < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES ||
            attribute_length > attributes_length - attribute_offset) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const attribute_payload = current + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        const auto attribute_payload_length = attribute_length - MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_LTIME_VAL) {
            if (attribute_payload_length < sizeof(XfrmLifetimeCur)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            XfrmLifetimeCur cur{};
            memcpy(&cur, attribute_payload, sizeof(cur));
            update.current_bytes = cur.bytes;
            update.current_packets = cur.packets;
            update.mask |= MINIOS_NET_IPSEC_AE_UPDATE_LTIME;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_REPLAY_VAL) {
            if (attribute_payload_length < sizeof(XfrmReplayState)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            XfrmReplayState replay{};
            memcpy(&replay, attribute_payload, sizeof(replay));
            update.replay_oseq = replay.oseq;
            update.replay_seq = replay.seq;
            update.replay_bitmap = replay.bitmap;
            update.mask |= MINIOS_NET_IPSEC_AE_UPDATE_REPLAY;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_REPLAY_THRESH) {
            if (attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            update.replay_threshold = read_le32(attribute_payload);
            update.mask |= MINIOS_NET_IPSEC_AE_UPDATE_REPLAY_THRESHOLD;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_ETIMER_THRESH) {
            if (attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            update.event_timer_threshold = read_le32(attribute_payload);
            update.mask |= MINIOS_NET_IPSEC_AE_UPDATE_EVENT_TIMER_THRESHOLD;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SA_EXTRA_FLAGS) {
            if (attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            update.extra_flags = read_le32(attribute_payload);
            update.mask |= MINIOS_NET_IPSEC_AE_UPDATE_EXTRA_FLAGS;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_MARK) {
            if (mark_present || !parse_mark_attr(attribute_payload, attribute_payload_length, mark)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            mark_present = true;
        } else {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
        }
        attribute_offset += align_up(attribute_length);
    }
    if (attribute_offset != attributes_length) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    u8 destination[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]{};
    copy_xfrm_address(family, id.sa_id.daddr, destination);
    const auto spi = lib::bswap32(id.sa_id.spi);
    const auto applied = ipsec_update_ae(family, protocol, destination, spi, mark, update);
    if (applied < 0) {
        return emit_error(socket, header, static_cast<i32>(applied));
    }
    IpsecStateSnapshot state{};
    bool found = false;
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++slot) {
        IpsecStateSnapshot candidate{};
        if (!ipsec_state_snapshot(slot, candidate)) {
            continue;
        }
        if (candidate.family != family) {
            continue;
        }
        if (candidate.protocol != protocol || candidate.spi != spi) {
            continue;
        }
        if (!ipsec_mark_equal(candidate.mark, mark)) {
            continue;
        }
        if (memcmp(candidate.destination, destination, MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES) != 0) {
            continue;
        }
        state = candidate;
        found = true;
        break;
    }
    if (found) {
        (void)broadcast_aevent(state, MINIOS_NET_NETLINK_XFRM_AE_CU);
    }
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

__attribute__((noinline)) bool process_get_ae(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload,
                                              usize payload_length) {
    if (payload_length < sizeof(XfrmAeventId)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmAeventId id{};
    memcpy(&id, payload, sizeof(id));
    IpsecMark mark{};
    bool mark_present = false;
    const auto mark_error = parse_mark_only_attributes(payload + sizeof(XfrmAeventId),
                                                       payload_length - sizeof(XfrmAeventId), mark, mark_present);
    if (mark_error < 0) {
        return emit_error(socket, header, static_cast<i32>(mark_error));
    }
    u8 family = 0;
    if (!xfrm_family_to_ipsec(id.sa_id.family, family)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
    }
    const auto protocol = id.sa_id.proto;
    if (protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT));
    }
    u8 destination[MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES]{};
    copy_xfrm_address(family, id.sa_id.daddr, destination);
    const auto spi = lib::bswap32(id.sa_id.spi);
    IpsecStateSnapshot state{};
    bool found = false;
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++slot) {
        IpsecStateSnapshot candidate{};
        if (!ipsec_state_snapshot(slot, candidate)) {
            continue;
        }
        if (candidate.family != family) {
            continue;
        }
        if (candidate.protocol != protocol || candidate.spi != spi) {
            continue;
        }
        if (!ipsec_mark_equal(candidate.mark, mark)) {
            continue;
        }
        if (memcmp(candidate.destination, destination, MINIOS_NET_NETLINK_XFRM_ADDRESS_BYTES) != 0) {
            continue;
        }
        state = candidate;
        found = true;
        break;
    }
    if (!found) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_ENOENT));
    }
    XfrmAeventId response{};
    copy_to_xfrm_address(family, state.destination, response.sa_id.daddr);
    response.sa_id.spi = lib::bswap32(state.spi);
    response.sa_id.family = ipsec_family_to_xfrm(family);
    response.sa_id.proto = protocol;
    const u8* source = state.mode == MINIOS_NET_IPSEC_MODE_TUNNEL ? state.tunnel_source : state.source;
    copy_to_xfrm_address(family, source, response.saddr);
    response.flags = id.flags;
    response.reqid = id.reqid;
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_aevent_message(response, state, 0, header.sequence, buffer, sizeof(buffer), length)) {
        return false;
    }
    return enqueue_message(socket, buffer, length);
}

i64 parse_migrate_entry(const XfrmUserMigrate& migrate, u8 family, IpsecMigrateBundle& out) {
    if (migrate.reserved != 0) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP;
    }
    u8 old_family = 0;
    u8 new_family = 0;
    if (!xfrm_family_to_ipsec(migrate.old_family, old_family) ||
        !xfrm_family_to_ipsec(migrate.new_family, new_family)) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT;
    }
    if (old_family != family || new_family != family) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
    }
    if (migrate.proto != MINIOS_NET_IPSEC_PROTOCOL_AH && migrate.proto != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT;
    }
    if (migrate.mode != MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TRANSPORT &&
        migrate.mode != MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
    }
    out = {};
    out.reqid = migrate.reqid;
    out.protocol = migrate.proto;
    out.mode = migrate.mode == MINIOS_NET_NETLINK_XFRM_XFRM_MODE_TUNNEL ? MINIOS_NET_IPSEC_MODE_TUNNEL
                                                                        : MINIOS_NET_IPSEC_MODE_TRANSPORT;
    copy_xfrm_address(family, migrate.old_saddr, out.old_source);
    copy_xfrm_address(family, migrate.old_daddr, out.old_destination);
    copy_xfrm_address(family, migrate.new_saddr, out.new_source);
    copy_xfrm_address(family, migrate.new_daddr, out.new_destination);
    return 0;
}

bool process_migrate(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload, usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(XfrmUserpolicyId)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUserpolicyId policy_id{};
    memcpy(&policy_id, payload, sizeof(policy_id));
    u8 family = 0;
    if (!xfrm_family_to_ipsec(policy_id.sel.family, family)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
    }
    if (policy_id.sel.ifindex != 0 || policy_id.sel.user != 0) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    const auto prefix_max = family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV4
                                                                   : MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV6;
    if (policy_id.sel.prefixlen_s > prefix_max || policy_id.sel.prefixlen_d > prefix_max) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    u8 direction = 0;
    if (!policy_direction_from_xfrm(policy_id.dir, direction)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
    }
    u16 source_port = 0;
    u16 destination_port = 0;
    if (!parse_port(&policy_id.sel.sport, policy_id.sel.sport_mask, source_port) ||
        !parse_port(&policy_id.sel.dport, policy_id.sel.dport_mask, destination_port)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    IpsecMigrateRequest request{};
    request.family = family;
    request.direction = direction;
    copy_xfrm_address(family, policy_id.sel.saddr, request.selector_source);
    copy_xfrm_address(family, policy_id.sel.daddr, request.selector_destination);
    request.source_prefix = policy_id.sel.prefixlen_s;
    request.destination_prefix = policy_id.sel.prefixlen_d;
    request.selector_protocol = policy_id.sel.proto;
    request.source_port = source_port;
    request.destination_port = destination_port;
    bool migrate_present = false;
    bool kmaddress_present = false;
    XfrmUserKmaddress kmaddress{};
    const auto* const attributes = payload + sizeof(XfrmUserpolicyId);
    const auto attributes_length = payload_length - sizeof(XfrmUserpolicyId);
    usize attribute_offset = 0;
    while (attribute_offset < attributes_length) {
        if (attributes_length - attribute_offset < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const current = attributes + attribute_offset;
        const auto attribute_length = static_cast<usize>(read_le16(current));
        const auto attribute_type =
            static_cast<u16>(read_le16(current + 2)) & static_cast<u16>(MINIOS_NET_NETLINK_XFRM_ATTR_TYPE_MASK);
        if (attribute_length < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES ||
            attribute_length > attributes_length - attribute_offset) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const attribute_payload = current + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        const auto attribute_payload_length = attribute_length - MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_MIGRATE) {
            if (migrate_present) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            const auto max_bytes = MINIOS_NET_IPSEC_MIGRATE_MAX_BUNDLES * sizeof(XfrmUserMigrate);
            if (attribute_payload_length == 0 || attribute_payload_length > max_bytes) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            if ((attribute_payload_length % sizeof(XfrmUserMigrate)) != 0) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            request.bundle_count = attribute_payload_length / sizeof(XfrmUserMigrate);
            for (usize index = 0; index < request.bundle_count; ++index) {
                XfrmUserMigrate migrate{};
                memcpy(&migrate, attribute_payload + index * sizeof(XfrmUserMigrate), sizeof(migrate));
                const auto parsed = parse_migrate_entry(migrate, family, request.bundles[index]);
                if (parsed < 0) {
                    return emit_error(socket, header, static_cast<i32>(parsed));
                }
            }
            migrate_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_KMADDRESS) {
            if (kmaddress_present || attribute_payload_length < sizeof(XfrmUserKmaddress)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            memcpy(&kmaddress, attribute_payload, sizeof(kmaddress));
            u8 km_family = 0;
            if (!xfrm_family_to_ipsec(kmaddress.family, km_family) || km_family != family) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            kmaddress_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_POLICY_TYPE) {
            if (attribute_payload_length < 1 || attribute_payload[0] != 0) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
            }
        } else {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
        }
        attribute_offset += align_up(attribute_length);
    }
    if (attribute_offset != attributes_length) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if (!migrate_present) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    const auto result = ipsec_migrate(request);
    if (result < 0) {
        return emit_error(socket, header, static_cast<i32>(result));
    }
    (void)broadcast_migrate(policy_id, request, &kmaddress, kmaddress_present);
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

__attribute__((noinline)) bool process_migrate_state(NetlinkSocket& socket, const NetlinkHeader& header,
                                                     const u8* payload, usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(XfrmUserMigrateState)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUserMigrateState request{};
    memcpy(&request, payload, sizeof(request));
    if (request.id.spi == 0) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if (request.reserved != 0) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if ((request.flags & ~MINIOS_NET_NETLINK_XFRM_MIGRATE_STATE_KNOWN_FLAGS) != 0) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    u8 family = 0;
    u8 new_family = 0;
    if (!xfrm_family_to_ipsec(request.id.family, family)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
    }
    if (!xfrm_family_to_ipsec(request.new_family, new_family)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EAFNOSUPPORT));
    }
    if (request.id.proto != MINIOS_NET_IPSEC_PROTOCOL_AH && request.id.proto != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPROTONOSUPPORT));
    }
    const bool update_h2h_selector = (request.flags & MINIOS_NET_NETLINK_XFRM_MIGRATE_STATE_UPDATE_H2H_SEL) != 0;
    if (!update_h2h_selector) {
        if (!selector_prefixes_valid(request.new_sel.family, request.new_sel.prefixlen_s,
                                     request.new_sel.prefixlen_d)) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
    }
    bool mark_present = false;
    bool encap_present = false;
    bool encap_update = false;
    bool set_mark_present = false;
    bool set_mark_mask_present = false;
    bool mtimer_present = false;
    bool nat_keepalive_present = false;
    IpsecMark new_mark{};
    IpsecEncapTemplate encap{};
    IpsecMark set_mark{};
    u32 mapping_maxage = 0;
    u32 nat_keepalive_interval = 0;
    const auto* const attributes = payload + sizeof(XfrmUserMigrateState);
    const auto attributes_length = payload_length - sizeof(XfrmUserMigrateState);
    usize attribute_offset = 0;
    while (attribute_offset < attributes_length) {
        if (attributes_length - attribute_offset < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const current = attributes + attribute_offset;
        const auto attribute_length = static_cast<usize>(read_le16(current));
        const auto attribute_type =
            static_cast<u16>(read_le16(current + 2)) & static_cast<u16>(MINIOS_NET_NETLINK_XFRM_ATTR_TYPE_MASK);
        if (attribute_length < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES ||
            attribute_length > attributes_length - attribute_offset) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const attribute_payload = current + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        const auto attribute_payload_length = attribute_length - MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_MARK) {
            if (mark_present || !parse_mark_attr(attribute_payload, attribute_payload_length, new_mark)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            mark_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_ENCAP) {
            if (encap_present || attribute_payload_length < sizeof(XfrmEncapTmpl)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            XfrmEncapTmpl wire{};
            memcpy(&wire, attribute_payload, sizeof(wire));
            if (wire.encap_type == 0) {
                encap = {};
            } else if (!parse_encap_attr(attribute_payload, attribute_payload_length, encap)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            encap_present = true;
            encap_update = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SET_MARK) {
            if (set_mark_present || attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            set_mark.value = read_le32(attribute_payload);
            set_mark_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SET_MARK_MASK) {
            if (set_mark_mask_present || attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            set_mark.mask = read_le32(attribute_payload);
            set_mark_mask_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_MTIMER_THRESH) {
            if (mtimer_present || attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            mapping_maxage = read_le32(attribute_payload);
            mtimer_present = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_NAT_KEEPALIVE_INTERVAL) {
            if (nat_keepalive_present || attribute_payload_length < sizeof(u32)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            nat_keepalive_interval = read_le32(attribute_payload);
            nat_keepalive_present = true;
        } else {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
        }
        attribute_offset += align_up(attribute_length);
    }
    if (attribute_offset != attributes_length) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if (set_mark_present && !set_mark_mask_present) {
        set_mark.mask = UINT32_MAX;
    }
    IpsecSelector selector{};
    if (!update_h2h_selector) {
        parse_migrate_state_selector(request.new_sel, new_family, selector);
    }
    IpsecMigrateStateRequest migration{};
    migration.family = family;
    migration.protocol = request.id.proto;
    copy_xfrm_address(family, request.id.daddr, migration.destination);
    migration.spi = lib::bswap32(request.id.spi);
    migration.new_family = new_family;
    copy_xfrm_address(new_family, request.new_saddr, migration.new_source);
    copy_xfrm_address(new_family, request.new_daddr, migration.new_destination);
    migration.new_reqid = request.new_reqid;
    migration.update_h2h_selector = update_h2h_selector;
    migration.selector = selector;
    migration.old_mark.value = request.old_mark.value;
    migration.old_mark.mask = request.old_mark.mask;
    migration.update_mark = mark_present;
    migration.new_mark = new_mark;
    migration.update_encap = encap_update;
    migration.encap = encap;
    migration.update_set_mark = set_mark_present;
    migration.set_mark = set_mark;
    migration.update_mapping_maxage = mtimer_present;
    migration.mapping_maxage = mapping_maxage;
    migration.update_nat_keepalive = nat_keepalive_present;
    migration.nat_keepalive_interval = nat_keepalive_interval;
    IpsecStateSnapshot migrated{};
    const auto result = ipsec_migrate_state(migration, migrated);
    if (result < 0) {
        return emit_error(socket, header, static_cast<i32>(result));
    }
    XfrmUserMigrateState notification = request;
    fill_user_selector(migrated.selector, migrated.family, notification.new_sel);
    (void)broadcast_migrate_state(notification, migrated, mark_present, encap_present, header.sequence);
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

bool build_sadinfo_message(u32 flags, u32 sequence, u8* buffer, usize capacity, usize& length) {
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    if (!append_bytes(buffer, capacity, used, &flags, sizeof(flags))) {
        return false;
    }
    const auto count = static_cast<u32>(ipsec_sa_count());
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SAD_CNT, &count, sizeof(count))) {
        return false;
    }
    XfrmuSadhinfo hinfo{};
    hinfo.sadhcnt = MINIOS_NET_NETLINK_XFRM_HASH_BUCKETS;
    hinfo.sadhmcnt = MINIOS_NET_NETLINK_XFRM_HASH_BUCKETS;
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SAD_HINFO, &hinfo, sizeof(hinfo))) {
        return false;
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = MINIOS_NET_NETLINK_XFRM_MSG_NEWSADINFO;
    header.flags = 0;
    header.sequence = sequence;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

bool build_spdinfo_message(u32 flags, u32 sequence, u8* buffer, usize capacity, usize& length) {
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    if (!append_bytes(buffer, capacity, used, &flags, sizeof(flags))) {
        return false;
    }
    XfrmuSpdinfo info{};
    for (usize slot = 0; slot < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++slot) {
        IpsecPolicySnapshot policy{};
        if (!ipsec_policy_snapshot(slot, policy)) {
            continue;
        }
        if (policy.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_IN ||
            policy.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH) {
            ++info.incnt;
            ++info.inscnt;
        }
        if (policy.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT ||
            policy.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH) {
            ++info.outcnt;
            ++info.outscnt;
        }
        if (policy.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD) {
            ++info.fwdcnt;
            ++info.fwdscnt;
        }
    }
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_INFO, &info, sizeof(info))) {
        return false;
    }
    XfrmuSpdhinfo hinfo{};
    hinfo.spdhcnt = MINIOS_NET_NETLINK_XFRM_HASH_BUCKETS;
    hinfo.spdhmcnt = MINIOS_NET_NETLINK_XFRM_HASH_BUCKETS;
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_HINFO, &hinfo, sizeof(hinfo))) {
        return false;
    }
    u8 lbits4 = 0;
    u8 rbits4 = 0;
    u8 lbits6 = 0;
    u8 rbits6 = 0;
    ipsec_get_spd_thresholds(lbits4, rbits4, lbits6, rbits6);
    XfrmuSpdhthresh thresh4{lbits4, rbits4};
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_IPV4_HTHRESH, &thresh4,
                         sizeof(thresh4))) {
        return false;
    }
    XfrmuSpdhthresh thresh6{lbits6, rbits6};
    if (!append_raw_attr(buffer, capacity, used, MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_IPV6_HTHRESH, &thresh6,
                         sizeof(thresh6))) {
        return false;
    }
    NetlinkHeader header{};
    header.length = static_cast<u32>(used);
    header.type = MINIOS_NET_NETLINK_XFRM_MSG_NEWSPDINFO;
    header.flags = 0;
    header.sequence = sequence;
    header.pid = 0;
    memcpy(buffer, &header, sizeof(header));
    length = used;
    return true;
}

bool process_new_spdinfo(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload, usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(u32)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    bool has_v4 = false;
    bool has_v6 = false;
    XfrmuSpdhthresh thresh4{};
    XfrmuSpdhthresh thresh6{};
    const auto* const attributes = payload + sizeof(u32);
    const auto attributes_length = payload_length - sizeof(u32);
    usize attribute_offset = 0;
    while (attribute_offset < attributes_length) {
        if (attributes_length - attribute_offset < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const current = attributes + attribute_offset;
        const auto attribute_length = static_cast<usize>(read_le16(current));
        const auto attribute_type =
            static_cast<u16>(read_le16(current + 2)) & static_cast<u16>(MINIOS_NET_NETLINK_XFRM_ATTR_TYPE_MASK);
        if (attribute_length < MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES ||
            attribute_length > attributes_length - attribute_offset) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        const auto* const attribute_payload = current + MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        const auto attribute_payload_length = attribute_length - MINIOS_NET_NETLINK_XFRM_ATTR_HEADER_BYTES;
        if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_IPV4_HTHRESH) {
            if (attribute_payload_length < sizeof(XfrmuSpdhthresh)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            memcpy(&thresh4, attribute_payload, sizeof(thresh4));
            if (thresh4.lbits > MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV4 ||
                thresh4.rbits > MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV4) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            has_v4 = true;
        } else if (attribute_type == MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_IPV6_HTHRESH) {
            if (attribute_payload_length < sizeof(XfrmuSpdhthresh)) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            memcpy(&thresh6, attribute_payload, sizeof(thresh6));
            if (thresh6.lbits > MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV6 ||
                thresh6.rbits > MINIOS_NET_NETLINK_XFRM_PREFIX_MAX_BITS_IPV6) {
                return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
            }
            has_v6 = true;
        } else if (attribute_type != MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_INFO &&
                   attribute_type != MINIOS_NET_NETLINK_XFRM_XFRMA_SPD_HINFO) {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
        }
        attribute_offset += align_up(attribute_length);
    }
    if (attribute_offset != attributes_length) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    ipsec_set_spd_thresholds(has_v4, thresh4.lbits, thresh4.rbits, has_v6, thresh6.lbits, thresh6.rbits);
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

__attribute__((noinline)) bool process_get_sadinfo(NetlinkSocket& socket, const NetlinkHeader& header,
                                                   const u8* payload, usize payload_length) {
    if (payload_length < sizeof(u32)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    const auto flags = read_le32(payload);
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_sadinfo_message(flags, header.sequence, buffer, sizeof(buffer), length)) {
        return false;
    }
    return enqueue_message(socket, buffer, length);
}

__attribute__((noinline)) bool process_get_spdinfo(NetlinkSocket& socket, const NetlinkHeader& header,
                                                   const u8* payload, usize payload_length) {
    if (payload_length < sizeof(u32)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    const auto flags = read_le32(payload);
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_spdinfo_message(flags, header.sequence, buffer, sizeof(buffer), length)) {
        return false;
    }
    return enqueue_message(socket, buffer, length);
}

bool process_set_default(NetlinkSocket& socket, const NetlinkHeader& header, const u8* payload, usize payload_length) {
    if (!current_has_admin()) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EPERM));
    }
    if (payload_length < sizeof(XfrmUserpolicyDefault)) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    XfrmUserpolicyDefault defaults{};
    memcpy(&defaults, payload, sizeof(defaults));
    if (defaults.in != MINIOS_NET_NETLINK_XFRM_USERPOLICY_BLOCK &&
        defaults.in != MINIOS_NET_NETLINK_XFRM_USERPOLICY_ACCEPT) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if (defaults.fwd != MINIOS_NET_NETLINK_XFRM_USERPOLICY_BLOCK &&
        defaults.fwd != MINIOS_NET_NETLINK_XFRM_USERPOLICY_ACCEPT) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    if (defaults.out != MINIOS_NET_NETLINK_XFRM_USERPOLICY_BLOCK &&
        defaults.out != MINIOS_NET_NETLINK_XFRM_USERPOLICY_ACCEPT) {
        return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
    }
    ipsec_set_default_policy(defaults.in == MINIOS_NET_NETLINK_XFRM_USERPOLICY_BLOCK,
                             defaults.fwd == MINIOS_NET_NETLINK_XFRM_USERPOLICY_BLOCK,
                             defaults.out == MINIOS_NET_NETLINK_XFRM_USERPOLICY_BLOCK);
    if (header.flags & MINIOS_NET_NETLINK_XFRM_NLM_F_ACK) {
        return emit_ack(socket, header);
    }
    return true;
}

__attribute__((noinline)) bool process_get_default(NetlinkSocket& socket, const NetlinkHeader& header) {
    bool block_in = false;
    bool block_fwd = false;
    bool block_out = false;
    ipsec_get_default_policy(block_in, block_fwd, block_out);
    XfrmUserpolicyDefault defaults{};
    defaults.in = block_in ? MINIOS_NET_NETLINK_XFRM_USERPOLICY_BLOCK : MINIOS_NET_NETLINK_XFRM_USERPOLICY_ACCEPT;
    defaults.fwd = block_fwd ? MINIOS_NET_NETLINK_XFRM_USERPOLICY_BLOCK : MINIOS_NET_NETLINK_XFRM_USERPOLICY_ACCEPT;
    defaults.out = block_out ? MINIOS_NET_NETLINK_XFRM_USERPOLICY_BLOCK : MINIOS_NET_NETLINK_XFRM_USERPOLICY_ACCEPT;
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize used = MINIOS_NET_NETLINK_XFRM_HEADER_BYTES;
    if (!append_bytes(buffer, sizeof(buffer), used, &defaults, sizeof(defaults))) {
        return false;
    }
    NetlinkHeader response{};
    response.length = static_cast<u32>(used);
    response.type = MINIOS_NET_NETLINK_XFRM_MSG_GETDEFAULT;
    response.flags = 0;
    response.sequence = header.sequence;
    response.pid = 0;
    memcpy(buffer, &response, sizeof(response));
    return enqueue_message(socket, buffer, used);
}

bool process_message(NetlinkSocket& socket, const u8* data, const NetlinkHeader& header) {
    const auto* const payload = data + sizeof(NetlinkHeader);
    const auto payload_length = static_cast<usize>(header.length) - sizeof(NetlinkHeader);
    switch (header.type) {
        case MINIOS_NET_NETLINK_XFRM_MSG_NEWSA:
        case MINIOS_NET_NETLINK_XFRM_MSG_UPDSA: {
            return process_new_state(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_DELSA: {
            return process_del_state(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_ALLOCSPI: {
            return process_alloc_spi(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_GETSA: {
            return process_get_state(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_NEWAE: {
            return process_new_ae(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_GETAE: {
            return process_get_ae(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_REPORT:
        case MINIOS_NET_NETLINK_XFRM_MSG_MAPPING: {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL));
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_MIGRATE: {
            return process_migrate(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_GETSADINFO: {
            return process_get_sadinfo(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_GETSPDINFO: {
            return process_get_spdinfo(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_NEWSPDINFO: {
            return process_new_spdinfo(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_SETDEFAULT: {
            return process_set_default(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_GETDEFAULT: {
            return process_get_default(socket, header);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_MIGRATE_STATE: {
            return process_migrate_state(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_NEWPOLICY:
        case MINIOS_NET_NETLINK_XFRM_MSG_UPDPOLICY: {
            return process_new_policy(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_POLEXPIRE: {
            return process_policy_expire(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_DELPOLICY: {
            return process_del_policy(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_GETPOLICY: {
            return process_get_policy(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_FLUSHSA: {
            return process_flush_state(socket, header, payload, payload_length);
        }
        case MINIOS_NET_NETLINK_XFRM_MSG_FLUSHPOLICY: {
            return process_flush_policy(socket, header);
        }
        default: {
            return emit_error(socket, header, static_cast<i32>(MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP));
        }
    }
}

bool kernel_copy(vaddr_t dst, const void* src, usize length) {
    memcpy(reinterpret_cast<void*>(dst), src, length);
    return true;
}

isize fops_read(fs::File* file, void* buffer, usize length) {
    if (!file || !buffer) {
        return static_cast<isize>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL);
    }
    const auto nonblocking = (file->flags & fs::MINIOS_FS_PIPE_NONBLOCK_MASK) != 0;
    return receive_into(*file, reinterpret_cast<vaddr_t>(buffer), length, kernel_copy, nonblocking);
}

isize fops_write(fs::File* file, const void* buffer, usize length) {
    if (!file || !buffer) {
        return static_cast<isize>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL);
    }
    return static_cast<isize>(send(*file, buffer, length, 0, 0));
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
    auto* const socket = static_cast<NetlinkSocket*>(file->priv);
    file->priv = nullptr;
    {
        sync::IrqLockGuard guard(g_netlink_xfrm_registry_lock);
        socket->registry_link.unlink();
        socket->groups = 0;
    }
    while (!socket->queue.empty()) {
        auto* const node = socket->queue.pop_front();
        auto* const message = lib::container_of(node, &NetlinkMessage::link);
        delete message;
    }
    delete socket;
}

const fs::FileOps MINIOS_NET_NETLINK_XFRM_FILE_OPS = {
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
    const auto protocol = policy.templates[0].protocol;
    if (protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return false;
    }
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_acquire_message(policy, buffer, sizeof(buffer), length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_netlink_xfrm_registry_lock);
    for (auto* node = g_netlink_xfrm_sockets.next; node != &g_netlink_xfrm_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &NetlinkSocket::registry_link);
        if ((socket->groups & MINIOS_NET_NETLINK_XFRM_GROUP_ACQUIRE) == 0) {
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
    u8 buffer[MINIOS_NET_NETLINK_XFRM_MESSAGE_BYTES]{};
    usize length = 0;
    if (!build_expire_message(state, hard, buffer, sizeof(buffer), length)) {
        return false;
    }
    bool delivered = false;
    sync::IrqLockGuard guard(g_netlink_xfrm_registry_lock);
    for (auto* node = g_netlink_xfrm_sockets.next; node != &g_netlink_xfrm_sockets; node = node->next) {
        auto* const socket = lib::container_of(node, &NetlinkSocket::registry_link);
        if ((socket->groups & MINIOS_NET_NETLINK_XFRM_GROUP_EXPIRE) == 0) {
            continue;
        }
        if (enqueue_message(*socket, buffer, length)) {
            delivered = true;
        }
    }
    return delivered;
}

bool notify_policy_expire(const IpsecPolicySnapshot& policy, usize slot, bool hard) {
    return broadcast_policy_expire(policy, slot, hard);
}

bool notify_aevent(const IpsecStateSnapshot& state, u32 flags) {
    if (state.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && state.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return false;
    }
    return broadcast_aevent(state, flags);
}

bool notify_mapping(const IpsecMappingEvent& event) {
    return broadcast_mapping(event);
}

fs::File* create(usize protocol) {
    if (protocol != MINIOS_NET_NETLINK_XFRM_PROTOCOL) {
        return nullptr;
    }
    auto* const socket = new NetlinkSocket();
    if (!socket) {
        return nullptr;
    }
    auto* const file =
        fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE, &MINIOS_NET_NETLINK_XFRM_FILE_OPS, socket);
    if (!file) {
        delete socket;
        return nullptr;
    }
    {
        sync::IrqLockGuard guard(g_netlink_xfrm_registry_lock);
        g_netlink_xfrm_sockets.push_back(&socket->registry_link);
    }
    return file;
}

bool is(const fs::File& file) {
    return file.fops == &MINIOS_NET_NETLINK_XFRM_FILE_OPS;
}

i64 bind(fs::File& file, u32 pid, u32 groups) {
    if (!is(file) || !file.priv) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
    }
    if ((groups & ~(MINIOS_NET_NETLINK_XFRM_GROUP_ACQUIRE | MINIOS_NET_NETLINK_XFRM_GROUP_EXPIRE |
                    MINIOS_NET_NETLINK_XFRM_GROUP_AEVENTS | MINIOS_NET_NETLINK_XFRM_GROUP_MIGRATE |
                    MINIOS_NET_NETLINK_XFRM_GROUP_MAPPING)) != 0) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EOPNOTSUPP;
    }
    auto* const socket = static_cast<NetlinkSocket*>(file.priv);
    sync::IrqLockGuard guard(socket->lock);
    if (socket->bound) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
    }
    if (pid == 0) {
        pid = g_netlink_port_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        if (pid == 0) {
            pid = g_netlink_port_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
    }
    socket->pid = pid;
    socket->groups = groups;
    socket->bound = true;
    return 0;
}

bool local_address(fs::File& file, u32& pid, u32& groups) {
    if (!is(file) || !file.priv) {
        return false;
    }
    auto* const socket = static_cast<NetlinkSocket*>(file.priv);
    sync::IrqLockGuard guard(socket->lock);
    pid = socket->pid;
    groups = socket->groups;
    return true;
}

i64 send(fs::File& file, const void* data, usize length, u32 destination_pid, u32 destination_groups) {
    if (!is(file) || !file.priv) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
    }
    if (!data && length) {
        return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
    }
    if (destination_pid != 0 || destination_groups != 0) {
        return MINIOS_NET_NETLINK_XFRM_ERR_ECONNREFUSED;
    }
    auto* const socket = static_cast<NetlinkSocket*>(file.priv);
    const auto* const bytes = static_cast<const u8*>(data);
    usize offset = 0;
    while (offset < length) {
        if (length - offset < sizeof(NetlinkHeader)) {
            return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
        }
        NetlinkHeader header{};
        memcpy(&header, bytes + offset, sizeof(header));
        if (header.length < sizeof(NetlinkHeader) || header.length > length - offset) {
            return MINIOS_NET_NETLINK_XFRM_ERR_EINVAL;
        }
        if (!process_message(*socket, bytes + offset, header)) {
            return MINIOS_NET_NETLINK_XFRM_ERR_ENOBUFS;
        }
        if (header.length == length - offset) {
            offset = length;
        } else {
            offset += align_up(header.length);
        }
    }
    return static_cast<i64>(length);
}

isize receive_into(fs::File& file, vaddr_t dst, usize length, ReceiveCopy copy, bool nonblocking) {
    if (!is(file) || !file.priv) {
        return static_cast<isize>(MINIOS_NET_NETLINK_XFRM_ERR_EINVAL);
    }
    auto* const socket = static_cast<NetlinkSocket*>(file.priv);
    for (;;) {
        NetlinkMessage* message = nullptr;
        usize copied = 0;
        bool copy_failed = false;
        {
            sync::IrqLockGuard guard(socket->lock);
            if (!socket->queue.empty()) {
                auto* const node = socket->queue.next;
                message = lib::container_of(node, &NetlinkMessage::link);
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
                return MINIOS_NET_NETLINK_XFRM_RECEIVE_FAULT;
            }
            delete message;
            return static_cast<isize>(copied);
        }
        if (nonblocking) {
            return MINIOS_NET_NETLINK_XFRM_RECEIVE_RETRY;
        }
        const auto ready = sched::wait_for_io(socket->wq, [&]() {
            sync::IrqLockGuard guard(socket->lock);
            return !socket->queue.empty();
        });
        if (!ready) {
            return MINIOS_NET_NETLINK_XFRM_RECEIVE_INTERRUPTED;
        }
    }
}

u32 poll(fs::File& file, sched::WaitQueueHead** out_wq) {
    if (!is(file) || !file.priv) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    auto* const socket = static_cast<NetlinkSocket*>(file.priv);
    if (out_wq) {
        *out_wq = &socket->wq;
    }
    sync::IrqLockGuard guard(socket->lock);
    return socket->queue.empty() ? 0 : fs::MINIOS_FS_POLL_IN_MASK;
}

}  // namespace net::netlink_xfrm
