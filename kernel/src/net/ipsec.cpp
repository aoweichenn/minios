#include <arch/timer.hpp>
#include <drivers/random.hpp>
#include <lib/atomic.hpp>
#include <lib/crypto.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <net/ipsec.hpp>
#include <net/net.hpp>
#include <net/netlink_xfrm.hpp>
#include <net/pfkey.hpp>
#include <sync/spinlock.hpp>

namespace net {
bool ipsec_valid_crypt_key(IpsecCipher cipher, usize material_bytes) {
    if (cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CTR ||
        cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM) {
        if (material_bytes < lib::MINIOS_LIB_CRYPTO_CTR_SALT_BYTES) {
            return false;
        }
        material_bytes -= lib::MINIOS_LIB_CRYPTO_CTR_SALT_BYTES;
    } else if (cipher != IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC) {
        return false;
    }
    const auto shorter = material_bytes == lib::MINIOS_LIB_CRYPTO_AES128_KEY_BYTES ||
                         material_bytes == lib::MINIOS_LIB_CRYPTO_AES192_KEY_BYTES;
    return shorter || material_bytes == lib::MINIOS_LIB_CRYPTO_AES256_KEY_BYTES;
}

namespace {

constexpr usize MINIOS_NET_IPSEC_ADDRESS_BYTES = 16;
constexpr usize MINIOS_NET_IPSEC_AUTH_KEY_MAX_BYTES = 64;
constexpr usize MINIOS_NET_IPSEC_AUTH_TRUNC_MIN_BYTES = 12;
constexpr usize MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES = 64;
constexpr usize MINIOS_NET_IPSEC_AUTH_BITS_MIN = 96;
constexpr usize MINIOS_NET_IPSEC_AUTH_BITS_MAX = 512;
constexpr usize MINIOS_NET_IPSEC_AUTH_BITS_STEP = 32;
constexpr usize MINIOS_NET_IPSEC_AUTH_BITS_DEFAULT = 128;
constexpr usize MINIOS_NET_IPSEC_AH_FIXED_BYTES = 12;
constexpr usize MINIOS_NET_IPSEC_ESP_HEADER_BYTES = 8;
constexpr usize MINIOS_NET_IPSEC_ESP_CTR_ALIGNMENT = 4;
constexpr usize MINIOS_NET_IPSEC_ESP_TRAILER_BYTES = 2;
constexpr usize MINIOS_NET_IPSEC_UDP_HEADER_BYTES = 8;
constexpr usize MINIOS_NET_IPSEC_UDP_SOURCE_PORT_OFFSET = 0;
constexpr usize MINIOS_NET_IPSEC_UDP_DESTINATION_PORT_OFFSET = 2;
constexpr usize MINIOS_NET_IPSEC_UDP_LENGTH_OFFSET = 4;
constexpr usize MINIOS_NET_IPSEC_UDP_CHECKSUM_OFFSET = 6;
constexpr u8 MINIOS_NET_IPSEC_UDP_PROTOCOL = 17;
constexpr usize MINIOS_NET_IPSEC_IPV4_PSEUDO_HEADER_BYTES = 12;
constexpr usize MINIOS_NET_IPSEC_IPV4_PSEUDO_PROTOCOL_OFFSET = 9;
constexpr usize MINIOS_NET_IPSEC_IPV4_PSEUDO_LENGTH_OFFSET = 10;
constexpr u16 MINIOS_NET_IPSEC_UDP_CHECKSUM_ZERO_REPLACEMENT = 0xffffU;
constexpr usize MINIOS_NET_IPSEC_IPV6_HEADER_BYTES = 40;
constexpr usize MINIOS_NET_IPSEC_AH_ICV_OFFSET = 12;
constexpr usize MINIOS_NET_IPSEC_AH_SPI_OFFSET = 4;
constexpr usize MINIOS_NET_IPSEC_AH_SEQUENCE_OFFSET = 8;
constexpr usize MINIOS_NET_IPSEC_ESP_SPI_OFFSET = 0;
constexpr usize MINIOS_NET_IPSEC_ESP_SEQUENCE_OFFSET = 4;
constexpr usize MINIOS_NET_IPSEC_MAX_TOKENS = 14;
constexpr usize MINIOS_NET_IPSEC_HEX_ADDRESS_DIGITS = 32;
constexpr usize MINIOS_NET_IPSEC_IPV4_ADDRESS_BYTES = 4;
constexpr usize MINIOS_NET_IPSEC_IPV4_HEX_ADDRESS_DIGITS = 8;
constexpr usize MINIOS_NET_IPSEC_HEX_SPI_DIGITS = 8;
constexpr u32 MINIOS_NET_IPSEC_DECIMAL_RADIX = 10;
constexpr u32 MINIOS_NET_IPSEC_NIBBLE_BITS = 4;
constexpr u32 MINIOS_NET_IPSEC_BYTE_MASK = 0xff;
constexpr usize MINIOS_NET_IPSEC_PREFIX_MAX_BITS = 128;
constexpr usize MINIOS_NET_IPSEC_PREFIX_MAX_BITS_IPV4 = 32;
constexpr usize MINIOS_NET_IPSEC_IPV4_HEADER_BYTES = 20;
constexpr usize MINIOS_NET_IPSEC_IPV4_MAX_HEADER_BYTES = 60;
constexpr usize MINIOS_NET_IPSEC_IPV4_IHL_MASK = 0x0f;
constexpr usize MINIOS_NET_IPSEC_IPV4_HEADER_UNIT_BYTES = 4;
constexpr usize MINIOS_NET_IPSEC_IPV4_TOS_OFFSET = 1;
constexpr usize MINIOS_NET_IPSEC_IPV4_FRAGMENT_OFFSET = 6;
constexpr usize MINIOS_NET_IPSEC_IPV4_TTL_OFFSET = 8;
constexpr usize MINIOS_NET_IPSEC_IPV4_PROTOCOL_OFFSET = 9;
constexpr usize MINIOS_NET_IPSEC_IPV4_CHECKSUM_OFFSET = 10;
constexpr usize MINIOS_NET_IPSEC_IPV4_SOURCE_OFFSET = 12;
constexpr usize MINIOS_NET_IPSEC_IPV4_DESTINATION_OFFSET = 16;
constexpr usize MINIOS_NET_IPSEC_PROTOCOL_MAX = 255;
constexpr usize MINIOS_NET_IPSEC_PORT_MAX = 65535;
constexpr usize MINIOS_NET_IPSEC_PREFIX_BYTE_BITS = 8;
constexpr usize MINIOS_NET_IPSEC_PORT_HEADER_BYTES = 4;
constexpr u8 MINIOS_NET_IPSEC_POLICY_PROTOCOL_TCP = 6;
constexpr u8 MINIOS_NET_IPSEC_POLICY_PROTOCOL_UDP = 17;
constexpr u8 MINIOS_NET_IPSEC_POLICY_PROTOCOL_ANY = 0;
constexpr usize MINIOS_NET_IPSEC_SELECTOR_TEXT_BYTES = 8;
constexpr usize MINIOS_NET_IPSEC_FACADE_TEXT_BYTES = 128;
constexpr u64 MINIOS_NET_IPSEC_ACQUIRE_THROTTLE_TICKS = 100;
constexpr u64 MINIOS_NET_IPSEC_POLICY_SOFT_NOTIFY_SECONDS = 30;
constexpr u32 MINIOS_NET_IPSEC_SPI_CURSOR_START = 0x00001000U;
constexpr u64 MINIOS_NET_IPSEC_TICKS_PER_SECOND = arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
constexpr u64 MINIOS_NET_IPSEC_SEQUENCE_INITIAL = 1;
constexpr usize MINIOS_NET_IPSEC_NAT_KEEPALIVE_BATCH_MAX = 8;
constexpr u32 MINIOS_NET_IPSEC_REPLAY_WINDOW_BITS = 64;
constexpr u64 MINIOS_NET_IPSEC_REPLAY_ZERO_SEQUENCE = 0;
constexpr u64 MINIOS_NET_IPSEC_REPLAY_LOWEST_BIT = 0x1ULL;
constexpr u64 MINIOS_NET_IPSEC_SEQUENCE_LOW_MASK = 0xffffffffULL;
constexpr u64 MINIOS_NET_IPSEC_SEQUENCE_MAX = 0xffffffffULL;
constexpr u64 MINIOS_NET_IPSEC_EXTENDED_SEQUENCE_MAX = 0xffffffffffffffffULL;
constexpr u32 MINIOS_NET_IPSEC_SEQUENCE_LOW_BITS = 32;
constexpr usize MINIOS_NET_IPSEC_ESN_HIGH_BYTES = 4;
constexpr u8 MINIOS_NET_IPSEC_AH_LENGTH_OFFSET = 2;
constexpr u8 MINIOS_NET_IPSEC_AH_LENGTH_WORD = 4;
constexpr u8 MINIOS_NET_IPSEC_PROTOCOL_IPV4 = 4;
constexpr u8 MINIOS_NET_IPSEC_PROTOCOL_IPV6 = 41;
constexpr usize MINIOS_NET_IPSEC_IPV4_TOTAL_LENGTH_OFFSET = 2;
constexpr u16 MINIOS_NET_IPSEC_IPV4_DF_FLAGS = 0x4000U;
constexpr u8 MINIOS_NET_IPSEC_IPV4_DEFAULT_TTL = 64;
constexpr u8 MINIOS_NET_IPSEC_IPV4_VERSION_IHL = 0x45;
constexpr u8 MINIOS_NET_IPSEC_INNER_HOP_LIMIT = 64;
constexpr u32 MINIOS_NET_IPSEC_IPV6_VERSION_FLOW = 0x60000000U;
constexpr usize MINIOS_NET_IPSEC_IPV6_PAYLOAD_LENGTH_OFFSET = 4;
constexpr usize MINIOS_NET_IPSEC_IPV6_PAYLOAD_LENGTH_SHIFT = 8;
constexpr usize MINIOS_NET_IPSEC_IPV6_NEXT_HEADER_OFFSET = 6;
constexpr usize MINIOS_NET_IPSEC_IPV6_HOP_LIMIT_OFFSET = 7;
constexpr usize MINIOS_NET_IPSEC_IPV6_SOURCE_OFFSET = 8;
constexpr usize MINIOS_NET_IPSEC_TUNNEL_TEXT_BYTES = 96;
constexpr u32 MINIOS_NET_IPSEC_ADDRESS_DST_OFFSET = 24;
constexpr u8 MINIOS_NET_IPSEC_IPV6_VERSION_PREFIX = 0x60;
constexpr char MINIOS_NET_IPSEC_FAMILY_IPV4_WORD[] = "ipv4 ";
constexpr char MINIOS_NET_IPSEC_ALG_AH[] = "ah";
constexpr char MINIOS_NET_IPSEC_ALG_ESP[] = "esp";
constexpr char MINIOS_NET_IPSEC_ABSENT_CRYPT_KEY[] = "-";
constexpr char MINIOS_NET_IPSEC_HEX_DIGITS_LOWER[] = "0123456789abcdef";
constexpr char MINIOS_NET_IPSEC_POLICY_WORD[] = "policy";
constexpr char MINIOS_NET_IPSEC_POLICY_ADD_WORD[] = "add";
constexpr char MINIOS_NET_IPSEC_POLICY_DEL_WORD[] = "del";
constexpr char MINIOS_NET_IPSEC_POLICY_FLUSH_WORD[] = "flush";
constexpr char MINIOS_NET_IPSEC_POLICY_ANY_WORD[] = "any";
constexpr char MINIOS_NET_IPSEC_POLICY_DIRECTION_IN_WORD[] = "in";
constexpr char MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT_WORD[] = "out";
constexpr char MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH_WORD[] = "both";
constexpr char MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD_WORD[] = "fwd";
constexpr char MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW_WORD[] = "allow";
constexpr char MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK_WORD[] = "block";
constexpr char MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC_WORD[] = "ipsec";
constexpr char MINIOS_NET_IPSEC_TUNNEL_WORD[] = "tunnel";
constexpr char MINIOS_NET_IPSEC_TRANSPORT_WORD[] = "transport";
constexpr char MINIOS_NET_IPSEC_TEMPLATE_MODE_SEPARATOR[] = ":";
constexpr char MINIOS_NET_IPSEC_TEMPLATE_LIST_SEPARATOR[] = ",";
constexpr char MINIOS_NET_IPSEC_ESN_WORD[] = "esn";
constexpr char MINIOS_NET_IPSEC_CTR_WORD[] = "ctr";
constexpr char MINIOS_NET_IPSEC_GCM_WORD[] = "gcm";
constexpr char MINIOS_NET_IPSEC_SHA384_WORD[] = "sha384";
constexpr char MINIOS_NET_IPSEC_SHA512_WORD[] = "sha512";

struct IpsecSaEntry {
    u64 inbound_identity = 0;
    bool used = false;
    u8 family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    u8 protocol = 0;
    u8 source[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    IpsecSelector selector{};
    u32 reqid = 0;
    u8 sa_dir = MINIOS_NET_IPSEC_SA_DIR_UNSPEC;
    IpsecMark mark{};
    IpsecEncapTemplate encap{};
    IpsecSecCtx sec_ctx{};
    IpsecMark set_mark{};
    u32 mapping_maxage = 0;
    u32 nat_keepalive_interval = 0;
    u32 spi = 0;
    u8 auth_algorithm = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256;
    u8 auth_key[MINIOS_NET_IPSEC_AUTH_KEY_MAX_BYTES]{};
    u8 auth_key_length = 0;
    u8 auth_trunc_length = 0;
    u8 crypt_key[MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES]{};
    u8 crypt_key_length = 0;
    IpsecCipher cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC;
    bool esn = false;
    u64 next_sequence = MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
    u64 replay_max_sequence = 0;
    u64 replay_bitmap = 0;
    u8 mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
    u8 tunnel_source[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 tunnel_destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 state = MINIOS_NET_IPSEC_STATE_MATURE;
    u64 soft_byte_limit = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 hard_byte_limit = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 soft_packet_limit = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 hard_packet_limit = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 soft_add_expires_seconds = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 hard_add_expires_seconds = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 soft_use_expires_seconds = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 hard_use_expires_seconds = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 current_bytes = 0;
    u64 current_packets = 0;
    u64 add_tick = 0;
    u64 use_tick = 0;
    u64 last_used_tick = 0;
    u64 nat_keepalive_expiration_tick = 0;
    bool use_started = false;
    bool soft_expired = false;
    u32 replay_threshold = MINIOS_NET_IPSEC_DEFAULT_REPLAY_THRESHOLD;
    u32 event_timer_threshold = MINIOS_NET_IPSEC_DEFAULT_EVENT_TIMER_THRESHOLD_SECONDS;
    u32 extra_flags = 0;
    u32 ae_last_replay_seq = 0;
    u64 ae_last_timer_tick = 0;
    u32 mapping_last_second = 0;
    u16 mapping_last_sport = 0;
};

struct IpsecPolicyEntry {
    bool used = false;
    u8 family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    u8 direction = 0;
    u8 source[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 source_prefix = 0;
    u8 destination_prefix = 0;
    u8 protocol = MINIOS_NET_IPSEC_POLICY_PROTOCOL_ANY;
    u16 source_port = 0;
    u16 destination_port = 0;
    u8 action = 0;
    usize template_count = 0;
    IpsecPolicyTemplate templates[MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES]{};
    u32 priority = 0;
    IpsecMark mark{};
    IpsecSecCtx sec_ctx{};
    u64 last_acquire_tick = 0;
    u64 soft_byte_limit = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 hard_byte_limit = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 soft_packet_limit = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 hard_packet_limit = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 soft_add_expires_seconds = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 hard_add_expires_seconds = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 soft_use_expires_seconds = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 hard_use_expires_seconds = MINIOS_NET_IPSEC_LIFETIME_INFINITE;
    u64 current_bytes = 0;
    u64 current_packets = 0;
    u64 add_tick = 0;
    u64 use_tick = 0;
    u64 soft_notify_tick = 0;
    bool use_started = false;
    bool soft_expired = false;
};

struct ConfigToken {
    const char* data = nullptr;
    usize length = 0;
};

struct IpsecOutboundSa {
    u8 family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    u8 protocol = 0;
    u8 mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
    u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 tunnel_source[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 tunnel_destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u32 spi = 0;
    u8 auth_algorithm = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256;
    u8 auth_key[MINIOS_NET_IPSEC_AUTH_KEY_MAX_BYTES]{};
    u8 auth_key_length = 0;
    u8 auth_trunc_length = 0;
    u8 crypt_key[MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES]{};
    u8 crypt_key_length = 0;
    IpsecCipher cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC;
    bool encap_present = false;
    u16 encap_source_port = 0;
    u16 encap_destination_port = 0;
    bool esn = false;
    u64 sequence = 0;
};

IpsecOutboundSa make_outbound_sa(const IpsecSaEntry& entry, u64 sequence) {
    auto out = IpsecOutboundSa{};
    out.family = entry.family;
    out.protocol = entry.protocol;
    out.mode = entry.mode;
    memcpy(out.destination, entry.destination, sizeof(out.destination));
    memcpy(out.tunnel_source, entry.tunnel_source, sizeof(out.tunnel_source));
    memcpy(out.tunnel_destination, entry.tunnel_destination, sizeof(out.tunnel_destination));
    out.spi = entry.spi;
    out.auth_algorithm = entry.auth_algorithm;
    memcpy(out.auth_key, entry.auth_key, sizeof(out.auth_key));
    out.auth_key_length = entry.auth_key_length;
    out.auth_trunc_length = entry.auth_trunc_length;
    memcpy(out.crypt_key, entry.crypt_key, sizeof(out.crypt_key));
    out.crypt_key_length = entry.crypt_key_length;
    out.cipher = entry.cipher;
    out.encap_present = entry.encap.present;
    out.encap_source_port = entry.encap.source_port;
    out.encap_destination_port = entry.encap.destination_port;
    out.esn = entry.esn;
    out.sequence = sequence;
    return out;
}

struct IpsecOutboundBundle {
    usize count = 0;
    IpsecOutboundSa entries[MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES]{};
};

sync::IrqSpinLock g_ipsec_lock;
// Assigned lazily under g_ipsec_lock. Never reset on flush or slot reuse.
u64 g_next_inbound_identity = 1;
IpsecSaEntry g_ipsec_entries[MINIOS_NET_IPSEC_MAX_SA_ENTRIES]{};
IpsecPolicyEntry g_ipsec_policies[MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES]{};
lib::Atomic<u64> g_ipsec_ah_ok{0};
lib::Atomic<u64> g_ipsec_ah_bad{0};
lib::Atomic<u64> g_ipsec_esp_ok{0};
lib::Atomic<u64> g_ipsec_esp_bad{0};
lib::Atomic<u64> g_ipsec_ah_replay{0};
lib::Atomic<u64> g_ipsec_esp_replay{0};
lib::Atomic<u64> g_ipsec_policy_drop{0};
lib::Atomic<u32> g_ipsec_spi_cursor{MINIOS_NET_IPSEC_SPI_CURSOR_START};
bool g_ipsec_default_block_in = false;
bool g_ipsec_default_block_fwd = false;
bool g_ipsec_default_block_out = false;
constexpr u8 MINIOS_NET_IPSEC_SPD_HTHRESH_IPV4_DEFAULT = 32;
constexpr u8 MINIOS_NET_IPSEC_SPD_HTHRESH_IPV6_DEFAULT = 128;
u8 g_ipsec_spd_threshold_lbits4 = MINIOS_NET_IPSEC_SPD_HTHRESH_IPV4_DEFAULT;
u8 g_ipsec_spd_threshold_rbits4 = MINIOS_NET_IPSEC_SPD_HTHRESH_IPV4_DEFAULT;
u8 g_ipsec_spd_threshold_lbits6 = MINIOS_NET_IPSEC_SPD_HTHRESH_IPV6_DEFAULT;
u8 g_ipsec_spd_threshold_rbits6 = MINIOS_NET_IPSEC_SPD_HTHRESH_IPV6_DEFAULT;

struct PendingExpire {
    bool valid = false;
    bool hard = false;
    IpsecStateSnapshot state{};
};

PendingExpire g_pending_expires[MINIOS_NET_IPSEC_MAX_SA_ENTRIES]{};

struct PendingAevent {
    bool valid = false;
    u32 flags = 0;
    IpsecStateSnapshot state{};
};

PendingAevent g_pending_aevents[MINIOS_NET_IPSEC_MAX_SA_ENTRIES]{};

struct PendingMapping {
    bool valid = false;
    IpsecMappingEvent event{};
};

PendingMapping g_pending_mappings[MINIOS_NET_IPSEC_MAX_SA_ENTRIES]{};

struct PendingPolicyExpire {
    bool valid = false;
    bool hard = false;
    usize slot = 0;
    IpsecPolicySnapshot policy{};
};

PendingPolicyExpire g_pending_policy_expires[MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES]{};

void snapshot_policy(const IpsecPolicyEntry& entry, IpsecPolicySnapshot& out);

void fill_state_snapshot_locked(const IpsecSaEntry& entry, IpsecStateSnapshot& out) {
    out = {};
    out.used = entry.used;
    out.family = entry.family;
    out.protocol = entry.protocol;
    memcpy(out.source, entry.source, sizeof(out.source));
    memcpy(out.destination, entry.destination, sizeof(out.destination));
    out.selector = entry.selector;
    out.reqid = entry.reqid;
    out.sa_dir = entry.sa_dir;
    out.mark = entry.mark;
    out.encap = entry.encap;
    out.sec_ctx = entry.sec_ctx;
    out.set_mark = entry.set_mark;
    out.mapping_maxage = entry.mapping_maxage;
    out.nat_keepalive_interval = entry.nat_keepalive_interval;
    out.auth_algorithm = entry.auth_algorithm;
    out.spi = entry.spi;
    memcpy(out.auth_key, entry.auth_key, sizeof(out.auth_key));
    out.auth_key_length = entry.auth_key_length;
    out.auth_trunc_length = entry.auth_trunc_length;
    memcpy(out.crypt_key, entry.crypt_key, sizeof(out.crypt_key));
    out.crypt_key_length = entry.crypt_key_length;
    out.cipher = entry.cipher;
    out.mode = entry.mode;
    memcpy(out.tunnel_source, entry.tunnel_source, sizeof(out.tunnel_source));
    memcpy(out.tunnel_destination, entry.tunnel_destination, sizeof(out.tunnel_destination));
    out.esn = entry.esn;
    out.state = entry.state;
    out.soft_byte_limit = entry.soft_byte_limit;
    out.hard_byte_limit = entry.hard_byte_limit;
    out.soft_packet_limit = entry.soft_packet_limit;
    out.hard_packet_limit = entry.hard_packet_limit;
    out.soft_add_expires_seconds = entry.soft_add_expires_seconds;
    out.hard_add_expires_seconds = entry.hard_add_expires_seconds;
    out.soft_use_expires_seconds = entry.soft_use_expires_seconds;
    out.hard_use_expires_seconds = entry.hard_use_expires_seconds;
    out.current_bytes = entry.current_bytes;
    out.current_packets = entry.current_packets;
    out.add_time_seconds = entry.add_tick / MINIOS_NET_IPSEC_TICKS_PER_SECOND;
    out.use_time_seconds = entry.use_started ? entry.use_tick / MINIOS_NET_IPSEC_TICKS_PER_SECOND : 0;
    out.replay_oseq = static_cast<u32>((entry.next_sequence - 1) & MINIOS_NET_IPSEC_SEQUENCE_LOW_MASK);
    out.replay_seq = static_cast<u32>(entry.replay_max_sequence);
    out.replay_bitmap = static_cast<u32>(entry.replay_bitmap);
    out.replay_threshold = entry.replay_threshold;
    out.event_timer_threshold = entry.event_timer_threshold;
    out.extra_flags = entry.extra_flags;
}

void queue_expire_locked(const IpsecSaEntry& entry, bool hard) {
    for (auto& pending : g_pending_expires) {
        if (pending.valid) {
            continue;
        }
        pending.valid = true;
        pending.hard = hard;
        fill_state_snapshot_locked(entry, pending.state);
        pending.state.state = hard ? MINIOS_NET_IPSEC_STATE_DEAD : MINIOS_NET_IPSEC_STATE_DYING;
        return;
    }
}

void queue_aevent_locked(const IpsecSaEntry& entry, u32 flags) {
    for (auto& pending : g_pending_aevents) {
        if (pending.valid) {
            continue;
        }
        pending.valid = true;
        pending.flags = flags;
        fill_state_snapshot_locked(entry, pending.state);
        return;
    }
}

void queue_policy_expire_locked(const IpsecPolicyEntry& entry, usize slot, bool hard) {
    for (auto& pending : g_pending_policy_expires) {
        if (pending.valid) {
            continue;
        }
        pending.valid = true;
        pending.hard = hard;
        pending.slot = slot;
        snapshot_policy(entry, pending.policy);
        return;
    }
}

void drain_pending_notifications() {
    for (;;) {
        {
            PendingExpire expire{};
            bool has_expire = false;
            {
                sync::IrqLockGuard guard(g_ipsec_lock);
                for (auto& slot : g_pending_expires) {
                    if (!slot.valid) {
                        continue;
                    }
                    expire = slot;
                    slot = {};
                    has_expire = true;
                    break;
                }
            }
            if (has_expire) {
                (void)pfkey::notify_expire(expire.state, expire.hard);
                (void)netlink_xfrm::notify_expire(expire.state, expire.hard);
                continue;
            }
        }
        {
            PendingPolicyExpire policy_expire{};
            bool has_policy_expire = false;
            {
                sync::IrqLockGuard guard(g_ipsec_lock);
                for (auto& slot : g_pending_policy_expires) {
                    if (!slot.valid) {
                        continue;
                    }
                    policy_expire = slot;
                    slot = {};
                    has_policy_expire = true;
                    break;
                }
            }
            if (has_policy_expire) {
                (void)pfkey::notify_policy_expire(policy_expire.policy, policy_expire.slot, policy_expire.hard);
                (void)netlink_xfrm::notify_policy_expire(policy_expire.policy, policy_expire.slot, policy_expire.hard);
                continue;
            }
        }
        {
            PendingAevent aevent{};
            bool has_aevent = false;
            {
                sync::IrqLockGuard guard(g_ipsec_lock);
                for (auto& slot : g_pending_aevents) {
                    if (!slot.valid) {
                        continue;
                    }
                    aevent = slot;
                    slot = {};
                    has_aevent = true;
                    break;
                }
            }
            if (has_aevent) {
                (void)netlink_xfrm::notify_aevent(aevent.state, aevent.flags);
                continue;
            }
        }
        PendingMapping mapping{};
        bool has_mapping = false;
        {
            sync::IrqLockGuard guard(g_ipsec_lock);
            for (auto& slot : g_pending_mappings) {
                if (!slot.valid) {
                    continue;
                }
                mapping = slot;
                slot = {};
                has_mapping = true;
                break;
            }
        }
        if (!has_mapping) {
            return;
        }
        (void)pfkey::notify_mapping(mapping.event);
        (void)netlink_xfrm::notify_mapping(mapping.event);
    }
}

bool limit_reached(u64 current, u64 limit) {
    if (limit == MINIOS_NET_IPSEC_LIFETIME_INFINITE) {
        return false;
    }
    return current >= limit;
}

bool elapsed_reached(u64 now, u64 start, u64 seconds) {
    if (seconds == MINIOS_NET_IPSEC_LIFETIME_INFINITE) {
        return false;
    }
    if (seconds > UINT64_MAX / MINIOS_NET_IPSEC_TICKS_PER_SECOND) {
        return true;
    }
    return now - start >= seconds * MINIOS_NET_IPSEC_TICKS_PER_SECOND;
}

bool mark_valid(const IpsecMark& mark) {
    return (mark.value & mark.mask) == mark.value;
}

bool nat_keepalive_request_valid(u8 sa_dir, const IpsecEncapTemplate& encap, u32 interval) {
    if (interval == 0) {
        return true;
    }
    if (sa_dir != MINIOS_NET_IPSEC_SA_DIR_OUT) {
        return false;
    }
    if (!encap.present) {
        return false;
    }
    return encap.type == MINIOS_NET_IPSEC_ENCAP_TYPE_UDP_ESPINUDP;
}

bool auth_algorithm_valid(u8 algorithm) {
    return algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256 || algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384 ||
           algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA512;
}

usize auth_algorithm_digest_bytes(u8 algorithm) {
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384) {
        return MINIOS_NET_IPSEC_AUTH_HMAC_SHA384_BYTES;
    }
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA512) {
        return MINIOS_NET_IPSEC_AUTH_HMAC_SHA512_BYTES;
    }
    return MINIOS_NET_IPSEC_AUTH_HMAC_SHA256_BYTES;
}

usize esp_iv_bytes(IpsecCipher cipher) {
    return cipher != IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC ? lib::MINIOS_LIB_CRYPTO_CTR_IV_BYTES
                                                                  : lib::MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES;
}

usize esp_alignment(IpsecCipher cipher) {
    return cipher != IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC ? MINIOS_NET_IPSEC_ESP_CTR_ALIGNMENT
                                                                  : lib::MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES;
}

struct IpsecHmacContext {
    u8 algorithm = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256;
    lib::HmacSha256Context sha256{};
    lib::HmacSha512Context sha512{};
};

bool ipsec_hmac_init(IpsecHmacContext& context, u8 algorithm, const u8* key, usize key_length) {
    context.algorithm = algorithm;
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256) {
        lib::hmac_sha256_init(context.sha256, key, key_length);
        return true;
    }
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384) {
        lib::hmac_sha384_init(context.sha512, key, key_length);
        return true;
    }
    if (algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA512) {
        lib::hmac_sha512_init(context.sha512, key, key_length);
        return true;
    }
    return false;
}

void ipsec_hmac_update(IpsecHmacContext& context, const u8* data, usize length) {
    if (context.algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256) {
        lib::hmac_sha256_update(context.sha256, data, length);
        return;
    }
    if (context.algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384) {
        lib::hmac_sha384_update(context.sha512, data, length);
        return;
    }
    lib::hmac_sha512_update(context.sha512, data, length);
}

void ipsec_hmac_final(IpsecHmacContext& context, u8 out[MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES]) {
    if (context.algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256) {
        lib::hmac_sha256_final(context.sha256, out);
        return;
    }
    if (context.algorithm == MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384) {
        lib::hmac_sha384_final(context.sha512, out);
        return;
    }
    lib::hmac_sha512_final(context.sha512, out);
}

bool mark_matches_flow(const IpsecMark& mark, u32 flow_mark) {
    return (flow_mark & mark.mask) == mark.value;
}

bool mark_exact_equal(const IpsecMark& left, const IpsecMark& right) {
    return left.value == right.value && left.mask == right.mask;
}

bool sec_ctx_equal(const IpsecSecCtx& left, const IpsecSecCtx& right) {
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

bool policy_lifetime_limit_valid(u64 value) {
    return value != 0 && value != MINIOS_NET_IPSEC_LIFETIME_INFINITE;
}

u64 normalize_policy_lifetime_limit(u64 value) {
    return policy_lifetime_limit_valid(value) ? value : MINIOS_NET_IPSEC_LIFETIME_INFINITE;
}

bool evaluate_policy_lifetime_locked(usize index, u64 now) {
    auto& entry = g_ipsec_policies[index];
    if (!entry.used) {
        return false;
    }
    bool hard = limit_reached(entry.current_packets, entry.hard_packet_limit);
    if (limit_reached(entry.current_bytes, entry.hard_byte_limit)) {
        hard = true;
    }
    if (elapsed_reached(now, entry.add_tick, entry.hard_add_expires_seconds)) {
        hard = true;
    }
    const auto use_base = entry.use_started ? entry.use_tick : entry.add_tick;
    if (elapsed_reached(now, use_base, entry.hard_use_expires_seconds)) {
        hard = true;
    }
    if (hard) {
        queue_policy_expire_locked(entry, index, true);
        entry = {};
        return false;
    }
    bool soft = limit_reached(entry.current_packets, entry.soft_packet_limit);
    if (limit_reached(entry.current_bytes, entry.soft_byte_limit)) {
        soft = true;
    }
    if (elapsed_reached(now, entry.add_tick, entry.soft_add_expires_seconds)) {
        soft = true;
    }
    if (elapsed_reached(now, use_base, entry.soft_use_expires_seconds)) {
        soft = true;
    }
    if (soft) {
        const auto notify_due = !entry.soft_expired || elapsed_reached(now, entry.soft_notify_tick,
                                                                       MINIOS_NET_IPSEC_POLICY_SOFT_NOTIFY_SECONDS);
        if (notify_due) {
            entry.soft_expired = true;
            entry.soft_notify_tick = now;
            queue_policy_expire_locked(entry, index, false);
        }
    }
    return true;
}

void evaluate_all_policies_locked(u64 now) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++i) {
        if (g_ipsec_policies[i].used) {
            (void)evaluate_policy_lifetime_locked(i, now);
        }
    }
}

void account_policy_locked(usize index, u64 bytes, u64 now) {
    auto& entry = g_ipsec_policies[index];
    if (!entry.used) {
        return;
    }
    if (!entry.use_started) {
        entry.use_started = true;
    }
    entry.use_tick = now;
    ++entry.current_packets;
    if (UINT64_MAX - entry.current_bytes < bytes) {
        entry.current_bytes = UINT64_MAX;
    } else {
        entry.current_bytes += bytes;
    }
    (void)evaluate_policy_lifetime_locked(index, now);
}

void check_aevent_locked(usize index, u64 now) {
    auto& entry = g_ipsec_entries[index];
    if (!entry.used || entry.state != MINIOS_NET_IPSEC_STATE_MATURE) {
        return;
    }
    if (entry.replay_threshold != 0 && entry.replay_max_sequence > 0) {
        const auto max_sequence = static_cast<u32>(entry.replay_max_sequence);
        const auto last_sequence = entry.ae_last_replay_seq;
        if (max_sequence < last_sequence || max_sequence - last_sequence >= entry.replay_threshold) {
            entry.ae_last_replay_seq = max_sequence;
            queue_aevent_locked(entry, netlink_xfrm::MINIOS_NET_NETLINK_XFRM_AE_RVAL |
                                           netlink_xfrm::MINIOS_NET_NETLINK_XFRM_AE_CR);
        }
    }
    if (entry.event_timer_threshold != 0 &&
        elapsed_reached(now, entry.ae_last_timer_tick, entry.event_timer_threshold)) {
        entry.ae_last_timer_tick = now;
        queue_aevent_locked(entry, netlink_xfrm::MINIOS_NET_NETLINK_XFRM_AE_LVAL |
                                       netlink_xfrm::MINIOS_NET_NETLINK_XFRM_AE_CE);
    }
}

void hard_expire_locked(usize index) {
    auto& entry = g_ipsec_entries[index];
    queue_expire_locked(entry, true);
    entry = {};
}

bool queue_soft_expire_locked(usize index) {
    auto& entry = g_ipsec_entries[index];
    if (entry.soft_expired) {
        return false;
    }
    entry.soft_expired = true;
    queue_expire_locked(entry, false);
    return true;
}

bool evaluate_state_time_locked(usize index, u64 now) {
    auto& entry = g_ipsec_entries[index];
    if (!entry.used || entry.state != MINIOS_NET_IPSEC_STATE_MATURE) {
        return false;
    }
    bool hard = elapsed_reached(now, entry.add_tick, entry.hard_add_expires_seconds);
    if (entry.use_started && elapsed_reached(now, entry.use_tick, entry.hard_use_expires_seconds)) {
        hard = true;
    }
    if (hard) {
        hard_expire_locked(index);
        return false;
    }
    bool soft = elapsed_reached(now, entry.add_tick, entry.soft_add_expires_seconds);
    if (entry.use_started && elapsed_reached(now, entry.use_tick, entry.soft_use_expires_seconds)) {
        soft = true;
    }
    if (soft) {
        (void)queue_soft_expire_locked(index);
    }
    check_aevent_locked(index, now);
    return true;
}

bool ensure_state_lifetime_locked(usize index) {
    return evaluate_state_time_locked(index, arch::timer::ticks());
}

void account_state_locked(usize index, u64 bytes, u64 now) {
    auto& entry = g_ipsec_entries[index];
    if (!entry.used || entry.state != MINIOS_NET_IPSEC_STATE_MATURE) {
        return;
    }
    ++entry.current_packets;
    if (UINT64_MAX - entry.current_bytes < bytes) {
        entry.current_bytes = UINT64_MAX;
    } else {
        entry.current_bytes += bytes;
    }
    if (!entry.use_started) {
        entry.use_started = true;
        entry.use_tick = now;
    }
    entry.last_used_tick = now;
    bool hard = limit_reached(entry.current_packets, entry.hard_packet_limit);
    if (limit_reached(entry.current_bytes, entry.hard_byte_limit)) {
        hard = true;
    }
    if (elapsed_reached(now, entry.add_tick, entry.hard_add_expires_seconds)) {
        hard = true;
    }
    if (elapsed_reached(now, entry.use_tick, entry.hard_use_expires_seconds)) {
        hard = true;
    }
    if (hard) {
        hard_expire_locked(index);
        return;
    }
    bool soft = limit_reached(entry.current_packets, entry.soft_packet_limit);
    if (limit_reached(entry.current_bytes, entry.soft_byte_limit)) {
        soft = true;
    }
    if (elapsed_reached(now, entry.add_tick, entry.soft_add_expires_seconds)) {
        soft = true;
    }
    if (elapsed_reached(now, entry.use_tick, entry.soft_use_expires_seconds)) {
        soft = true;
    }
    if (soft) {
        (void)queue_soft_expire_locked(index);
    }
    check_aevent_locked(index, now);
}

usize find_matching_locked(u8 family, u8 protocol, const u8* destination, u32 spi, u32 flow_mark);

void account_state(u8 family, u8 protocol, const u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES], u32 spi, u64 bytes,
                   u32 flow_mark) {
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        const auto index = find_matching_locked(family, protocol, destination, spi, flow_mark);
        if (index != MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
            account_state_locked(index, bytes, arch::timer::ticks());
        }
    }
    drain_pending_notifications();
}

u32 read_be32(const u8* data) {
    return (static_cast<u32>(data[0]) << 24) | (static_cast<u32>(data[1]) << 16) | (static_cast<u32>(data[2]) << 8) |
           static_cast<u32>(data[3]);
}

u16 read_be16(const u8* data) {
    return static_cast<u16>((static_cast<u16>(data[0]) << 8) | data[1]);
}

void write_be16(u8* data, u16 value) {
    data[0] = static_cast<u8>(value >> 8);
    data[1] = static_cast<u8>(value);
}

void write_be32(u8* data, u32 value) {
    data[0] = static_cast<u8>(value >> 24);
    data[1] = static_cast<u8>(value >> 16);
    data[2] = static_cast<u8>(value >> 8);
    data[3] = static_cast<u8>(value);
}

bool token_equals(const ConfigToken& token, const char* text) {
    const auto length = strlen(text);
    if (token.length != length) {
        return false;
    }
    return memcmp(token.data, text, length) == 0;
}

bool is_token_space(char value) {
    return value == ' ' || value == '\t' || value == '\r' || value == '\n';
}

usize tokenize_line(const char* line, usize length, ConfigToken* tokens, usize capacity) {
    usize count = 0;
    usize index = 0;
    while (index < length && count < capacity) {
        while (index < length && is_token_space(line[index])) {
            ++index;
        }
        if (index >= length) {
            break;
        }
        const auto start = index;
        while (index < length && !is_token_space(line[index])) {
            ++index;
        }
        tokens[count].data = line + start;
        tokens[count].length = index - start;
        ++count;
    }
    return count;
}

u8 hex_digit(char value) {
    if (value >= '0' && value <= '9') {
        return static_cast<u8>(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return static_cast<u8>(value - 'a' + 10);
    }
    if (value >= 'A' && value <= 'F') {
        return static_cast<u8>(value - 'A' + 10);
    }
    return static_cast<u8>(0xff);
}

bool parse_hex(const ConfigToken& token, u8* output, usize output_capacity, usize& output_length) {
    if (!token.length || (token.length % 2) != 0) {
        return false;
    }
    const auto length = token.length / 2;
    if (length > output_capacity) {
        return false;
    }
    for (usize i = 0; i < length; ++i) {
        const auto high = hex_digit(token.data[i * 2]);
        const auto low = hex_digit(token.data[i * 2 + 1]);
        if (high == 0xff || low == 0xff) {
            return false;
        }
        output[i] = static_cast<u8>((high << MINIOS_NET_IPSEC_NIBBLE_BITS) | low);
    }
    output_length = length;
    return true;
}

bool parse_hex_number(const ConfigToken& token, u32& value) {
    if (!token.length || token.length > MINIOS_NET_IPSEC_HEX_SPI_DIGITS) {
        return false;
    }
    u32 result = 0;
    for (usize i = 0; i < token.length; ++i) {
        const auto digit = hex_digit(token.data[i]);
        if (digit == 0xff) {
            return false;
        }
        result = (result << MINIOS_NET_IPSEC_NIBBLE_BITS) | digit;
    }
    value = result;
    return true;
}

bool parse_unsigned(const ConfigToken& token, usize maximum, usize& value) {
    if (!token.length) {
        return false;
    }
    usize result = 0;
    for (usize i = 0; i < token.length; ++i) {
        if (token.data[i] < '0' || token.data[i] > '9') {
            return false;
        }
        result = result * MINIOS_NET_IPSEC_DECIMAL_RADIX + static_cast<usize>(token.data[i] - '0');
        if (result > maximum) {
            return false;
        }
    }
    value = result;
    return true;
}

bool parse_prefix_address(const ConfigToken& token, u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES], u8& prefix) {
    usize slash = 0;
    while (slash < token.length && token.data[slash] != '/') {
        ++slash;
    }
    if (!slash || slash >= token.length) {
        return false;
    }
    ConfigToken address_token{token.data, slash};
    u8 parsed[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    usize parsed_length = 0;
    if (!parse_hex(address_token, parsed, sizeof(parsed), parsed_length) ||
        parsed_length != MINIOS_NET_IPSEC_ADDRESS_BYTES) {
        return false;
    }
    ConfigToken prefix_token{token.data + slash + 1, token.length - slash - 1};
    usize prefix_value = 0;
    if (!parse_unsigned(prefix_token, MINIOS_NET_IPSEC_PREFIX_MAX_BITS, prefix_value)) {
        return false;
    }
    memcpy(destination, parsed, sizeof(parsed));
    prefix = static_cast<u8>(prefix_value);
    return true;
}

bool parse_policy_protocol(const ConfigToken& token, u8& protocol) {
    if (token_equals(token, MINIOS_NET_IPSEC_POLICY_ANY_WORD)) {
        protocol = MINIOS_NET_IPSEC_POLICY_PROTOCOL_ANY;
        return true;
    }
    usize value = 0;
    if (!parse_unsigned(token, MINIOS_NET_IPSEC_PROTOCOL_MAX, value) || value == 0) {
        return false;
    }
    protocol = static_cast<u8>(value);
    return true;
}

bool parse_policy_port(const ConfigToken& token, u16& port) {
    if (token_equals(token, MINIOS_NET_IPSEC_POLICY_ANY_WORD)) {
        port = 0;
        return true;
    }
    usize value = 0;
    if (!parse_unsigned(token, MINIOS_NET_IPSEC_PORT_MAX, value) || value == 0) {
        return false;
    }
    port = static_cast<u16>(value);
    return true;
}

bool parse_policy_direction(const ConfigToken& token, u8& direction) {
    if (token_equals(token, MINIOS_NET_IPSEC_POLICY_DIRECTION_IN_WORD)) {
        direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_IN;
        return true;
    }
    if (token_equals(token, MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT_WORD)) {
        direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT;
        return true;
    }
    if (token_equals(token, MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH_WORD)) {
        direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH;
        return true;
    }
    if (token_equals(token, MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD_WORD)) {
        direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD;
        return true;
    }
    return false;
}

bool parse_policy_action(const ConfigToken& token, u8& action) {
    if (token_equals(token, MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW_WORD)) {
        action = MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW;
        return true;
    }
    if (token_equals(token, MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK_WORD)) {
        action = MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK;
        return true;
    }
    if (token_equals(token, MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC_WORD)) {
        action = MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC;
        return true;
    }
    return false;
}

bool parse_protocol(const ConfigToken& token, u8& protocol) {
    if (token_equals(token, MINIOS_NET_IPSEC_ALG_AH)) {
        protocol = MINIOS_NET_IPSEC_PROTOCOL_AH;
        return true;
    }
    if (token_equals(token, MINIOS_NET_IPSEC_ALG_ESP)) {
        protocol = MINIOS_NET_IPSEC_PROTOCOL_ESP;
        return true;
    }
    return false;
}

bool token_contains(const ConfigToken& token, char needle) {
    for (usize i = 0; i < token.length; ++i) {
        if (token.data[i] == needle) {
            return true;
        }
    }
    return false;
}

bool parse_policy_template_spec(const ConfigToken& token, u8 default_mode, IpsecPolicyTemplate& out) {
    usize separator = 0;
    while (separator < token.length && token.data[separator] != MINIOS_NET_IPSEC_TEMPLATE_MODE_SEPARATOR[0]) {
        ++separator;
    }
    if (!separator || separator >= token.length) {
        if (!separator) {
            return false;
        }
        u8 protocol = 0;
        if (!parse_protocol(token, protocol)) {
            return false;
        }
        out = {};
        out.protocol = protocol;
        out.mode = default_mode;
        return true;
    }
    ConfigToken protocol_token{token.data, separator};
    u8 protocol = 0;
    if (!parse_protocol(protocol_token, protocol)) {
        return false;
    }
    ConfigToken mode_token{token.data + separator + 1, token.length - separator - 1};
    u8 mode = 0;
    if (token_equals(mode_token, MINIOS_NET_IPSEC_TUNNEL_WORD)) {
        mode = MINIOS_NET_IPSEC_MODE_TUNNEL;
    } else if (token_equals(mode_token, MINIOS_NET_IPSEC_TRANSPORT_WORD)) {
        mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
    } else {
        return false;
    }
    out = {};
    out.protocol = protocol;
    out.mode = mode;
    return true;
}

bool parse_policy_templates(const ConfigToken& token, u8 default_mode, IpsecPolicyEntry& entry) {
    usize start = 0;
    usize count = 0;
    while (start <= token.length) {
        if (count >= MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES) {
            return false;
        }
        usize end = start;
        while (end < token.length && token.data[end] != MINIOS_NET_IPSEC_TEMPLATE_LIST_SEPARATOR[0]) {
            ++end;
        }
        if (end == start) {
            return false;
        }
        ConfigToken part{token.data + start, end - start};
        if (!parse_policy_template_spec(part, default_mode, entry.templates[count])) {
            return false;
        }
        ++count;
        if (end == token.length) {
            break;
        }
        start = end + 1;
    }
    if (!count) {
        return false;
    }
    entry.template_count = count;
    return true;
}

bool parse_address(const ConfigToken& token, u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]) {
    u8 parsed[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    usize length = 0;
    if (!parse_hex(token, parsed, sizeof(parsed), length)) {
        return false;
    }
    if (length != MINIOS_NET_IPSEC_ADDRESS_BYTES) {
        return false;
    }
    memcpy(destination, parsed, sizeof(parsed));
    return true;
}

bool parse_auth_truncation(const ConfigToken* token, u8 auth_algorithm, usize& trunc_bytes) {
    usize bits = MINIOS_NET_IPSEC_AUTH_BITS_DEFAULT;
    if (token) {
        if (!parse_unsigned(*token, MINIOS_NET_IPSEC_AUTH_BITS_MAX, bits)) {
            return false;
        }
    }
    if (bits < MINIOS_NET_IPSEC_AUTH_BITS_MIN || bits > MINIOS_NET_IPSEC_AUTH_BITS_MAX) {
        return false;
    }
    if ((bits % MINIOS_NET_IPSEC_AUTH_BITS_STEP) != 0) {
        return false;
    }
    trunc_bytes = bits / 8;
    if (trunc_bytes < MINIOS_NET_IPSEC_AUTH_TRUNC_MIN_BYTES || trunc_bytes > MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES) {
        return false;
    }
    return trunc_bytes <= auth_algorithm_digest_bytes(auth_algorithm);
}

bool prefix_bits_match(const u8 address[MINIOS_NET_IPSEC_ADDRESS_BYTES],
                       const u8 network[MINIOS_NET_IPSEC_ADDRESS_BYTES], u8 prefix_length) {
    const auto full_bytes = static_cast<usize>(prefix_length) / MINIOS_NET_IPSEC_PREFIX_BYTE_BITS;
    if (full_bytes && memcmp(address, network, full_bytes) != 0) {
        return false;
    }
    const auto remaining_bits = static_cast<usize>(prefix_length) % MINIOS_NET_IPSEC_PREFIX_BYTE_BITS;
    if (!remaining_bits) {
        return true;
    }
    const auto mask =
        static_cast<u8>(MINIOS_NET_IPSEC_BYTE_MASK << (MINIOS_NET_IPSEC_PREFIX_BYTE_BITS - remaining_bits));
    return (address[full_bytes] & mask) == (network[full_bytes] & mask);
}

void extract_ports(const u8* header, usize length, u8 protocol, u16& source_port, u16& destination_port) {
    source_port = 0;
    destination_port = 0;
    if (protocol != MINIOS_NET_IPSEC_POLICY_PROTOCOL_TCP && protocol != MINIOS_NET_IPSEC_POLICY_PROTOCOL_UDP) {
        return;
    }
    if (!header || length < MINIOS_NET_IPSEC_PORT_HEADER_BYTES) {
        return;
    }
    source_port = static_cast<u16>((static_cast<u16>(header[0]) << MINIOS_NET_IPSEC_PREFIX_BYTE_BITS) | header[1]);
    destination_port = static_cast<u16>((static_cast<u16>(header[2]) << MINIOS_NET_IPSEC_PREFIX_BYTE_BITS) | header[3]);
}

bool policy_matches(const IpsecPolicyEntry& entry, u8 family, u8 direction, const u8* source, const u8* destination,
                    u8 protocol, u16 source_port, u16 destination_port, u32 flow_mark) {
    if (entry.family != family) {
        return false;
    }
    if (!mark_matches_flow(entry.mark, flow_mark)) {
        return false;
    }
    if (entry.direction != MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH && entry.direction != direction) {
        return false;
    }
    if (entry.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH &&
        direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD) {
        return false;
    }
    if (!prefix_bits_match(source, entry.source, entry.source_prefix) ||
        !prefix_bits_match(destination, entry.destination, entry.destination_prefix)) {
        return false;
    }
    if (entry.protocol != MINIOS_NET_IPSEC_POLICY_PROTOCOL_ANY && entry.protocol != protocol) {
        return false;
    }
    if (entry.source_port != 0 && entry.source_port != source_port) {
        return false;
    }
    if (entry.destination_port != 0 && entry.destination_port != destination_port) {
        return false;
    }
    return true;
}

bool any_policy_locked(u8 family, u8 direction) {
    for (const auto& entry : g_ipsec_policies) {
        if (!entry.used) {
            continue;
        }
        if (entry.family != family) {
            continue;
        }
        if (entry.direction == direction || entry.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH) {
            return true;
        }
    }
    return false;
}

void record_policy_drop() {
    (void)g_ipsec_policy_drop.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

usize find_matching_locked(u8 family, u8 protocol, const u8* destination, u32 spi, u32 flow_mark) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        const auto& entry = g_ipsec_entries[i];
        if (!entry.used) {
            continue;
        }
        if (entry.family != family) {
            continue;
        }
        if (entry.protocol != protocol) {
            continue;
        }
        if (entry.spi != spi) {
            continue;
        }
        if (memcmp(entry.destination, destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            continue;
        }
        if (!mark_matches_flow(entry.mark, flow_mark)) {
            continue;
        }
        return i;
    }
    return MINIOS_NET_IPSEC_MAX_SA_ENTRIES;
}

usize find_matching_mark_locked(u8 family, u8 protocol, const u8* destination, u32 spi, const IpsecMark& mark) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        const auto& entry = g_ipsec_entries[i];
        if (!entry.used) {
            continue;
        }
        if (entry.family != family || entry.protocol != protocol) {
            continue;
        }
        if (entry.spi != spi) {
            continue;
        }
        if (memcmp(entry.destination, destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            continue;
        }
        if (mark_exact_equal(entry.mark, mark)) {
            return i;
        }
    }
    return MINIOS_NET_IPSEC_MAX_SA_ENTRIES;
}

bool state_mark_alias_matches(const IpsecSaEntry& entry, const IpsecMark& mark) {
    const auto effective = mark.value & mark.mask;
    return (effective & entry.mark.mask) == entry.mark.value;
}

bool state_tuple_mark_collision_locked(u8 family, u8 protocol, const u8* destination, u32 spi, const IpsecMark& mark) {
    for (const auto& entry : g_ipsec_entries) {
        if (!entry.used) {
            continue;
        }
        if (entry.family != family || entry.protocol != protocol) {
            continue;
        }
        if (entry.spi != spi) {
            continue;
        }
        if (memcmp(entry.destination, destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            continue;
        }
        if (state_mark_alias_matches(entry, mark)) {
            return true;
        }
    }
    return false;
}

bool lookup_outbound_ah_locked(u8 family, const u8* destination, u32 spi, u32 flow_mark, bool forwarding,
                               IpsecSaEntry& out) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        if (!g_ipsec_entries[i].used) {
            continue;
        }
        if (!ensure_state_lifetime_locked(i)) {
            continue;
        }
        const auto& entry = g_ipsec_entries[i];
        if (forwarding && entry.sa_dir == MINIOS_NET_IPSEC_SA_DIR_IN) {
            continue;
        }
        if (entry.family != family) {
            continue;
        }
        if (!mark_matches_flow(entry.mark, flow_mark)) {
            continue;
        }
        if (entry.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH || entry.spi != spi) {
            continue;
        }
        if (memcmp(entry.destination, destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) == 0) {
            out = entry;
            return true;
        }
        if (entry.mode == MINIOS_NET_IPSEC_MODE_TUNNEL &&
            memcmp(entry.tunnel_destination, destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) == 0) {
            out = entry;
            return true;
        }
    }
    return false;
}

bool deduce_sequence(bool esn, u64 replay_max_sequence, u32 low_sequence, u64& full_sequence) {
    if (!esn) {
        full_sequence = static_cast<u64>(low_sequence);
        return true;
    }
    if (replay_max_sequence == MINIOS_NET_IPSEC_REPLAY_ZERO_SEQUENCE) {
        full_sequence = static_cast<u64>(low_sequence);
        return true;
    }
    const auto highest_low = static_cast<u32>(replay_max_sequence);
    const auto highest_high = static_cast<u32>(replay_max_sequence >> MINIOS_NET_IPSEC_SEQUENCE_LOW_BITS);
    const auto window_last = MINIOS_NET_IPSEC_REPLAY_WINDOW_BITS - 1;
    const auto window_base_low = highest_low - window_last;
    u32 high = highest_high;
    if (highest_low >= window_last) {
        if (low_sequence < window_base_low) {
            high = highest_high + 1;
        }
    } else {
        if (low_sequence >= window_base_low) {
            high = highest_high - 1;
        }
    }
    full_sequence = (static_cast<u64>(high) << MINIOS_NET_IPSEC_SEQUENCE_LOW_BITS) | low_sequence;
    return true;
}

bool lookup_inbound_locked(u8 family, u8 protocol, const u8* destination, u32 spi, u32 low_sequence, IpsecSaEntry& out,
                           u64& full_sequence) {
    const auto index = find_matching_locked(family, protocol, destination, spi, 0);
    if (index == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return false;
    }
    if (!ensure_state_lifetime_locked(index)) {
        return false;
    }
    auto& entry = g_ipsec_entries[index];
    if (!entry.inbound_identity) {
        if (!g_next_inbound_identity) {
            return false;
        }
        entry.inbound_identity = g_next_inbound_identity++;
    }
    out = entry;
    return deduce_sequence(out.esn, out.replay_max_sequence, low_sequence, full_sequence);
}

bool lookup_index_locked(u8 family, u8 protocol, const u8* destination, u32 spi, usize& index) {
    index = find_matching_locked(family, protocol, destination, spi, 0);
    if (index == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return false;
    }
    return ensure_state_lifetime_locked(index);
}

bool accept_replay_locked(const IpsecSaEntry& sa, u64 sequence, usize bytes) {
    usize index = 0;
    if (!lookup_index_locked(sa.family, sa.protocol, sa.destination, sa.spi, index)) {
        return false;
    }
    auto& entry = g_ipsec_entries[index];
    // Authentication runs outside the lock. Never apply an old packet to
    // the replay window or counters of a replacement SA with the same SPI.
    if (entry.inbound_identity != sa.inbound_identity) {
        return false;
    }
    if (sequence == MINIOS_NET_IPSEC_REPLAY_ZERO_SEQUENCE) {
        return false;
    }
    if (entry.replay_max_sequence == 0) {
        entry.replay_max_sequence = sequence;
        entry.replay_bitmap = MINIOS_NET_IPSEC_REPLAY_LOWEST_BIT;
    } else if (sequence > entry.replay_max_sequence) {
        const auto shift = sequence - entry.replay_max_sequence;
        if (shift >= MINIOS_NET_IPSEC_REPLAY_WINDOW_BITS) {
            entry.replay_bitmap = MINIOS_NET_IPSEC_REPLAY_LOWEST_BIT;
        } else {
            entry.replay_bitmap = (entry.replay_bitmap << shift) | MINIOS_NET_IPSEC_REPLAY_LOWEST_BIT;
        }
        entry.replay_max_sequence = sequence;
    } else {
        const auto age = entry.replay_max_sequence - sequence;
        if (age >= MINIOS_NET_IPSEC_REPLAY_WINDOW_BITS) {
            return false;
        }
        const auto mask = MINIOS_NET_IPSEC_REPLAY_LOWEST_BIT << age;
        if ((entry.replay_bitmap & mask) != 0) {
            return false;
        }
        entry.replay_bitmap |= mask;
    }
    account_state_locked(index, bytes, arch::timer::ticks());
    return true;
}

void take_outbound_sequence_locked(IpsecSaEntry& entry, u64& sequence) {
    sequence = entry.next_sequence;
    if (entry.cipher != IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC) {
        const auto maximum = entry.esn ? MINIOS_NET_IPSEC_EXTENDED_SEQUENCE_MAX : MINIOS_NET_IPSEC_SEQUENCE_MAX;
        // Keep exhausted states selectable, so traffic cannot fall back to
        // plaintext when no explicit policy was installed.
        entry.next_sequence = sequence && sequence < maximum ? sequence + 1 : 0;
        return;
    }
    if (entry.esn) {
        if (entry.next_sequence == MINIOS_NET_IPSEC_EXTENDED_SEQUENCE_MAX) {
            entry.next_sequence = MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
        } else {
            ++entry.next_sequence;
        }
        return;
    }
    if (entry.next_sequence >= MINIOS_NET_IPSEC_SEQUENCE_MAX) {
        entry.next_sequence = MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
    } else {
        ++entry.next_sequence;
    }
}

bool lookup_outbound_locked(u8 family, const u8* destination, bool forwarding, u32 flow_mark, IpsecSaEntry& out,
                            u64& sequence) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        if (!g_ipsec_entries[i].used) {
            continue;
        }
        if (!ensure_state_lifetime_locked(i)) {
            continue;
        }
        auto& entry = g_ipsec_entries[i];
        if (entry.family != family) {
            continue;
        }
        if (!mark_matches_flow(entry.mark, flow_mark)) {
            continue;
        }
        if (memcmp(entry.destination, destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            continue;
        }
        if (forwarding && entry.sa_dir == MINIOS_NET_IPSEC_SA_DIR_IN) {
            continue;
        }
        take_outbound_sequence_locked(entry, sequence);
        out = entry;
        return true;
    }
    return false;
}

i64 apply_add_command(const ConfigToken* tokens, usize count) {
    bool esn = false;
    auto cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC;
    bool auth_algorithm_set = false;
    u8 auth_algorithm = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256;
    bool suffix_consumed = true;
    while (count > 0 && suffix_consumed) {
        suffix_consumed = false;
        if (cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC &&
            token_equals(tokens[count - 1], MINIOS_NET_IPSEC_GCM_WORD)) {
            cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM;
            --count;
            suffix_consumed = true;
            continue;
        }
        if (cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC &&
            token_equals(tokens[count - 1], MINIOS_NET_IPSEC_CTR_WORD)) {
            cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CTR;
            --count;
            suffix_consumed = true;
            continue;
        }
        if (!esn && token_equals(tokens[count - 1], MINIOS_NET_IPSEC_ESN_WORD)) {
            esn = true;
            --count;
            suffix_consumed = true;
            continue;
        }
        if (!auth_algorithm_set && token_equals(tokens[count - 1], MINIOS_NET_IPSEC_SHA384_WORD)) {
            auth_algorithm = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384;
            auth_algorithm_set = true;
            --count;
            suffix_consumed = true;
            continue;
        }
        if (!auth_algorithm_set && token_equals(tokens[count - 1], MINIOS_NET_IPSEC_SHA512_WORD)) {
            auth_algorithm = MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA512;
            auth_algorithm_set = true;
            --count;
            suffix_consumed = true;
        }
    }
    const bool tunnel_without_bits = count == 9 && token_equals(tokens[6], MINIOS_NET_IPSEC_TUNNEL_WORD);
    const bool tunnel_with_bits = count == 10 && token_equals(tokens[7], MINIOS_NET_IPSEC_TUNNEL_WORD);
    const bool transport_without_bits = count == 6;
    const bool transport_with_bits = count == 7;
    if (!transport_without_bits && !transport_with_bits) {
        if (!tunnel_without_bits && !tunnel_with_bits) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    }
    IpsecSaEntry entry{};
    entry.family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    if (!parse_protocol(tokens[1], entry.protocol)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!parse_address(tokens[2], entry.destination)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!parse_hex_number(tokens[3], entry.spi)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    const auto gcm = cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM;
    if (gcm) {
        if (auth_algorithm_set || !token_equals(tokens[4], MINIOS_NET_IPSEC_ABSENT_CRYPT_KEY)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    } else {
        usize auth_length = 0;
        if (!parse_hex(tokens[4], entry.auth_key, sizeof(entry.auth_key), auth_length) ||
            auth_length < MINIOS_NET_IPSEC_AUTH_TRUNC_MIN_BYTES) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        entry.auth_key_length = static_cast<u8>(auth_length);
    }
    if (entry.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
        if (cipher != IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC ||
            !token_equals(tokens[5], MINIOS_NET_IPSEC_ABSENT_CRYPT_KEY)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    } else {
        usize crypt_length = 0;
        if (!parse_hex(tokens[5], entry.crypt_key, sizeof(entry.crypt_key), crypt_length)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        if (!ipsec_valid_crypt_key(cipher, crypt_length)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        entry.crypt_key_length = static_cast<u8>(crypt_length);
        entry.cipher = cipher;
    }
    if (tunnel_without_bits || tunnel_with_bits) {
        const auto source_index = tunnel_with_bits ? 8 : 7;
        const auto destination_index = tunnel_with_bits ? 9 : 8;
        if (!parse_address(tokens[source_index], entry.tunnel_source) ||
            !parse_address(tokens[destination_index], entry.tunnel_destination)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        entry.mode = MINIOS_NET_IPSEC_MODE_TUNNEL;
    }
    const ConfigToken* trunc_token = nullptr;
    if (transport_with_bits || tunnel_with_bits) {
        trunc_token = &tokens[6];
    }
    usize trunc_length = 0;
    if (gcm) {
        auto bits = MINIOS_NET_IPSEC_AUTH_BITS_DEFAULT;
        if (trunc_token && !parse_unsigned(*trunc_token, MINIOS_NET_IPSEC_AUTH_BITS_DEFAULT, bits)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        trunc_length = bits / __CHAR_BIT__;
        if (bits % __CHAR_BIT__ || !lib::EspGcmPacket::valid_tag_size(trunc_length)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    } else if (!parse_auth_truncation(trunc_token, auth_algorithm, trunc_length)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    entry.auth_algorithm = auth_algorithm;
    entry.auth_trunc_length = static_cast<u8>(trunc_length);
    entry.esn = esn;
    entry.used = true;
    entry.next_sequence = MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
    sync::IrqLockGuard guard(g_ipsec_lock);
    const auto existing = find_matching_locked(entry.family, entry.protocol, entry.destination, entry.spi, 0);
    if (existing != MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        g_ipsec_entries[existing] = entry;
        return 0;
    }
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        if (!g_ipsec_entries[i].used) {
            g_ipsec_entries[i] = entry;
            return 0;
        }
    }
    return MINIOS_NET_IPSEC_ERR_ENOSPC;
}

i64 apply_del_command(const ConfigToken* tokens, usize count) {
    if (count != 4) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    u8 protocol = 0;
    if (!parse_protocol(tokens[1], protocol)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    if (!parse_address(tokens[2], destination)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    u32 spi = 0;
    if (!parse_hex_number(tokens[3], spi)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_ipsec_lock);
    const auto index = find_matching_locked(MINIOS_NET_IPSEC_FAMILY_IPV6, protocol, destination, spi, 0);
    if (index == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return MINIOS_NET_IPSEC_ERR_ENOENT;
    }
    g_ipsec_entries[index] = {};
    return 0;
}

bool policy_templates_equal(const IpsecPolicyEntry& left, const IpsecPolicyEntry& right) {
    if (left.template_count != right.template_count) {
        return false;
    }
    for (usize i = 0; i < left.template_count; ++i) {
        const auto& lhs = left.templates[i];
        const auto& rhs = right.templates[i];
        if (lhs.protocol != rhs.protocol || lhs.mode != rhs.mode) {
            return false;
        }
        if (lhs.reqid != rhs.reqid || lhs.spi != rhs.spi) {
            return false;
        }
        if (memcmp(lhs.source, rhs.source, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            return false;
        }
        if (memcmp(lhs.destination, rhs.destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            return false;
        }
    }
    return true;
}

bool policy_entries_equal(const IpsecPolicyEntry& left, const IpsecPolicyEntry& right) {
    if (left.family != right.family || left.direction != right.direction) {
        return false;
    }
    if (left.source_prefix != right.source_prefix) {
        return false;
    }
    if (left.destination_prefix != right.destination_prefix || left.protocol != right.protocol) {
        return false;
    }
    if (left.source_port != right.source_port || left.destination_port != right.destination_port) {
        return false;
    }
    if (left.action != right.action || !policy_templates_equal(left, right)) {
        return false;
    }
    if (!mark_exact_equal(left.mark, right.mark)) {
        return false;
    }
    if (!sec_ctx_equal(left.sec_ctx, right.sec_ctx)) {
        return false;
    }
    if (memcmp(left.source, right.source, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
        return false;
    }
    return memcmp(left.destination, right.destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) == 0;
}

bool valid_policy_direction(u8 direction) {
    return direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_IN || direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT ||
           direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH || direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD;
}

bool valid_policy_action(u8 action) {
    return action == MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW || action == MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK ||
           action == MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC;
}

bool policy_selectors_equal(const IpsecPolicyEntry& left, const IpsecPolicyEntry& right) {
    if (left.family != right.family || left.direction != right.direction) {
        return false;
    }
    if (left.source_prefix != right.source_prefix) {
        return false;
    }
    if (left.destination_prefix != right.destination_prefix || left.protocol != right.protocol) {
        return false;
    }
    if (left.source_port != right.source_port || left.destination_port != right.destination_port) {
        return false;
    }
    if (!mark_exact_equal(left.mark, right.mark)) {
        return false;
    }
    if (!sec_ctx_equal(left.sec_ctx, right.sec_ctx)) {
        return false;
    }
    if (memcmp(left.source, right.source, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
        return false;
    }
    return memcmp(left.destination, right.destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) == 0;
}

IpsecPolicyEntry* best_matching_policy_locked(u8 family, u8 direction, const u8* source, const u8* destination,
                                              u8 protocol, u16 source_port, u16 destination_port, u32 flow_mark) {
    IpsecPolicyEntry* best = nullptr;
    for (auto& policy : g_ipsec_policies) {
        if (!policy.used) {
            continue;
        }
        if (!policy_matches(policy, family, direction, source, destination, protocol, source_port, destination_port,
                            flow_mark)) {
            continue;
        }
        if (!best || policy.priority < best->priority) {
            best = &policy;
        }
    }
    return best;
}

i64 apply_policy_command(const ConfigToken* tokens, usize count) {
    if (count < 2) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (token_equals(tokens[1], MINIOS_NET_IPSEC_POLICY_FLUSH_WORD)) {
        if (count != 2) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        sync::IrqLockGuard guard(g_ipsec_lock);
        for (auto& entry : g_ipsec_policies) {
            entry = {};
        }
        for (auto& pending : g_pending_policy_expires) {
            pending = {};
        }
        return 0;
    }
    const bool adding = token_equals(tokens[1], MINIOS_NET_IPSEC_POLICY_ADD_WORD);
    const bool deleting = token_equals(tokens[1], MINIOS_NET_IPSEC_POLICY_DEL_WORD);
    if (!adding && !deleting) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (count < 9) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    IpsecPolicyEntry entry{};
    entry.family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    if (!parse_policy_direction(tokens[2], entry.direction)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!parse_prefix_address(tokens[3], entry.source, entry.source_prefix)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!parse_prefix_address(tokens[4], entry.destination, entry.destination_prefix)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!parse_policy_protocol(tokens[5], entry.protocol)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!parse_policy_port(tokens[6], entry.source_port)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!parse_policy_port(tokens[7], entry.destination_port)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!parse_policy_action(tokens[8], entry.action)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    entry.add_tick = arch::timer::ticks();
    if (entry.action != MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC) {
        if (count != 9) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    } else if (count == 10) {
        const auto& template_token = tokens[9];
        if (token_contains(template_token, MINIOS_NET_IPSEC_TEMPLATE_LIST_SEPARATOR[0]) ||
            token_contains(template_token, MINIOS_NET_IPSEC_TEMPLATE_MODE_SEPARATOR[0])) {
            if (!parse_policy_templates(template_token, MINIOS_NET_IPSEC_MODE_TRANSPORT, entry)) {
                return MINIOS_NET_IPSEC_ERR_EINVAL;
            }
        } else {
            u8 protocol = 0;
            if (!parse_protocol(template_token, protocol)) {
                return MINIOS_NET_IPSEC_ERR_EINVAL;
            }
            entry.template_count = 1;
            entry.templates[0] = {};
            entry.templates[0].protocol = protocol;
            entry.templates[0].mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
        }
    } else if (count == 11) {
        u8 protocol = 0;
        if (!parse_protocol(tokens[9], protocol)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        u8 mode = 0;
        if (token_equals(tokens[10], MINIOS_NET_IPSEC_TUNNEL_WORD)) {
            mode = MINIOS_NET_IPSEC_MODE_TUNNEL;
        } else if (token_equals(tokens[10], MINIOS_NET_IPSEC_TRANSPORT_WORD)) {
            mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
        } else {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        entry.template_count = 1;
        entry.templates[0] = {};
        entry.templates[0].protocol = protocol;
        entry.templates[0].mode = mode;
    } else {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    entry.used = true;
    sync::IrqLockGuard guard(g_ipsec_lock);
    if (deleting) {
        for (auto& existing : g_ipsec_policies) {
            if (existing.used && policy_entries_equal(existing, entry)) {
                existing = {};
                return 0;
            }
        }
        return MINIOS_NET_IPSEC_ERR_ENOENT;
    }
    for (const auto& existing : g_ipsec_policies) {
        if (existing.used && policy_entries_equal(existing, entry)) {
            return 0;
        }
    }
    for (auto& existing : g_ipsec_policies) {
        if (!existing.used) {
            existing = entry;
            return 0;
        }
    }
    return MINIOS_NET_IPSEC_ERR_ENOSPC;
}

i64 apply_line(const char* line, usize length) {
    ConfigToken tokens[MINIOS_NET_IPSEC_MAX_TOKENS]{};
    const auto count = tokenize_line(line, length, tokens, MINIOS_NET_IPSEC_MAX_TOKENS);
    if (!count) {
        return 0;
    }
    if (count >= MINIOS_NET_IPSEC_MAX_TOKENS) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (token_equals(tokens[0], "flush")) {
        if (count != 1) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        sync::IrqLockGuard guard(g_ipsec_lock);
        for (auto& entry : g_ipsec_entries) {
            entry = {};
        }
        for (auto& entry : g_ipsec_policies) {
            entry = {};
        }
        for (auto& pending : g_pending_policy_expires) {
            pending = {};
        }
        return 0;
    }
    if (token_equals(tokens[0], MINIOS_NET_IPSEC_POLICY_WORD)) {
        return apply_policy_command(tokens, count);
    }
    if (token_equals(tokens[0], "add")) {
        return apply_add_command(tokens, count);
    }
    if (token_equals(tokens[0], "del")) {
        return apply_del_command(tokens, count);
    }
    return MINIOS_NET_IPSEC_ERR_EINVAL;
}

bool verify_icv(const u8* digest, const u8* received, usize length) {
    u8 difference = 0;
    for (usize i = 0; i < length; ++i) {
        difference = static_cast<u8>(difference | (digest[i] ^ received[i]));
    }
    return difference == 0;
}

void record_result(bool ah, bool ok) {
    if (ah) {
        if (ok) {
            (void)g_ipsec_ah_ok.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        } else {
            (void)g_ipsec_ah_bad.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
        return;
    }
    if (ok) {
        (void)g_ipsec_esp_ok.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    } else {
        (void)g_ipsec_esp_bad.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void record_replay(bool ah) {
    if (ah) {
        (void)g_ipsec_ah_replay.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        return;
    }
    (void)g_ipsec_esp_replay.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

bool replay_accept(const IpsecSaEntry& sa, u64 sequence, usize bytes) {
    sync::IrqLockGuard guard(g_ipsec_lock);
    return accept_replay_locked(sa, sequence, bytes);
}

void format_hex_address(const u8 address[MINIOS_NET_IPSEC_ADDRESS_BYTES], char* out) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_ADDRESS_BYTES; ++i) {
        out[i * 2] = MINIOS_NET_IPSEC_HEX_DIGITS_LOWER[address[i] >> MINIOS_NET_IPSEC_NIBBLE_BITS];
        out[i * 2 + 1] = MINIOS_NET_IPSEC_HEX_DIGITS_LOWER[address[i] & 0x0f];
    }
    out[MINIOS_NET_IPSEC_HEX_ADDRESS_DIGITS] = '\0';
}

void format_address_for_family(u8 family, const u8 address[MINIOS_NET_IPSEC_ADDRESS_BYTES], char* out) {
    if (family != MINIOS_NET_IPSEC_FAMILY_IPV4) {
        format_hex_address(address, out);
        return;
    }
    for (usize i = 0; i < MINIOS_NET_IPSEC_IPV4_ADDRESS_BYTES; ++i) {
        out[i * 2] = MINIOS_NET_IPSEC_HEX_DIGITS_LOWER[address[i] >> MINIOS_NET_IPSEC_NIBBLE_BITS];
        out[i * 2 + 1] = MINIOS_NET_IPSEC_HEX_DIGITS_LOWER[address[i] & 0x0f];
    }
    out[MINIOS_NET_IPSEC_IPV4_HEX_ADDRESS_DIGITS] = '\0';
}

void ipv4_address_bytes(u32 ip, u8 out[MINIOS_NET_IPSEC_ADDRESS_BYTES]) {
    memset(out, 0, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    out[0] = static_cast<u8>((ip >> 24) & MINIOS_NET_IPSEC_BYTE_MASK);
    out[1] = static_cast<u8>((ip >> 16) & MINIOS_NET_IPSEC_BYTE_MASK);
    out[2] = static_cast<u8>((ip >> 8) & MINIOS_NET_IPSEC_BYTE_MASK);
    out[3] = static_cast<u8>(ip & MINIOS_NET_IPSEC_BYTE_MASK);
}

u32 ipv4_from_bytes(const u8* bytes) {
    return (static_cast<u32>(bytes[0]) << 24) | (static_cast<u32>(bytes[1]) << 16) | (static_cast<u32>(bytes[2]) << 8) |
           static_cast<u32>(bytes[3]);
}

u16 udp_checksum_ipv4(u32 src_ip, u32 dst_ip, const u8* data, usize len) {
    u8 pseudo[MINIOS_NET_IPSEC_IPV4_PSEUDO_HEADER_BYTES]{};
    pseudo[0] = static_cast<u8>(src_ip >> 24);
    pseudo[1] = static_cast<u8>(src_ip >> 16);
    pseudo[2] = static_cast<u8>(src_ip >> 8);
    pseudo[3] = static_cast<u8>(src_ip);
    pseudo[4] = static_cast<u8>(dst_ip >> 24);
    pseudo[5] = static_cast<u8>(dst_ip >> 16);
    pseudo[6] = static_cast<u8>(dst_ip >> 8);
    pseudo[7] = static_cast<u8>(dst_ip);
    pseudo[MINIOS_NET_IPSEC_IPV4_PSEUDO_PROTOCOL_OFFSET] = MINIOS_NET_IPSEC_UDP_PROTOCOL;
    pseudo[MINIOS_NET_IPSEC_IPV4_PSEUDO_LENGTH_OFFSET] = static_cast<u8>(len >> 8);
    pseudo[MINIOS_NET_IPSEC_IPV4_PSEUDO_LENGTH_OFFSET + 1] = static_cast<u8>(len);
    u32 sum = 0;
    for (usize i = 0; i < sizeof(pseudo); i += 2) {
        sum += static_cast<u16>((static_cast<u16>(pseudo[i]) << 8) | pseudo[i + 1]);
    }
    return inet_checksum(data, len, sum);
}

bool address_is_zero(const u8 address[MINIOS_NET_IPSEC_ADDRESS_BYTES]) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_ADDRESS_BYTES; ++i) {
        if (address[i] != 0) {
            return false;
        }
    }
    return true;
}

void snapshot_policy(const IpsecPolicyEntry& entry, IpsecPolicySnapshot& out) {
    out = {};
    out.used = entry.used;
    out.family = entry.family;
    out.direction = entry.direction;
    memcpy(out.source, entry.source, sizeof(out.source));
    memcpy(out.destination, entry.destination, sizeof(out.destination));
    out.source_prefix = entry.source_prefix;
    out.destination_prefix = entry.destination_prefix;
    out.protocol = entry.protocol;
    out.source_port = entry.source_port;
    out.destination_port = entry.destination_port;
    out.action = entry.action;
    out.template_count = entry.template_count;
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES; ++i) {
        out.templates[i] = entry.templates[i];
    }
    out.priority = entry.priority;
    out.mark = entry.mark;
    out.sec_ctx = entry.sec_ctx;
    out.soft_byte_limit = entry.soft_byte_limit;
    out.hard_byte_limit = entry.hard_byte_limit;
    out.soft_packet_limit = entry.soft_packet_limit;
    out.hard_packet_limit = entry.hard_packet_limit;
    out.soft_add_expires_seconds = entry.soft_add_expires_seconds;
    out.hard_add_expires_seconds = entry.hard_add_expires_seconds;
    out.soft_use_expires_seconds = entry.soft_use_expires_seconds;
    out.hard_use_expires_seconds = entry.hard_use_expires_seconds;
    out.current_bytes = entry.current_bytes;
    out.current_packets = entry.current_packets;
    out.add_time_seconds = entry.add_tick / MINIOS_NET_IPSEC_TICKS_PER_SECOND;
    out.use_time_seconds = entry.use_started ? entry.use_tick / MINIOS_NET_IPSEC_TICKS_PER_SECOND : 0;
}

bool find_policy_template_sa_locked(const IpsecPolicyTemplate& tmpl, u8 family, const u8* flow_destination,
                                    u32 flow_mark, bool forwarding, usize& out_index) {
    if (tmpl.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && tmpl.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return false;
    }
    const auto policy_mark = flow_mark;
    const auto passes = tmpl.mode == MINIOS_NET_IPSEC_MODE_ANY ? 2U : 1U;
    for (usize pass = 0; pass < passes; ++pass) {
        for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
            if (!g_ipsec_entries[i].used) {
                continue;
            }
            if (!ensure_state_lifetime_locked(i)) {
                continue;
            }
            const auto& entry = g_ipsec_entries[i];
            if (forwarding && entry.sa_dir == MINIOS_NET_IPSEC_SA_DIR_IN) {
                continue;
            }
            if (entry.family != family) {
                continue;
            }
            if (!mark_matches_flow(entry.mark, policy_mark)) {
                continue;
            }
            if (entry.protocol != tmpl.protocol) {
                continue;
            }
            if (tmpl.reqid != 0 && entry.reqid != tmpl.reqid) {
                continue;
            }
            if (tmpl.spi != 0 && entry.spi != tmpl.spi) {
                continue;
            }
            if (tmpl.mode == MINIOS_NET_IPSEC_MODE_ANY) {
                if (pass == 0) {
                    if (memcmp(entry.destination, flow_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
                        continue;
                    }
                } else {
                    if (entry.mode != MINIOS_NET_IPSEC_MODE_TUNNEL) {
                        continue;
                    }
                }
            } else if (tmpl.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
                if (entry.mode != MINIOS_NET_IPSEC_MODE_TUNNEL) {
                    continue;
                }
                if (!address_is_zero(tmpl.source) &&
                    memcmp(entry.tunnel_source, tmpl.source, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
                    continue;
                }
                if (!address_is_zero(tmpl.destination) &&
                    memcmp(entry.tunnel_destination, tmpl.destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
                    continue;
                }
            } else if (tmpl.mode == MINIOS_NET_IPSEC_MODE_TRANSPORT) {
                if (entry.mode != MINIOS_NET_IPSEC_MODE_TRANSPORT) {
                    continue;
                }
                if (memcmp(entry.destination, flow_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
                    continue;
                }
            } else {
                return false;
            }
            out_index = i;
            return true;
        }
    }
    return false;
}

bool lookup_policy_bundle_locked(const IpsecPolicyEntry& policy, u8 family, const u8* flow_destination, u32 flow_mark,
                                 bool forwarding, IpsecOutboundBundle& bundle) {
    bundle = {};
    if (policy.template_count == 0 || policy.template_count > MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES) {
        return false;
    }
    const auto policy_mark = forwarding ? flow_mark : policy.mark.value & policy.mark.mask;
    usize indices[MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES]{};
    for (usize i = 0; i < policy.template_count; ++i) {
        if (!find_policy_template_sa_locked(policy.templates[i], family, flow_destination, policy_mark, forwarding,
                                            indices[i])) {
            return false;
        }
    }
    for (usize i = 0; i < policy.template_count; ++i) {
        u64 sequence = 0;
        take_outbound_sequence_locked(g_ipsec_entries[indices[i]], sequence);
        bundle.entries[i] = make_outbound_sa(g_ipsec_entries[indices[i]], sequence);
    }
    bundle.count = policy.template_count;
    return true;
}

// A multicast route is an explicit pair of exact (source, group) policies.
// Only the tunnel leg carries a template. Wildcard, BOTH and default
// policies cannot implicitly turn a single-link group into a routed group.
bool multicast_leg_matches(const IpsecPolicyEntry* policy, u8 direction, bool tunnel) {
    if (!policy || policy->direction != direction) {
        return false;
    }
    if (policy->source_prefix != MINIOS_NET_IPSEC_PREFIX_MAX_BITS ||
        policy->destination_prefix != MINIOS_NET_IPSEC_PREFIX_MAX_BITS) {
        return false;
    }
    if (policy->protocol != MINIOS_NET_IPSEC_POLICY_PROTOCOL_UDP) {
        return false;
    }
    if (!tunnel) {
        return policy->action == MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW;
    }
    if (policy->action != MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC || policy->template_count != 1) {
        return false;
    }
    const auto& tmpl = policy->templates[0];
    if (tmpl.mode != MINIOS_NET_IPSEC_MODE_TUNNEL) {
        return false;
    }
    if (tmpl.spi || tmpl.reqid) {
        return true;
    }
    return !address_is_zero(tmpl.source) && !address_is_zero(tmpl.destination);
}

bool select_outbound_common(u8 family, const u8* src, const u8* dst, u8 upper_protocol, const u8* upper_header,
                            usize upper_length, u32 flow_mark, const IpsecTransit* transit, IpsecOutboundBundle& bundle,
                            bool& found, bool& drop) {
    const auto forwarding = transit != nullptr;
    const auto multicast = forwarding && family == MINIOS_NET_IPSEC_FAMILY_IPV6 && ipv6_addr_is_multicast(dst);
    found = false;
    drop = false;
    bundle = {};
    u16 source_port = 0;
    u16 destination_port = 0;
    extract_ports(upper_header, upper_length, upper_protocol, source_port, destination_port);
    IpsecPolicySnapshot acquire{};
    bool notify_acquire = false;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        const auto now = arch::timer::ticks();
        evaluate_all_policies_locked(now);
        if (!any_policy_locked(family, MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT)) {
            if (multicast || g_ipsec_default_block_out) {
                record_policy_drop();
                drop = true;
            } else {
                IpsecSaEntry sa{};
                u64 sequence = 0;
                found = lookup_outbound_locked(family, dst, forwarding, flow_mark, sa, sequence);
                if (found) {
                    bundle.count = 1;
                    bundle.entries[0] = make_outbound_sa(sa, sequence);
                }
            }
        } else {
            auto* const matched = best_matching_policy_locked(family, MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT, src, dst,
                                                              upper_protocol, source_port, destination_port, flow_mark);
            bool blocked = matched && matched->action == MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK;
            if (multicast) {
                blocked = !multicast_leg_matches(matched, MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT, !transit->from_tunnel);
            }
            if (!matched && g_ipsec_default_block_out) {
                blocked = true;
            }
            if (blocked) {
                record_policy_drop();
                drop = true;
            } else if (matched && matched->action == MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC) {
                found = lookup_policy_bundle_locked(*matched, family, dst, flow_mark, forwarding, bundle);
                if (!found) {
                    record_policy_drop();
                    drop = true;
                    if (matched->last_acquire_tick == 0 ||
                        now >= matched->last_acquire_tick + MINIOS_NET_IPSEC_ACQUIRE_THROTTLE_TICKS) {
                        matched->last_acquire_tick = now ? now : 1;
                        snapshot_policy(*matched, acquire);
                        notify_acquire = true;
                    }
                }
            }
            if (matched) {
                const auto policy_index = static_cast<usize>(matched - g_ipsec_policies);
                account_policy_locked(policy_index, upper_length, now);
            }
        }
    }
    drain_pending_notifications();
    if (notify_acquire) {
        (void)pfkey::notify_acquire(acquire);
        (void)netlink_xfrm::notify_acquire(acquire);
    }
    return true;
}

// A boot-wide IV space is independent of SA lifetimes and writable replay
// counters. Neither a flush nor a replacement can reset it. Across boots
// and peers the key manager must provision fresh directional key material.
sync::IrqSpinLock g_ctr_iv_lock;
u64 g_ctr_iv_mask = 0;
u64 g_ctr_iv_issued = 0;

bool prepare_esp_iv(IpsecCipher cipher, u8* iv) {
    if (cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC) {
        return drivers::random::fill(iv, lib::MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES);
    }
    static_assert(sizeof(g_ctr_iv_mask) == lib::MINIOS_LIB_CRYPTO_CTR_IV_BYTES);
    sync::IrqLockGuard guard(g_ctr_iv_lock);
    if (!g_ctr_iv_issued && !drivers::random::fill(reinterpret_cast<u8*>(&g_ctr_iv_mask), sizeof(g_ctr_iv_mask))) {
        return false;
    }
    if (g_ctr_iv_issued == UINT64_MAX) {
        return false;
    }
    ++g_ctr_iv_issued;
    const auto value = g_ctr_iv_issued ^ g_ctr_iv_mask;
    write_be32(iv, static_cast<u32>(value >> MINIOS_NET_IPSEC_SEQUENCE_LOW_BITS));
    write_be32(iv + sizeof(u32), static_cast<u32>(value));
    return true;
}

// RFC 4106 authenticates SPI || sequence (including the ESN high word
// before the low word). HMAC ESP instead appends the high word after data.
struct EspAssociatedData {
    u8 bytes[MINIOS_NET_IPSEC_ESP_HEADER_BYTES + MINIOS_NET_IPSEC_ESN_HIGH_BYTES]{};
    usize length = MINIOS_NET_IPSEC_ESP_HEADER_BYTES;

    EspAssociatedData(u32 spi, u64 sequence, bool esn) {
        write_be32(this->bytes, spi);
        if (esn) {
            write_be32(this->bytes + sizeof(spi), static_cast<u32>(sequence >> MINIOS_NET_IPSEC_SEQUENCE_LOW_BITS));
            this->length += MINIOS_NET_IPSEC_ESN_HIGH_BYTES;
        }
        write_be32(this->bytes + this->length - sizeof(u32), static_cast<u32>(sequence));
    }
};

template<typename Association>
bool esp_hmac(const Association& sa, u64 sequence, const u8* header, usize length, u8* digest) {
    IpsecHmacContext hmac{};
    if (!ipsec_hmac_init(hmac, sa.auth_algorithm, sa.auth_key, sa.auth_key_length)) {
        return false;
    }
    ipsec_hmac_update(hmac, header, length);
    if (sa.esn) {
        u8 high[MINIOS_NET_IPSEC_ESN_HIGH_BYTES]{};
        write_be32(high, static_cast<u32>(sequence >> MINIOS_NET_IPSEC_SEQUENCE_LOW_BITS));
        ipsec_hmac_update(hmac, high, sizeof(high));
    }
    ipsec_hmac_final(hmac, digest);
    return true;
}

bool seal_esp(const IpsecOutboundSa& sa, u64 sequence, u8* header, usize prefix, usize length, u8* icv) {
    const auto* const iv = header + MINIOS_NET_IPSEC_ESP_HEADER_BYTES;
    auto* const text = header + prefix;
    if (sa.cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM) {
        const EspAssociatedData aad(sa.spi, sequence, sa.esn);
        const lib::EspGcmPacket packet{sa.crypt_key, sa.crypt_key_length, iv, aad.bytes, aad.length, text, length};
        return packet.seal(icv, sa.auth_trunc_length);
    }
    const auto encrypted = sa.cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CTR
                               ? lib::aes_ctr_rfc3686(sa.crypt_key, sa.crypt_key_length, iv, text, length)
                               : lib::aes_cbc_encrypt(sa.crypt_key, sa.crypt_key_length, iv, text, length);
    u8 digest[MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES]{};
    if (!encrypted || !esp_hmac(sa, sequence, header, prefix + length, digest)) {
        return false;
    }
    memcpy(icv, digest, sa.auth_trunc_length);
    return true;
}

bool open_esp(const IpsecSaEntry& sa, u64 sequence, u8* header, usize prefix, usize length) {
    const auto* const iv = header + MINIOS_NET_IPSEC_ESP_HEADER_BYTES;
    auto* const text = header + prefix;
    const auto* const icv = text + length;
    if (sa.cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM) {
        const EspAssociatedData aad(sa.spi, sequence, sa.esn);
        const lib::EspGcmPacket packet{sa.crypt_key, sa.crypt_key_length, iv, aad.bytes, aad.length, text, length};
        return packet.open(icv, sa.auth_trunc_length);
    }
    u8 digest[MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES]{};
    if (!esp_hmac(sa, sequence, header, prefix + length, digest) || !verify_icv(digest, icv, sa.auth_trunc_length)) {
        return false;
    }
    return sa.cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CTR
               ? lib::aes_ctr_rfc3686(sa.crypt_key, sa.crypt_key_length, iv, text, length)
               : lib::aes_cbc_decrypt(sa.crypt_key, sa.crypt_key_length, iv, text, length);
}

bool encapsulate_transport(const IpsecOutboundSa& sa, u64 sequence, u8 protected_protocol, usize outer_header_bytes,
                           SkBuff* skb, u8& wire_protocol) {
    if (!sequence) {
        return false;
    }
    if (sa.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
        const auto header_bytes = MINIOS_NET_IPSEC_AH_FIXED_BYTES + static_cast<usize>(sa.auth_trunc_length);
        if (skb->headroom() < header_bytes + outer_header_bytes) {
            return false;
        }
        auto* const ah = skb->push(header_bytes);
        if (!ah) {
            return false;
        }
        memset(ah, 0, header_bytes);
        ah[0] = protected_protocol;
        ah[1] = static_cast<u8>(header_bytes / MINIOS_NET_IPSEC_AH_LENGTH_WORD - MINIOS_NET_IPSEC_AH_LENGTH_OFFSET);
        write_be32(ah + MINIOS_NET_IPSEC_AH_SPI_OFFSET, sa.spi);
        write_be32(ah + MINIOS_NET_IPSEC_AH_SEQUENCE_OFFSET,
                   static_cast<u32>(sequence & MINIOS_NET_IPSEC_SEQUENCE_LOW_MASK));
        wire_protocol = MINIOS_NET_IPSEC_PROTOCOL_AH;
        return true;
    }
    const auto icv_length = static_cast<usize>(sa.auth_trunc_length);
    const auto payload_length = skb->len();
    const auto unpadded = payload_length + MINIOS_NET_IPSEC_ESP_TRAILER_BYTES;
    const auto alignment = esp_alignment(sa.cipher);
    const auto padding = (alignment - unpadded % alignment) % alignment;
    const auto cipher_length = unpadded + padding;
    const auto encap_header_bytes = sa.encap_present ? MINIOS_NET_IPSEC_UDP_HEADER_BYTES : 0;
    const auto iv_bytes = esp_iv_bytes(sa.cipher);
    const auto prefix_length = MINIOS_NET_IPSEC_ESP_HEADER_BYTES + iv_bytes;
    if (skb->headroom() < prefix_length + outer_header_bytes + encap_header_bytes) {
        return false;
    }
    if (skb->tailroom() < padding + MINIOS_NET_IPSEC_ESP_TRAILER_BYTES + icv_length) {
        return false;
    }
    u8 fresh_iv[lib::MINIOS_LIB_CRYPTO_AES_BLOCK_BYTES]{};
    if (!prepare_esp_iv(sa.cipher, fresh_iv)) {
        return false;
    }
    auto* const padding_bytes = skb->put(padding);
    if (padding && !padding_bytes) {
        return false;
    }
    for (usize index = 0; index < padding; ++index) {
        padding_bytes[index] =
            sa.cipher != IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC ? static_cast<u8>(index + 1) : 0;
    }
    auto* const trailer = skb->put(MINIOS_NET_IPSEC_ESP_TRAILER_BYTES);
    if (!trailer) {
        return false;
    }
    trailer[0] = static_cast<u8>(padding);
    trailer[1] = protected_protocol;
    auto* const header = skb->push(prefix_length);
    if (!header) {
        return false;
    }
    write_be32(header + MINIOS_NET_IPSEC_ESP_SPI_OFFSET, sa.spi);
    write_be32(header + MINIOS_NET_IPSEC_ESP_SEQUENCE_OFFSET,
               static_cast<u32>(sequence & MINIOS_NET_IPSEC_SEQUENCE_LOW_MASK));
    auto* const iv = header + MINIOS_NET_IPSEC_ESP_HEADER_BYTES;
    memcpy(iv, fresh_iv, iv_bytes);
    auto* const icv = skb->put(icv_length);
    if (!icv || !seal_esp(sa, sequence, header, prefix_length, cipher_length, icv)) {
        return false;
    }
    wire_protocol = MINIOS_NET_IPSEC_PROTOCOL_ESP;
    if (sa.encap_present) {
        if (skb->headroom() < MINIOS_NET_IPSEC_UDP_HEADER_BYTES) {
            return false;
        }
        auto* const udp = skb->push(MINIOS_NET_IPSEC_UDP_HEADER_BYTES);
        if (!udp) {
            return false;
        }
        write_be16(udp + MINIOS_NET_IPSEC_UDP_SOURCE_PORT_OFFSET, sa.encap_source_port);
        write_be16(udp + MINIOS_NET_IPSEC_UDP_DESTINATION_PORT_OFFSET, sa.encap_destination_port);
        write_be16(udp + MINIOS_NET_IPSEC_UDP_LENGTH_OFFSET, static_cast<u16>(skb->len()));
        write_be16(udp + MINIOS_NET_IPSEC_UDP_CHECKSUM_OFFSET, 0);
        wire_protocol = MINIOS_NET_IPSEC_UDP_PROTOCOL;
    }
    return true;
}

bool finish_ah_common(SkBuff* skb, u8 family, const u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES],
                      const u8* header_copy, usize header_length) {
    if (!skb || !destination) {
        return false;
    }
    if (!header_copy) {
        return false;
    }
    if (skb->len() < header_length + MINIOS_NET_IPSEC_AH_FIXED_BYTES) {
        return false;
    }
    const auto* const mutable_ah = skb->data + header_length;
    const auto spi = read_be32(mutable_ah + MINIOS_NET_IPSEC_AH_SPI_OFFSET);
    IpsecSaEntry sa{};
    bool found = false;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        const auto forwarding = skb->unicast_ingress || skb->multicast_ingress;
        found = lookup_outbound_ah_locked(family, destination, spi, skb->mark, forwarding, sa);
    }
    if (!found) {
        return false;
    }
    const auto icv_length = static_cast<usize>(sa.auth_trunc_length);
    const auto ah_length = MINIOS_NET_IPSEC_AH_FIXED_BYTES + icv_length;
    if (skb->len() < header_length + ah_length) {
        return false;
    }
    auto* const icv = skb->data + header_length + MINIOS_NET_IPSEC_AH_ICV_OFFSET;
    memset(icv, 0, icv_length);
    IpsecHmacContext hmac{};
    if (!ipsec_hmac_init(hmac, sa.auth_algorithm, sa.auth_key, sa.auth_key_length)) {
        return false;
    }
    ipsec_hmac_update(hmac, header_copy, header_length);
    ipsec_hmac_update(hmac, mutable_ah, skb->len() - header_length);
    if (sa.esn) {
        u8 esn_high[MINIOS_NET_IPSEC_ESN_HIGH_BYTES]{};
        write_be32(esn_high, skb->ipsec_esn_high);
        ipsec_hmac_update(hmac, esn_high, sizeof(esn_high));
    }
    u8 digest[MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES]{};
    ipsec_hmac_final(hmac, digest);
    memcpy(icv, digest, icv_length);
    account_state(family, sa.protocol, destination, sa.spi, skb->len(), skb->mark);
    return true;
}

void record_inbound_layer(SkBuff* skb, const IpsecSaEntry& sa) {
    if (!skb || skb->ipsec_layer_count >= SkBuff::MINIOS_NET_SKB_IPSEC_LAYERS_MAX) {
        return;
    }
    skb->ipsec_layer_protocol[skb->ipsec_layer_count] = sa.protocol;
    skb->ipsec_layer_mode[skb->ipsec_layer_count] = sa.mode;
    skb->ipsec_layer_identity[skb->ipsec_layer_count] = sa.inbound_identity;
    if (sa.sa_dir == MINIOS_NET_IPSEC_SA_DIR_OUT) {
        skb->unicast_ingress = false;
    }
    skb->mark = (skb->mark & ~sa.set_mark.mask) | (sa.set_mark.value & sa.set_mark.mask);
    ++skb->ipsec_layer_count;
}

bool inbound_ah_common(SkBuff*& skb, u8& next_header, u8 family, const u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES],
                       const u8* header_copy, usize header_length) {
    if (!skb || !destination) {
        record_result(true, false);
        return false;
    }
    if (!header_copy) {
        record_result(true, false);
        return false;
    }
    if (skb->len() < MINIOS_NET_IPSEC_AH_FIXED_BYTES) {
        record_result(true, false);
        return false;
    }
    const auto* const ah = skb->data;
    const auto following = ah[0];
    const auto length_words = static_cast<usize>(ah[1]);
    const auto ah_length = (length_words + MINIOS_NET_IPSEC_AH_LENGTH_OFFSET) * MINIOS_NET_IPSEC_AH_LENGTH_WORD;
    if (!length_words || ah_length > skb->len()) {
        record_result(true, false);
        return false;
    }
    const auto spi = read_be32(ah + MINIOS_NET_IPSEC_AH_SPI_OFFSET);
    const auto sequence_low = read_be32(ah + MINIOS_NET_IPSEC_AH_SEQUENCE_OFFSET);
    IpsecSaEntry sa{};
    u64 sequence = 0;
    bool found = false;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        found =
            lookup_inbound_locked(family, MINIOS_NET_IPSEC_PROTOCOL_AH, destination, spi, sequence_low, sa, sequence);
    }
    if (!found) {
        record_result(true, false);
        return false;
    }
    if (skb->ipsec_layer_count >= SkBuff::MINIOS_NET_SKB_IPSEC_LAYERS_MAX) {
        record_result(true, false);
        return false;
    }
    const auto icv_length = static_cast<usize>(sa.auth_trunc_length);
    if (ah_length != MINIOS_NET_IPSEC_AH_FIXED_BYTES + icv_length) {
        record_result(true, false);
        return false;
    }
    IpsecHmacContext hmac{};
    if (!ipsec_hmac_init(hmac, sa.auth_algorithm, sa.auth_key, sa.auth_key_length)) {
        record_result(true, false);
        return false;
    }
    ipsec_hmac_update(hmac, header_copy, header_length);
    ipsec_hmac_update(hmac, ah, MINIOS_NET_IPSEC_AH_FIXED_BYTES);
    const u8 zeros[MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES]{};
    ipsec_hmac_update(hmac, zeros, icv_length);
    ipsec_hmac_update(hmac, ah + ah_length, skb->len() - ah_length);
    if (sa.esn) {
        u8 esn_high[MINIOS_NET_IPSEC_ESN_HIGH_BYTES]{};
        write_be32(esn_high, static_cast<u32>(sequence >> MINIOS_NET_IPSEC_SEQUENCE_LOW_BITS));
        ipsec_hmac_update(hmac, esn_high, sizeof(esn_high));
    }
    u8 digest[MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES]{};
    ipsec_hmac_final(hmac, digest);
    if (!verify_icv(digest, ah + MINIOS_NET_IPSEC_AH_ICV_OFFSET, icv_length)) {
        record_result(true, false);
        return false;
    }
    if (!replay_accept(sa, sequence, skb->len())) {
        record_replay(true);
        return false;
    }
    record_inbound_layer(skb, sa);
    skb->pull(ah_length);
    next_header = following;
    record_result(true, true);
    return true;
}

bool inbound_esp_common(SkBuff*& skb, u8& next_header, u8 family,
                        const u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]) {
    if (!skb || !destination) {
        record_result(false, false);
        return false;
    }
    const auto* const esp = skb->data;
    if (skb->len() < MINIOS_NET_IPSEC_ESP_HEADER_BYTES) {
        record_result(false, false);
        return false;
    }
    const auto protected_length = skb->len();
    const auto spi = read_be32(esp + MINIOS_NET_IPSEC_ESP_SPI_OFFSET);
    const auto sequence_low = read_be32(esp + MINIOS_NET_IPSEC_ESP_SEQUENCE_OFFSET);
    IpsecSaEntry sa{};
    u64 sequence = 0;
    bool found = false;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        found =
            lookup_inbound_locked(family, MINIOS_NET_IPSEC_PROTOCOL_ESP, destination, spi, sequence_low, sa, sequence);
    }
    if (!found) {
        record_result(false, false);
        return false;
    }
    if (skb->ipsec_layer_count >= SkBuff::MINIOS_NET_SKB_IPSEC_LAYERS_MAX) {
        record_result(false, false);
        return false;
    }
    const auto icv_length = static_cast<usize>(sa.auth_trunc_length);
    const auto prefix_length = MINIOS_NET_IPSEC_ESP_HEADER_BYTES + esp_iv_bytes(sa.cipher);
    if (skb->len() < prefix_length + icv_length) {
        record_result(false, false);
        return false;
    }
    const auto authenticated_length = skb->len() - icv_length;
    const auto cipher_length = authenticated_length - prefix_length;
    const auto alignment = esp_alignment(sa.cipher);
    if (cipher_length < alignment || cipher_length % alignment) {
        record_result(false, false);
        return false;
    }
    if (!open_esp(sa, sequence, skb->data, prefix_length, cipher_length)) {
        record_result(false, false);
        return false;
    }
    auto* const ciphertext = skb->data + prefix_length;
    const auto padding = static_cast<usize>(ciphertext[cipher_length - 2]);
    const auto inner_protocol = ciphertext[cipher_length - 1];
    if (padding > cipher_length - MINIOS_NET_IPSEC_ESP_TRAILER_BYTES) {
        record_result(false, false);
        return false;
    }
    const auto payload_length = cipher_length - padding - MINIOS_NET_IPSEC_ESP_TRAILER_BYTES;
    if (sa.cipher != IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC) {
        for (usize index = 0; index < padding; ++index) {
            if (ciphertext[payload_length + index] != index + 1) {
                record_result(false, false);
                return false;
            }
        }
    }
    if (!replay_accept(sa, sequence, protected_length)) {
        record_replay(false);
        return false;
    }
    record_inbound_layer(skb, sa);
    memmove(skb->data, ciphertext, payload_length);
    skb->tail = skb->data + payload_length;
    next_header = inner_protocol;
    record_result(false, true);
    return true;
}

bool push_outbound_ipv6_header(const u8 source[MINIOS_NET_IPSEC_ADDRESS_BYTES],
                               const u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES], u8 protocol, SkBuff* skb) {
    if (skb->headroom() < MINIOS_NET_IPSEC_IPV6_HEADER_BYTES) {
        return false;
    }
    const auto payload_length = skb->len();
    auto* const inner = skb->push(MINIOS_NET_IPSEC_IPV6_HEADER_BYTES);
    if (!inner) {
        return false;
    }
    memset(inner, 0, MINIOS_NET_IPSEC_IPV6_HEADER_BYTES);
    write_be32(inner, MINIOS_NET_IPSEC_IPV6_VERSION_FLOW);
    inner[MINIOS_NET_IPSEC_IPV6_PAYLOAD_LENGTH_OFFSET] =
        static_cast<u8>((payload_length >> MINIOS_NET_IPSEC_IPV6_PAYLOAD_LENGTH_SHIFT) & MINIOS_NET_IPSEC_BYTE_MASK);
    inner[MINIOS_NET_IPSEC_IPV6_PAYLOAD_LENGTH_OFFSET + 1] =
        static_cast<u8>(payload_length & MINIOS_NET_IPSEC_BYTE_MASK);
    inner[MINIOS_NET_IPSEC_IPV6_NEXT_HEADER_OFFSET] = protocol;
    inner[MINIOS_NET_IPSEC_IPV6_HOP_LIMIT_OFFSET] = MINIOS_NET_IPSEC_INNER_HOP_LIMIT;
    memcpy(inner + MINIOS_NET_IPSEC_IPV6_SOURCE_OFFSET, source, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    memcpy(inner + MINIOS_NET_IPSEC_ADDRESS_DST_OFFSET, destination, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    return true;
}

bool push_outbound_ipv4_header(const u8 source[MINIOS_NET_IPSEC_ADDRESS_BYTES],
                               const u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES], u8 protocol, SkBuff* skb) {
    if (skb->headroom() < MINIOS_NET_IPSEC_IPV4_HEADER_BYTES) {
        return false;
    }
    const auto payload_length = skb->len();
    if (payload_length > MINIOS_NET_IPSEC_PORT_MAX) {
        return false;
    }
    auto* const inner = skb->push(MINIOS_NET_IPSEC_IPV4_HEADER_BYTES);
    if (!inner) {
        return false;
    }
    memset(inner, 0, MINIOS_NET_IPSEC_IPV4_HEADER_BYTES);
    inner[0] = MINIOS_NET_IPSEC_IPV4_VERSION_IHL;
    const auto total_length = static_cast<u16>(MINIOS_NET_IPSEC_IPV4_HEADER_BYTES + payload_length);
    inner[MINIOS_NET_IPSEC_IPV4_TOTAL_LENGTH_OFFSET] = static_cast<u8>(total_length >> 8U);
    inner[MINIOS_NET_IPSEC_IPV4_TOTAL_LENGTH_OFFSET + 1] = static_cast<u8>(total_length & 0xffU);
    inner[MINIOS_NET_IPSEC_IPV4_FRAGMENT_OFFSET] = static_cast<u8>(MINIOS_NET_IPSEC_IPV4_DF_FLAGS >> 8U);
    inner[MINIOS_NET_IPSEC_IPV4_FRAGMENT_OFFSET + 1] = static_cast<u8>(MINIOS_NET_IPSEC_IPV4_DF_FLAGS & 0xffU);
    inner[MINIOS_NET_IPSEC_IPV4_TTL_OFFSET] = MINIOS_NET_IPSEC_IPV4_DEFAULT_TTL;
    inner[MINIOS_NET_IPSEC_IPV4_PROTOCOL_OFFSET] = protocol;
    memcpy(inner + MINIOS_NET_IPSEC_IPV4_SOURCE_OFFSET, source, MINIOS_NET_IPSEC_IPV4_ADDRESS_BYTES);
    memcpy(inner + MINIOS_NET_IPSEC_IPV4_DESTINATION_OFFSET, destination, MINIOS_NET_IPSEC_IPV4_ADDRESS_BYTES);
    write_be16(inner + MINIOS_NET_IPSEC_IPV4_CHECKSUM_OFFSET, inet_checksum(inner, MINIOS_NET_IPSEC_IPV4_HEADER_BYTES));
    return true;
}

bool push_outbound_ip_header(u8 family, const u8 source[MINIOS_NET_IPSEC_ADDRESS_BYTES],
                             const u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES], u8 protocol, SkBuff* skb) {
    if (family == MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return push_outbound_ipv6_header(source, destination, protocol, skb);
    }
    if (family == MINIOS_NET_IPSEC_FAMILY_IPV4) {
        return push_outbound_ipv4_header(source, destination, protocol, skb);
    }
    return false;
}

bool finalize_pending_ah(const IpsecOutboundSa& item, u8 family, const u8* ip_header, usize ip_header_length,
                         usize ah_offset, SkBuff* skb) {
    if (!ip_header || !skb) {
        return false;
    }
    const auto& sa = item;
    const auto icv_length = static_cast<usize>(sa.auth_trunc_length);
    const auto ah_length = MINIOS_NET_IPSEC_AH_FIXED_BYTES + icv_length;
    if (skb->len() < ah_offset + ah_length) {
        return false;
    }
    auto* const mutable_ah = skb->data + ah_offset;
    if (read_be32(mutable_ah + MINIOS_NET_IPSEC_AH_SPI_OFFSET) != sa.spi) {
        return false;
    }
    u8 header_copy[MINIOS_NET_IPSEC_IPV4_MAX_HEADER_BYTES]{};
    if (family == MINIOS_NET_IPSEC_FAMILY_IPV6) {
        if (ip_header_length != MINIOS_NET_IPSEC_IPV6_HEADER_BYTES) {
            return false;
        }
        memcpy(header_copy, ip_header, ip_header_length);
        header_copy[0] = MINIOS_NET_IPSEC_IPV6_VERSION_PREFIX;
        header_copy[1] = 0;
        header_copy[2] = 0;
        header_copy[3] = 0;
        header_copy[MINIOS_NET_IPSEC_IPV6_HOP_LIMIT_OFFSET] = 0;
    } else if (family == MINIOS_NET_IPSEC_FAMILY_IPV4) {
        if (ip_header_length != MINIOS_NET_IPSEC_IPV4_HEADER_BYTES) {
            return false;
        }
        memcpy(header_copy, ip_header, ip_header_length);
        header_copy[MINIOS_NET_IPSEC_IPV4_TOS_OFFSET] = 0;
        header_copy[MINIOS_NET_IPSEC_IPV4_FRAGMENT_OFFSET] = 0;
        header_copy[MINIOS_NET_IPSEC_IPV4_FRAGMENT_OFFSET + 1] = 0;
        header_copy[MINIOS_NET_IPSEC_IPV4_TTL_OFFSET] = 0;
        header_copy[MINIOS_NET_IPSEC_IPV4_CHECKSUM_OFFSET] = 0;
        header_copy[MINIOS_NET_IPSEC_IPV4_CHECKSUM_OFFSET + 1] = 0;
    } else {
        return false;
    }
    auto* const icv = mutable_ah + MINIOS_NET_IPSEC_AH_ICV_OFFSET;
    memset(icv, 0, icv_length);
    IpsecHmacContext hmac{};
    if (!ipsec_hmac_init(hmac, sa.auth_algorithm, sa.auth_key, sa.auth_key_length)) {
        return false;
    }
    ipsec_hmac_update(hmac, header_copy, ip_header_length);
    ipsec_hmac_update(hmac, mutable_ah, skb->len() - ah_offset);
    if (sa.esn) {
        u8 esn_high[MINIOS_NET_IPSEC_ESN_HIGH_BYTES]{};
        write_be32(esn_high, static_cast<u32>(item.sequence >> MINIOS_NET_IPSEC_SEQUENCE_LOW_BITS));
        ipsec_hmac_update(hmac, esn_high, sizeof(esn_high));
    }
    u8 digest[MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES]{};
    ipsec_hmac_final(hmac, digest);
    memcpy(icv, digest, icv_length);
    account_state(sa.family, sa.protocol, sa.destination, sa.spi, skb->len(), skb->mark);
    return true;
}

// A preceding transport transform may have changed protocol and length.
// Restore only the fields that describe the original transit datagram.
void restore_transit_header(u8 family, u8* inner, IpsecTransit& transit) {
    if (family == MINIOS_NET_IPSEC_FAMILY_IPV4) {
        constexpr usize MINIOS_NET_IPSEC_IPV4_ID_OFFSET = 4;
        constexpr usize MINIOS_NET_IPSEC_IPV4_ID_FLAGS_BYTES = 4;
        inner[MINIOS_NET_IPSEC_IPV4_TOS_OFFSET] = transit.header[MINIOS_NET_IPSEC_IPV4_TOS_OFFSET];
        memcpy(inner + MINIOS_NET_IPSEC_IPV4_ID_OFFSET, transit.header + MINIOS_NET_IPSEC_IPV4_ID_OFFSET,
               MINIOS_NET_IPSEC_IPV4_ID_FLAGS_BYTES);
        inner[MINIOS_NET_IPSEC_IPV4_TTL_OFFSET] = transit.header[MINIOS_NET_IPSEC_IPV4_TTL_OFFSET];
        write_be16(inner + MINIOS_NET_IPSEC_IPV4_CHECKSUM_OFFSET, 0);
        write_be16(inner + MINIOS_NET_IPSEC_IPV4_CHECKSUM_OFFSET,
                   inet_checksum(inner, MINIOS_NET_IPSEC_IPV4_HEADER_BYTES));
    } else {
        memcpy(inner, transit.header, MINIOS_NET_IPSEC_IPV6_PAYLOAD_LENGTH_OFFSET);
        inner[MINIOS_NET_IPSEC_IPV6_HOP_LIMIT_OFFSET] = transit.header[MINIOS_NET_IPSEC_IPV6_HOP_LIMIT_OFFSET];
    }
    transit.tunneled = true;
}

// Work backwards from the link MTU. Round down to the cipher's ESP
// alignment before subtracting the trailer and any inner IP header.
// Reserve exactly the required prefix, including Ethernet. This keeps even
// nested tunnels within one SkBuff and leaves the original intact on PTB.
bool reserve_transit_bundle(IpsecTransit& transit, SkBuff& packet, const IpsecOutboundBundle& bundle, usize ip_bytes) {
    if (!transit.header || transit.mtu_bytes < ip_bytes) {
        return false;
    }
    if (transit.mtu_bytes > SkBuff::MINIOS_NET_SKB_STORAGE_BYTES ||
        transit.link_header_bytes > SkBuff::MINIOS_NET_SKB_STORAGE_BYTES - transit.mtu_bytes) {
        return false;
    }
    auto capacity = transit.mtu_bytes - ip_bytes;
    auto headroom = transit.link_header_bytes + ip_bytes;
    for (auto index = bundle.count; index; --index) {
        const auto& sa = bundle.entries[index - 1];
        if (sa.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
            const auto ah_bytes = MINIOS_NET_IPSEC_AH_FIXED_BYTES + sa.auth_trunc_length;
            if (capacity < ah_bytes) {
                return false;
            }
            capacity -= ah_bytes;
            headroom += ah_bytes;
        } else {
            const auto alignment = esp_alignment(sa.cipher);
            const auto prefix = MINIOS_NET_IPSEC_ESP_HEADER_BYTES + esp_iv_bytes(sa.cipher) +
                                (sa.encap_present ? MINIOS_NET_IPSEC_UDP_HEADER_BYTES : 0);
            if (capacity < prefix + sa.auth_trunc_length + alignment) {
                return false;
            }
            capacity -= prefix + sa.auth_trunc_length;
            capacity -= capacity % alignment;
            capacity -= MINIOS_NET_IPSEC_ESP_TRAILER_BYTES;
            headroom += prefix;
        }
        if (sa.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
            if (capacity < ip_bytes) {
                return false;
            }
            capacity -= ip_bytes;
            headroom += ip_bytes;
        }
    }
    const auto bytes = packet.len();
    if (bytes > capacity) {
        transit.too_big = true;
        transit.mtu_bytes = capacity + ip_bytes;
        return false;
    }
    auto* const start = packet.storage + headroom;
    memmove(start, packet.data, bytes);
    packet.data = start;
    packet.tail = start + bytes;
    return true;
}

bool apply_outbound_bundle(u8 family, const u8 src[MINIOS_NET_IPSEC_ADDRESS_BYTES],
                           const u8 dst[MINIOS_NET_IPSEC_ADDRESS_BYTES], u8 upper_protocol, SkBuff* skb,
                           const IpsecOutboundBundle& bundle, u8& wire_protocol,
                           u8 outer_source[MINIOS_NET_IPSEC_ADDRESS_BYTES],
                           u8 outer_destination[MINIOS_NET_IPSEC_ADDRESS_BYTES], IpsecTransit* transit) {
    wire_protocol = upper_protocol;
    memcpy(outer_source, src, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    memcpy(outer_destination, dst, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    if (!skb || bundle.count == 0) {
        return true;
    }
    if (bundle.count > MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES) {
        return false;
    }
    u8 current_source[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 current_destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    memcpy(current_source, src, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    memcpy(current_destination, dst, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    u8 current_protocol = upper_protocol;
    const auto ip_header_bytes = family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_IPSEC_IPV4_HEADER_BYTES
                                                                        : MINIOS_NET_IPSEC_IPV6_HEADER_BYTES;
    const auto ip_protocol =
        family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_IPSEC_PROTOCOL_IPV4 : MINIOS_NET_IPSEC_PROTOCOL_IPV6;
    if (transit) {
        if (!reserve_transit_bundle(*transit, *skb, bundle, ip_header_bytes)) {
            return false;
        }
    }
    bool pending_ah = false;
    usize pending_ah_index = 0;
    for (usize i = 0; i < bundle.count; ++i) {
        const auto& item = bundle.entries[i];
        const auto& sa = item;
        if (sa.family != family) {
            return false;
        }
        const bool last = i + 1 == bundle.count;
        u8 protected_protocol = current_protocol;
        if (sa.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
            if (!push_outbound_ip_header(family, current_source, current_destination, current_protocol, skb)) {
                return false;
            }
            if (transit && !transit->tunneled) {
                restore_transit_header(family, skb->data, *transit);
            }
            if (pending_ah) {
                if (!finalize_pending_ah(bundle.entries[pending_ah_index], family, skb->data, ip_header_bytes,
                                         ip_header_bytes, skb)) {
                    return false;
                }
                pending_ah = false;
            }
            memcpy(current_source, sa.tunnel_source, MINIOS_NET_IPSEC_ADDRESS_BYTES);
            memcpy(current_destination, sa.tunnel_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES);
            protected_protocol = ip_protocol;
        } else if (sa.mode == MINIOS_NET_IPSEC_MODE_TRANSPORT) {
            if (pending_ah) {
                return false;
            }
            protected_protocol = current_protocol;
        } else {
            return false;
        }
        u8 layer_wire = 0;
        if (!encapsulate_transport(sa, item.sequence, protected_protocol, ip_header_bytes, skb, layer_wire)) {
            return false;
        }
        current_protocol = layer_wire;
        if (sa.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
            if (!last) {
                pending_ah = true;
                pending_ah_index = i;
            }
        } else if (sa.protocol == MINIOS_NET_IPSEC_PROTOCOL_ESP) {
            account_state(sa.family, sa.protocol, sa.destination, sa.spi, skb->len() + ip_header_bytes, skb->mark);
        } else {
            return false;
        }
    }
    if (current_protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
        const auto& item = bundle.entries[bundle.count - 1];
        skb->ipsec_esn_high = item.esn ? static_cast<u32>(item.sequence >> MINIOS_NET_IPSEC_SEQUENCE_LOW_BITS) : 0;
        if (transit) {
            transit->added_ah = true;
        }
    } else {
        skb->ipsec_esn_high = 0;
    }
    memcpy(outer_source, current_source, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    memcpy(outer_destination, current_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    wire_protocol = current_protocol;
    return true;
}

bool forward_layer_matches_locked(u64 identity, u8 family, const IpsecPolicyTemplate& tmpl) {
    if (!identity) {
        return false;
    }
    for (const auto& entry : g_ipsec_entries) {
        if (!entry.used || entry.inbound_identity != identity) {
            continue;
        }
        if (!ensure_state_lifetime_locked(static_cast<usize>(&entry - g_ipsec_entries))) {
            return false;
        }
        if (entry.family != family || entry.sa_dir == MINIOS_NET_IPSEC_SA_DIR_OUT) {
            return false;
        }
        if (tmpl.spi && entry.spi != tmpl.spi) {
            return false;
        }
        if (tmpl.reqid && entry.reqid != tmpl.reqid) {
            return false;
        }
        const auto tunnel = entry.mode == MINIOS_NET_IPSEC_MODE_TUNNEL;
        const auto* const src = tunnel ? entry.tunnel_source : entry.source;
        const auto* const dst = tunnel ? entry.tunnel_destination : entry.destination;
        if (!address_is_zero(tmpl.source) && memcmp(src, tmpl.source, MINIOS_NET_IPSEC_ADDRESS_BYTES)) {
            return false;
        }
        return address_is_zero(tmpl.destination) || !memcmp(dst, tmpl.destination, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    }
    return false;
}

bool inbound_ipsec_policy_matches(const IpsecPolicyEntry& policy, const SkBuff* skb) {
    if (!skb) {
        return false;
    }
    if (policy.template_count == 0 || policy.template_count > MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES) {
        return false;
    }
    if (skb->ipsec_layer_count != policy.template_count) {
        return false;
    }
    for (usize i = 0; i < policy.template_count; ++i) {
        const auto layer_index = policy.template_count - 1 - i;
        const auto& tmpl = policy.templates[i];
        if (skb->ipsec_layer_protocol[layer_index] != tmpl.protocol) {
            return false;
        }
        if (tmpl.mode != MINIOS_NET_IPSEC_MODE_ANY && skb->ipsec_layer_mode[layer_index] != tmpl.mode) {
            return false;
        }
        if (policy.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD &&
            !forward_layer_matches_locked(skb->ipsec_layer_identity[layer_index], policy.family, tmpl)) {
            return false;
        }
    }
    return true;
}

bool policy_allows_common(u8 family, const u8* src, const u8* dst, u8 upper_protocol, const u8* upper_header,
                          usize upper_length, const SkBuff* skb, u8 direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_IN) {
    if (!src || !dst) {
        return false;
    }
    u16 source_port = 0;
    u16 destination_port = 0;
    extract_ports(upper_header, upper_length, upper_protocol, source_port, destination_port);
    bool allowed = true;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        const auto now = arch::timer::ticks();
        evaluate_all_policies_locked(now);
        const auto forwarding = direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD;
        const auto multicast = forwarding && family == MINIOS_NET_IPSEC_FAMILY_IPV6 && ipv6_addr_is_multicast(dst);
        const auto mark = forwarding && skb ? skb->mark : 0U;
        auto* const policy = best_matching_policy_locked(family, direction, src, dst, upper_protocol, source_port,
                                                         destination_port, mark);
        if (!policy) {
            allowed = !multicast && !(forwarding ? g_ipsec_default_block_fwd : g_ipsec_default_block_in);
        } else {
            allowed = policy->action != MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK;
            if (multicast) {
                allowed = multicast_leg_matches(policy, direction, skb->ipsec_tunnel_depth != 0);
            }
            if (allowed && policy->action == MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC) {
                allowed = inbound_ipsec_policy_matches(*policy, skb);
            }
            account_policy_locked(static_cast<usize>(policy - g_ipsec_policies), upper_length, now);
        }
        if (!allowed) {
            record_policy_drop();
        }
    }
    drain_pending_notifications();
    return allowed;
}

}  // namespace

i64 ipsec_apply_config_text(const char* text, usize length) {
    if (!text) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    usize start = 0;
    while (start < length) {
        usize end = start;
        while (end < length && text[end] != '\n') {
            ++end;
        }
        const auto result = apply_line(text + start, end - start);
        if (result < 0) {
            return result;
        }
        start = end < length ? end + 1 : end;
    }
    return 0;
}

void ipsec_reset_all() {
    sync::IrqLockGuard guard(g_ipsec_lock);
    for (auto& entry : g_ipsec_entries) {
        entry = {};
    }
    for (auto& entry : g_ipsec_policies) {
        entry = {};
    }
    for (auto& pending : g_pending_expires) {
        pending = {};
    }
    for (auto& pending : g_pending_aevents) {
        pending = {};
    }
    for (auto& pending : g_pending_policy_expires) {
        pending = {};
    }
    g_ipsec_default_block_in = false;
    g_ipsec_default_block_fwd = false;
    g_ipsec_default_block_out = false;
    g_ipsec_spd_threshold_lbits4 = MINIOS_NET_IPSEC_SPD_HTHRESH_IPV4_DEFAULT;
    g_ipsec_spd_threshold_rbits4 = MINIOS_NET_IPSEC_SPD_HTHRESH_IPV4_DEFAULT;
    g_ipsec_spd_threshold_lbits6 = MINIOS_NET_IPSEC_SPD_HTHRESH_IPV6_DEFAULT;
    g_ipsec_spd_threshold_rbits6 = MINIOS_NET_IPSEC_SPD_HTHRESH_IPV6_DEFAULT;
}

void ipsec_nat_keepalive_tick() {
    struct PendingKeepalive {
        u8 family = 0;
        u8 source[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
        u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
        u16 source_port = 0;
        u16 destination_port = 0;
        u32 mark = 0;
    };
    PendingKeepalive packets[MINIOS_NET_IPSEC_NAT_KEEPALIVE_BATCH_MAX]{};
    usize packet_count = 0;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        const auto now = arch::timer::ticks();
        for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
            if (!g_ipsec_entries[i].used) {
                continue;
            }
            if (g_ipsec_entries[i].state == MINIOS_NET_IPSEC_STATE_MATURE) {
                (void)ensure_state_lifetime_locked(i);
            }
            auto& entry = g_ipsec_entries[i];
            if (!entry.used || entry.state != MINIOS_NET_IPSEC_STATE_MATURE) {
                continue;
            }
            if (entry.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP || entry.nat_keepalive_interval == 0) {
                continue;
            }
            if (!entry.encap.present || entry.encap.type != MINIOS_NET_IPSEC_ENCAP_TYPE_UDP_ESPINUDP) {
                continue;
            }
            const u64 interval_ticks =
                static_cast<u64>(entry.nat_keepalive_interval) * MINIOS_NET_IPSEC_TICKS_PER_SECOND;
            const u64 last_activity = entry.last_used_tick != 0 ? entry.last_used_tick : entry.add_tick;
            const u64 delta = now >= last_activity ? now - last_activity : 0;
            if (delta < interval_ticks) {
                entry.nat_keepalive_expiration_tick = now + (interval_ticks - delta);
                continue;
            }
            if (entry.nat_keepalive_expiration_tick > now) {
                continue;
            }
            entry.nat_keepalive_expiration_tick = now + interval_ticks;
            if (packet_count >= MINIOS_NET_IPSEC_NAT_KEEPALIVE_BATCH_MAX) {
                continue;
            }
            auto& packet = packets[packet_count++];
            packet.family = entry.family;
            const u8* source = entry.mode == MINIOS_NET_IPSEC_MODE_TUNNEL ? entry.tunnel_source : entry.source;
            const u8* destination =
                entry.mode == MINIOS_NET_IPSEC_MODE_TUNNEL ? entry.tunnel_destination : entry.destination;
            memcpy(packet.source, source, MINIOS_NET_IPSEC_ADDRESS_BYTES);
            memcpy(packet.destination, destination, MINIOS_NET_IPSEC_ADDRESS_BYTES);
            packet.source_port = entry.encap.source_port;
            packet.destination_port = entry.encap.destination_port;
            packet.mark = entry.set_mark.value & entry.set_mark.mask;
        }
    }
    drain_pending_notifications();
    for (usize i = 0; i < packet_count; ++i) {
        const auto& packet = packets[i];
        if (packet.family == MINIOS_NET_IPSEC_FAMILY_IPV4) {
            (void)ipv4_send_nat_keepalive(ipv4_from_bytes(packet.source), ipv4_from_bytes(packet.destination),
                                          packet.source_port, packet.destination_port, packet.mark);
        } else if (packet.family == MINIOS_NET_IPSEC_FAMILY_IPV6) {
            (void)ipv6_send_nat_keepalive(packet.source, packet.destination, packet.source_port,
                                          packet.destination_port, packet.mark);
        }
    }
}

void ipsec_set_default_policy(bool block_in, bool block_fwd, bool block_out) {
    sync::IrqLockGuard guard(g_ipsec_lock);
    g_ipsec_default_block_in = block_in;
    g_ipsec_default_block_fwd = block_fwd;
    g_ipsec_default_block_out = block_out;
}

void ipsec_get_default_policy(bool& block_in, bool& block_fwd, bool& block_out) {
    sync::IrqLockGuard guard(g_ipsec_lock);
    block_in = g_ipsec_default_block_in;
    block_fwd = g_ipsec_default_block_fwd;
    block_out = g_ipsec_default_block_out;
}

void ipsec_set_spd_thresholds(bool update_v4, u8 lbits4, u8 rbits4, bool update_v6, u8 lbits6, u8 rbits6) {
    sync::IrqLockGuard guard(g_ipsec_lock);
    if (update_v4) {
        g_ipsec_spd_threshold_lbits4 = lbits4;
        g_ipsec_spd_threshold_rbits4 = rbits4;
    }
    if (update_v6) {
        g_ipsec_spd_threshold_lbits6 = lbits6;
        g_ipsec_spd_threshold_rbits6 = rbits6;
    }
}

void ipsec_get_spd_thresholds(u8& lbits4, u8& rbits4, u8& lbits6, u8& rbits6) {
    sync::IrqLockGuard guard(g_ipsec_lock);
    lbits4 = g_ipsec_spd_threshold_lbits4;
    rbits4 = g_ipsec_spd_threshold_rbits4;
    lbits6 = g_ipsec_spd_threshold_lbits6;
    rbits6 = g_ipsec_spd_threshold_rbits6;
}

usize ipsec_sa_count() {
    sync::IrqLockGuard guard(g_ipsec_lock);
    usize count = 0;
    for (const auto& entry : g_ipsec_entries) {
        if (entry.used) {
            ++count;
        }
    }
    return count;
}

bool ipsec_state_snapshot(usize slot, IpsecStateSnapshot& out) {
    if (slot >= MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return false;
    }
    bool available = false;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        out = {};
        if (g_ipsec_entries[slot].used && g_ipsec_entries[slot].state == MINIOS_NET_IPSEC_STATE_MATURE) {
            (void)ensure_state_lifetime_locked(slot);
        }
        if (g_ipsec_entries[slot].used) {
            fill_state_snapshot_locked(g_ipsec_entries[slot], out);
            available = true;
        }
    }
    drain_pending_notifications();
    return available;
}

bool ipsec_policy_snapshot(usize slot, IpsecPolicySnapshot& out) {
    if (slot >= MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES) {
        return false;
    }
    bool available = false;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        out = {};
        if (g_ipsec_policies[slot].used) {
            (void)evaluate_policy_lifetime_locked(slot, arch::timer::ticks());
        }
        if (g_ipsec_policies[slot].used) {
            snapshot_policy(g_ipsec_policies[slot], out);
            available = true;
        }
    }
    drain_pending_notifications();
    return available;
}

i64 ipsec_add_state(const IpsecStateSnapshot& state, bool update_existing) {
    if (!state.used) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (state.family != MINIOS_NET_IPSEC_FAMILY_IPV4 && state.family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (state.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && state.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (state.cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM) {
        if (state.auth_key_length || !lib::EspGcmPacket::valid_tag_size(state.auth_trunc_length)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    } else {
        if (state.auth_key_length < MINIOS_NET_IPSEC_AUTH_TRUNC_MIN_BYTES ||
            state.auth_key_length > MINIOS_NET_IPSEC_AUTH_KEY_MAX_BYTES) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        if (!auth_algorithm_valid(state.auth_algorithm)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        if (state.auth_trunc_length < MINIOS_NET_IPSEC_AUTH_TRUNC_MIN_BYTES ||
            state.auth_trunc_length > auth_algorithm_digest_bytes(state.auth_algorithm)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    }
    if (state.mode != MINIOS_NET_IPSEC_MODE_TRANSPORT && state.mode != MINIOS_NET_IPSEC_MODE_TUNNEL) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!mark_valid(state.mark)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (state.encap.present && state.encap.type != MINIOS_NET_IPSEC_ENCAP_TYPE_UDP_ESPINUDP) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!nat_keepalive_request_valid(state.sa_dir, state.encap, state.nat_keepalive_interval)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (state.sec_ctx.present && state.sec_ctx.length > MINIOS_NET_IPSEC_SEC_CTX_MAX_BYTES) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (state.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
        if (state.crypt_key_length != 0 || state.cipher != IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    } else if (!ipsec_valid_crypt_key(state.cipher, state.crypt_key_length)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    IpsecSaEntry entry{};
    entry.used = true;
    entry.family = state.family;
    entry.protocol = state.protocol;
    memcpy(entry.source, state.source, sizeof(entry.source));
    memcpy(entry.destination, state.destination, sizeof(entry.destination));
    entry.selector = state.selector;
    entry.reqid = state.reqid;
    entry.sa_dir = state.sa_dir;
    entry.mark = state.mark;
    entry.encap = state.encap;
    entry.sec_ctx = state.sec_ctx;
    entry.set_mark = state.set_mark;
    entry.mapping_maxage = state.mapping_maxage;
    entry.nat_keepalive_interval = state.nat_keepalive_interval;
    entry.spi = state.spi;
    entry.auth_algorithm = state.auth_algorithm;
    memcpy(entry.auth_key, state.auth_key, sizeof(entry.auth_key));
    entry.auth_key_length = state.auth_key_length;
    entry.auth_trunc_length = state.auth_trunc_length;
    memcpy(entry.crypt_key, state.crypt_key, sizeof(entry.crypt_key));
    entry.crypt_key_length = state.crypt_key_length;
    entry.cipher = state.cipher;
    entry.mode = state.mode;
    memcpy(entry.tunnel_source, state.tunnel_source, sizeof(entry.tunnel_source));
    memcpy(entry.tunnel_destination, state.tunnel_destination, sizeof(entry.tunnel_destination));
    entry.esn = state.esn;
    entry.state = MINIOS_NET_IPSEC_STATE_MATURE;
    entry.soft_byte_limit = state.soft_byte_limit;
    entry.hard_byte_limit = state.hard_byte_limit;
    entry.soft_packet_limit = state.soft_packet_limit;
    entry.hard_packet_limit = state.hard_packet_limit;
    entry.soft_add_expires_seconds = state.soft_add_expires_seconds;
    entry.hard_add_expires_seconds = state.hard_add_expires_seconds;
    entry.soft_use_expires_seconds = state.soft_use_expires_seconds;
    entry.hard_use_expires_seconds = state.hard_use_expires_seconds;
    entry.replay_threshold = state.replay_threshold;
    entry.event_timer_threshold = state.event_timer_threshold;
    entry.extra_flags = state.extra_flags;
    entry.add_tick = arch::timer::ticks();
    entry.last_used_tick = entry.add_tick;
    entry.ae_last_timer_tick = entry.add_tick;
    entry.next_sequence = MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
    sync::IrqLockGuard guard(g_ipsec_lock);
    if (update_existing) {
        const auto existing =
            find_matching_mark_locked(entry.family, entry.protocol, entry.destination, entry.spi, entry.mark);
        if (existing == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
            return MINIOS_NET_IPSEC_ERR_ENOENT;
        }
        g_ipsec_entries[existing] = entry;
        return 0;
    }
    for (const auto& candidate : g_ipsec_entries) {
        if (!candidate.used) {
            continue;
        }
        if (candidate.family != entry.family || candidate.protocol != entry.protocol) {
            continue;
        }
        if (candidate.spi != entry.spi) {
            continue;
        }
        if (memcmp(candidate.destination, entry.destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            continue;
        }
        if (state_mark_alias_matches(candidate, entry.mark)) {
            return MINIOS_NET_IPSEC_ERR_EEXIST;
        }
    }
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        if (!g_ipsec_entries[i].used) {
            g_ipsec_entries[i] = entry;
            return 0;
        }
    }
    return MINIOS_NET_IPSEC_ERR_ENOSPC;
}

i64 ipsec_update_ae(u8 family, u8 protocol, const u8 destination[16], u32 spi, const IpsecMark& mark,
                    const IpsecAeUpdate& update) {
    if (!destination) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (family != MINIOS_NET_IPSEC_FAMILY_IPV4 && family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_ipsec_lock);
    const auto index = find_matching_mark_locked(family, protocol, destination, spi, mark);
    if (index == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return MINIOS_NET_IPSEC_ERR_ENOENT;
    }
    if (!ensure_state_lifetime_locked(index)) {
        return MINIOS_NET_IPSEC_ERR_ENOENT;
    }
    auto& entry = g_ipsec_entries[index];
    if ((update.mask & MINIOS_NET_IPSEC_AE_UPDATE_LTIME) != 0) {
        entry.current_bytes = update.current_bytes;
        entry.current_packets = update.current_packets;
    }
    if ((update.mask & MINIOS_NET_IPSEC_AE_UPDATE_REPLAY) != 0) {
        entry.replay_max_sequence = update.replay_seq;
        entry.replay_bitmap = update.replay_bitmap;
        if (update.replay_oseq == UINT32_MAX && !entry.esn) {
            entry.next_sequence =
                entry.cipher != IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC ? 0 : MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
        } else {
            entry.next_sequence = static_cast<u64>(update.replay_oseq) + MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
        }
    }
    if ((update.mask & MINIOS_NET_IPSEC_AE_UPDATE_REPLAY_THRESHOLD) != 0) {
        entry.replay_threshold = update.replay_threshold;
    }
    if ((update.mask & MINIOS_NET_IPSEC_AE_UPDATE_EVENT_TIMER_THRESHOLD) != 0) {
        entry.event_timer_threshold = update.event_timer_threshold;
    }
    if ((update.mask & MINIOS_NET_IPSEC_AE_UPDATE_EXTRA_FLAGS) != 0) {
        entry.extra_flags = update.extra_flags;
    }
    if ((update.mask & MINIOS_NET_IPSEC_AE_UPDATE_REPLAY) != 0 ||
        (update.mask & MINIOS_NET_IPSEC_AE_UPDATE_REPLAY_THRESHOLD) != 0) {
        entry.ae_last_replay_seq = static_cast<u32>(entry.replay_max_sequence);
    }
    if ((update.mask & MINIOS_NET_IPSEC_AE_UPDATE_EVENT_TIMER_THRESHOLD) != 0) {
        entry.ae_last_timer_tick = arch::timer::ticks();
    }
    return 0;
}

bool migrate_bundle_valid(const IpsecMigrateBundle& bundle) {
    if (bundle.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && bundle.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return false;
    }
    if (bundle.mode != MINIOS_NET_IPSEC_MODE_TRANSPORT && bundle.mode != MINIOS_NET_IPSEC_MODE_TUNNEL) {
        return false;
    }
    if (address_is_zero(bundle.new_source) || address_is_zero(bundle.new_destination)) {
        return false;
    }
    return true;
}

bool migrate_bundle_old_equal(const IpsecMigrateBundle& left, const IpsecMigrateBundle& right) {
    if (left.protocol != right.protocol || left.mode != right.mode) {
        return false;
    }
    if (left.reqid != right.reqid) {
        return false;
    }
    if (memcmp(left.old_source, right.old_source, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
        return false;
    }
    return memcmp(left.old_destination, right.old_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) == 0;
}

i64 validate_migrate_request(const IpsecMigrateRequest& request) {
    if (request.family != MINIOS_NET_IPSEC_FAMILY_IPV4 && request.family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!valid_policy_direction(request.direction)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.bundle_count == 0 || request.bundle_count > MINIOS_NET_IPSEC_MIGRATE_MAX_BUNDLES) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    for (usize i = 0; i < request.bundle_count; ++i) {
        if (!migrate_bundle_valid(request.bundles[i])) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        for (usize j = i + 1; j < request.bundle_count; ++j) {
            if (migrate_bundle_old_equal(request.bundles[i], request.bundles[j])) {
                return MINIOS_NET_IPSEC_ERR_EINVAL;
            }
        }
    }
    return 0;
}

bool migrate_bundle_matches_template(const IpsecPolicyTemplate& tmpl, const IpsecMigrateBundle& bundle) {
    if (tmpl.protocol != bundle.protocol || tmpl.mode != bundle.mode) {
        return false;
    }
    if (tmpl.reqid != 0) {
        if (bundle.reqid != 0 && tmpl.reqid != bundle.reqid) {
            return false;
        }
    }
    if (bundle.mode != MINIOS_NET_IPSEC_MODE_TUNNEL) {
        return true;
    }
    if (!address_is_zero(tmpl.source) && memcmp(tmpl.source, bundle.old_source, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
        return false;
    }
    if (!address_is_zero(tmpl.destination) &&
        memcmp(tmpl.destination, bundle.old_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
        return false;
    }
    return true;
}

usize find_migrate_state_locked(u8 family, const IpsecMigrateBundle& bundle) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        const auto& entry = g_ipsec_entries[i];
        if (!entry.used || entry.state != MINIOS_NET_IPSEC_STATE_MATURE) {
            continue;
        }
        if (entry.family != family || entry.protocol != bundle.protocol) {
            continue;
        }
        if (entry.mode != bundle.mode) {
            continue;
        }
        if (bundle.reqid != 0 && entry.reqid != bundle.reqid) {
            continue;
        }
        if (memcmp(entry.source, bundle.old_source, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            continue;
        }
        if (memcmp(entry.destination, bundle.old_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            continue;
        }
        return i;
    }
    return MINIOS_NET_IPSEC_MAX_SA_ENTRIES;
}

bool migrate_state_slot_collides_locked(usize slot, const IpsecMigrateBundle& bundle) {
    const auto& migrating = g_ipsec_entries[slot];
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        if (i == slot || !g_ipsec_entries[i].used) {
            continue;
        }
        const auto& candidate = g_ipsec_entries[i];
        if (candidate.family != migrating.family || candidate.protocol != migrating.protocol) {
            continue;
        }
        if (candidate.spi != migrating.spi) {
            continue;
        }
        if (memcmp(candidate.destination, bundle.new_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) == 0) {
            return true;
        }
    }
    return false;
}

i64 ipsec_migrate(const IpsecMigrateRequest& request) {
    const auto validation = validate_migrate_request(request);
    if (validation < 0) {
        return validation;
    }
    IpsecPolicyEntry selector{};
    selector.used = true;
    selector.family = request.family;
    selector.direction = request.direction;
    memcpy(selector.source, request.selector_source, sizeof(selector.source));
    memcpy(selector.destination, request.selector_destination, sizeof(selector.destination));
    selector.source_prefix = request.source_prefix;
    selector.destination_prefix = request.destination_prefix;
    selector.protocol = request.selector_protocol;
    selector.source_port = request.source_port;
    selector.destination_port = request.destination_port;
    sync::IrqLockGuard guard(g_ipsec_lock);
    usize policy_slot = MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES;
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++i) {
        const auto& policy = g_ipsec_policies[i];
        if (!policy.used || policy.action != MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC) {
            continue;
        }
        if (policy_selectors_equal(policy, selector)) {
            policy_slot = i;
            break;
        }
    }
    if (policy_slot == MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES) {
        return MINIOS_NET_IPSEC_ERR_ENOENT;
    }
    usize state_slots[MINIOS_NET_IPSEC_MIGRATE_MAX_BUNDLES]{};
    for (auto& slot : state_slots) {
        slot = MINIOS_NET_IPSEC_MAX_SA_ENTRIES;
    }
    for (usize i = 0; i < request.bundle_count; ++i) {
        const auto slot = find_migrate_state_locked(request.family, request.bundles[i]);
        for (usize j = 0; j < i; ++j) {
            if (state_slots[j] == slot && slot != MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
                return MINIOS_NET_IPSEC_ERR_EINVAL;
            }
        }
        state_slots[i] = slot;
    }
    for (usize i = 0; i < request.bundle_count; ++i) {
        if (state_slots[i] == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
            continue;
        }
        if (migrate_state_slot_collides_locked(state_slots[i], request.bundles[i])) {
            return MINIOS_NET_IPSEC_ERR_EEXIST;
        }
    }
    for (usize i = 0; i < request.bundle_count; ++i) {
        if (state_slots[i] == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
            continue;
        }
        for (usize j = i + 1; j < request.bundle_count; ++j) {
            if (state_slots[j] == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
                continue;
            }
            const auto& left = g_ipsec_entries[state_slots[i]];
            const auto& right = g_ipsec_entries[state_slots[j]];
            if (left.protocol != right.protocol || left.spi != right.spi) {
                continue;
            }
            if (memcmp(request.bundles[i].new_destination, request.bundles[j].new_destination,
                       MINIOS_NET_IPSEC_ADDRESS_BYTES) == 0) {
                return MINIOS_NET_IPSEC_ERR_EEXIST;
            }
        }
    }
    usize matched_bundles[MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES]{};
    usize matched_templates[MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES]{};
    usize match_count = 0;
    bool template_used[MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES]{};
    const auto& policy = g_ipsec_policies[policy_slot];
    for (usize i = 0; i < request.bundle_count; ++i) {
        for (usize t = 0; t < policy.template_count; ++t) {
            if (template_used[t]) {
                continue;
            }
            if (!migrate_bundle_matches_template(policy.templates[t], request.bundles[i])) {
                continue;
            }
            template_used[t] = true;
            matched_bundles[match_count] = i;
            matched_templates[match_count] = t;
            ++match_count;
            break;
        }
    }
    if (match_count == 0) {
        return MINIOS_NET_IPSEC_ERR_ENODATA;
    }
    for (usize i = 0; i < request.bundle_count; ++i) {
        if (state_slots[i] == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
            continue;
        }
        const auto& bundle = request.bundles[i];
        auto& entry = g_ipsec_entries[state_slots[i]];
        entry.inbound_identity = 0;
        memcpy(entry.source, bundle.new_source, sizeof(entry.source));
        memcpy(entry.destination, bundle.new_destination, sizeof(entry.destination));
        if (bundle.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
            memcpy(entry.tunnel_source, bundle.new_source, sizeof(entry.tunnel_source));
            memcpy(entry.tunnel_destination, bundle.new_destination, sizeof(entry.tunnel_destination));
        }
    }
    auto& mutable_policy = g_ipsec_policies[policy_slot];
    for (usize m = 0; m < match_count; ++m) {
        const auto& matched = request.bundles[matched_bundles[m]];
        auto& tmpl = mutable_policy.templates[matched_templates[m]];
        tmpl.protocol = matched.protocol;
        tmpl.mode = matched.mode;
        if (matched.reqid != 0) {
            tmpl.reqid = matched.reqid;
        }
        memcpy(tmpl.source, matched.new_source, sizeof(tmpl.source));
        memcpy(tmpl.destination, matched.new_destination, sizeof(tmpl.destination));
    }
    return 0;
}

i64 ipsec_migrate_state(const IpsecMigrateStateRequest& request, IpsecStateSnapshot& out) {
    if (request.family != MINIOS_NET_IPSEC_FAMILY_IPV4 && request.family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.new_family != MINIOS_NET_IPSEC_FAMILY_IPV4 && request.new_family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && request.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.spi == 0) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.update_mark && !mark_valid(request.new_mark)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.update_encap && request.encap.present) {
        if (request.encap.type != MINIOS_NET_IPSEC_ENCAP_TYPE_UDP_ESPINUDP) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    }
    sync::IrqLockGuard guard(g_ipsec_lock);
    const auto index =
        find_matching_mark_locked(request.family, request.protocol, request.destination, request.spi, request.old_mark);
    if (index == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return MINIOS_NET_IPSEC_ERR_ESRCH;
    }
    auto& entry = g_ipsec_entries[index];
    if (!entry.used) {
        return MINIOS_NET_IPSEC_ERR_ESRCH;
    }
    const auto effective_encap = request.update_encap ? request.encap : entry.encap;
    if (request.update_mapping_maxage && !effective_encap.present) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.update_mapping_maxage && entry.sa_dir == MINIOS_NET_IPSEC_SA_DIR_OUT) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.update_nat_keepalive && request.nat_keepalive_interval != 0) {
        if (!effective_encap.present) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    }
    IpsecSelector new_selector = request.selector;
    if (request.update_h2h_selector) {
        const auto old_prefix = entry.family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_IPSEC_PREFIX_MAX_BITS_IPV4
                                                                             : MINIOS_NET_IPSEC_PREFIX_MAX_BITS;
        if (entry.selector.source_prefix != old_prefix || entry.selector.destination_prefix != old_prefix) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        if (memcmp(entry.selector.source, entry.source, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        if (memcmp(entry.selector.destination, entry.destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        const auto new_prefix = request.new_family == MINIOS_NET_IPSEC_FAMILY_IPV4
                                    ? MINIOS_NET_IPSEC_PREFIX_MAX_BITS_IPV4
                                    : MINIOS_NET_IPSEC_PREFIX_MAX_BITS;
        new_selector = entry.selector;
        new_selector.family = request.new_family;
        memcpy(new_selector.source, request.new_source, MINIOS_NET_IPSEC_ADDRESS_BYTES);
        memcpy(new_selector.destination, request.new_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES);
        new_selector.source_prefix = new_prefix;
        new_selector.destination_prefix = new_prefix;
    }
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        if (i == index || !g_ipsec_entries[i].used) {
            continue;
        }
        const auto& candidate = g_ipsec_entries[i];
        if (candidate.family != request.new_family || candidate.protocol != request.protocol) {
            continue;
        }
        if (candidate.spi != request.spi) {
            continue;
        }
        if (memcmp(candidate.destination, request.new_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            continue;
        }
        const auto new_mark = request.update_mark ? request.new_mark : entry.mark;
        if (state_mark_alias_matches(candidate, new_mark)) {
            return MINIOS_NET_IPSEC_ERR_EEXIST;
        }
    }
    entry.inbound_identity = 0;
    entry.family = request.new_family;
    memcpy(entry.source, request.new_source, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    memcpy(entry.destination, request.new_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    entry.selector = new_selector;
    entry.reqid = request.new_reqid;
    if (request.update_mark) {
        entry.mark = request.new_mark;
    }
    if (request.update_encap) {
        entry.encap = request.encap;
        entry.mapping_last_second = 0;
        entry.mapping_last_sport = 0;
        entry.nat_keepalive_expiration_tick = 0;
        if (!request.encap.present) {
            entry.mapping_maxage = 0;
            entry.nat_keepalive_interval = 0;
        } else {
            entry.last_used_tick = arch::timer::ticks();
        }
    }
    if (request.update_set_mark) {
        entry.set_mark = request.set_mark;
    }
    if (request.update_mapping_maxage) {
        entry.mapping_maxage = request.mapping_maxage;
    }
    if (request.update_nat_keepalive) {
        entry.nat_keepalive_interval = request.nat_keepalive_interval;
        entry.nat_keepalive_expiration_tick = 0;
    }
    if (entry.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
        memcpy(entry.tunnel_source, request.new_source, MINIOS_NET_IPSEC_ADDRESS_BYTES);
        memcpy(entry.tunnel_destination, request.new_destination, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    }
    fill_state_snapshot_locked(entry, out);
    return 0;
}

i64 ipsec_allocate_larval_state(const IpsecStateSnapshot& request, u32 min_spi, u32 max_spi, IpsecStateSnapshot& out) {
    if (request.family != MINIOS_NET_IPSEC_FAMILY_IPV4 && request.family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && request.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (request.mode != MINIOS_NET_IPSEC_MODE_TRANSPORT && request.mode != MINIOS_NET_IPSEC_MODE_TUNNEL) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!nat_keepalive_request_valid(request.sa_dir, request.encap, request.nat_keepalive_interval)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!mark_valid(request.mark)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (min_spi == 0 || max_spi == 0) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (min_spi > max_spi) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_ipsec_lock);
    u32 chosen = 0;
    if (request.spi != 0) {
        if (state_tuple_mark_collision_locked(request.family, request.protocol, request.destination, request.spi,
                                              request.mark)) {
            return MINIOS_NET_IPSEC_ERR_EEXIST;
        }
        chosen = request.spi;
    } else {
        const auto span = static_cast<u64>(max_spi) - static_cast<u64>(min_spi) + 1ULL;
        const auto cursor = g_ipsec_spi_cursor.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        const auto start = static_cast<u64>(cursor) % span;
        for (usize attempt = 0; attempt <= MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++attempt) {
            const auto candidate = static_cast<u32>(min_spi + ((start + attempt) % span));
            if (candidate == 0) {
                continue;
            }
            if (state_tuple_mark_collision_locked(request.family, request.protocol, request.destination, candidate,
                                                  request.mark)) {
                continue;
            }
            chosen = candidate;
            break;
        }
    }
    if (!chosen) {
        return MINIOS_NET_IPSEC_ERR_ENOSPC;
    }
    for (auto& entry : g_ipsec_entries) {
        if (entry.used) {
            continue;
        }
        entry = {};
        entry.used = true;
        entry.state = MINIOS_NET_IPSEC_STATE_LARVAL;
        entry.family = request.family;
        entry.protocol = request.protocol;
        memcpy(entry.source, request.source, sizeof(entry.source));
        memcpy(entry.destination, request.destination, sizeof(entry.destination));
        entry.selector = request.selector;
        entry.reqid = request.reqid;
        entry.sa_dir = request.sa_dir;
        entry.mark = request.mark;
        entry.encap = request.encap;
        entry.sec_ctx = request.sec_ctx;
        entry.set_mark = request.set_mark;
        entry.mapping_maxage = request.mapping_maxage;
        entry.nat_keepalive_interval = request.nat_keepalive_interval;
        entry.spi = chosen;
        entry.mode = request.mode;
        memcpy(entry.tunnel_source, request.tunnel_source, sizeof(entry.tunnel_source));
        memcpy(entry.tunnel_destination, request.tunnel_destination, sizeof(entry.tunnel_destination));
        entry.next_sequence = MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
        out = request;
        out.used = true;
        out.spi = chosen;
        out.state = MINIOS_NET_IPSEC_STATE_LARVAL;
        out.auth_key_length = 0;
        out.crypt_key_length = 0;
        out.auth_trunc_length = 0;
        memset(out.auth_key, 0, sizeof(out.auth_key));
        memset(out.crypt_key, 0, sizeof(out.crypt_key));
        out.esn = false;
        return 0;
    }
    return MINIOS_NET_IPSEC_ERR_ENOSPC;
}

i64 ipsec_store_policy(const IpsecPolicySnapshot& policy, bool update_existing, usize& slot) {
    if (!policy.used) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (policy.family != MINIOS_NET_IPSEC_FAMILY_IPV4 && policy.family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!valid_policy_direction(policy.direction)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    const auto prefix_max = policy.family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_IPSEC_PREFIX_MAX_BITS_IPV4
                                                                          : MINIOS_NET_IPSEC_PREFIX_MAX_BITS;
    if (policy.source_prefix > prefix_max || policy.destination_prefix > prefix_max) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!valid_policy_action(policy.action)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!mark_valid(policy.mark)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (policy.sec_ctx.present && policy.sec_ctx.length > MINIOS_NET_IPSEC_SEC_CTX_MAX_BYTES) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (policy.action == MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC) {
        if (policy.template_count == 0 || policy.template_count > MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        for (usize i = 0; i < policy.template_count; ++i) {
            const auto& tmpl = policy.templates[i];
            if (tmpl.protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && tmpl.protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
                return MINIOS_NET_IPSEC_ERR_EINVAL;
            }
            if (tmpl.mode != MINIOS_NET_IPSEC_MODE_ANY) {
                if (tmpl.mode != MINIOS_NET_IPSEC_MODE_TRANSPORT && tmpl.mode != MINIOS_NET_IPSEC_MODE_TUNNEL) {
                    return MINIOS_NET_IPSEC_ERR_EINVAL;
                }
            }
        }
    } else if (policy.template_count != 0) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    IpsecPolicyEntry entry{};
    entry.used = true;
    entry.family = policy.family;
    entry.direction = policy.direction;
    memcpy(entry.source, policy.source, sizeof(entry.source));
    memcpy(entry.destination, policy.destination, sizeof(entry.destination));
    entry.source_prefix = policy.source_prefix;
    entry.destination_prefix = policy.destination_prefix;
    entry.protocol = policy.protocol;
    entry.source_port = policy.source_port;
    entry.destination_port = policy.destination_port;
    entry.action = policy.action;
    entry.template_count = policy.template_count;
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES; ++i) {
        entry.templates[i] = policy.templates[i];
    }
    entry.priority = policy.priority;
    entry.mark = policy.mark;
    entry.sec_ctx = policy.sec_ctx;
    entry.soft_byte_limit = normalize_policy_lifetime_limit(policy.soft_byte_limit);
    entry.hard_byte_limit = normalize_policy_lifetime_limit(policy.hard_byte_limit);
    entry.soft_packet_limit = normalize_policy_lifetime_limit(policy.soft_packet_limit);
    entry.hard_packet_limit = normalize_policy_lifetime_limit(policy.hard_packet_limit);
    entry.soft_add_expires_seconds = normalize_policy_lifetime_limit(policy.soft_add_expires_seconds);
    entry.hard_add_expires_seconds = normalize_policy_lifetime_limit(policy.hard_add_expires_seconds);
    entry.soft_use_expires_seconds = normalize_policy_lifetime_limit(policy.soft_use_expires_seconds);
    entry.hard_use_expires_seconds = normalize_policy_lifetime_limit(policy.hard_use_expires_seconds);
    entry.add_tick = arch::timer::ticks();
    i64 result = MINIOS_NET_IPSEC_ERR_ENOSPC;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        evaluate_all_policies_locked(entry.add_tick);
        usize existing = MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES;
        for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++i) {
            if (!g_ipsec_policies[i].used) {
                continue;
            }
            if (policy_selectors_equal(g_ipsec_policies[i], entry)) {
                existing = i;
                break;
            }
        }
        if (update_existing) {
            if (existing != MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES) {
                g_ipsec_policies[existing] = entry;
                slot = existing;
                result = 0;
            }
        } else if (existing != MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES) {
            result = MINIOS_NET_IPSEC_ERR_EEXIST;
        } else {
            for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES; ++i) {
                if (!g_ipsec_policies[i].used) {
                    g_ipsec_policies[i] = entry;
                    slot = i;
                    result = 0;
                    break;
                }
            }
        }
    }
    drain_pending_notifications();
    return result;
}

bool ipsec_delete_state(u8 family, u8 protocol, const u8 destination[16], u32 spi) {
    if (!destination) {
        return false;
    }
    if (family != MINIOS_NET_IPSEC_FAMILY_IPV4 && family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return false;
    }
    sync::IrqLockGuard guard(g_ipsec_lock);
    const auto index = find_matching_locked(family, protocol, destination, spi, 0);
    if (index == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return false;
    }
    g_ipsec_entries[index] = {};
    return true;
}

bool ipsec_delete_state_exact(u8 family, u8 protocol, const u8 destination[16], u32 spi, const IpsecMark& mark) {
    if (!destination) {
        return false;
    }
    if (family != MINIOS_NET_IPSEC_FAMILY_IPV4 && family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return false;
    }
    sync::IrqLockGuard guard(g_ipsec_lock);
    const auto index = find_matching_mark_locked(family, protocol, destination, spi, mark);
    if (index == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return false;
    }
    g_ipsec_entries[index] = {};
    return true;
}

bool ipsec_flush_states(u8 protocol) {
    if (protocol != 0) {
        if (protocol != MINIOS_NET_IPSEC_PROTOCOL_AH && protocol != MINIOS_NET_IPSEC_PROTOCOL_ESP) {
            return false;
        }
    }
    sync::IrqLockGuard guard(g_ipsec_lock);
    for (auto& entry : g_ipsec_entries) {
        if (protocol == 0 || entry.protocol == protocol) {
            entry = {};
        }
    }
    for (auto& pending : g_pending_expires) {
        if (protocol == 0 || pending.state.protocol == protocol) {
            pending = {};
        }
    }
    for (auto& pending : g_pending_aevents) {
        if (protocol == 0 || pending.state.protocol == protocol) {
            pending = {};
        }
    }
    return true;
}

void ipsec_flush_policies() {
    sync::IrqLockGuard guard(g_ipsec_lock);
    for (auto& entry : g_ipsec_policies) {
        entry = {};
    }
    for (auto& pending : g_pending_policy_expires) {
        pending = {};
    }
}

bool ipsec_delete_policy_slot(usize slot) {
    if (slot >= MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES) {
        return false;
    }
    sync::IrqLockGuard guard(g_ipsec_lock);
    if (!g_ipsec_policies[slot].used) {
        return false;
    }
    g_ipsec_policies[slot] = {};
    for (auto& pending : g_pending_policy_expires) {
        if (pending.valid && pending.slot == slot) {
            pending = {};
        }
    }
    return true;
}

usize ipsec_format_status(char* out, usize capacity) {
    if (!out || !capacity) {
        return 0;
    }
    usize used = 0;
    sync::IrqLockGuard guard(g_ipsec_lock);
    for (const auto& entry : g_ipsec_entries) {
        if (!entry.used) {
            continue;
        }
        char address[MINIOS_NET_IPSEC_HEX_ADDRESS_DIGITS + 1]{};
        format_address_for_family(entry.family, entry.destination, address);
        const auto* const family_word =
            entry.family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_IPSEC_FAMILY_IPV4_WORD : "";
        char suffix[MINIOS_NET_IPSEC_TUNNEL_TEXT_BYTES]{};
        if (entry.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
            char tunnel_source[MINIOS_NET_IPSEC_HEX_ADDRESS_DIGITS + 1]{};
            char tunnel_destination[MINIOS_NET_IPSEC_HEX_ADDRESS_DIGITS + 1]{};
            format_address_for_family(entry.family, entry.tunnel_source, tunnel_source);
            format_address_for_family(entry.family, entry.tunnel_destination, tunnel_destination);
            (void)lib::ksnprintf(suffix, sizeof(suffix), " tunnel %s %s", tunnel_source, tunnel_destination);
        }
        if (entry.cipher != IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC) {
            constexpr char MINIOS_NET_IPSEC_CIPHER_SUFFIX[] = " %s";
            const auto* const word = entry.cipher == IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_GCM
                                         ? MINIOS_NET_IPSEC_GCM_WORD
                                         : MINIOS_NET_IPSEC_CTR_WORD;
            const auto suffix_length = strlen(suffix);
            (void)lib::ksnprintf(suffix + suffix_length, sizeof(suffix) - suffix_length, MINIOS_NET_IPSEC_CIPHER_SUFFIX,
                                 word);
        }
        if (entry.esn) {
            const auto suffix_length = strlen(suffix);
            (void)lib::ksnprintf(suffix + suffix_length, sizeof(suffix) - suffix_length, " esn");
        }
        if (entry.state == MINIOS_NET_IPSEC_STATE_LARVAL) {
            const auto suffix_length = strlen(suffix);
            (void)lib::ksnprintf(suffix + suffix_length, sizeof(suffix) - suffix_length, " larval");
        }
        const auto* const protocol_name =
            entry.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH ? MINIOS_NET_IPSEC_ALG_AH : MINIOS_NET_IPSEC_ALG_ESP;
        const auto written =
            lib::ksnprintf(out + used, capacity - used, "sa %s %s%s %08x auth_bits %u crypt_bits %u%s\n", protocol_name,
                           family_word, address, entry.spi, static_cast<u32>(entry.auth_trunc_length) * 8U,
                           static_cast<u32>(entry.crypt_key_length) * 8U, suffix);
        if (written <= 0 || static_cast<usize>(written) >= capacity - used) {
            return used;
        }
        used += static_cast<usize>(written);
    }
    for (const auto& entry : g_ipsec_policies) {
        if (!entry.used) {
            continue;
        }
        char source[MINIOS_NET_IPSEC_HEX_ADDRESS_DIGITS + 1]{};
        char destination[MINIOS_NET_IPSEC_HEX_ADDRESS_DIGITS + 1]{};
        format_address_for_family(entry.family, entry.source, source);
        format_address_for_family(entry.family, entry.destination, destination);
        const auto* const family_word =
            entry.family == MINIOS_NET_IPSEC_FAMILY_IPV4 ? MINIOS_NET_IPSEC_FAMILY_IPV4_WORD : "";
        char protocol[MINIOS_NET_IPSEC_SELECTOR_TEXT_BYTES]{};
        char source_port[MINIOS_NET_IPSEC_SELECTOR_TEXT_BYTES]{};
        char destination_port[MINIOS_NET_IPSEC_SELECTOR_TEXT_BYTES]{};
        char facade[MINIOS_NET_IPSEC_FACADE_TEXT_BYTES]{};
        const auto any_word_length = strlen(MINIOS_NET_IPSEC_POLICY_ANY_WORD);
        if (entry.protocol == MINIOS_NET_IPSEC_POLICY_PROTOCOL_ANY) {
            memcpy(protocol, MINIOS_NET_IPSEC_POLICY_ANY_WORD, any_word_length + 1);
        } else {
            (void)lib::ksnprintf(protocol, sizeof(protocol), "%u", static_cast<u32>(entry.protocol));
        }
        if (entry.source_port == 0) {
            memcpy(source_port, MINIOS_NET_IPSEC_POLICY_ANY_WORD, any_word_length + 1);
        } else {
            (void)lib::ksnprintf(source_port, sizeof(source_port), "%u", static_cast<u32>(entry.source_port));
        }
        if (entry.destination_port == 0) {
            memcpy(destination_port, MINIOS_NET_IPSEC_POLICY_ANY_WORD, any_word_length + 1);
        } else {
            (void)lib::ksnprintf(destination_port, sizeof(destination_port), "%u",
                                 static_cast<u32>(entry.destination_port));
        }
        if (entry.template_count != 0) {
            if (entry.template_count == 1) {
                const auto& tmpl = entry.templates[0];
                const auto* const facade_name =
                    tmpl.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH ? MINIOS_NET_IPSEC_ALG_AH : MINIOS_NET_IPSEC_ALG_ESP;
                if (tmpl.mode == MINIOS_NET_IPSEC_MODE_TUNNEL) {
                    (void)lib::ksnprintf(facade, sizeof(facade), " %s tunnel", facade_name);
                } else {
                    (void)lib::ksnprintf(facade, sizeof(facade), " %s", facade_name);
                }
            } else {
                usize offset = 0;
                if (offset + 1 < sizeof(facade)) {
                    facade[offset++] = ' ';
                }
                for (usize t = 0; t < entry.template_count && offset + 1 < sizeof(facade); ++t) {
                    const auto& tmpl = entry.templates[t];
                    if (t != 0 && offset + 1 < sizeof(facade)) {
                        facade[offset++] = MINIOS_NET_IPSEC_TEMPLATE_LIST_SEPARATOR[0];
                    }
                    const auto* const facade_name = tmpl.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH
                                                        ? MINIOS_NET_IPSEC_ALG_AH
                                                        : MINIOS_NET_IPSEC_ALG_ESP;
                    const auto name_length = strlen(facade_name);
                    for (usize n = 0; n < name_length && offset + 1 < sizeof(facade); ++n) {
                        facade[offset++] = facade_name[n];
                    }
                    if (tmpl.mode == MINIOS_NET_IPSEC_MODE_TUNNEL && offset + 1 < sizeof(facade)) {
                        facade[offset++] = MINIOS_NET_IPSEC_TEMPLATE_MODE_SEPARATOR[0];
                        const auto suffix_length = strlen(MINIOS_NET_IPSEC_TUNNEL_WORD);
                        for (usize n = 0; n < suffix_length && offset + 1 < sizeof(facade); ++n) {
                            facade[offset++] = MINIOS_NET_IPSEC_TUNNEL_WORD[n];
                        }
                    }
                }
                facade[offset] = '\0';
            }
        }
        const auto* const direction_name =
            entry.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_IN    ? MINIOS_NET_IPSEC_POLICY_DIRECTION_IN_WORD
            : entry.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT ? MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT_WORD
            : entry.direction == MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD ? MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD_WORD
                                                                       : MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH_WORD;
        const auto* const action_name =
            entry.action == MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW   ? MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW_WORD
            : entry.action == MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK ? MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK_WORD
                                                                   : MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC_WORD;
        const auto written = lib::ksnprintf(out + used, capacity - used, "policy %s %s%s/%u %s/%u %s %s %s %s%s\n",
                                            direction_name, family_word, source, static_cast<u32>(entry.source_prefix),
                                            destination, static_cast<u32>(entry.destination_prefix), protocol,
                                            source_port, destination_port, action_name, facade);
        if (written <= 0 || static_cast<usize>(written) >= capacity - used) {
            return used;
        }
        used += static_cast<usize>(written);
    }
    const auto written = lib::ksnprintf(
        out + used, capacity - used,
        "stats ah_ok %lu ah_bad %lu esp_ok %lu esp_bad %lu ah_replay %lu esp_replay %lu policy_drop %lu\n",
        g_ipsec_ah_ok.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
        g_ipsec_ah_bad.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
        g_ipsec_esp_ok.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
        g_ipsec_esp_bad.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
        g_ipsec_ah_replay.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
        g_ipsec_esp_replay.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
        g_ipsec_policy_drop.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER));
    if (written > 0 && static_cast<usize>(written) < capacity - used) {
        used += static_cast<usize>(written);
    }
    return used;
}

bool ipsec_forward_policy_allows(u8 family, const u8* src, const u8* dst, u8 protocol, const u8* payload, usize length,
                                 const SkBuff& packet) {
    if (family != MINIOS_NET_IPSEC_FAMILY_IPV4 && family != MINIOS_NET_IPSEC_FAMILY_IPV6) {
        return false;
    }
    // Every recursive IP header must be covered by a distinct authenticated
    // tunnel layer. A previously decapsulated transport SA cannot authorize
    // an arbitrary chain of nested IP headers.
    if (packet.ipsec_layer_count > SkBuff::MINIOS_NET_SKB_IPSEC_LAYERS_MAX) {
        return false;
    }
    usize tunnels = 0;
    for (usize i = 0; i < packet.ipsec_layer_count; ++i) {
        if (packet.ipsec_layer_mode[i] == MINIOS_NET_IPSEC_MODE_TUNNEL) {
            ++tunnels;
        }
    }
    if (tunnels != packet.ipsec_tunnel_depth) {
        return false;
    }
    return policy_allows_common(family, src, dst, protocol, payload, length, &packet,
                                MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD);
}

bool ipsec_inbound_policy_allows(const u8 src[16], const u8 dst[16], u8 upper_protocol, const u8* upper_header,
                                 usize upper_length, const SkBuff* skb) {
    return policy_allows_common(MINIOS_NET_IPSEC_FAMILY_IPV6, src, dst, upper_protocol, upper_header, upper_length,
                                skb);
}

bool ipsec_inbound_policy_allows_ipv4(u32 src_ip, u32 dst_ip, u8 upper_protocol, const u8* upper_header,
                                      usize upper_length, const SkBuff* skb) {
    u8 src[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 dst[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    ipv4_address_bytes(src_ip, src);
    ipv4_address_bytes(dst_ip, dst);
    return policy_allows_common(MINIOS_NET_IPSEC_FAMILY_IPV4, src, dst, upper_protocol, upper_header, upper_length,
                                skb);
}

bool ipsec_outbound_prepare(const u8 src[16], const u8 dst[16], u8 upper_protocol, SkBuff* skb, u8& wire_protocol,
                            bool& drop, u8 outer_source[16], u8 outer_destination[16], IpsecTransit* transit) {
    wire_protocol = upper_protocol;
    drop = false;
    if (!skb || !src) {
        return false;
    }
    if (!dst || !outer_source) {
        return false;
    }
    if (!outer_destination) {
        return false;
    }
    memcpy(outer_source, src, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    memcpy(outer_destination, dst, MINIOS_NET_IPSEC_ADDRESS_BYTES);
    IpsecOutboundBundle bundle{};
    const auto flow_mark = skb->mark;
    bool found = false;
    if (!select_outbound_common(MINIOS_NET_IPSEC_FAMILY_IPV6, src, dst, upper_protocol, skb->data, skb->len(),
                                flow_mark, transit, bundle, found, drop)) {
        return false;
    }
    if (drop || !found) {
        return true;
    }
    if (!apply_outbound_bundle(MINIOS_NET_IPSEC_FAMILY_IPV6, src, dst, upper_protocol, skb, bundle, wire_protocol,
                               outer_source, outer_destination, transit)) {
        return false;
    }
    if (wire_protocol == MINIOS_NET_IPSEC_UDP_PROTOCOL) {
        const auto checksum = ipv6_transport_checksum(MINIOS_NET_IPSEC_UDP_PROTOCOL, outer_source, outer_destination,
                                                      skb->data, skb->len());
        write_be16(skb->data + MINIOS_NET_IPSEC_UDP_CHECKSUM_OFFSET,
                   checksum == 0 ? MINIOS_NET_IPSEC_UDP_CHECKSUM_ZERO_REPLACEMENT : checksum);
    }
    return true;
}

bool ipsec_outbound_prepare_ipv4(u32 src_ip, u32 dst_ip, u8 upper_protocol, SkBuff* skb, u8& wire_protocol, bool& drop,
                                 u32& outer_source_ip, u32& outer_destination_ip, IpsecTransit* transit) {
    wire_protocol = upper_protocol;
    drop = false;
    outer_source_ip = src_ip;
    outer_destination_ip = dst_ip;
    if (!skb) {
        return false;
    }
    u8 src[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 dst[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    ipv4_address_bytes(src_ip, src);
    ipv4_address_bytes(dst_ip, dst);
    IpsecOutboundBundle bundle{};
    const auto flow_mark = skb->mark;
    bool found = false;
    if (!select_outbound_common(MINIOS_NET_IPSEC_FAMILY_IPV4, src, dst, upper_protocol, skb->data, skb->len(),
                                flow_mark, transit, bundle, found, drop)) {
        return false;
    }
    if (drop || !found) {
        return true;
    }
    u8 outer_source[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u8 outer_destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    if (!apply_outbound_bundle(MINIOS_NET_IPSEC_FAMILY_IPV4, src, dst, upper_protocol, skb, bundle, wire_protocol,
                               outer_source, outer_destination, transit)) {
        return false;
    }
    outer_source_ip = ipv4_from_bytes(outer_source);
    outer_destination_ip = ipv4_from_bytes(outer_destination);
    return true;
}

bool ipsec_outbound_finish_ah(const void* ipv6_header, SkBuff* skb) {
    if (!ipv6_header || !skb) {
        return false;
    }
    const auto* const header = static_cast<const u8*>(ipv6_header);
    if (skb->len() < MINIOS_NET_IPSEC_IPV6_HEADER_BYTES + MINIOS_NET_IPSEC_AH_FIXED_BYTES) {
        return false;
    }
    if (header[MINIOS_NET_IPSEC_IPV6_NEXT_HEADER_OFFSET] != MINIOS_NET_IPSEC_PROTOCOL_AH) {
        return false;
    }
    u8 header_copy[MINIOS_NET_IPSEC_IPV6_HEADER_BYTES]{};
    memcpy(header_copy, header, sizeof(header_copy));
    header_copy[0] = MINIOS_NET_IPSEC_IPV6_VERSION_PREFIX;
    header_copy[1] = 0;
    header_copy[2] = 0;
    header_copy[3] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV6_HOP_LIMIT_OFFSET] = 0;
    return finish_ah_common(skb, MINIOS_NET_IPSEC_FAMILY_IPV6, header + MINIOS_NET_IPSEC_ADDRESS_DST_OFFSET,
                            header_copy, MINIOS_NET_IPSEC_IPV6_HEADER_BYTES);
}

bool ipsec_outbound_finish_ah_ipv4(const void* ipv4_header, SkBuff* skb) {
    if (!ipv4_header || !skb) {
        return false;
    }
    const auto* const header = static_cast<const u8*>(ipv4_header);
    const auto header_length =
        static_cast<usize>(header[0] & MINIOS_NET_IPSEC_IPV4_IHL_MASK) * MINIOS_NET_IPSEC_IPV4_HEADER_UNIT_BYTES;
    if (header_length < MINIOS_NET_IPSEC_IPV4_HEADER_BYTES || header_length > MINIOS_NET_IPSEC_IPV4_MAX_HEADER_BYTES) {
        return false;
    }
    if (skb->len() < header_length + MINIOS_NET_IPSEC_AH_FIXED_BYTES) {
        return false;
    }
    if (header[MINIOS_NET_IPSEC_IPV4_PROTOCOL_OFFSET] != MINIOS_NET_IPSEC_PROTOCOL_AH) {
        return false;
    }
    u8 header_copy[MINIOS_NET_IPSEC_IPV4_MAX_HEADER_BYTES]{};
    memcpy(header_copy, header, header_length);
    header_copy[MINIOS_NET_IPSEC_IPV4_TOS_OFFSET] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV4_FRAGMENT_OFFSET] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV4_FRAGMENT_OFFSET + 1] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV4_TTL_OFFSET] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV4_CHECKSUM_OFFSET] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV4_CHECKSUM_OFFSET + 1] = 0;
    u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    memcpy(destination, header + MINIOS_NET_IPSEC_IPV4_DESTINATION_OFFSET, 4);
    return finish_ah_common(skb, MINIOS_NET_IPSEC_FAMILY_IPV4, destination, header_copy, header_length);
}

bool ipsec_inbound_ah(SkBuff*& skb, u8& next_header, const u8* ipv6_header) {
    if (!skb || !ipv6_header) {
        record_result(true, false);
        return false;
    }
    u8 header_copy[MINIOS_NET_IPSEC_IPV6_HEADER_BYTES]{};
    memcpy(header_copy, ipv6_header, sizeof(header_copy));
    header_copy[0] = MINIOS_NET_IPSEC_IPV6_VERSION_PREFIX;
    header_copy[1] = 0;
    header_copy[2] = 0;
    header_copy[3] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV6_HOP_LIMIT_OFFSET] = 0;
    const auto result = inbound_ah_common(skb, next_header, MINIOS_NET_IPSEC_FAMILY_IPV6,
                                          ipv6_header + MINIOS_NET_IPSEC_ADDRESS_DST_OFFSET, header_copy,
                                          MINIOS_NET_IPSEC_IPV6_HEADER_BYTES);
    drain_pending_notifications();
    return result;
}

bool ipsec_inbound_ah_ipv4(SkBuff*& skb, u8& next_header, const u8* ipv4_header) {
    if (!skb || !ipv4_header) {
        record_result(true, false);
        return false;
    }
    const auto* const header = static_cast<const u8*>(ipv4_header);
    const auto header_length =
        static_cast<usize>(header[0] & MINIOS_NET_IPSEC_IPV4_IHL_MASK) * MINIOS_NET_IPSEC_IPV4_HEADER_UNIT_BYTES;
    if (header_length < MINIOS_NET_IPSEC_IPV4_HEADER_BYTES || header_length > MINIOS_NET_IPSEC_IPV4_MAX_HEADER_BYTES) {
        record_result(true, false);
        return false;
    }
    u8 header_copy[MINIOS_NET_IPSEC_IPV4_MAX_HEADER_BYTES]{};
    memcpy(header_copy, header, header_length);
    header_copy[MINIOS_NET_IPSEC_IPV4_TOS_OFFSET] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV4_FRAGMENT_OFFSET] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV4_FRAGMENT_OFFSET + 1] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV4_TTL_OFFSET] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV4_CHECKSUM_OFFSET] = 0;
    header_copy[MINIOS_NET_IPSEC_IPV4_CHECKSUM_OFFSET + 1] = 0;
    u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    memcpy(destination, header + MINIOS_NET_IPSEC_IPV4_DESTINATION_OFFSET, 4);
    const auto result =
        inbound_ah_common(skb, next_header, MINIOS_NET_IPSEC_FAMILY_IPV4, destination, header_copy, header_length);
    drain_pending_notifications();
    return result;
}

bool ipsec_inbound_esp(SkBuff*& skb, u8& next_header) {
    if (!skb) {
        record_result(false, false);
        return false;
    }
    const auto result = inbound_esp_common(skb, next_header, MINIOS_NET_IPSEC_FAMILY_IPV6, skb->dst_ip6);
    drain_pending_notifications();
    return result;
}

bool ipsec_inbound_esp_ipv4(SkBuff*& skb, u8& next_header, const u8* ipv4_header) {
    if (!skb || !ipv4_header) {
        record_result(false, false);
        return false;
    }
    u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    memcpy(destination, ipv4_header + MINIOS_NET_IPSEC_IPV4_DESTINATION_OFFSET, 4);
    const auto result = inbound_esp_common(skb, next_header, MINIOS_NET_IPSEC_FAMILY_IPV4, destination);
    drain_pending_notifications();
    return result;
}

void note_udp_encap_mapping(u8 family, u32 spi, const u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES],
                            const u8 source[MINIOS_NET_IPSEC_ADDRESS_BYTES], u16 source_port) {
    sync::IrqLockGuard guard(g_ipsec_lock);
    const auto index = find_matching_locked(family, MINIOS_NET_IPSEC_PROTOCOL_ESP, destination, spi, 0);
    if (index == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return;
    }
    auto& entry = g_ipsec_entries[index];
    if (!entry.used || !entry.encap.present) {
        return;
    }
    if (entry.encap.type != MINIOS_NET_IPSEC_ENCAP_TYPE_UDP_ESPINUDP) {
        return;
    }
    const bool same_source = memcmp(entry.source, source, MINIOS_NET_IPSEC_ADDRESS_BYTES) == 0;
    if (same_source && entry.encap.source_port == source_port) {
        return;
    }
    const auto now_second = static_cast<u32>(arch::timer::ticks() / MINIOS_NET_IPSEC_TICKS_PER_SECOND);
    const bool same_port = entry.mapping_last_sport == source_port;
    const bool within_maxage = now_second - entry.mapping_last_second <= entry.mapping_maxage;
    if (same_port && within_maxage) {
        return;
    }
    entry.mapping_last_second = now_second;
    entry.mapping_last_sport = source_port;
    for (auto& pending : g_pending_mappings) {
        if (pending.valid) {
            continue;
        }
        pending.valid = true;
        pending.event = {};
        pending.event.family = entry.family;
        pending.event.protocol = entry.protocol;
        memcpy(pending.event.destination, entry.destination, sizeof(pending.event.destination));
        pending.event.spi = entry.spi;
        pending.event.reqid = entry.reqid;
        memcpy(pending.event.old_source, entry.source, sizeof(pending.event.old_source));
        memcpy(pending.event.new_source, source, sizeof(pending.event.new_source));
        pending.event.old_source_port = entry.encap.source_port;
        pending.event.new_source_port = source_port;
        return;
    }
}

IpsecUdpEncapResult ipsec_inbound_esp_udp_ipv4(SkBuff*& skb, u8& next_header, const u8* ipv4_header) {
    if (!skb || !ipv4_header) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    if (skb->len() < MINIOS_NET_IPSEC_UDP_HEADER_BYTES) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    const auto* const udp = skb->data;
    const auto source_port = read_be16(udp + MINIOS_NET_IPSEC_UDP_SOURCE_PORT_OFFSET);
    const auto destination_port = read_be16(udp + MINIOS_NET_IPSEC_UDP_DESTINATION_PORT_OFFSET);
    const auto udp_length = read_be16(udp + MINIOS_NET_IPSEC_UDP_LENGTH_OFFSET);
    if (udp_length < MINIOS_NET_IPSEC_UDP_HEADER_BYTES || udp_length > skb->len()) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    const auto src_ip = ipv4_from_bytes(ipv4_header + MINIOS_NET_IPSEC_IPV4_SOURCE_OFFSET);
    const auto dst_ip = ipv4_from_bytes(ipv4_header + MINIOS_NET_IPSEC_IPV4_DESTINATION_OFFSET);
    const auto checksum = read_be16(udp + MINIOS_NET_IPSEC_UDP_CHECKSUM_OFFSET);
    if (checksum != 0 && udp_checksum_ipv4(src_ip, dst_ip, udp, udp_length) != 0) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    SockAddr destination{};
    destination.family = MINIOS_NET_SOCKET_FAMILY_IPV4;
    destination.ip = dst_ip;
    destination.port = destination_port;
    u32 encap_type = 0;
    if (!udp_encap_destination(skb->network, destination, encap_type)) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_NOT_APPLICABLE;
    }
    if (encap_type != MINIOS_NET_SOCKET_UDP_ENCAP_ESPINUDP) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    if (udp_length < MINIOS_NET_IPSEC_UDP_HEADER_BYTES + MINIOS_NET_IPSEC_ESP_HEADER_BYTES) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    const auto spi = read_be32(udp + MINIOS_NET_IPSEC_UDP_HEADER_BYTES);
    skb->tail = skb->data + udp_length;
    skb->pull(MINIOS_NET_IPSEC_UDP_HEADER_BYTES);
    u8 destination_bytes[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    memcpy(destination_bytes, ipv4_header + MINIOS_NET_IPSEC_IPV4_DESTINATION_OFFSET, 4);
    u8 source_bytes[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    memcpy(source_bytes, ipv4_header + MINIOS_NET_IPSEC_IPV4_SOURCE_OFFSET, 4);
    const auto ok = inbound_esp_common(skb, next_header, MINIOS_NET_IPSEC_FAMILY_IPV4, destination_bytes);
    if (ok) {
        note_udp_encap_mapping(MINIOS_NET_IPSEC_FAMILY_IPV4, spi, destination_bytes, source_bytes, source_port);
    }
    drain_pending_notifications();
    if (!ok) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DECAPSULATED;
}

IpsecUdpEncapResult ipsec_inbound_esp_udp_ipv6(SkBuff*& skb, u8& next_header, const u8 src[16], const u8 dst[16]) {
    if (!skb) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    if (!src || !dst) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    if (skb->len() < MINIOS_NET_IPSEC_UDP_HEADER_BYTES) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    const auto* const udp = skb->data;
    const auto source_port = read_be16(udp + MINIOS_NET_IPSEC_UDP_SOURCE_PORT_OFFSET);
    const auto destination_port = read_be16(udp + MINIOS_NET_IPSEC_UDP_DESTINATION_PORT_OFFSET);
    const auto udp_length = read_be16(udp + MINIOS_NET_IPSEC_UDP_LENGTH_OFFSET);
    if (udp_length < MINIOS_NET_IPSEC_UDP_HEADER_BYTES || udp_length > skb->len()) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    const auto checksum = read_be16(udp + MINIOS_NET_IPSEC_UDP_CHECKSUM_OFFSET);
    if (checksum != 0 && ipv6_transport_checksum(MINIOS_NET_IPSEC_UDP_PROTOCOL, src, dst, udp, udp_length) != 0) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    SockAddr destination{};
    sockaddr_fill_ipv6(destination, dst);
    destination.port = destination_port;
    u32 encap_type = 0;
    if (!udp_encap_destination(skb->network, destination, encap_type)) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_NOT_APPLICABLE;
    }
    if (encap_type != MINIOS_NET_SOCKET_UDP_ENCAP_ESPINUDP) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    if (udp_length < MINIOS_NET_IPSEC_UDP_HEADER_BYTES + MINIOS_NET_IPSEC_ESP_HEADER_BYTES) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    const auto spi = read_be32(udp + MINIOS_NET_IPSEC_UDP_HEADER_BYTES);
    skb->tail = skb->data + udp_length;
    skb->pull(MINIOS_NET_IPSEC_UDP_HEADER_BYTES);
    const auto ok = inbound_esp_common(skb, next_header, MINIOS_NET_IPSEC_FAMILY_IPV6, dst);
    if (ok) {
        note_udp_encap_mapping(MINIOS_NET_IPSEC_FAMILY_IPV6, spi, dst, src, source_port);
    }
    drain_pending_notifications();
    if (!ok) {
        return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED;
    }
    return IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DECAPSULATED;
}

}  // namespace net
