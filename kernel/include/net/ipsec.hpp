#pragma once

#include <lib/types.hpp>

namespace net {

struct SkBuff;

// MiniOS /proc/net/xfrm_state 文本配置：每行 add/del/flush，成功返回 0，失败返回负 errno。
i64 ipsec_apply_config_text(const char* text, usize length);
usize ipsec_format_status(char* out, usize capacity);
void ipsec_reset_all();
void ipsec_nat_keepalive_tick();
usize ipsec_sa_count();

// 供 NETLINK_XFRM 最小子集读取与清理的只读快照/控制接口。
constexpr usize MINIOS_NET_IPSEC_MAX_SA_ENTRIES = 8;
constexpr usize MINIOS_NET_IPSEC_MAX_POLICY_ENTRIES = 16;
constexpr usize MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES = 6;
constexpr u8 MINIOS_NET_IPSEC_PROTOCOL_ESP = 50;
constexpr u8 MINIOS_NET_IPSEC_PROTOCOL_AH = 51;
constexpr u8 MINIOS_NET_IPSEC_FAMILY_IPV4 = 4;
constexpr u8 MINIOS_NET_IPSEC_FAMILY_IPV6 = 6;
constexpr u8 MINIOS_NET_IPSEC_MODE_TRANSPORT = 0;
constexpr u8 MINIOS_NET_IPSEC_MODE_TUNNEL = 1;
constexpr u8 MINIOS_NET_IPSEC_MODE_ANY = 2;
constexpr u8 MINIOS_NET_IPSEC_STATE_LARVAL = 0;
constexpr u8 MINIOS_NET_IPSEC_STATE_MATURE = 1;
constexpr u8 MINIOS_NET_IPSEC_STATE_DYING = 2;
constexpr u8 MINIOS_NET_IPSEC_STATE_DEAD = 3;
constexpr u64 MINIOS_NET_IPSEC_LIFETIME_INFINITE = UINT64_MAX;
constexpr u32 MINIOS_NET_IPSEC_DEFAULT_REPLAY_THRESHOLD = 2;
constexpr u32 MINIOS_NET_IPSEC_DEFAULT_EVENT_TIMER_THRESHOLD_SECONDS = 10;
constexpr u32 MINIOS_NET_IPSEC_AE_UPDATE_LTIME = 1U << 0;
constexpr u32 MINIOS_NET_IPSEC_AE_UPDATE_REPLAY = 1U << 1;
constexpr u32 MINIOS_NET_IPSEC_AE_UPDATE_REPLAY_THRESHOLD = 1U << 2;
constexpr u32 MINIOS_NET_IPSEC_AE_UPDATE_EVENT_TIMER_THRESHOLD = 1U << 3;
constexpr u32 MINIOS_NET_IPSEC_AE_UPDATE_EXTRA_FLAGS = 1U << 4;
constexpr u8 MINIOS_NET_IPSEC_POLICY_DIRECTION_IN = 1;
constexpr u8 MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT = 2;
constexpr u8 MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH = 3;
constexpr u8 MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD = 4;
constexpr u8 MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW = 1;
constexpr u8 MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK = 2;
constexpr u8 MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC = 3;
constexpr u8 MINIOS_NET_IPSEC_SA_DIR_UNSPEC = 0;
constexpr u8 MINIOS_NET_IPSEC_SA_DIR_IN = 1;
constexpr u8 MINIOS_NET_IPSEC_SA_DIR_OUT = 2;
constexpr i64 MINIOS_NET_IPSEC_ERR_ESRCH = -3;
constexpr i64 MINIOS_NET_IPSEC_ERR_EINVAL = -22;
constexpr i64 MINIOS_NET_IPSEC_ERR_ENOSPC = -28;
constexpr i64 MINIOS_NET_IPSEC_ERR_ENOENT = -2;
constexpr i64 MINIOS_NET_IPSEC_ERR_EEXIST = -17;
constexpr i64 MINIOS_NET_IPSEC_ERR_ENODATA = -61;
constexpr i64 MINIOS_NET_IPSEC_ERR_EOPNOTSUPP = -95;
constexpr usize MINIOS_NET_IPSEC_KEY_MAX_BYTES = 64;
constexpr usize MINIOS_NET_IPSEC_CRYPT_KEY_MIN_BYTES = 16;
constexpr usize MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES = 36;
enum class IpsecCipher : u8 {
    MINIOS_NET_IPSEC_CIPHER_AES_CBC,
    MINIOS_NET_IPSEC_CIPHER_AES_CTR,
    MINIOS_NET_IPSEC_CIPHER_AES_GCM,
};
// Validate the entire encryption attribute, including RFC 3686/4106's four-byte
// salt. Shared by all control paths. Pure, constant time, no allocation.
[[nodiscard]] bool ipsec_valid_crypt_key(IpsecCipher cipher, usize material_bytes);
constexpr u8 MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA256 = 0;
constexpr u8 MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA384 = 1;
constexpr u8 MINIOS_NET_IPSEC_AUTH_ALG_HMAC_SHA512 = 2;
constexpr usize MINIOS_NET_IPSEC_AUTH_HMAC_SHA256_BYTES = 32;
constexpr usize MINIOS_NET_IPSEC_AUTH_HMAC_SHA384_BYTES = 48;
constexpr usize MINIOS_NET_IPSEC_AUTH_HMAC_SHA512_BYTES = 64;
constexpr usize MINIOS_NET_IPSEC_SEC_CTX_MAX_BYTES = 64;
constexpr u16 MINIOS_NET_IPSEC_ENCAP_TYPE_UDP_ESPINUDP = 2;

struct IpsecMark {
    u32 value = 0;
    u32 mask = 0;
};

struct IpsecEncapTemplate {
    bool present = false;
    u16 type = 0;
    u16 source_port = 0;
    u16 destination_port = 0;
    u8 original_address[16]{};
};

struct IpsecSecCtx {
    bool present = false;
    u8 algorithm = 0;
    u8 doi = 0;
    u8 length = 0;
    u8 data[MINIOS_NET_IPSEC_SEC_CTX_MAX_BYTES]{};
};

struct IpsecSelector {
    u8 family = 0;
    u8 source[16]{};
    u8 destination[16]{};
    u8 source_prefix = 0;
    u8 destination_prefix = 0;
    u8 protocol = 0;
    u16 source_port = 0;
    u16 source_port_mask = 0;
    u16 destination_port = 0;
    u16 destination_port_mask = 0;
    i32 ifindex = 0;
    u32 user = 0;
};

struct IpsecStateSnapshot {
    bool used = false;
    u8 family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    u8 protocol = 0;
    u8 source[16]{};
    u8 destination[16]{};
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
    u8 auth_key[MINIOS_NET_IPSEC_KEY_MAX_BYTES]{};
    u8 auth_key_length = 0;
    u8 auth_trunc_length = 0;
    u8 crypt_key[MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES]{};
    u8 crypt_key_length = 0;
    IpsecCipher cipher = IpsecCipher::MINIOS_NET_IPSEC_CIPHER_AES_CBC;
    u8 mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
    u8 tunnel_source[16]{};
    u8 tunnel_destination[16]{};
    bool esn = false;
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
    u64 add_time_seconds = 0;
    u64 use_time_seconds = 0;
    u32 replay_oseq = 0;
    u32 replay_seq = 0;
    u32 replay_bitmap = 0;
    u32 replay_threshold = MINIOS_NET_IPSEC_DEFAULT_REPLAY_THRESHOLD;
    u32 event_timer_threshold = MINIOS_NET_IPSEC_DEFAULT_EVENT_TIMER_THRESHOLD_SECONDS;
    u32 extra_flags = 0;
};

struct IpsecMappingEvent {
    u8 family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    u8 protocol = 0;
    u8 destination[16]{};
    u32 spi = 0;
    u32 reqid = 0;
    u8 old_source[16]{};
    u8 new_source[16]{};
    u16 old_source_port = 0;
    u16 new_source_port = 0;
};

struct IpsecAeUpdate {
    u32 mask = 0;
    u64 current_bytes = 0;
    u64 current_packets = 0;
    u32 replay_oseq = 0;
    u32 replay_seq = 0;
    u32 replay_bitmap = 0;
    u32 replay_threshold = 0;
    u32 event_timer_threshold = 0;
    u32 extra_flags = 0;
};

struct IpsecPolicyTemplate {
    u8 protocol = 0;
    u8 mode = MINIOS_NET_IPSEC_MODE_ANY;
    u8 source[16]{};
    u8 destination[16]{};
    u32 reqid = 0;
    u32 spi = 0;
};

struct IpsecPolicySnapshot {
    bool used = false;
    u8 family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    u8 direction = 0;
    u8 source[16]{};
    u8 destination[16]{};
    u8 source_prefix = 0;
    u8 destination_prefix = 0;
    u8 protocol = 0;
    u16 source_port = 0;
    u16 destination_port = 0;
    u8 action = 0;
    usize template_count = 0;
    IpsecPolicyTemplate templates[MINIOS_NET_IPSEC_MAX_POLICY_TEMPLATES]{};
    u32 priority = 0;
    IpsecMark mark{};
    IpsecSecCtx sec_ctx{};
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
    u64 add_time_seconds = 0;
    u64 use_time_seconds = 0;
};

[[nodiscard]] bool ipsec_state_snapshot(usize slot, IpsecStateSnapshot& out);
[[nodiscard]] bool ipsec_policy_snapshot(usize slot, IpsecPolicySnapshot& out);
[[nodiscard]] i64 ipsec_add_state(const IpsecStateSnapshot& state, bool update_existing);
[[nodiscard]] i64 ipsec_allocate_larval_state(const IpsecStateSnapshot& request, u32 min_spi, u32 max_spi,
                                              IpsecStateSnapshot& out);
[[nodiscard]] i64 ipsec_update_ae(u8 family, u8 protocol, const u8 destination[16], u32 spi, const IpsecMark& mark,
                                  const IpsecAeUpdate& update);

constexpr usize MINIOS_NET_IPSEC_MIGRATE_MAX_BUNDLES = 6;

struct IpsecMigrateBundle {
    u32 reqid = 0;
    u8 protocol = 0;
    u8 mode = MINIOS_NET_IPSEC_MODE_TRANSPORT;
    u8 old_source[16]{};
    u8 old_destination[16]{};
    u8 new_source[16]{};
    u8 new_destination[16]{};
};

struct IpsecMigrateRequest {
    u8 family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    u8 direction = 0;
    u8 selector_source[16]{};
    u8 selector_destination[16]{};
    u8 source_prefix = 0;
    u8 destination_prefix = 0;
    u8 selector_protocol = 0;
    u16 source_port = 0;
    u16 destination_port = 0;
    usize bundle_count = 0;
    IpsecMigrateBundle bundles[MINIOS_NET_IPSEC_MIGRATE_MAX_BUNDLES]{};
};
[[nodiscard]] i64 ipsec_migrate(const IpsecMigrateRequest& request);

struct IpsecMigrateStateRequest {
    u8 family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    u8 protocol = 0;
    u8 destination[16]{};
    u32 spi = 0;
    u8 new_family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    u8 new_source[16]{};
    u8 new_destination[16]{};
    u32 new_reqid = 0;
    bool update_h2h_selector = false;
    IpsecSelector selector{};
    IpsecMark old_mark{};
    bool update_mark = false;
    IpsecMark new_mark{};
    bool update_encap = false;
    IpsecEncapTemplate encap{};
    bool update_set_mark = false;
    IpsecMark set_mark{};
    bool update_mapping_maxage = false;
    u32 mapping_maxage = 0;
    bool update_nat_keepalive = false;
    u32 nat_keepalive_interval = 0;
};
[[nodiscard]] i64 ipsec_migrate_state(const IpsecMigrateStateRequest& request, IpsecStateSnapshot& out);
void ipsec_set_default_policy(bool block_in, bool block_fwd, bool block_out);
void ipsec_get_default_policy(bool& block_in, bool& block_fwd, bool& block_out);
void ipsec_set_spd_thresholds(bool update_v4, u8 lbits4, u8 rbits4, bool update_v6, u8 lbits6, u8 rbits6);
void ipsec_get_spd_thresholds(u8& lbits4, u8& rbits4, u8& lbits6, u8& rbits6);
[[nodiscard]] i64 ipsec_store_policy(const IpsecPolicySnapshot& policy, bool update_existing, usize& slot);
[[nodiscard]] bool ipsec_delete_state(u8 family, u8 protocol, const u8 destination[16], u32 spi);
[[nodiscard]] bool ipsec_delete_state_exact(u8 family, u8 protocol, const u8 destination[16], u32 spi,
                                            const IpsecMark& mark);
[[nodiscard]] bool ipsec_flush_states(u8 protocol);
void ipsec_flush_policies();
[[nodiscard]] bool ipsec_delete_policy_slot(usize slot);

// A router supplies a borrowed, validated base header with its hop count
// already decremented. Only the first tunnel consumes the snapshot. If
// the bundle exceeds the link MTU, preparation returns false, sets
// too_big and reduces mtu_bytes without changing the borrowed payload.
struct IpsecTransit {
    const u8* header;
    usize link_header_bytes;
    usize mtu_bytes;
    bool too_big = false;
    bool tunneled = false;
    bool added_ah = false;
    // IPv6 multicast may cross between Ethernet and an authenticated
    // tunnel only. A return to the ingress link is never an egress route.
    bool from_tunnel = false;
};
// Network-order address bytes, 4 or 16 according to family. Check only
// FWD policies under the IPsec lock, without consuming the packet.
[[nodiscard]] bool ipsec_forward_policy_allows(u8 family, const u8* src, const u8* dst, u8 protocol, const u8* payload,
                                               usize length, const SkBuff& packet);

// IPv6 传输/隧道模式：无策略时出站按目的地址匹配首个 SA，有策略时按首个匹配的 SPD 动作处理。
[[nodiscard]] bool ipsec_outbound_prepare(const u8 src[16], const u8 dst[16], u8 upper_protocol, SkBuff* skb,
                                          u8& wire_protocol, bool& drop, u8 outer_source[16], u8 outer_destination[16],
                                          IpsecTransit* transit = nullptr);
[[nodiscard]] bool ipsec_outbound_finish_ah(const void* ipv6_header, SkBuff* skb);
[[nodiscard]] bool ipsec_inbound_ah(SkBuff*& skb, u8& next_header, const u8* ipv6_header);
[[nodiscard]] bool ipsec_inbound_esp(SkBuff*& skb, u8& next_header);
[[nodiscard]] bool ipsec_inbound_policy_allows(const u8 src[16], const u8 dst[16], u8 upper_protocol,
                                               const u8* upper_header, usize upper_length, const SkBuff* skb);

// IPv4 传输模式：IPv4 地址以主机字节序传入，IPv6 公共路径保持不变。
[[nodiscard]] bool ipsec_outbound_prepare_ipv4(u32 src_ip, u32 dst_ip, u8 upper_protocol, SkBuff* skb,
                                               u8& wire_protocol, bool& drop, u32& outer_source_ip,
                                               u32& outer_destination_ip, IpsecTransit* transit = nullptr);
[[nodiscard]] bool ipsec_outbound_finish_ah_ipv4(const void* ipv4_header, SkBuff* skb);
[[nodiscard]] bool ipsec_inbound_ah_ipv4(SkBuff*& skb, u8& next_header, const u8* ipv4_header);
[[nodiscard]] bool ipsec_inbound_esp_ipv4(SkBuff*& skb, u8& next_header, const u8* ipv4_header);
enum class IpsecUdpEncapResult : u8 {
    MINIOS_NET_IPSEC_UDP_ENCAP_NOT_APPLICABLE = 0,
    MINIOS_NET_IPSEC_UDP_ENCAP_DECAPSULATED = 1,
    MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED = 2,
};
[[nodiscard]] IpsecUdpEncapResult ipsec_inbound_esp_udp_ipv4(SkBuff*& skb, u8& next_header, const u8* ipv4_header);
[[nodiscard]] IpsecUdpEncapResult ipsec_inbound_esp_udp_ipv6(SkBuff*& skb, u8& next_header, const u8 src[16],
                                                             const u8 dst[16]);
[[nodiscard]] bool ipsec_inbound_policy_allows_ipv4(u32 src_ip, u32 dst_ip, u8 upper_protocol, const u8* upper_header,
                                                    usize upper_length, const SkBuff* skb);

}  // namespace net
