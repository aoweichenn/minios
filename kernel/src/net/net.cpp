#include <arch/timer.hpp>
#include <drivers/virtio_net.hpp>
#include <fs/output.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <net/detail/forward.hpp>
#include <net/detail/transport.hpp>
#include <net/ipsec.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace net {

namespace {

constexpr u16 MINIOS_NET_ETH_IPV4_TYPE = 0x0800;
constexpr u16 MINIOS_NET_ETH_ARP_TYPE = 0x0806;
constexpr u16 MINIOS_NET_ETH_IPV6_TYPE = 0x86DD;

constexpr u8 MINIOS_NET_IP_ICMP_PROTOCOL = 1;
constexpr u8 MINIOS_NET_IP_TCP_PROTOCOL = 6;
constexpr u8 MINIOS_NET_IP_UDP_PROTOCOL = 17;
constexpr usize MINIOS_NET_IPV4_DEFAULT_TTL = 64;
constexpr u16 MINIOS_NET_IPV4_DF_FLAGS = 0x4000;
constexpr u8 MINIOS_NET_IP_IPV4_PROTOCOL = 4;
constexpr usize MINIOS_NET_NAT_KEEPALIVE_PAYLOAD_BYTES = 1;
constexpr u8 MINIOS_NET_NAT_KEEPALIVE_PAYLOAD_BYTE = 0xFF;
constexpr u32 MINIOS_NET_IPV6_VERSION_FLOW_VALUE = 0x60000000U;
constexpr u16 MINIOS_NET_IPV6_UDP_CHECKSUM_ZERO_REPLACEMENT = 0xFFFFU;
constexpr u8 MINIOS_NET_IP_ESP_PROTOCOL = 50;
constexpr u8 MINIOS_NET_IP_AH_PROTOCOL = 51;
constexpr usize MINIOS_NET_IPV4_HEADER_MIN_BYTES = 20;
constexpr usize MINIOS_NET_IPV4_AH_PROCESS_LIMIT = 4;
constexpr usize MINIOS_NET_IPV4_TUNNEL_DEPTH_MAX = 4;
constexpr usize MINIOS_NET_IP_UDP_ENCAP_DEPTH_LIMIT = 4;
constexpr u8 MINIOS_NET_IPV6_ICMP_PROTOCOL = 58;
constexpr u8 MINIOS_NET_IPV6_EXT_HOP_BY_HOP = 0;
constexpr u8 MINIOS_NET_IPV6_EXT_ROUTING = 43;
constexpr u8 MINIOS_NET_IPV6_EXT_FRAGMENT = 44;
constexpr u8 MINIOS_NET_IPV6_EXT_DESTINATION = 60;
constexpr u8 MINIOS_NET_IPV6_EXT_AH = 51;
constexpr u8 MINIOS_NET_IPV6_EXT_ESP = 50;
constexpr u8 MINIOS_NET_IPV6_EXT_TUNNEL = 41;
constexpr u8 MINIOS_NET_IPV6_TUNNEL_DEPTH_MAX = 4;
constexpr usize MINIOS_NET_IPV6_AH_MIN_BYTES = 12;
constexpr usize MINIOS_NET_IPV6_AH_LENGTH_UNIT = 4;
constexpr usize MINIOS_NET_IPV6_AH_LENGTH_OFFSET = 2;
constexpr usize MINIOS_NET_IPV6_ESP_HEADER_BYTES = 8;
constexpr u8 MINIOS_NET_IPV6_EXT_HEADER_LIMIT = 8;
constexpr usize MINIOS_NET_IPV6_EXT_HEADER_BYTES = 8;
constexpr usize MINIOS_NET_IPV6_FRAGMENT_HEADER_BYTES = 8;
constexpr usize MINIOS_NET_IPV6_FRAGMENT_SLOTS = 4;
constexpr usize MINIOS_NET_IPV6_FRAGMENT_MAX_BYTES = 1600;
constexpr usize MINIOS_NET_IPV6_FRAGMENT_BITMAP_BYTES = (MINIOS_NET_IPV6_FRAGMENT_MAX_BYTES + 7) / 8;
constexpr u32 MINIOS_NET_IPV6_FRAGMENT_TIMEOUT_SECONDS = 10;
constexpr u16 MINIOS_NET_IPV6_FRAGMENT_MORE_MASK = 0x0001;
constexpr usize MINIOS_NET_IPV6_FRAGMENT_OFFSET_SHIFT = 3;
constexpr usize MINIOS_NET_IPV6_FRAGMENT_ALIGN_BYTES = 8;
constexpr usize MINIOS_NET_IPV6_FRAGMENT_ID_SHIFT = 24;
constexpr usize MINIOS_NET_IPV6_FRAGMENT_ID_BYTE_SHIFT = 16;
constexpr usize MINIOS_NET_IPV6_FRAGMENT_ID_BYTE2_SHIFT = 8;
constexpr u8 MINIOS_NET_IPV6_HOP_LIMIT_DEFAULT = 64;
constexpr u8 MINIOS_NET_IPV6_NDP_HOP_LIMIT = 255;
constexpr u8 MINIOS_NET_IPV6_ICMP_NEIGHBOR_SOLICITATION = 135;
constexpr u8 MINIOS_NET_IPV6_ICMP_NEIGHBOR_ADVERTISEMENT = 136;
constexpr u8 MINIOS_NET_IPV6_ICMP_ECHO_REQUEST = 128;
constexpr u8 MINIOS_NET_IPV6_ICMP_ECHO_REPLY = 129;
constexpr u8 MINIOS_NET_IPV6_ICMP_ROUTER_SOLICITATION = 133;
constexpr u8 MINIOS_NET_IPV6_ICMP_ROUTER_ADVERTISEMENT = 134;
constexpr u8 MINIOS_NET_IPV6_ICMP_MLD_QUERY = 130;
constexpr u8 MINIOS_NET_IPV6_ICMP_MLD_REPORT_V1 = 131;
constexpr u8 MINIOS_NET_IPV6_ICMP_MLD_DONE_V1 = 132;
constexpr u8 MINIOS_NET_IPV6_ICMP_MLD_REPORT_V2 = 143;
constexpr u64 MINIOS_NET_IPV6_MLD_V1_QUERIER_PRESENT_SECONDS = 260;
constexpr u8 MINIOS_NET_IPV6_MLD_HOP_LIMIT = 1;
constexpr usize MINIOS_NET_IPV6_MLD_QUERY_V1_BYTES = 24;
constexpr usize MINIOS_NET_IPV6_MLD_QUERY_V2_MIN_BYTES = 28;
constexpr usize MINIOS_NET_IPV6_MLD_REPORT_V1_BYTES = 24;
constexpr usize MINIOS_NET_IPV6_MLD_REPORT_V2_BYTES = 28;
constexpr usize MINIOS_NET_IPV6_MLD_HBH_BYTES = 8;
constexpr u8 MINIOS_NET_IPV6_MLD_RECORD_MODE_IS_EXCLUDE = 2;
constexpr u8 MINIOS_NET_IPV6_MLD_RECORD_CHANGE_TO_INCLUDE = 3;
constexpr u8 MINIOS_NET_IPV6_MLD_RECORD_CHANGE_TO_EXCLUDE = 4;
constexpr u8 MINIOS_NET_IPV6_MLD_RECORD_ALLOW_NEW_SOURCES = 5;
constexpr u8 MINIOS_NET_IPV6_MLD_RECORD_BLOCK_OLD_SOURCES = 6;
constexpr u8 MINIOS_NET_IPV6_NDP_OPTION_PREFIX_INFO = 3;
constexpr u8 MINIOS_NET_IPV6_PREFIX_FLAG_ON_LINK = 0x80;
constexpr u8 MINIOS_NET_IPV6_PREFIX_FLAG_AUTONOMOUS = 0x40;
constexpr u8 MINIOS_NET_IPV6_SLAAC_PREFIX_LENGTH = 64;
constexpr usize MINIOS_NET_IPV6_PREFIX_OPTION_BYTES = 32;
constexpr usize MINIOS_NET_IPV6_RS_BYTES = 16;
constexpr usize MINIOS_NET_IPV6_RA_HEADER_BYTES = 16;
constexpr usize MINIOS_NET_IPV6_SLAAC_PREFIX_ENTRIES = 8;
constexpr usize MINIOS_NET_IPV6_ROUTER_ENTRIES = 8;
constexpr u64 MINIOS_NET_IPV6_RS_RETRY_TICKS = 100;
constexpr u32 MINIOS_NET_IPV6_RS_ATTEMPT_LIMIT = 4;
constexpr u8 MINIOS_NET_IPV6_LINK_LOCAL_PREFIX_BYTE = 0xFE;
constexpr u8 MINIOS_NET_IPV6_LINK_LOCAL_MASK = 0xC0;
constexpr u8 MINIOS_NET_IPV6_LINK_LOCAL_VALUE = 0x80;
constexpr u8 MINIOS_NET_IPV6_NDP_OPTION_SOURCE_LINK_LAYER = 1;
constexpr u8 MINIOS_NET_IPV6_NDP_OPTION_TARGET_LINK_LAYER = 2;
constexpr u32 MINIOS_NET_IPV6_NA_FLAGS = 0x60000000U;
constexpr usize MINIOS_NET_IPV6_ADDR_BYTES = 16;
constexpr usize MINIOS_NET_IPV6_PREFIX_BYTES = 8;
constexpr usize MINIOS_NET_IPV6_NEIGHBOR_ENTRIES = 16;
constexpr usize MINIOS_NET_IPV6_PENDING_NEIGHBORS = 8;
constexpr usize MINIOS_NET_IPV6_PENDING_PACKETS = 8;
constexpr u32 MINIOS_NET_IPV6_ARP_ATTEMPT_LIMIT = 5;
constexpr u64 MINIOS_NET_IPV6_ARP_RETRY_TICKS = 5;
constexpr usize MINIOS_NET_IPV6_NS_BYTES = 32;
constexpr usize MINIOS_NET_IPV6_NA_BYTES = 32;
constexpr usize MINIOS_NET_IPV6_ICMP_HDR_BYTES = 8;
constexpr u8 MINIOS_NET_IPV6_LOCAL_ADDR_BYTES[MINIOS_NET_IPV6_ADDR_BYTES] = {0xfd, 0, 0, 0, 0, 0, 0, 0,
                                                                             0,    0, 0, 0, 0, 0, 0, 1};
constexpr u8 MINIOS_NET_IPV6_GATEWAY_ADDR_BYTES[MINIOS_NET_IPV6_ADDR_BYTES] = {0xfd, 0, 0, 0, 0, 0, 0, 0,
                                                                               0,    0, 0, 0, 0, 0, 0, 2};

struct __attribute__((packed)) EthHdr {
    u8 dst[6];
    u8 src[6];
    u16 ethertype;
};
static_assert(sizeof(EthHdr) == detail::MINIOS_NET_FORWARD_ETH_HEADER_BYTES);

struct __attribute__((packed)) ArpPkt {
    u16 htype;
    u16 ptype;
    u8 hlen;
    u8 plen;
    u16 oper;
    u8 sha[6];
    u32 spa;
    u8 tha[6];
    u32 tpa;
};

using detail::Ipv4Hdr;
using detail::Ipv6Hdr;

struct __attribute__((packed)) IcmpHdr {
    u8 type;
    u8 code;
    u16 checksum;
    u16 id;
    u16 seq;
};

struct ArpEntry {
    u32 ip = 0;
    u8 mac[6]{};
    bool valid = false;
};

struct Ipv6NeighborEntry {
    u8 ip[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u8 mac[6]{};
    bool valid = false;
};

constexpr usize MINIOS_NET_ARP_TABLE_ENTRIES = 16;

sync::IrqSpinLock g_arp_lock;
ArpEntry g_arp_table[MINIOS_NET_ARP_TABLE_ENTRIES];
sync::IrqSpinLock g_ndp_lock;
Ipv6NeighborEntry g_ndp_table[MINIOS_NET_IPV6_NEIGHBOR_ENTRIES];
struct Ipv6PrefixEntry {
    bool valid = false;
    bool on_link = false;
    bool has_address = false;
    u8 prefix[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u8 address[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u64 valid_until_tick = 0;
    u64 preferred_until_tick = 0;
};
struct Ipv6RouterEntry {
    bool valid = false;
    u8 address[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u64 expires_tick = 0;
};
struct Ipv6MldGroup {
    bool active = false;
    u8 group[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u8 ifindex = 0;
    u32 members = 0;
};
sync::IrqSpinLock g_ipv6_config_lock;
sync::IrqSpinLock g_mld_lock;
Ipv6MldGroup g_mld_groups[MINIOS_NET_IPV6_MLD_GROUP_LIMIT];
u64 g_mld_v1_until_tick = 0;
Ipv6PrefixEntry g_ipv6_prefixes[MINIOS_NET_IPV6_SLAAC_PREFIX_ENTRIES];
Ipv6RouterEntry g_ipv6_routers[MINIOS_NET_IPV6_ROUTER_ENTRIES];
usize g_ipv6_prefix_cursor = 0;
usize g_ipv6_router_cursor = 0;
struct Ipv6FragmentSlot {
    bool active = false;
    u8 src[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u8 dst[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u32 id = 0;
    u8 next_header = 0;
    u16 total_length = 0;
    u16 received = 0;
    u64 expires_tick = 0;
    u8 data[MINIOS_NET_IPV6_FRAGMENT_MAX_BYTES]{};
    u8 covered[MINIOS_NET_IPV6_FRAGMENT_BITMAP_BYTES]{};
};
static_assert(MINIOS_NET_IPV6_FRAGMENT_MAX_BYTES <= SkBuff::MINIOS_NET_SKB_STORAGE_BYTES,
              "IPv6 reassembly must fit in one SkBuff");
Ipv6FragmentSlot g_ipv6_fragments[MINIOS_NET_IPV6_FRAGMENT_SLOTS];
usize g_ipv6_fragment_cursor = 0;
u64 g_ipv6_rs_last_tick = 0;
u32 g_ipv6_rs_attempts = 0;
u8 g_local_mac[6]{};
lib::Atomic<u16> g_ip_id{1};

// Live interface & NAPI counters
lib::Atomic<u64> g_rx_packets{0};
lib::Atomic<u64> g_rx_bytes{0};
lib::Atomic<u64> g_tx_packets{0};
lib::Atomic<u64> g_tx_bytes{0};
lib::Atomic<u64> g_napi_polls{0};

// Linux-style NAPI scheduling state
lib::Atomic<bool> g_napi_scheduled{false};
sched::WaitQueueHead g_napi_wq;

// Each call lends its stack record to the ICMP receiver until completion.
struct PingRequest {
    NetworkRef network;
    u32 peer;
    u16 sequence;
    u16 id;
    bool arrived = false;
    u64 tick = 0;
    PingRequest* next = nullptr;
};
sync::IrqSpinLock g_ping_lock;
PingRequest* g_pings = nullptr;
u16 g_next_ping_id = 1;

void record_reply(u32 source, const IcmpHdr& hdr, const NetworkRef& network) {
    sync::IrqLockGuard guard(g_ping_lock);
    for (auto* call = g_pings; call; call = call->next) {
        if (call->network != network) {
            continue;
        }
        if (call->peer != source || call->id != ntohs(hdr.id)) {
            continue;
        }
        if (call->arrived || call->sequence != ntohs(hdr.seq)) {
            continue;
        }
        call->arrived = true;
        call->tick = arch::timer::ticks();
        return;
    }
}

void arp_update(u32 ip, const u8 mac[6]) {
    sync::IrqLockGuard g(g_arp_lock);
    for (usize i = 0; i < MINIOS_NET_ARP_TABLE_ENTRIES; ++i) {
        if (g_arp_table[i].valid && g_arp_table[i].ip == ip) {
            memcpy(g_arp_table[i].mac, mac, 6);
            return;
        }
    }
    for (usize i = 0; i < MINIOS_NET_ARP_TABLE_ENTRIES; ++i) {
        if (!g_arp_table[i].valid) {
            g_arp_table[i].ip = ip;
            memcpy(g_arp_table[i].mac, mac, 6);
            g_arp_table[i].valid = true;
            return;
        }
    }
    // Overwrite slot 0 if full
    g_arp_table[0].ip = ip;
    memcpy(g_arp_table[0].mac, mac, 6);
    g_arp_table[0].valid = true;
}

bool arp_lookup_locked(u32 ip, u8 out_mac[6]) {
    for (usize i = 0; i < MINIOS_NET_ARP_TABLE_ENTRIES; ++i) {
        if (g_arp_table[i].valid && g_arp_table[i].ip == ip) {
            memcpy(out_mac, g_arp_table[i].mac, 6);
            return true;
        }
    }
    return false;
}

bool ipv6_bytes_equal(const u8 first[MINIOS_NET_IPV6_ADDR_BYTES], const u8 second[MINIOS_NET_IPV6_ADDR_BYTES]) {
    for (usize i = 0; i < MINIOS_NET_IPV6_ADDR_BYTES; ++i) {
        if (first[i] != second[i]) {
            return false;
        }
    }
    return true;
}

bool ipv6_prefix_matches(const u8 addr[MINIOS_NET_IPV6_ADDR_BYTES], const u8 prefix[MINIOS_NET_IPV6_ADDR_BYTES],
                         u8 prefix_length) {
    const auto full_bytes = static_cast<usize>(prefix_length / 8);
    const auto remaining_bits = static_cast<usize>(prefix_length % 8);
    for (usize i = 0; i < full_bytes; ++i) {
        if (addr[i] != prefix[i]) {
            return false;
        }
    }
    if (remaining_bits) {
        const u8 mask = static_cast<u8>(0xFFU << (8U - remaining_bits));
        if ((addr[full_bytes] & mask) != (prefix[full_bytes] & mask)) {
            return false;
        }
    }
    return true;
}

bool ipv6_addr_is_link_local(const u8 addr[MINIOS_NET_IPV6_ADDR_BYTES]) {
    const auto second = static_cast<u8>(addr[1] & MINIOS_NET_IPV6_LINK_LOCAL_MASK);
    return addr[0] == MINIOS_NET_IPV6_LINK_LOCAL_PREFIX_BYTE && second == MINIOS_NET_IPV6_LINK_LOCAL_VALUE;
}

void ipv6_build_eui64(u8 out[8]) {
    out[0] = static_cast<u8>(g_local_mac[0] ^ 0x02U);
    out[1] = g_local_mac[1];
    out[2] = g_local_mac[2];
    out[3] = 0xFF;
    out[4] = 0xFE;
    out[5] = g_local_mac[3];
    out[6] = g_local_mac[4];
    out[7] = g_local_mac[5];
}

bool emit_ipv6_packet(SkBuff* skb, u8 proto, const u8 src[MINIOS_NET_IPV6_ADDR_BYTES],
                      const u8 dst[MINIOS_NET_IPV6_ADDR_BYTES], const u8* dst_mac, u8 hop_limit);

void ipv6_fill_mld_link_local(u8 out[MINIOS_NET_IPV6_ADDR_BYTES]) {
    memset(out, 0, MINIOS_NET_IPV6_ADDR_BYTES);
    out[0] = MINIOS_NET_IPV6_LINK_LOCAL_PREFIX_BYTE;
    out[1] = 0x80;
    ipv6_build_eui64(out + MINIOS_NET_IPV6_PREFIX_BYTES);
}

void ipv6_fill_mld_hop_by_hop(u8* out) {
    memset(out, 0, MINIOS_NET_IPV6_MLD_HBH_BYTES);
    out[0] = MINIOS_NET_IPV6_ICMP_PROTOCOL;
    out[1] = 0;
    out[2] = 5;
    out[3] = 2;
    out[6] = 1;
}

bool ipv6_mld_v1_mode_locked() {
    return g_mld_v1_until_tick != 0 && arch::timer::ticks() < g_mld_v1_until_tick;
}

void ipv6_send_mldv2_report(u8 record_type, const u8 group[MINIOS_NET_IPV6_ADDR_BYTES],
                            const u8* report_sources = nullptr, usize source_count = 0) {
    if (!drivers::virtio_net::is_available()) {
        return;
    }
    const auto payload_bytes = MINIOS_NET_IPV6_MLD_REPORT_V2_BYTES + source_count * MINIOS_NET_IPV6_ADDR_BYTES;
    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return;
    }
    auto* packet = skb->put(MINIOS_NET_IPV6_MLD_HBH_BYTES + payload_bytes);
    if (!packet) {
        SkBuff::free(skb);
        return;
    }
    ipv6_fill_mld_hop_by_hop(packet);
    auto* const payload = packet + MINIOS_NET_IPV6_MLD_HBH_BYTES;
    memset(payload, 0, payload_bytes);
    payload[0] = MINIOS_NET_IPV6_ICMP_MLD_REPORT_V2;
    payload[6] = 0;
    payload[7] = 1;
    payload[MINIOS_NET_IPV6_ICMP_HDR_BYTES] = record_type;
    payload[MINIOS_NET_IPV6_ICMP_HDR_BYTES + 2] = static_cast<u8>((source_count >> 8) & 0xFF);
    payload[MINIOS_NET_IPV6_ICMP_HDR_BYTES + 3] = static_cast<u8>(source_count & 0xFF);
    memcpy(payload + MINIOS_NET_IPV6_ICMP_HDR_BYTES + 4, group, MINIOS_NET_IPV6_ADDR_BYTES);
    if (source_count && report_sources) {
        memcpy(payload + MINIOS_NET_IPV6_MLD_REPORT_V2_BYTES, report_sources,
               source_count * MINIOS_NET_IPV6_ADDR_BYTES);
    }
    u8 source[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u8 dest[MINIOS_NET_IPV6_ADDR_BYTES]{};
    ipv6_fill_mld_link_local(source);
    dest[0] = 0xFF;
    dest[1] = 0x02;
    dest[15] = 0x16;
    const auto checksum =
        htons(ipv6_transport_checksum(MINIOS_NET_IPV6_ICMP_PROTOCOL, source, dest, payload, payload_bytes));
    memcpy(payload + 2, &checksum, sizeof(checksum));
    const u8 mac[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x16};
    (void)emit_ipv6_packet(skb, MINIOS_NET_IPV6_EXT_HOP_BY_HOP, source, dest, mac, MINIOS_NET_IPV6_MLD_HOP_LIMIT);
}

void ipv6_send_mldv1_report(const u8 group[MINIOS_NET_IPV6_ADDR_BYTES]) {
    if (!drivers::virtio_net::is_available()) {
        return;
    }
    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return;
    }
    auto* packet = skb->put(MINIOS_NET_IPV6_MLD_HBH_BYTES + MINIOS_NET_IPV6_MLD_REPORT_V1_BYTES);
    if (!packet) {
        SkBuff::free(skb);
        return;
    }
    ipv6_fill_mld_hop_by_hop(packet);
    auto* const payload = packet + MINIOS_NET_IPV6_MLD_HBH_BYTES;
    memset(payload, 0, MINIOS_NET_IPV6_MLD_REPORT_V1_BYTES);
    payload[0] = MINIOS_NET_IPV6_ICMP_MLD_REPORT_V1;
    memcpy(payload + MINIOS_NET_IPV6_ICMP_HDR_BYTES, group, MINIOS_NET_IPV6_ADDR_BYTES);
    u8 source[MINIOS_NET_IPV6_ADDR_BYTES]{};
    ipv6_fill_mld_link_local(source);
    const auto checksum = htons(ipv6_transport_checksum(MINIOS_NET_IPV6_ICMP_PROTOCOL, source, group, payload,
                                                        MINIOS_NET_IPV6_MLD_REPORT_V1_BYTES));
    memcpy(payload + 2, &checksum, sizeof(checksum));
    const u8 mac[6] = {0x33, 0x33, group[12], group[13], group[14], group[15]};
    (void)emit_ipv6_packet(skb, MINIOS_NET_IPV6_EXT_HOP_BY_HOP, source, group, mac, MINIOS_NET_IPV6_MLD_HOP_LIMIT);
}

void ipv6_send_mldv1_done(const u8 group[MINIOS_NET_IPV6_ADDR_BYTES]) {
    if (!drivers::virtio_net::is_available()) {
        return;
    }
    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return;
    }
    auto* packet = skb->put(MINIOS_NET_IPV6_MLD_HBH_BYTES + MINIOS_NET_IPV6_MLD_REPORT_V1_BYTES);
    if (!packet) {
        SkBuff::free(skb);
        return;
    }
    ipv6_fill_mld_hop_by_hop(packet);
    auto* const payload = packet + MINIOS_NET_IPV6_MLD_HBH_BYTES;
    memset(payload, 0, MINIOS_NET_IPV6_MLD_REPORT_V1_BYTES);
    payload[0] = MINIOS_NET_IPV6_ICMP_MLD_DONE_V1;
    memcpy(payload + MINIOS_NET_IPV6_ICMP_HDR_BYTES, group, MINIOS_NET_IPV6_ADDR_BYTES);
    u8 source[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u8 dest[MINIOS_NET_IPV6_ADDR_BYTES]{};
    ipv6_fill_mld_link_local(source);
    dest[0] = 0xFF;
    dest[1] = 0x02;
    dest[15] = 0x02;
    const auto checksum = htons(ipv6_transport_checksum(MINIOS_NET_IPV6_ICMP_PROTOCOL, source, dest, payload,
                                                        MINIOS_NET_IPV6_MLD_REPORT_V1_BYTES));
    memcpy(payload + 2, &checksum, sizeof(checksum));
    const u8 mac[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x02};
    (void)emit_ipv6_packet(skb, MINIOS_NET_IPV6_EXT_HOP_BY_HOP, source, dest, mac, MINIOS_NET_IPV6_MLD_HOP_LIMIT);
}

void ipv6_handle_mld_query(const u8* payload, usize length) {
    if (length < MINIOS_NET_IPV6_MLD_QUERY_V1_BYTES) {
        return;
    }
    if (length == MINIOS_NET_IPV6_MLD_QUERY_V1_BYTES) {
        sync::IrqLockGuard guard(g_mld_lock);
        const auto timeout = MINIOS_NET_IPV6_MLD_V1_QUERIER_PRESENT_SECONDS * arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
        const auto now = arch::timer::ticks();
        g_mld_v1_until_tick = now > UINT64_MAX - timeout ? UINT64_MAX : now + timeout;
    }
    const auto* const query_group = payload + MINIOS_NET_IPV6_ICMP_HDR_BYTES;
    const bool general = ipv6_addr_is_zero(query_group);
    u8 groups[MINIOS_NET_IPV6_MLD_GROUP_LIMIT][MINIOS_NET_IPV6_ADDR_BYTES]{};
    usize count = 0;
    bool v1_mode = false;
    {
        sync::IrqLockGuard guard(g_mld_lock);
        v1_mode = ipv6_mld_v1_mode_locked();
        for (const auto& entry : g_mld_groups) {
            if (!entry.active) {
                continue;
            }
            if (!general && !ipv6_bytes_equal(entry.group, query_group)) {
                continue;
            }
            if (count == MINIOS_NET_IPV6_MLD_GROUP_LIMIT) {
                break;
            }
            memcpy(groups[count], entry.group, MINIOS_NET_IPV6_ADDR_BYTES);
            ++count;
        }
    }
    for (usize i = 0; i < count; ++i) {
        if (v1_mode) {
            ipv6_send_mldv1_report(groups[i]);
        } else {
            ipv6_send_mldv2_report(MINIOS_NET_IPV6_MLD_RECORD_MODE_IS_EXCLUDE, groups[i]);
        }
    }
}

u64 ipv6_lifetime_deadline(u64 now, u32 seconds) {
    const auto duration = static_cast<u64>(seconds) * arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
    return duration > UINT64_MAX - now ? UINT64_MAX : now + duration;
}

u32 ipv6_read_u32_be(const u8* data) {
    return (static_cast<u32>(data[0]) << 24) | (static_cast<u32>(data[1]) << 16) | (static_cast<u32>(data[2]) << 8) |
           static_cast<u32>(data[3]);
}

void ipv6_expire_config_locked(u64 now) {
    for (auto& entry : g_ipv6_prefixes) {
        if (!entry.valid) {
            continue;
        }
        if (now >= entry.valid_until_tick) {
            entry = Ipv6PrefixEntry{};
        }
    }
    for (auto& entry : g_ipv6_routers) {
        if (!entry.valid) {
            continue;
        }
        if (now >= entry.expires_tick) {
            entry = Ipv6RouterEntry{};
        }
    }
}

void ipv6_expire_configuration() {
    sync::IrqLockGuard guard(g_ipv6_config_lock);
    ipv6_expire_config_locked(arch::timer::ticks());
}

void ipv6_configure_ra_prefix(const u8 prefix[MINIOS_NET_IPV6_ADDR_BYTES], u8 prefix_length, u8 flags,
                              u32 valid_seconds, u32 preferred_seconds, u64 now) {
    if (prefix_length != MINIOS_NET_IPV6_SLAAC_PREFIX_LENGTH) {
        return;
    }
    const auto on_link = (flags & MINIOS_NET_IPV6_PREFIX_FLAG_ON_LINK) != 0;
    const auto autonomous = (flags & MINIOS_NET_IPV6_PREFIX_FLAG_AUTONOMOUS) != 0;
    sync::IrqLockGuard guard(g_ipv6_config_lock);
    ipv6_expire_config_locked(now);
    Ipv6PrefixEntry* slot = nullptr;
    for (auto& entry : g_ipv6_prefixes) {
        if (entry.valid && ipv6_prefix_matches(entry.prefix, prefix, MINIOS_NET_IPV6_SLAAC_PREFIX_LENGTH)) {
            slot = &entry;
            break;
        }
    }
    if (!valid_seconds) {
        if (slot) {
            *slot = Ipv6PrefixEntry{};
        }
        return;
    }
    if (!on_link && !autonomous) {
        return;
    }
    if (!slot) {
        for (auto& entry : g_ipv6_prefixes) {
            if (!entry.valid) {
                slot = &entry;
                break;
            }
        }
    }
    if (!slot) {
        slot = &g_ipv6_prefixes[g_ipv6_prefix_cursor % MINIOS_NET_IPV6_SLAAC_PREFIX_ENTRIES];
        ++g_ipv6_prefix_cursor;
    }
    if (!slot->valid || !ipv6_prefix_matches(slot->prefix, prefix, MINIOS_NET_IPV6_SLAAC_PREFIX_LENGTH)) {
        *slot = Ipv6PrefixEntry{};
        memcpy(slot->prefix, prefix, MINIOS_NET_IPV6_ADDR_BYTES);
        for (usize i = MINIOS_NET_IPV6_PREFIX_BYTES; i < MINIOS_NET_IPV6_ADDR_BYTES; ++i) {
            slot->prefix[i] = 0;
        }
    }
    slot->valid = true;
    slot->on_link = on_link;
    slot->valid_until_tick = ipv6_lifetime_deadline(now, valid_seconds);
    const auto preferred = preferred_seconds < valid_seconds ? preferred_seconds : valid_seconds;
    slot->preferred_until_tick = ipv6_lifetime_deadline(now, preferred);
    if (autonomous) {
        if (!slot->has_address) {
            memcpy(slot->address, slot->prefix, MINIOS_NET_IPV6_PREFIX_BYTES);
            ipv6_build_eui64(slot->address + MINIOS_NET_IPV6_PREFIX_BYTES);
            slot->has_address = true;
        }
    } else {
        slot->has_address = false;
    }
}

void ipv6_update_router(const u8 router[MINIOS_NET_IPV6_ADDR_BYTES], u16 lifetime_seconds, u64 now) {
    sync::IrqLockGuard guard(g_ipv6_config_lock);
    ipv6_expire_config_locked(now);
    Ipv6RouterEntry* slot = nullptr;
    for (auto& entry : g_ipv6_routers) {
        if (entry.valid && ipv6_bytes_equal(entry.address, router)) {
            slot = &entry;
            break;
        }
    }
    if (!lifetime_seconds) {
        if (slot) {
            *slot = Ipv6RouterEntry{};
        }
        return;
    }
    if (!slot) {
        for (auto& entry : g_ipv6_routers) {
            if (!entry.valid) {
                slot = &entry;
                break;
            }
        }
    }
    if (!slot) {
        slot = &g_ipv6_routers[g_ipv6_router_cursor % MINIOS_NET_IPV6_ROUTER_ENTRIES];
        ++g_ipv6_router_cursor;
    }
    slot->valid = true;
    memcpy(slot->address, router, MINIOS_NET_IPV6_ADDR_BYTES);
    slot->expires_tick = ipv6_lifetime_deadline(now, lifetime_seconds);
}

bool ipv6_default_router(u8 out[MINIOS_NET_IPV6_ADDR_BYTES]) {
    sync::IrqLockGuard guard(g_ipv6_config_lock);
    ipv6_expire_config_locked(arch::timer::ticks());
    for (const auto& entry : g_ipv6_routers) {
        if (entry.valid) {
            memcpy(out, entry.address, MINIOS_NET_IPV6_ADDR_BYTES);
            return true;
        }
    }
    return false;
}

bool ipv6_configuration_present() {
    sync::IrqLockGuard guard(g_ipv6_config_lock);
    ipv6_expire_config_locked(arch::timer::ticks());
    for (const auto& entry : g_ipv6_prefixes) {
        if (entry.valid) {
            return true;
        }
    }
    for (const auto& entry : g_ipv6_routers) {
        if (entry.valid) {
            return true;
        }
    }
    return false;
}

bool ipv6_prefix_on_link(const u8 dst[MINIOS_NET_IPV6_ADDR_BYTES]) {
    if (ipv6_prefix_matches(dst, MINIOS_NET_IPV6_LOCAL_ADDR_BYTES, MINIOS_NET_IPV6_SLAAC_PREFIX_LENGTH)) {
        return true;
    }
    sync::IrqLockGuard guard(g_ipv6_config_lock);
    ipv6_expire_config_locked(arch::timer::ticks());
    for (const auto& entry : g_ipv6_prefixes) {
        if (!entry.valid || !entry.on_link) {
            continue;
        }
        if (ipv6_prefix_matches(dst, entry.prefix, MINIOS_NET_IPV6_SLAAC_PREFIX_LENGTH)) {
            return true;
        }
    }
    return false;
}

void ipv6_neighbor_update(const u8 ip[MINIOS_NET_IPV6_ADDR_BYTES], const u8 mac[6]) {
    if (ipv6_addr_is_zero(ip)) {
        return;
    }
    sync::IrqLockGuard guard(g_ndp_lock);
    for (auto& entry : g_ndp_table) {
        if (entry.valid && ipv6_bytes_equal(entry.ip, ip)) {
            memcpy(entry.mac, mac, 6);
            return;
        }
    }
    for (auto& entry : g_ndp_table) {
        if (!entry.valid) {
            memcpy(entry.ip, ip, MINIOS_NET_IPV6_ADDR_BYTES);
            memcpy(entry.mac, mac, 6);
            entry.valid = true;
            return;
        }
    }
    memcpy(g_ndp_table[0].ip, ip, MINIOS_NET_IPV6_ADDR_BYTES);
    memcpy(g_ndp_table[0].mac, mac, 6);
    g_ndp_table[0].valid = true;
}

bool ipv6_neighbor_lookup_locked(const u8 ip[MINIOS_NET_IPV6_ADDR_BYTES], u8 out_mac[6]) {
    for (const auto& entry : g_ndp_table) {
        if (entry.valid && ipv6_bytes_equal(entry.ip, ip)) {
            memcpy(out_mac, entry.mac, 6);
            return true;
        }
    }
    return false;
}

void ipv6_fill_solicited_multicast(const u8 target[MINIOS_NET_IPV6_ADDR_BYTES], u8 out[MINIOS_NET_IPV6_ADDR_BYTES]) {
    memset(out, 0, MINIOS_NET_IPV6_ADDR_BYTES);
    out[0] = 0xFF;
    out[1] = 0x02;
    out[11] = 0x01;
    out[12] = 0xFF;
    out[13] = target[13];
    out[14] = target[14];
    out[15] = target[15];
}

void arp_send_request(u32 target_ip) {
    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return;
    }

    auto* arp = reinterpret_cast<ArpPkt*>(skb->put(sizeof(ArpPkt)));
    arp->htype = htons(1);
    arp->ptype = htons(MINIOS_NET_ETH_IPV4_TYPE);
    arp->hlen = 6;
    arp->plen = 4;
    arp->oper = htons(1);  // Request
    memcpy(arp->sha, g_local_mac, 6);
    arp->spa = htonl(MINIOS_NET_IPV4_LOCAL_ADDR);
    memset(arp->tha, 0, 6);
    arp->tpa = htonl(target_ip);

    auto* eth = reinterpret_cast<EthHdr*>(skb->push(sizeof(EthHdr)));
    memset(eth->dst, 0xFF, 6);
    memcpy(eth->src, g_local_mac, 6);
    eth->ethertype = htons(MINIOS_NET_ETH_ARP_TYPE);

    if (drivers::virtio_net::send_frame(skb->data, skb->len())) {
        g_tx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_tx_bytes.fetch_add(skb->len(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    SkBuff::free(skb);
}

void arp_input(SkBuff* skb) {
    if (skb->len() < sizeof(ArpPkt)) {
        SkBuff::free(skb);
        return;
    }
    auto* arp = reinterpret_cast<const ArpPkt*>(skb->data);
    u16 oper = ntohs(arp->oper);
    u32 spa = ntohl(arp->spa);
    u32 tpa = ntohl(arp->tpa);

    const auto ethernet_ipv4 = ntohs(arp->htype) == 1 && ntohs(arp->ptype) == MINIOS_NET_ETH_IPV4_TYPE;
    const auto sizes_match = arp->hlen == sizeof(arp->sha) && arp->plen == sizeof(arp->spa);
    if (!ethernet_ipv4 || !sizes_match) {
        SkBuff::free(skb);
        return;
    }
    if (oper != 1 && oper != 2) {
        SkBuff::free(skb);
        return;
    }
    arp_update(spa, arp->sha);

    if (oper == 1 && tpa == MINIOS_NET_IPV4_LOCAL_ADDR) {
        SkBuff* rep = SkBuff::alloc();
        if (rep) {
            auto* r = reinterpret_cast<ArpPkt*>(rep->put(sizeof(ArpPkt)));
            r->htype = htons(1);
            r->ptype = htons(MINIOS_NET_ETH_IPV4_TYPE);
            r->hlen = 6;
            r->plen = 4;
            r->oper = htons(2);  // Reply
            memcpy(r->sha, g_local_mac, 6);
            r->spa = htonl(MINIOS_NET_IPV4_LOCAL_ADDR);
            memcpy(r->tha, arp->sha, 6);
            r->tpa = htonl(spa);

            auto* eth = reinterpret_cast<EthHdr*>(rep->push(sizeof(EthHdr)));
            memcpy(eth->dst, arp->sha, 6);
            memcpy(eth->src, g_local_mac, 6);
            eth->ethertype = htons(MINIOS_NET_ETH_ARP_TYPE);
            if (drivers::virtio_net::send_frame(rep->data, rep->len())) {
                g_tx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
                g_tx_bytes.fetch_add(rep->len(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
            SkBuff::free(rep);
        }
    }
    SkBuff::free(skb);
}

void icmp_input(u32 src_ip, SkBuff* skb) {
    if (skb->len() < sizeof(IcmpHdr)) {
        SkBuff::free(skb);
        return;
    }
    auto* hdr = reinterpret_cast<IcmpHdr*>(skb->data);
    if (hdr->code || inet_checksum(skb->data, skb->len()) != 0) {
        SkBuff::free(skb);
        return;
    }
    if (hdr->type == 0) {
        record_reply(src_ip, *hdr, skb->network);
    } else if (hdr->type == 8) {
        hdr->type = 0;
        hdr->checksum = 0;
        hdr->checksum = htons(inet_checksum(skb->data, skb->len()));
        ipv4_send(src_ip, MINIOS_NET_IP_ICMP_PROTOCOL, skb);
        return;
    }
    SkBuff::free(skb);
}

bool ipv4_transmit_built(SkBuff* skb, u32 destination_ip);
bool ipv6_transmit_built(SkBuff* skb, const u8 destination[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]);

// Rate limit router errors separately by family. The original packet
// stays intact until quoted; the new packet goes through local OUT policy.
bool admit_router_error(bool ipv6) {
    static constinit lib::Atomic<u64> last4{UINT64_MAX};
    static constinit lib::Atomic<u64> last6{UINT64_MAX};
    auto& last = ipv6 ? last6 : last4;
    const auto now = arch::timer::ticks();
    auto previous = last.load();
    if (previous == now) {
        return false;
    }
    return last.compare_exchange_strong(previous, now, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER,
                                        lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void report_router_error(const SkBuff& original, detail::ForwardAction action, bool ipv6, u16 mtu_bytes) {
    using enum detail::ForwardAction;
    if (action == MINIOS_NET_FORWARD_ACTION_DROP) {
        return;
    }
    if (!admit_router_error(ipv6)) {
        return;
    }
    constexpr u8 MINIOS_NET_FORWARD_ICMP4_EXPIRED = 11;
    constexpr u8 MINIOS_NET_FORWARD_ICMP4_UNREACHABLE = 3;
    constexpr u8 MINIOS_NET_FORWARD_ICMP4_NEEDS_FRAGMENT = 4;
    constexpr u8 MINIOS_NET_FORWARD_ICMP6_EXPIRED = 3;
    constexpr u8 MINIOS_NET_FORWARD_ICMP6_TOO_BIG = 2;
    constexpr usize MINIOS_NET_FORWARD_ICMP4_QUOTE_BYTES = sizeof(Ipv4Hdr) + 8;
    constexpr usize MINIOS_NET_FORWARD_ICMP6_QUOTE_BYTES = 1280 - sizeof(Ipv6Hdr) - sizeof(IcmpHdr);
    auto* const reply = SkBuff::alloc();
    if (!reply) {
        return;
    }
    const auto limit = ipv6 ? MINIOS_NET_FORWARD_ICMP6_QUOTE_BYTES : MINIOS_NET_FORWARD_ICMP4_QUOTE_BYTES;
    const auto quote = original.len() < limit ? original.len() : limit;
    auto* const message = reinterpret_cast<IcmpHdr*>(reply->put(sizeof(IcmpHdr)));
    if (!message) {
        SkBuff::free(reply);
        return;
    }
    if (!reply->put_bytes(original.data, quote)) {
        SkBuff::free(reply);
        return;
    }
    *message = {};
    const auto too_big = action == MINIOS_NET_FORWARD_ACTION_TOO_BIG;
    if (too_big) {
        // The MTU fits in 16 bits; the high half of the IPv6 field is zero.
        message->seq = htons(mtu_bytes);
    }
    if (ipv6) {
        const auto* const header = reinterpret_cast<const Ipv6Hdr*>(original.data);
        u8 source[MINIOS_NET_IPV6_ADDR_BYTES]{};
        ipv6_source_address(header->src, source);
        message->type = too_big ? MINIOS_NET_FORWARD_ICMP6_TOO_BIG : MINIOS_NET_FORWARD_ICMP6_EXPIRED;
        message->checksum = htons(
            ipv6_transport_checksum(MINIOS_NET_IPV6_ICMP_PROTOCOL, source, header->src, reply->data, reply->len()));
        (void)ipv6_send(header->src, MINIOS_NET_IPV6_ICMP_PROTOCOL, reply, MINIOS_NET_IPV6_HOP_LIMIT_DEFAULT);
        return;
    }
    const auto* const header = reinterpret_cast<const Ipv4Hdr*>(original.data);
    message->type = too_big ? MINIOS_NET_FORWARD_ICMP4_UNREACHABLE : MINIOS_NET_FORWARD_ICMP4_EXPIRED;
    message->code = too_big ? MINIOS_NET_FORWARD_ICMP4_NEEDS_FRAGMENT : 0;
    message->checksum = htons(inet_checksum(reply->data, reply->len()));
    (void)ipv4_send(ntohl(header->src_ip), MINIOS_NET_IP_ICMP_PROTOCOL, reply);
}

void route_transit(SkBuff* skb, bool ipv6) {
    const auto& root = *proc::container::root_net_namespace();
    u16 mtu_bytes = 0;
    const auto action = ipv6 ? detail::forward_ipv6(*skb, root.ipv6_forward.load(), mtu_bytes)
                             : detail::forward_ipv4(*skb, root.ipv4_forward.load(), mtu_bytes);
    if (action != detail::ForwardAction::MINIOS_NET_FORWARD_ACTION_SEND) {
        report_router_error(*skb, action, ipv6, mtu_bytes);
        SkBuff::free(skb);
        return;
    }
    // The transmit path consumes the packet, including on failed neighbor
    // resolution or a full queue. It routes on the final outer destination.
    if (ipv6) {
        const auto* const header = reinterpret_cast<const Ipv6Hdr*>(skb->data);
        (void)ipv6_transmit_built(skb, header->dst);
    } else {
        const auto* const header = reinterpret_cast<const Ipv4Hdr*>(skb->data);
        (void)ipv4_transmit_built(skb, ntohl(header->dst_ip));
    }
}

void ipv4_input(SkBuff* skb) {
    if (skb->len() < sizeof(Ipv4Hdr)) {
        SkBuff::free(skb);
        return;
    }
    auto* ip = reinterpret_cast<const Ipv4Hdr*>(skb->data);
    usize ihl = static_cast<usize>(ip->ver_ihl & 0x0FU) * 4ULL;
    u16 total_len = ntohs(ip->total_len);
    if (ihl < MINIOS_NET_IPV4_HEADER_MIN_BYTES) {
        SkBuff::free(skb);
        return;
    }
    if (total_len < ihl || total_len > skb->len()) {
        SkBuff::free(skb);
        return;
    }

    skb->tail = skb->data + total_len;
    u32 src_ip = ntohl(ip->src_ip);
    u32 dst_ip = ntohl(ip->dst_ip);
    if (!detail::local_ipv4_destination(dst_ip)) {
        route_transit(skb, false);
        return;
    }
    // A local tunnel endpoint may hand a new datagram to the router.
    // Carry physical ingress eligibility only through valid outer headers.
    if (skb->unicast_ingress) {
        constexpr u8 MINIOS_NET_IPV4_ROUTER_BASE_HEADER = 0x45;
        const auto local = dst_ip == MINIOS_NET_IPV4_LOCAL_ADDR && ip->ver_ihl == MINIOS_NET_IPV4_ROUTER_BASE_HEADER;
        const auto intact = !(ntohs(ip->frag_off) & ~MINIOS_NET_IPV4_DF_FLAGS) && !inet_checksum(ip, ihl);
        skb->unicast_ingress = local && intact;
    }
    u8 proto = ip->proto;
    const u8* const original_header = skb->data;
    skb->pull(ihl);
    for (usize depth = 0; depth < MINIOS_NET_IPV4_AH_PROCESS_LIMIT; ++depth) {
        if (proto == MINIOS_NET_IP_AH_PROTOCOL) {
            if (!ipsec_inbound_ah_ipv4(skb, proto, original_header)) {
                SkBuff::free(skb);
                return;
            }
            skb->ipsec_decapsulated = 1;
            skb->ipsec_protocol = MINIOS_NET_IP_AH_PROTOCOL;
            continue;
        }
        if (proto == MINIOS_NET_IP_ESP_PROTOCOL) {
            if (!ipsec_inbound_esp_ipv4(skb, proto, original_header)) {
                SkBuff::free(skb);
                return;
            }
            skb->ipsec_decapsulated = 1;
            skb->ipsec_protocol = MINIOS_NET_IP_ESP_PROTOCOL;
            continue;
        }
        if (proto == MINIOS_NET_IP_UDP_PROTOCOL) {
            u8 inner_proto = proto;
            const auto encap = ipsec_inbound_esp_udp_ipv4(skb, inner_proto, original_header);
            if (encap == IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED) {
                SkBuff::free(skb);
                return;
            }
            if (encap == IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DECAPSULATED) {
                proto = inner_proto;
                skb->ipsec_decapsulated = 1;
                skb->ipsec_protocol = MINIOS_NET_IP_ESP_PROTOCOL;
                continue;
            }
        }
        break;
    }
    if (proto == MINIOS_NET_IP_IPV4_PROTOCOL) {
        if (!skb->ipsec_decapsulated || skb->ipsec_tunnel_depth >= MINIOS_NET_IPV4_TUNNEL_DEPTH_MAX) {
            SkBuff::free(skb);
            return;
        }
        ++skb->ipsec_tunnel_depth;
        ipv4_input(skb);
        return;
    }
    if (!ipsec_inbound_policy_allows_ipv4(src_ip, dst_ip, proto, skb->data, skb->len(), skb)) {
        SkBuff::free(skb);
        return;
    }
    if (proto == MINIOS_NET_IP_ICMP_PROTOCOL) {
        icmp_input(src_ip, skb);
    } else if (proto == MINIOS_NET_IP_UDP_PROTOCOL) {
        udp_input(src_ip, dst_ip, skb);
    } else if (proto == MINIOS_NET_IP_TCP_PROTOCOL) {
        tcp_input(src_ip, dst_ip, skb);
    } else {
        SkBuff::free(skb);
    }
}

bool is_ipv6_loopback(const u8 addr[16]) {
    for (usize i = 0; i < 15; ++i) {
        if (addr[i] != 0) {
            return false;
        }
    }
    return addr[15] == 1;
}

void ipv6_fill_loopback(u8 addr[16]) {
    memset(addr, 0, 16);
    addr[15] = 1;
}

bool emit_ipv6_packet(SkBuff* skb, u8 proto, const u8 src[MINIOS_NET_IPV6_ADDR_BYTES],
                      const u8 dst[MINIOS_NET_IPV6_ADDR_BYTES], const u8* dst_mac, u8 hop_limit);

bool ipv6_destination_is_local_or_multicast(const u8 dst[MINIOS_NET_IPV6_ADDR_BYTES]) {
    if (ipv6_local_address_matches(dst)) {
        return true;
    }
    if (dst[0] == 0xFF) {
        return true;
    }
    return ipv6_addr_is_loopback(dst);
}

void icmpv6_input(const u8 src[MINIOS_NET_IPV6_ADDR_BYTES], const u8 dst[MINIOS_NET_IPV6_ADDR_BYTES], SkBuff* skb) {
    if (skb->len() < MINIOS_NET_IPV6_ICMP_HDR_BYTES) {
        SkBuff::free(skb);
        return;
    }
    const auto checksum = ipv6_transport_checksum(MINIOS_NET_IPV6_ICMP_PROTOCOL, src, dst, skb->data, skb->len());
    if (checksum != 0) {
        SkBuff::free(skb);
        return;
    }
    auto* const payload = skb->data;
    const auto type = payload[0];
    ipv6_neighbor_update(src, skb->src_mac);
    if (type == MINIOS_NET_IPV6_ICMP_MLD_QUERY) {
        ipv6_handle_mld_query(payload, skb->len());
        SkBuff::free(skb);
        return;
    }
    if (type == MINIOS_NET_IPV6_ICMP_NEIGHBOR_SOLICITATION) {
        if (skb->len() < MINIOS_NET_IPV6_NS_BYTES) {
            SkBuff::free(skb);
            return;
        }
        const auto* const target = payload + MINIOS_NET_IPV6_ICMP_HDR_BYTES;
        if (!ipv6_local_address_matches(target)) {
            SkBuff::free(skb);
            return;
        }
        SkBuff* reply = SkBuff::alloc();
        if (!reply) {
            SkBuff::free(skb);
            return;
        }
        auto* out = reply->put(MINIOS_NET_IPV6_NA_BYTES);
        if (!out) {
            SkBuff::free(reply);
            SkBuff::free(skb);
            return;
        }
        memset(out, 0, MINIOS_NET_IPV6_NA_BYTES);
        out[0] = MINIOS_NET_IPV6_ICMP_NEIGHBOR_ADVERTISEMENT;
        const auto flags = htonl(MINIOS_NET_IPV6_NA_FLAGS);
        memcpy(out + 4, &flags, sizeof(flags));
        memcpy(out + MINIOS_NET_IPV6_ICMP_HDR_BYTES, target, MINIOS_NET_IPV6_ADDR_BYTES);
        out[MINIOS_NET_IPV6_ICMP_HDR_BYTES + MINIOS_NET_IPV6_ADDR_BYTES] = MINIOS_NET_IPV6_NDP_OPTION_TARGET_LINK_LAYER;
        out[MINIOS_NET_IPV6_ICMP_HDR_BYTES + MINIOS_NET_IPV6_ADDR_BYTES + 1] = 1;
        memcpy(out + MINIOS_NET_IPV6_ICMP_HDR_BYTES + MINIOS_NET_IPV6_ADDR_BYTES + 2, g_local_mac, 6);
        u8 reply_dst[MINIOS_NET_IPV6_ADDR_BYTES];
        memcpy(reply_dst, src, MINIOS_NET_IPV6_ADDR_BYTES);
        if (ipv6_addr_is_zero(reply_dst)) {
            memset(reply_dst, 0, MINIOS_NET_IPV6_ADDR_BYTES);
            reply_dst[0] = 0xFF;
            reply_dst[1] = 0x02;
            reply_dst[15] = 0x01;
        }
        const auto csum =
            ipv6_transport_checksum(MINIOS_NET_IPV6_ICMP_PROTOCOL, target, reply_dst, reply->data, reply->len());
        const auto checksum_bytes = htons(csum);
        memcpy(out + 2, &checksum_bytes, sizeof(checksum_bytes));
        const u8 multicast_mac[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x01};
        const auto* const mac = ipv6_addr_is_zero(src) ? multicast_mac : skb->src_mac;
        (void)emit_ipv6_packet(reply, MINIOS_NET_IPV6_ICMP_PROTOCOL, target, reply_dst, mac,
                               MINIOS_NET_IPV6_NDP_HOP_LIMIT);
        SkBuff::free(skb);
        return;
    }
    if (type == MINIOS_NET_IPV6_ICMP_ROUTER_ADVERTISEMENT) {
        if (skb->len() < MINIOS_NET_IPV6_RA_HEADER_BYTES) {
            SkBuff::free(skb);
            return;
        }
        if (!ipv6_addr_is_link_local(src)) {
            SkBuff::free(skb);
            return;
        }
        const auto now = arch::timer::ticks();
        const auto router_lifetime = static_cast<u16>((payload[6] << 8) | payload[7]);
        ipv6_update_router(src, router_lifetime, now);
        usize offset = MINIOS_NET_IPV6_RA_HEADER_BYTES;
        while (offset + 2 <= skb->len()) {
            const auto option_type = payload[offset];
            const auto option_length = static_cast<usize>(payload[offset + 1]) * 8;
            if (option_length < 8 || offset + option_length > skb->len()) {
                break;
            }
            if (option_type == MINIOS_NET_IPV6_NDP_OPTION_PREFIX_INFO &&
                option_length >= MINIOS_NET_IPV6_PREFIX_OPTION_BYTES) {
                const auto prefix_length = payload[offset + 2];
                const auto flags = payload[offset + 3];
                const auto valid_lifetime = ipv6_read_u32_be(payload + offset + 4);
                const auto preferred_lifetime = ipv6_read_u32_be(payload + offset + 8);
                ipv6_configure_ra_prefix(payload + offset + 16, prefix_length, flags, valid_lifetime,
                                         preferred_lifetime, now);
            }
            offset += option_length;
        }
        SkBuff::free(skb);
        return;
    }
    if (type == MINIOS_NET_IPV6_ICMP_NEIGHBOR_ADVERTISEMENT) {
        if (skb->len() < MINIOS_NET_IPV6_NA_BYTES) {
            SkBuff::free(skb);
            return;
        }
        const auto* const target = payload + MINIOS_NET_IPV6_ICMP_HDR_BYTES;
        const auto option_offset = MINIOS_NET_IPV6_ICMP_HDR_BYTES + MINIOS_NET_IPV6_ADDR_BYTES;
        const auto option_type = payload[option_offset];
        if (option_type == MINIOS_NET_IPV6_NDP_OPTION_TARGET_LINK_LAYER ||
            option_type == MINIOS_NET_IPV6_NDP_OPTION_SOURCE_LINK_LAYER) {
            ipv6_neighbor_update(target, payload + option_offset + 2);
        } else {
            ipv6_neighbor_update(target, skb->src_mac);
        }
        SkBuff::free(skb);
        return;
    }
    if (type == MINIOS_NET_IPV6_ICMP_ECHO_REQUEST) {
        const auto length = skb->len();
        payload[0] = MINIOS_NET_IPV6_ICMP_ECHO_REPLY;
        payload[1] = 0;
        payload[2] = 0;
        payload[3] = 0;
        u8 reply_src[MINIOS_NET_IPV6_ADDR_BYTES];
        ipv6_source_address(src, reply_src);
        const auto csum = ipv6_transport_checksum(MINIOS_NET_IPV6_ICMP_PROTOCOL, reply_src, src, payload, length);
        const auto checksum_bytes = htons(csum);
        memcpy(payload + 2, &checksum_bytes, sizeof(checksum_bytes));
        skb->tail = skb->data + length;
        (void)ipv6_send(src, MINIOS_NET_IPV6_ICMP_PROTOCOL, skb);
        return;
    }
    SkBuff::free(skb);
}

bool ipv6_extension_header(u8 next_header) {
    if (next_header == MINIOS_NET_IPV6_EXT_HOP_BY_HOP || next_header == MINIOS_NET_IPV6_EXT_ROUTING) {
        return true;
    }
    return next_header == MINIOS_NET_IPV6_EXT_FRAGMENT || next_header == MINIOS_NET_IPV6_EXT_DESTINATION;
}

u16 ipv6_fragment_field(const u8* header) {
    return static_cast<u16>((static_cast<u16>(header[2]) << 8) | header[3]);
}

u32 ipv6_fragment_id(const u8* header) {
    return (static_cast<u32>(header[4]) << MINIOS_NET_IPV6_FRAGMENT_ID_SHIFT) |
           (static_cast<u32>(header[5]) << MINIOS_NET_IPV6_FRAGMENT_ID_BYTE_SHIFT) |
           (static_cast<u32>(header[6]) << MINIOS_NET_IPV6_FRAGMENT_ID_BYTE2_SHIFT) | static_cast<u32>(header[7]);
}

void ipv6_expire_fragments(u64 now) {
    for (auto& slot : g_ipv6_fragments) {
        if (slot.active && now >= slot.expires_tick) {
            memset(&slot, 0, sizeof(slot));
        }
    }
}

bool ipv6_fragment_slot_matches(const Ipv6FragmentSlot& slot, const u8 src[MINIOS_NET_IPV6_ADDR_BYTES],
                                const u8 dst[MINIOS_NET_IPV6_ADDR_BYTES], u32 id, u8 next_header) {
    if (!slot.active) {
        return false;
    }
    if (slot.id != id) {
        return false;
    }
    if (slot.next_header != next_header) {
        return false;
    }
    if (!ipv6_bytes_equal(slot.src, src)) {
        return false;
    }
    return ipv6_bytes_equal(slot.dst, dst);
}

Ipv6FragmentSlot* ipv6_find_fragment_slot(const u8 src[MINIOS_NET_IPV6_ADDR_BYTES],
                                          const u8 dst[MINIOS_NET_IPV6_ADDR_BYTES], u32 id, u8 next_header, u64 now) {
    for (auto& slot : g_ipv6_fragments) {
        if (ipv6_fragment_slot_matches(slot, src, dst, id, next_header)) {
            slot.expires_tick = ipv6_lifetime_deadline(now, MINIOS_NET_IPV6_FRAGMENT_TIMEOUT_SECONDS);
            return &slot;
        }
    }
    Ipv6FragmentSlot* slot = nullptr;
    for (auto& entry : g_ipv6_fragments) {
        if (!entry.active) {
            slot = &entry;
            break;
        }
    }
    if (!slot) {
        slot = &g_ipv6_fragments[g_ipv6_fragment_cursor % MINIOS_NET_IPV6_FRAGMENT_SLOTS];
        ++g_ipv6_fragment_cursor;
    }
    memset(slot, 0, sizeof(*slot));
    slot->active = true;
    memcpy(slot->src, src, MINIOS_NET_IPV6_ADDR_BYTES);
    memcpy(slot->dst, dst, MINIOS_NET_IPV6_ADDR_BYTES);
    slot->id = id;
    slot->next_header = next_header;
    slot->expires_tick = ipv6_lifetime_deadline(now, MINIOS_NET_IPV6_FRAGMENT_TIMEOUT_SECONDS);
    return slot;
}

bool ipv6_fragment_overlaps(const Ipv6FragmentSlot& slot, usize offset, usize length) {
    for (usize i = 0; i < length; ++i) {
        if (slot.covered[offset + i]) {
            return true;
        }
    }
    return false;
}

bool ipv6_fragment_tail_empty(const Ipv6FragmentSlot& slot, usize total_length) {
    for (usize i = total_length; i < MINIOS_NET_IPV6_FRAGMENT_MAX_BYTES; ++i) {
        if (slot.covered[i]) {
            return false;
        }
    }
    return true;
}

SkBuff* ipv6_reassemble_fragment(const u8 src[MINIOS_NET_IPV6_ADDR_BYTES], const u8 dst[MINIOS_NET_IPV6_ADDR_BYTES],
                                 u32 id, u8 next_header, usize offset, bool more, const u8* payload,
                                 usize payload_length, const SkBuff& origin) {
    if (!payload_length) {
        return nullptr;
    }
    if (offset + payload_length > MINIOS_NET_IPV6_FRAGMENT_MAX_BYTES) {
        return nullptr;
    }
    if (more && payload_length % MINIOS_NET_IPV6_FRAGMENT_ALIGN_BYTES != 0) {
        return nullptr;
    }
    const auto now = arch::timer::ticks();
    ipv6_expire_fragments(now);
    auto* slot = ipv6_find_fragment_slot(src, dst, id, next_header, now);
    if (!slot) {
        return nullptr;
    }
    const auto end = offset + payload_length;
    if (slot->total_length != 0 && end > slot->total_length) {
        memset(slot, 0, sizeof(*slot));
        return nullptr;
    }
    if (!more) {
        const auto inconsistent = slot->total_length != 0 && slot->total_length != end;
        if (inconsistent || !ipv6_fragment_tail_empty(*slot, end)) {
            memset(slot, 0, sizeof(*slot));
            return nullptr;
        }
        slot->total_length = static_cast<u16>(end);
    }
    if (ipv6_fragment_overlaps(*slot, offset, payload_length)) {
        memset(slot, 0, sizeof(*slot));
        return nullptr;
    }
    memcpy(slot->data + offset, payload, payload_length);
    for (usize i = 0; i < payload_length; ++i) {
        slot->covered[offset + i] = 1;
    }
    slot->received = static_cast<u16>(slot->received + payload_length);
    if (slot->total_length == 0 || slot->received != slot->total_length) {
        return nullptr;
    }
    auto* const reassembled = SkBuff::alloc(0);
    if (!reassembled) {
        memset(slot, 0, sizeof(*slot));
        return nullptr;
    }
    if (!reassembled->put_bytes(slot->data, slot->total_length)) {
        SkBuff::free(reassembled);
        memset(slot, 0, sizeof(*slot));
        return nullptr;
    }
    reassembled->network = origin.network;
    memcpy(reassembled->src_mac, origin.src_mac, sizeof(reassembled->src_mac));
    memset(slot, 0, sizeof(*slot));
    return reassembled;
}

bool ipv6_parse_extension_headers(SkBuff*& skb, u8& next_header, const u8 src[MINIOS_NET_IPV6_ADDR_BYTES],
                                  const u8 dst[MINIOS_NET_IPV6_ADDR_BYTES], const u8* original_ip_header) {
    u8 count = 0;
    bool direct_after_ipv6 = true;
    const u8* header_for_ah = original_ip_header;
    for (;;) {
        if (ipv6_extension_header(next_header)) {
            if (count == MINIOS_NET_IPV6_EXT_HEADER_LIMIT) {
                return false;
            }
            ++count;
            direct_after_ipv6 = false;
            if (skb->len() < MINIOS_NET_IPV6_EXT_HEADER_BYTES) {
                return false;
            }
            const auto* const header = skb->data;
            const auto following = header[0];
            if (next_header == MINIOS_NET_IPV6_EXT_FRAGMENT) {
                if (skb->len() < MINIOS_NET_IPV6_FRAGMENT_HEADER_BYTES) {
                    return false;
                }
                const auto field = ipv6_fragment_field(header);
                const auto offset = static_cast<usize>(field >> MINIOS_NET_IPV6_FRAGMENT_OFFSET_SHIFT) *
                                    MINIOS_NET_IPV6_FRAGMENT_ALIGN_BYTES;
                const bool more = (field & MINIOS_NET_IPV6_FRAGMENT_MORE_MASK) != 0;
                if (!offset && !more) {
                    skb->pull(MINIOS_NET_IPV6_FRAGMENT_HEADER_BYTES);
                    next_header = following;
                    continue;
                }
                const auto payload_length = skb->len() - MINIOS_NET_IPV6_FRAGMENT_HEADER_BYTES;
                auto* const reassembled =
                    ipv6_reassemble_fragment(src, dst, ipv6_fragment_id(header), following, offset, more,
                                             header + MINIOS_NET_IPV6_FRAGMENT_HEADER_BYTES, payload_length, *skb);
                SkBuff::free(skb);
                skb = reassembled;
                header_for_ah = nullptr;
                if (!skb) {
                    return false;
                }
                next_header = following;
                continue;
            }
            const auto header_bytes = (static_cast<usize>(header[1]) + 1) * MINIOS_NET_IPV6_EXT_HEADER_BYTES;
            if (header_bytes > skb->len()) {
                return false;
            }
            skb->pull(header_bytes);
            next_header = following;
            continue;
        }
        if (next_header == MINIOS_NET_IPV6_EXT_AH) {
            if (!direct_after_ipv6 || !header_for_ah) {
                return false;
            }
            if (!ipsec_inbound_ah(skb, next_header, header_for_ah)) {
                return false;
            }
            skb->ipsec_decapsulated = 1;
            skb->ipsec_protocol = MINIOS_NET_IPV6_EXT_AH;
            direct_after_ipv6 = false;
            continue;
        }
        if (next_header == MINIOS_NET_IPV6_EXT_ESP) {
            if (!ipsec_inbound_esp(skb, next_header)) {
                return false;
            }
            skb->ipsec_decapsulated = 1;
            skb->ipsec_protocol = MINIOS_NET_IPV6_EXT_ESP;
            direct_after_ipv6 = false;
            continue;
        }
        return true;
    }
}

void route_ipv6_group(const SkBuff& original, const u8* source) {
    const auto& root = *proc::container::root_net_namespace();
    if (!root.ipv6_multicast_forward.load() || !root.ipv6_forward.load()) {
        return;
    }
    auto* const copy = detail::forward_ipv6_multicast(original, ipv6_prefix_on_link(source));
    if (copy) {
        const auto* const outer = reinterpret_cast<const Ipv6Hdr*>(copy->data);
        (void)ipv6_transmit_built(copy, outer->dst);
    }
}

void ipv6_input(SkBuff* skb) {
    if (skb->len() < sizeof(Ipv6Hdr)) {
        SkBuff::free(skb);
        return;
    }
    auto* const ip = reinterpret_cast<const Ipv6Hdr*>(skb->data);
    const auto version = static_cast<u8>((ntohl(ip->version_flow) >> 28) & 0x0FU);
    const auto payload_len = ntohs(ip->payload_len);
    if (version != 6) {
        SkBuff::free(skb);
        return;
    }
    if (static_cast<usize>(payload_len) + sizeof(Ipv6Hdr) > skb->len()) {
        SkBuff::free(skb);
        return;
    }
    auto next = ip->next_header;
    u8 source[MINIOS_NET_IPV6_ADDR_BYTES];
    u8 destination[MINIOS_NET_IPV6_ADDR_BYTES];
    memcpy(source, ip->src, MINIOS_NET_IPV6_ADDR_BYTES);
    memcpy(destination, ip->dst, MINIOS_NET_IPV6_ADDR_BYTES);
    const u8* const original_ip_header = skb->data;
    memcpy(skb->src_ip6, source, MINIOS_NET_IPV6_ADDR_BYTES);
    memcpy(skb->dst_ip6, destination, MINIOS_NET_IPV6_ADDR_BYTES);
    skb->tail = skb->data + sizeof(Ipv6Hdr) + payload_len;
    if (!ipv6_destination_is_local_or_multicast(destination)) {
        route_transit(skb, true);
        return;
    }
    if (ipv6_addr_is_multicast(destination)) {
        route_ipv6_group(*skb, source);
        skb->multicast_ingress = false;
        skb->unicast_ingress = false;
    } else if (ipv6_addr_is_loopback(destination)) {
        skb->unicast_ingress = false;
    }
    skb->pull(sizeof(Ipv6Hdr));
    if (!ipv6_parse_extension_headers(skb, next, source, destination, original_ip_header)) {
        SkBuff::free(skb);
        return;
    }
    for (usize depth = 0; depth < MINIOS_NET_IP_UDP_ENCAP_DEPTH_LIMIT; ++depth) {
        if (next != MINIOS_NET_IP_UDP_PROTOCOL) {
            break;
        }
        u8 inner_proto = next;
        const auto encap = ipsec_inbound_esp_udp_ipv6(skb, inner_proto, source, destination);
        if (encap == IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DROPPED) {
            SkBuff::free(skb);
            return;
        }
        if (encap != IpsecUdpEncapResult::MINIOS_NET_IPSEC_UDP_ENCAP_DECAPSULATED) {
            break;
        }
        next = inner_proto;
        skb->ipsec_decapsulated = 1;
        skb->ipsec_protocol = MINIOS_NET_IP_ESP_PROTOCOL;
    }
    if (next == MINIOS_NET_IPV6_EXT_TUNNEL) {
        if (!skb->ipsec_decapsulated || skb->ipsec_tunnel_depth >= MINIOS_NET_IPV6_TUNNEL_DEPTH_MAX) {
            SkBuff::free(skb);
            return;
        }
        ++skb->ipsec_tunnel_depth;
        ipv6_input(skb);
        return;
    }
    if (!ipsec_inbound_policy_allows(source, destination, next, skb->data, skb->len(), skb)) {
        SkBuff::free(skb);
        return;
    }
    if (is_ipv6_loopback(source) && is_ipv6_loopback(destination)) {
        if (next == MINIOS_NET_IP_UDP_PROTOCOL) {
            udp_input(MINIOS_NET_SOCKET_IPV6_LOOPBACK_KEY, MINIOS_NET_SOCKET_IPV6_LOOPBACK_KEY, skb,
                      MINIOS_NET_SOCKET_FAMILY_IPV6);
        } else if (next == MINIOS_NET_IP_TCP_PROTOCOL) {
            tcp_input(MINIOS_NET_SOCKET_IPV6_LOOPBACK_KEY, MINIOS_NET_SOCKET_IPV6_LOOPBACK_KEY, skb,
                      MINIOS_NET_SOCKET_FAMILY_IPV6);
        } else {
            SkBuff::free(skb);
        }
        return;
    }
    memcpy(skb->src_ip6, source, MINIOS_NET_IPV6_ADDR_BYTES);
    memcpy(skb->dst_ip6, destination, MINIOS_NET_IPV6_ADDR_BYTES);
    if (next == MINIOS_NET_IP_UDP_PROTOCOL) {
        if (!ipv6_local_address_matches(destination) && !ipv6_addr_is_multicast(destination)) {
            SkBuff::free(skb);
            return;
        }
        udp_input6(source, destination, skb);
    } else if (next == MINIOS_NET_IPV6_ICMP_PROTOCOL) {
        icmpv6_input(source, destination, skb);
    } else if (next == MINIOS_NET_IP_TCP_PROTOCOL) {
        if (!ipv6_local_address_matches(destination)) {
            SkBuff::free(skb);
            return;
        }
        tcp_input6(source, destination, skb);
    } else {
        SkBuff::free(skb);
    }
}

bool ipv6_group_mac_matches(const EthHdr& eth, const SkBuff& packet) {
    constexpr u8 MINIOS_NET_ETH_IPV6_MULTICAST_PREFIX = 0x33;
    constexpr usize MINIOS_NET_ETH_IPV6_MULTICAST_SUFFIX_BYTES = 4;
    if (packet.len() < sizeof(EthHdr) + sizeof(Ipv6Hdr)) {
        return false;
    }
    if (eth.dst[0] != MINIOS_NET_ETH_IPV6_MULTICAST_PREFIX || eth.dst[1] != MINIOS_NET_ETH_IPV6_MULTICAST_PREFIX) {
        return false;
    }
    const auto* const ip = reinterpret_cast<const Ipv6Hdr*>(packet.data + sizeof(EthHdr));
    const auto* const suffix = ip->dst + sizeof(ip->dst) - MINIOS_NET_ETH_IPV6_MULTICAST_SUFFIX_BYTES;
    const auto* const mac = eth.dst + sizeof(eth.dst) - MINIOS_NET_ETH_IPV6_MULTICAST_SUFFIX_BYTES;
    return ipv6_addr_is_multicast(ip->dst) && !memcmp(mac, suffix, MINIOS_NET_ETH_IPV6_MULTICAST_SUFFIX_BYTES);
}

void eth_input(SkBuff* skb) {
    if (skb->len() < sizeof(EthHdr)) {
        SkBuff::free(skb);
        return;
    }
    auto* eth = reinterpret_cast<const EthHdr*>(skb->data);
    const auto etype = ntohs(eth->ethertype);
    constexpr u8 MINIOS_NET_ETH_EMPTY_SOURCE[sizeof(eth->src)]{};
    const auto valid_sender = !(eth->src[0] & 1U) && memcmp(eth->src, MINIOS_NET_ETH_EMPTY_SOURCE, sizeof(eth->src));
    skb->unicast_ingress = valid_sender && !memcmp(eth->dst, g_local_mac, sizeof(eth->dst));
    if (valid_sender && etype == MINIOS_NET_ETH_IPV6_TYPE) {
        skb->multicast_ingress = ipv6_group_mac_matches(*eth, *skb);
    }
    memcpy(skb->src_mac, eth->src, 6);
    skb->pull(sizeof(EthHdr));

    if (etype == MINIOS_NET_ETH_ARP_TYPE) {
        arp_input(skb);
    } else if (etype == MINIOS_NET_ETH_IPV4_TYPE) {
        ipv4_input(skb);
    } else if (etype == MINIOS_NET_ETH_IPV6_TYPE) {
        ipv6_input(skb);
    } else {
        SkBuff::free(skb);
    }
}

// Called directly from PLIC VirtIO-Net IRQ handler (masks device IRQ &
// schedules NAPI!)
void napi_irq_callback() {
    g_napi_scheduled.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_napi_wq.wake_all();
}

// Drain up to `budget` Ethernet frames in a single NAPI poll cycle
i32 napi_poll(i32 budget) {
    if (!drivers::virtio_net::is_available()) {
        return 0;
    }
    i32 work = 0;
    for (; work < budget; ++work) {
        SkBuff* skb = SkBuff::alloc(0);
        if (!skb) {
            break;
        }
        usize n = drivers::virtio_net::recv_frame(skb->storage, SkBuff::MINIOS_NET_SKB_STORAGE_BYTES);
        if (n == 0) {
            SkBuff::free(skb);
            break;
        }
        g_rx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_rx_bytes.fetch_add(n, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        skb->data = skb->storage;
        skb->tail = skb->storage + n;
        eth_input(skb);
    }
    if (work > 0) {
        g_napi_polls.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    return work;
}

bool emit_ipv4(SkBuff* skb, const u8* dst_mac) {
    auto* eth = reinterpret_cast<EthHdr*>(skb->push(sizeof(EthHdr)));
    if (!eth) {
        SkBuff::free(skb);
        return false;
    }
    memcpy(eth->dst, dst_mac, 6);
    memcpy(eth->src, g_local_mac, 6);
    eth->ethertype = htons(MINIOS_NET_ETH_IPV4_TYPE);

    bool ok = drivers::virtio_net::send_frame(skb->data, skb->len());
    if (ok) {
        g_tx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_tx_bytes.fetch_add(skb->len(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    SkBuff::free(skb);
    return ok;
}

bool emit_ipv6(SkBuff* skb, const u8* dst_mac) {
    auto* eth = reinterpret_cast<EthHdr*>(skb->push(sizeof(EthHdr)));
    if (!eth) {
        SkBuff::free(skb);
        return false;
    }
    memcpy(eth->dst, dst_mac, 6);
    memcpy(eth->src, g_local_mac, 6);
    eth->ethertype = htons(MINIOS_NET_ETH_IPV6_TYPE);
    const auto ok = drivers::virtio_net::send_frame(skb->data, skb->len());
    if (ok) {
        g_tx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_tx_bytes.fetch_add(skb->len(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    SkBuff::free(skb);
    return ok;
}

bool emit_ipv6_packet(SkBuff* skb, u8 proto, const u8 src[MINIOS_NET_IPV6_ADDR_BYTES],
                      const u8 dst[MINIOS_NET_IPV6_ADDR_BYTES], const u8* dst_mac, u8 hop_limit) {
    auto* ip = reinterpret_cast<Ipv6Hdr*>(skb->push(sizeof(Ipv6Hdr)));
    if (!ip) {
        SkBuff::free(skb);
        return false;
    }
    ip->version_flow = htonl(0x60000000U);
    ip->payload_len = htons(static_cast<u16>(skb->len() - sizeof(Ipv6Hdr)));
    ip->next_header = proto;
    ip->hop_limit = hop_limit;
    memcpy(ip->src, src, MINIOS_NET_IPV6_ADDR_BYTES);
    memcpy(ip->dst, dst, MINIOS_NET_IPV6_ADDR_BYTES);
    return emit_ipv6(skb, dst_mac);
}

void ipv6_send_router_solicitation() {
    if (!drivers::virtio_net::is_available()) {
        return;
    }
    g_ipv6_rs_last_tick = arch::timer::ticks();
    ++g_ipv6_rs_attempts;
    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return;
    }
    auto* payload = skb->put(MINIOS_NET_IPV6_RS_BYTES);
    if (!payload) {
        SkBuff::free(skb);
        return;
    }
    memset(payload, 0, MINIOS_NET_IPV6_RS_BYTES);
    payload[0] = MINIOS_NET_IPV6_ICMP_ROUTER_SOLICITATION;
    payload[8] = MINIOS_NET_IPV6_NDP_OPTION_SOURCE_LINK_LAYER;
    payload[9] = 1;
    memcpy(payload + 10, g_local_mac, 6);
    u8 source[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u8 dest[MINIOS_NET_IPV6_ADDR_BYTES]{};
    dest[0] = 0xFF;
    dest[1] = 0x02;
    dest[15] = 0x02;
    const auto csum = ipv6_transport_checksum(MINIOS_NET_IPV6_ICMP_PROTOCOL, source, dest, skb->data, skb->len());
    const auto checksum = htons(csum);
    memcpy(payload + 2, &checksum, sizeof(checksum));
    const u8 mac[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x02};
    (void)emit_ipv6_packet(skb, MINIOS_NET_IPV6_ICMP_PROTOCOL, source, dest, mac, MINIOS_NET_IPV6_NDP_HOP_LIMIT);
}

void ipv6_send_neighbor_solicitation(const u8 target[MINIOS_NET_IPV6_ADDR_BYTES]) {
    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return;
    }
    auto* payload = skb->put(MINIOS_NET_IPV6_NS_BYTES);
    if (!payload) {
        SkBuff::free(skb);
        return;
    }
    memset(payload, 0, MINIOS_NET_IPV6_NS_BYTES);
    payload[0] = MINIOS_NET_IPV6_ICMP_NEIGHBOR_SOLICITATION;
    memcpy(payload + MINIOS_NET_IPV6_ICMP_HDR_BYTES, target, MINIOS_NET_IPV6_ADDR_BYTES);
    payload[MINIOS_NET_IPV6_ICMP_HDR_BYTES + MINIOS_NET_IPV6_ADDR_BYTES] = MINIOS_NET_IPV6_NDP_OPTION_SOURCE_LINK_LAYER;
    payload[MINIOS_NET_IPV6_ICMP_HDR_BYTES + MINIOS_NET_IPV6_ADDR_BYTES + 1] = 1;
    memcpy(payload + MINIOS_NET_IPV6_ICMP_HDR_BYTES + MINIOS_NET_IPV6_ADDR_BYTES + 2, g_local_mac, 6);
    u8 multicast[MINIOS_NET_IPV6_ADDR_BYTES]{};
    ipv6_fill_solicited_multicast(target, multicast);
    u8 src[MINIOS_NET_IPV6_ADDR_BYTES];
    ipv6_source_address(target, src);
    const auto csum = ipv6_transport_checksum(MINIOS_NET_IPV6_ICMP_PROTOCOL, src, multicast, skb->data, skb->len());
    const auto checksum = htons(csum);
    memcpy(payload + 2, &checksum, sizeof(checksum));
    const u8 mac[6] = {0x33, 0x33, 0xFF, target[13], target[14], target[15]};
    (void)emit_ipv6_packet(skb, MINIOS_NET_IPV6_ICMP_PROTOCOL, src, multicast, mac, MINIOS_NET_IPV6_NDP_HOP_LIMIT);
}

struct PendingIpv6Neighbor {
    u8 ip[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u32 attempts = 0;
    u64 last_request = 0;
    usize count = 0;
    lib::ListHead packets;
};
PendingIpv6Neighbor g_ipv6_pending[MINIOS_NET_IPV6_PENDING_NEIGHBORS];

bool queue_ipv6_neighbor_locked(const u8 ip[MINIOS_NET_IPV6_ADDR_BYTES], SkBuff* packet) {
    PendingIpv6Neighbor* slot = nullptr;
    for (auto& neighbor : g_ipv6_pending) {
        if (!neighbor.count) {
            slot = &neighbor;
        } else if (ipv6_bytes_equal(neighbor.ip, ip)) {
            slot = &neighbor;
            break;
        }
    }
    if (!slot || slot->count >= MINIOS_NET_IPV6_PENDING_PACKETS) {
        return false;
    }
    memcpy(slot->ip, ip, MINIOS_NET_IPV6_ADDR_BYTES);
    slot->packets.push_back(&packet->link);
    ++slot->count;
    return true;
}

void service_ipv6_neighbor(PendingIpv6Neighbor& neighbor, u64 now) {
    u8 mac[6]{};
    u8 target[MINIOS_NET_IPV6_ADDR_BYTES]{};
    bool resolved = false;
    bool soliciting = false;
    lib::ListHead ready;
    {
        sync::IrqLockGuard guard(g_ndp_lock);
        if (!neighbor.count) {
            return;
        }
        resolved = ipv6_neighbor_lookup_locked(neighbor.ip, mac);
        if (!resolved && neighbor.attempts) {
            if (now - neighbor.last_request < MINIOS_NET_IPV6_ARP_RETRY_TICKS) {
                return;
            }
        }
        if (!resolved && neighbor.attempts < MINIOS_NET_IPV6_ARP_ATTEMPT_LIMIT) {
            memcpy(target, neighbor.ip, MINIOS_NET_IPV6_ADDR_BYTES);
            neighbor.last_request = now;
            ++neighbor.attempts;
            soliciting = true;
        } else {
            while (!neighbor.packets.empty()) {
                ready.push_back(neighbor.packets.pop_front());
            }
            neighbor.count = 0;
            neighbor.attempts = 0;
        }
    }
    if (soliciting) {
        ipv6_send_neighbor_solicitation(target);
        return;
    }
    while (!ready.empty()) {
        auto* const packet = lib::container_of(ready.pop_front(), &SkBuff::link);
        if (resolved) {
            (void)emit_ipv6(packet, mac);
        } else {
            SkBuff::free(packet);
        }
    }
}

constexpr usize MINIOS_NET_ARP_PENDING_NEIGHBORS = 8;
constexpr usize MINIOS_NET_ARP_PENDING_PACKETS = 8;
constexpr u64 MINIOS_NET_ARP_RETRY_TICKS = 5;
constexpr u32 MINIOS_NET_ARP_ATTEMPT_LIMIT = 5;
struct PendingNeighbor {
    u32 ip = 0;
    u32 attempts = 0;
    u64 last_request = 0;
    usize count = 0;
    lib::ListHead packets;
};
PendingNeighbor g_pending[MINIOS_NET_ARP_PENDING_NEIGHBORS];

bool queue_neighbor_locked(u32 ip, SkBuff* packet) {
    PendingNeighbor* slot = nullptr;
    for (auto& neighbor : g_pending) {
        if (!neighbor.count) {
            slot = &neighbor;
        } else if (neighbor.ip == ip) {
            slot = &neighbor;
            break;
        }
    }
    if (!slot || slot->count >= MINIOS_NET_ARP_PENDING_PACKETS) {
        return false;
    }
    slot->ip = ip;
    slot->packets.push_back(&packet->link);
    ++slot->count;
    return true;
}

// 唯一 NAPI 工作线程负责重试、发送和超时回收。锁内只转移所有权，锁外才访问网卡。
void service_neighbor(PendingNeighbor& neighbor, u64 now) {
    u8 mac[6]{};
    u32 ip = 0;
    bool resolved = false;
    lib::ListHead ready;
    {
        sync::IrqLockGuard guard(g_arp_lock);
        if (!neighbor.count) {
            return;
        }
        resolved = arp_lookup_locked(neighbor.ip, mac);
        if (!resolved && neighbor.attempts) {
            if (now - neighbor.last_request < MINIOS_NET_ARP_RETRY_TICKS) {
                return;
            }
        }
        if (!resolved && neighbor.attempts < MINIOS_NET_ARP_ATTEMPT_LIMIT) {
            ip = neighbor.ip;
            neighbor.last_request = now;
            ++neighbor.attempts;
        } else {
            while (!neighbor.packets.empty()) {
                ready.push_back(neighbor.packets.pop_front());
            }
            neighbor.count = 0;
            neighbor.attempts = 0;
        }
    }
    if (ip) {
        arp_send_request(ip);
        return;
    }
    while (!ready.empty()) {
        auto* const packet = lib::container_of(ready.pop_front(), &SkBuff::link);
        if (resolved) {
            emit_ipv4(packet, mac);
        } else {
            SkBuff::free(packet);
        }
    }
}

// Linux-style NAPI softirq worker + periodic TCP RTO timer driver
void net_napi_thread(void*) {
    constexpr i32 MINIOS_NET_NAPI_POLL_BUDGET = 64;
    u64 last_timer_tick = arch::timer::ticks();

    for (;;) {
        // 1. Drain RX burst in polling mode while IRQs stay suppressed
        g_napi_scheduled.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
        i32 done = napi_poll(MINIOS_NET_NAPI_POLL_BUDGET);

        // 2. Drive TCP RTO retransmission timer every ~5 ticks (50 ms)
        u64 now = arch::timer::ticks();
        ipv6_expire_configuration();
        for (auto& neighbor : g_pending) {
            service_neighbor(neighbor, now);
        }
        for (auto& neighbor : g_ipv6_pending) {
            service_ipv6_neighbor(neighbor, now);
        }
        if (drivers::virtio_net::is_available()) {
            const auto rs_due = now - g_ipv6_rs_last_tick >= MINIOS_NET_IPV6_RS_RETRY_TICKS;
            if (rs_due && g_ipv6_rs_attempts < MINIOS_NET_IPV6_RS_ATTEMPT_LIMIT) {
                if (!ipv6_configuration_present()) {
                    ipv6_send_router_solicitation();
                }
            }
        }
        if (now - last_timer_tick >= 5ULL) {
            last_timer_tick = now;
            tcp_timer_tick();
            ipsec_nat_keepalive_tick();
        }

        if (done >= MINIOS_NET_NAPI_POLL_BUDGET) {
            // Saturated budget: yield briefly and keep polling (Linux
            // napi_schedule)
            sched::yield();
            continue;
        }

        // 3. Budget exhausted: re-enable VirtIO-Net RX interrupts &
        // double-check race-free!
        if (drivers::virtio_net::is_available()) {
            drivers::virtio_net::set_rx_irq_enabled(true);
            if (drivers::virtio_net::has_pending_rx() ||
                g_napi_scheduled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
                drivers::virtio_net::set_rx_irq_enabled(false);
                continue;
            }
        }

        // Sleep briefly (1 tick = 10 ms) so both NAPI IRQ wakeups and TCP
        // timers remain responsive
        sched::sleep_ticks(1);
    }
}

}  // namespace

void ipv6_multicast_membership_join(const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex) {
    if (ifindex != MINIOS_NET_SOCKET_IFINDEX_ETHERNET) {
        return;
    }
    bool send_report = false;
    bool v1_mode = false;
    u8 report_group[MINIOS_NET_IPV6_ADDR_BYTES]{};
    {
        sync::IrqLockGuard guard(g_mld_lock);
        v1_mode = ipv6_mld_v1_mode_locked();
        for (auto& entry : g_mld_groups) {
            if (!entry.active) {
                continue;
            }
            if (entry.ifindex != ifindex) {
                continue;
            }
            if (!ipv6_bytes_equal(entry.group, group)) {
                continue;
            }
            ++entry.members;
            return;
        }
        for (auto& entry : g_mld_groups) {
            if (entry.active) {
                continue;
            }
            entry.active = true;
            entry.ifindex = static_cast<u8>(ifindex);
            entry.members = 1;
            memcpy(entry.group, group, MINIOS_NET_IPV6_ADDR_BYTES);
            memcpy(report_group, group, MINIOS_NET_IPV6_ADDR_BYTES);
            send_report = true;
            break;
        }
    }
    if (send_report) {
        if (v1_mode) {
            ipv6_send_mldv1_report(report_group);
        } else {
            ipv6_send_mldv2_report(MINIOS_NET_IPV6_MLD_RECORD_CHANGE_TO_EXCLUDE, report_group);
        }
    }
}

void ipv6_multicast_membership_join_sources(const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex,
                                            const u8* sources, usize source_count) {
    if (ifindex != MINIOS_NET_SOCKET_IFINDEX_ETHERNET) {
        return;
    }
    bool send_report = false;
    u8 report_group[MINIOS_NET_IPV6_ADDR_BYTES]{};
    bool v1_mode = false;
    {
        sync::IrqLockGuard guard(g_mld_lock);
        v1_mode = ipv6_mld_v1_mode_locked();
        for (auto& entry : g_mld_groups) {
            if (!entry.active || entry.ifindex != ifindex) {
                continue;
            }
            if (!ipv6_bytes_equal(entry.group, group)) {
                continue;
            }
            ++entry.members;
            return;
        }
        for (auto& entry : g_mld_groups) {
            if (entry.active) {
                continue;
            }
            entry.active = true;
            entry.ifindex = static_cast<u8>(ifindex);
            entry.members = 1;
            memcpy(entry.group, group, MINIOS_NET_IPV6_ADDR_BYTES);
            memcpy(report_group, group, MINIOS_NET_IPV6_ADDR_BYTES);
            send_report = true;
            break;
        }
    }
    if (send_report) {
        if (v1_mode) {
            ipv6_send_mldv1_report(report_group);
        } else {
            ipv6_send_mldv2_report(MINIOS_NET_IPV6_MLD_RECORD_CHANGE_TO_INCLUDE, report_group, sources, source_count);
        }
    }
}

void ipv6_multicast_source_filter_report(const u8 group[MINIOS_NET_IPV6_ADDR_BYTES], u32 ifindex, u8 record_type,
                                         const u8* sources, usize source_count) {
    if (ifindex != MINIOS_NET_SOCKET_IFINDEX_ETHERNET) {
        return;
    }
    bool active = false;
    bool v1_mode = false;
    {
        sync::IrqLockGuard guard(g_mld_lock);
        v1_mode = ipv6_mld_v1_mode_locked();
        for (const auto& entry : g_mld_groups) {
            if (!entry.active || entry.ifindex != ifindex) {
                continue;
            }
            if (ipv6_bytes_equal(entry.group, group)) {
                active = true;
                break;
            }
        }
    }
    if (!active) {
        return;
    }
    if (v1_mode) {
        return;
    }
    ipv6_send_mldv2_report(record_type, group, sources, source_count);
}

void ipv6_multicast_membership_leave(const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex) {
    if (ifindex != MINIOS_NET_SOCKET_IFINDEX_ETHERNET) {
        return;
    }
    bool send_report = false;
    bool v1_mode = false;
    u8 report_group[MINIOS_NET_IPV6_ADDR_BYTES]{};
    {
        sync::IrqLockGuard guard(g_mld_lock);
        v1_mode = ipv6_mld_v1_mode_locked();
        for (auto& entry : g_mld_groups) {
            if (!entry.active || entry.ifindex != ifindex) {
                continue;
            }
            if (!ipv6_bytes_equal(entry.group, group)) {
                continue;
            }
            if (entry.members > 1) {
                --entry.members;
                return;
            }
            entry.active = false;
            entry.members = 0;
            memcpy(report_group, group, MINIOS_NET_IPV6_ADDR_BYTES);
            send_report = true;
            break;
        }
    }
    if (send_report) {
        if (v1_mode) {
            ipv6_send_mldv1_done(report_group);
        } else {
            ipv6_send_mldv2_report(MINIOS_NET_IPV6_MLD_RECORD_CHANGE_TO_INCLUDE, report_group);
        }
    }
}

void format_ipv4(u32 ip, char* buf, usize cap) {
    lib::ksnprintf(buf, cap, "%u.%u.%u.%u", (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU, (ip >> 8) & 0xFFU, ip & 0xFFU);
}

void init() {
    g_napi_wq.init("napi");
    for (auto& neighbor : g_ipv6_pending) {
        neighbor.packets.init();
    }
    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf(
        "[net] Initializing Network Stack (SkBuff / NAPI / ARP / IPv4 / ICMP "
        "/ UDP / TCP / DNS)\n");
    lib::kprintf("------------------------------------------------------------\n");

    if (drivers::virtio_net::init()) {
        drivers::virtio_net::get_mac(g_local_mac);
        drivers::virtio_net::set_napi_callback(napi_irq_callback);
        ipv6_send_router_solicitation();
    }
    // Always launch `net-napi` thread (drives both NAPI RX & TCP RTO
    // retransmission timers!)
    auto* const worker =
        sched::kthread_create("net-napi", net_napi_thread, nullptr, sched::MINIOS_SCHED_TASK_NICE0_WEIGHT);
    KASSERT(worker, "missing required network worker at boot");

    lib::kprintf(
        "[net] Interfaces: lo=127.0.0.1, eth0=10.0.2.15 (gw=10.0.2.2, "
        "dns=10.0.2.3, virtio=%s)\n",
        drivers::virtio_net::is_available() ? "up" : "off");
}

void ipv6_local_address(u8 out[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    memcpy(out, MINIOS_NET_IPV6_LOCAL_ADDR_BYTES, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
}

u16 ipv6_transport_checksum(u8 proto, const u8 src[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                            const u8 dst[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], const void* data, usize len) {
    u8 pseudo[40]{};
    memcpy(pseudo, src, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
    memcpy(pseudo + MINIOS_NET_SOCKET_IPV6_ADDR_BYTES, dst, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
    pseudo[32] = static_cast<u8>((len >> 24) & 0xFFU);
    pseudo[33] = static_cast<u8>((len >> 16) & 0xFFU);
    pseudo[34] = static_cast<u8>((len >> 8) & 0xFFU);
    pseudo[35] = static_cast<u8>(len & 0xFFU);
    pseudo[39] = proto;
    u32 sum = 0;
    for (usize i = 0; i < sizeof(pseudo); i += 2) {
        sum += static_cast<u16>((static_cast<u16>(pseudo[i]) << 8) | pseudo[i + 1]);
    }
    return inet_checksum(data, len, sum);
}

void ipv6_source_address(const u8 dst[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u8 out[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    sync::IrqLockGuard guard(g_ipv6_config_lock);
    const auto now = arch::timer::ticks();
    ipv6_expire_config_locked(now);
    for (u32 pass = 0; pass < 2; ++pass) {
        for (const auto& entry : g_ipv6_prefixes) {
            if (!entry.valid || !entry.has_address) {
                continue;
            }
            if (pass == 0 && now >= entry.preferred_until_tick) {
                continue;
            }
            if (ipv6_prefix_matches(dst, entry.prefix, MINIOS_NET_IPV6_SLAAC_PREFIX_LENGTH)) {
                memcpy(out, entry.address, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
                return;
            }
        }
    }
    memcpy(out, MINIOS_NET_IPV6_LOCAL_ADDR_BYTES, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
}

bool ipv6_local_address_matches(const u8 addr[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    if (ipv6_bytes_equal(addr, MINIOS_NET_IPV6_LOCAL_ADDR_BYTES)) {
        return true;
    }
    sync::IrqLockGuard guard(g_ipv6_config_lock);
    ipv6_expire_config_locked(arch::timer::ticks());
    for (const auto& entry : g_ipv6_prefixes) {
        if (!entry.valid || !entry.has_address) {
            continue;
        }
        if (ipv6_bytes_equal(addr, entry.address)) {
            return true;
        }
    }
    return false;
}

namespace {

bool ipv4_transmit_built(SkBuff* skb, u32 destination_ip) {
    auto* const domain = skb->network.get();
    const bool is_loopback = ((destination_ip >> 24) == 127) || (destination_ip == MINIOS_NET_IPV4_LOCAL_ADDR);
    if (domain) {
        if (!is_loopback) {
            SkBuff::free(skb);
            return false;
        }
        domain->packets.fetch_add(1);
        domain->bytes.fetch_add(skb->len());
        ipv4_input(skb);
        return true;
    }
    if (is_loopback) {
        g_tx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_tx_bytes.fetch_add(skb->len(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_rx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_rx_bytes.fetch_add(skb->len(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        ipv4_input(skb);
        return true;
    }
    if (!drivers::virtio_net::is_available()) {
        SkBuff::free(skb);
        return false;
    }
    constexpr u32 MINIOS_NET_IPV4_SUBNET_MASK = 0xffffff00U;
    u32 next_hop =
        ((destination_ip & MINIOS_NET_IPV4_SUBNET_MASK) == (MINIOS_NET_IPV4_LOCAL_ADDR & MINIOS_NET_IPV4_SUBNET_MASK))
            ? destination_ip
            : MINIOS_NET_IPV4_GATEWAY_ADDR;
    u8 dst_mac[6]{};
    {
        sync::IrqLockGuard guard(g_arp_lock);
        const auto resolved = arp_lookup_locked(next_hop, dst_mac);
        if (!resolved) {
            const auto queued = queue_neighbor_locked(next_hop, skb);
            if (!queued) {
                SkBuff::free(skb);
            }
            return queued;
        }
    }
    return emit_ipv4(skb, dst_mac);
}

bool ipv6_transmit_built(SkBuff* skb, const u8 destination[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    const bool multicast = ipv6_addr_is_multicast(destination);
    u8 next_hop[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]{};
    if (!multicast) {
        if (ipv6_prefix_on_link(destination)) {
            memcpy(next_hop, destination, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        } else {
            if (!ipv6_default_router(next_hop)) {
                memcpy(next_hop, MINIOS_NET_IPV6_GATEWAY_ADDR_BYTES, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
            }
        }
    }
    if (multicast) {
        const u8 multicast_mac[6] = {0x33, 0x33, destination[12], destination[13], destination[14], destination[15]};
        return emit_ipv6(skb, multicast_mac);
    }
    u8 mac[6]{};
    bool resolved = false;
    bool queued = false;
    {
        sync::IrqLockGuard guard(g_ndp_lock);
        resolved = ipv6_neighbor_lookup_locked(next_hop, mac);
        if (!resolved) {
            queued = queue_ipv6_neighbor_locked(next_hop, skb);
        }
    }
    if (resolved) {
        return emit_ipv6(skb, mac);
    }
    if (!queued) {
        SkBuff::free(skb);
        return false;
    }
    ipv6_send_neighbor_solicitation(next_hop);
    return true;
}

}  // namespace

bool ipv6_send(const u8 dst[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u8 proto, SkBuff* skb, u8 hop_limit) {
    if (!skb) {
        return false;
    }
    if (ipv6_addr_is_loopback(dst) || skb->network.get()) {
        SkBuff::free(skb);
        return false;
    }
    if (!drivers::virtio_net::is_available()) {
        SkBuff::free(skb);
        return false;
    }
    u8 source[MINIOS_NET_IPV6_ADDR_BYTES];
    ipv6_source_address(dst, source);
    u8 wire_protocol = proto;
    bool drop = false;
    u8 outer_source[MINIOS_NET_IPV6_ADDR_BYTES]{};
    u8 outer_destination[MINIOS_NET_IPV6_ADDR_BYTES]{};
    if (!ipsec_outbound_prepare(source, dst, proto, skb, wire_protocol, drop, outer_source, outer_destination)) {
        SkBuff::free(skb);
        return false;
    }
    if (drop) {
        SkBuff::free(skb);
        return true;
    }
    auto* const ip = reinterpret_cast<Ipv6Hdr*>(skb->push(sizeof(Ipv6Hdr)));
    if (!ip) {
        SkBuff::free(skb);
        return false;
    }
    ip->version_flow = htonl(MINIOS_NET_IPV6_VERSION_FLOW_VALUE);
    ip->payload_len = htons(static_cast<u16>(skb->len() - sizeof(Ipv6Hdr)));
    ip->next_header = wire_protocol;
    if (hop_limit) {
        ip->hop_limit = hop_limit;
    } else {
        ip->hop_limit =
            proto == MINIOS_NET_IPV6_ICMP_PROTOCOL ? MINIOS_NET_IPV6_NDP_HOP_LIMIT : MINIOS_NET_IPV6_HOP_LIMIT_DEFAULT;
    }
    memcpy(ip->src, outer_source, MINIOS_NET_IPV6_ADDR_BYTES);
    memcpy(ip->dst, outer_destination, MINIOS_NET_IPV6_ADDR_BYTES);
    if (wire_protocol == MINIOS_NET_IPV6_EXT_AH) {
        if (!ipsec_outbound_finish_ah(ip, skb)) {
            SkBuff::free(skb);
            return false;
        }
    }
    return ipv6_transmit_built(skb, outer_destination);
}

bool ipv6_send_loopback(u8 proto, SkBuff* skb) {
    auto* const ip = reinterpret_cast<Ipv6Hdr*>(skb->push(sizeof(Ipv6Hdr)));
    if (!ip) {
        SkBuff::free(skb);
        return false;
    }
    ip->version_flow = htonl(0x60000000U);
    ip->payload_len = htons(static_cast<u16>(skb->len() - sizeof(Ipv6Hdr)));
    ip->next_header = proto;
    ip->hop_limit = 64;
    ipv6_fill_loopback(ip->src);
    ipv6_fill_loopback(ip->dst);
    auto* const domain = skb->network.get();
    if (domain) {
        domain->packets.fetch_add(1);
        domain->bytes.fetch_add(skb->len());
        ipv6_input(skb);
        return true;
    }
    g_tx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_tx_bytes.fetch_add(skb->len(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_rx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_rx_bytes.fetch_add(skb->len(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    ipv6_input(skb);
    return true;
}

void poll_rx() {
    (void)napi_poll(32);
}

bool ipv4_send(u32 dst_ip, u8 proto, SkBuff* skb) {
    auto* const domain = skb->network.get();
    if (domain && (dst_ip >> 24) != 127) {
        SkBuff::free(skb);
        return false;
    }
    bool inner_loopback = ((dst_ip >> 24) == 127) || (dst_ip == MINIOS_NET_IPV4_LOCAL_ADDR);
    u32 src_ip = inner_loopback ? MINIOS_NET_IPV4_LOOPBACK_ADDR : MINIOS_NET_IPV4_LOCAL_ADDR;
    u8 wire_protocol = proto;
    bool drop = false;
    u32 outer_src_ip = src_ip;
    u32 outer_dst_ip = dst_ip;
    if (!ipsec_outbound_prepare_ipv4(src_ip, dst_ip, proto, skb, wire_protocol, drop, outer_src_ip, outer_dst_ip)) {
        SkBuff::free(skb);
        return false;
    }
    if (drop) {
        SkBuff::free(skb);
        return true;
    }
    const bool is_loopback = ((outer_dst_ip >> 24) == 127) || (outer_dst_ip == MINIOS_NET_IPV4_LOCAL_ADDR);
    if (domain && !is_loopback) {
        SkBuff::free(skb);
        return false;
    }

    auto* ip = reinterpret_cast<Ipv4Hdr*>(skb->push(sizeof(Ipv4Hdr)));
    if (!ip) {
        SkBuff::free(skb);
        return false;
    }

    ip->ver_ihl = 0x45;
    ip->tos = 0;
    ip->total_len = htons(static_cast<u16>(skb->len()));
    ip->id = htons(g_ip_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER));
    ip->frag_off = htons(MINIOS_NET_IPV4_DF_FLAGS);
    ip->ttl = static_cast<u8>(MINIOS_NET_IPV4_DEFAULT_TTL);
    ip->proto = wire_protocol;
    ip->checksum = 0;
    ip->src_ip = htonl(outer_src_ip);
    ip->dst_ip = htonl(outer_dst_ip);
    ip->checksum = htons(inet_checksum(ip, sizeof(Ipv4Hdr)));
    if (wire_protocol == MINIOS_NET_IP_AH_PROTOCOL) {
        if (!ipsec_outbound_finish_ah_ipv4(ip, skb)) {
            SkBuff::free(skb);
            return false;
        }
    }
    return ipv4_transmit_built(skb, outer_dst_ip);
}

bool ipv4_send_nat_keepalive(u32 source_ip, u32 destination_ip, u16 source_port, u16 destination_port, u32 mark) {
    auto* skb = SkBuff::alloc();
    if (!skb) {
        return false;
    }
    skb->mark = mark;
    auto* const payload = skb->put(MINIOS_NET_NAT_KEEPALIVE_PAYLOAD_BYTES);
    if (!payload) {
        SkBuff::free(skb);
        return false;
    }
    *payload = MINIOS_NET_NAT_KEEPALIVE_PAYLOAD_BYTE;
    auto* const udp = reinterpret_cast<transport::UdpHdr*>(skb->push(sizeof(transport::UdpHdr)));
    if (!udp) {
        SkBuff::free(skb);
        return false;
    }
    udp->src_port = htons(source_port);
    udp->dst_port = htons(destination_port);
    udp->length = htons(static_cast<u16>(skb->len()));
    udp->checksum = 0;
    auto* const ip = reinterpret_cast<Ipv4Hdr*>(skb->push(sizeof(Ipv4Hdr)));
    if (!ip) {
        SkBuff::free(skb);
        return false;
    }
    ip->ver_ihl = 0x45;
    ip->tos = 0;
    ip->total_len = htons(static_cast<u16>(skb->len()));
    ip->id = htons(g_ip_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER));
    ip->frag_off = htons(MINIOS_NET_IPV4_DF_FLAGS);
    ip->ttl = static_cast<u8>(MINIOS_NET_IPV4_DEFAULT_TTL);
    ip->proto = MINIOS_NET_IP_UDP_PROTOCOL;
    ip->checksum = 0;
    ip->src_ip = htonl(source_ip);
    ip->dst_ip = htonl(destination_ip);
    ip->checksum = htons(inet_checksum(ip, sizeof(Ipv4Hdr)));
    return ipv4_transmit_built(skb, destination_ip);
}

bool ipv6_send_nat_keepalive(const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                             const u8 destination[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u16 source_port,
                             u16 destination_port, u32 mark) {
    if (!source || !destination) {
        return false;
    }
    auto* skb = SkBuff::alloc();
    if (!skb) {
        return false;
    }
    skb->mark = mark;
    auto* const payload = skb->put(MINIOS_NET_NAT_KEEPALIVE_PAYLOAD_BYTES);
    if (!payload) {
        SkBuff::free(skb);
        return false;
    }
    *payload = MINIOS_NET_NAT_KEEPALIVE_PAYLOAD_BYTE;
    auto* const udp = reinterpret_cast<transport::UdpHdr*>(skb->push(sizeof(transport::UdpHdr)));
    if (!udp) {
        SkBuff::free(skb);
        return false;
    }
    udp->src_port = htons(source_port);
    udp->dst_port = htons(destination_port);
    udp->length = htons(static_cast<u16>(skb->len()));
    udp->checksum = 0;
    const auto checksum =
        ipv6_transport_checksum(MINIOS_NET_IP_UDP_PROTOCOL, source, destination, skb->data, skb->len());
    udp->checksum = htons(checksum == 0 ? MINIOS_NET_IPV6_UDP_CHECKSUM_ZERO_REPLACEMENT : checksum);
    auto* const ip = reinterpret_cast<Ipv6Hdr*>(skb->push(sizeof(Ipv6Hdr)));
    if (!ip) {
        SkBuff::free(skb);
        return false;
    }
    ip->version_flow = htonl(MINIOS_NET_IPV6_VERSION_FLOW_VALUE);
    ip->payload_len = htons(static_cast<u16>(skb->len() - sizeof(Ipv6Hdr)));
    ip->next_header = MINIOS_NET_IP_UDP_PROTOCOL;
    ip->hop_limit = static_cast<u8>(MINIOS_NET_IPV4_DEFAULT_TTL);
    memcpy(ip->src, source, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
    memcpy(ip->dst, destination, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
    if (is_ipv6_loopback(source) && is_ipv6_loopback(destination)) {
        g_tx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_tx_bytes.fetch_add(skb->len(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_rx_packets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        g_rx_bytes.fetch_add(skb->len(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        ipv6_input(skb);
        return true;
    }
    if (!drivers::virtio_net::is_available()) {
        SkBuff::free(skb);
        return false;
    }
    return ipv6_transmit_built(skb, destination);
}

i64 ping(u32 dst_ip, u16 seq, u64 timeout_ticks) {
    u64 start_tick = arch::timer::ticks();

    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return -1;
    }

    auto* hdr = reinterpret_cast<IcmpHdr*>(skb->put(sizeof(IcmpHdr)));
    hdr->type = 8;  // Echo Request
    hdr->code = 0;
    hdr->checksum = 0;
    skb->network = NetworkRef(sched::current()->net_ns);
    PingRequest request{skb->network, dst_ip, seq, 0};
    {
        sync::IrqLockGuard guard(g_ping_lock);
        request.id = g_next_ping_id++;
        request.next = g_pings;
        g_pings = &request;
    }
    hdr->id = htons(request.id);
    hdr->seq = htons(seq);
    const char* payload = "minios-icmp-ping";
    skb->put_bytes(payload, strlen(payload));
    hdr->checksum = htons(inet_checksum(skb->data, skb->len()));

    const auto sent = ipv4_send(dst_ip, MINIOS_NET_IP_ICMP_PROTOCOL, skb);
    while (sent && arch::timer::ticks() - start_tick < timeout_ticks) {
        {
            sync::IrqLockGuard guard(g_ping_lock);
            if (request.arrived) {
                break;
            }
        }
        poll_rx();
        sched::sleep_ticks(1);
    }
    sync::IrqLockGuard guard(g_ping_lock);
    auto** link = &g_pings;
    while (*link != &request) {
        link = &(*link)->next;
    }
    *link = request.next;
    return request.arrived ? static_cast<i64>(request.tick - start_tick) : -1;
}

NetStats get_stats() {
    NetStats st{};
    const NetworkRef network(sched::current()->net_ns);
    if (auto* const domain = network.get()) {
        st.rx_packets = domain->packets.load();
        st.tx_packets = st.rx_packets;
        st.rx_bytes = domain->bytes.load();
        st.tx_bytes = st.rx_bytes;
        st.tcp_rto_retrans = domain->rto_retrans.load();
        st.tcp_fast_retrans = domain->fast_retrans.load();
        st.tcp_ooo_reassembled = domain->ooo_reassembled.load();
        st.tcp_bad_checksum = domain->bad_checksum.load();
        return st;
    }
    st.rx_packets = g_rx_packets.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    st.rx_bytes = g_rx_bytes.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    st.tx_packets = g_tx_packets.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    st.tx_bytes = g_tx_bytes.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    st.rx_irqs = drivers::virtio_net::irq_count();
    st.napi_polls = g_napi_polls.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    get_tcp_stats(st.tcp_rto_retrans, st.tcp_fast_retrans, st.tcp_ooo_reassembled, st.tcp_bad_checksum);
    return st;
}

void dump_ifconfig() {
    NetStats st = get_stats();
    fs::output::print("lo: flags=UP,LOOPBACK  mtu 65536\n");
    fs::output::print("    inet 127.0.0.1  netmask 255.0.0.0\n\n");

    if (sched::current()->net_ns) {
        fs::output::print("    RX/TX packets %lu bytes %lu\n", st.rx_packets, st.rx_bytes);
        return;
    }
    fs::output::print("eth0: flags=%s  mtu 1500  (VirtIO-Net PLIC IRQ %u, NAPI)\n",
                      drivers::virtio_net::is_available() ? "UP,BROADCAST,RUNNING" : "DOWN",
                      drivers::virtio_net::irq_num());
    fs::output::print(
        "    inet 10.0.2.15  netmask 255.255.255.0  gateway 10.0.2.2  dns "
        "10.0.2.3\n");
    fs::output::print("    ether %02x:%02x:%02x:%02x:%02x:%02x\n", g_local_mac[0], g_local_mac[1], g_local_mac[2],
                      g_local_mac[3], g_local_mac[4], g_local_mac[5]);
    fs::output::print("    RX packets %lu  bytes %lu  (PLIC irqs=%lu, NAPI polls=%lu)\n", st.rx_packets, st.rx_bytes,
                      st.rx_irqs, st.napi_polls);
    fs::output::print("    TX packets %lu  bytes %lu\n", st.tx_packets, st.tx_bytes);
    fs::output::print(
        "    TCP reliability: RTO_retrans=%lu  FastRetrans=%lu  "
        "OOO_reassembled=%lu  BadCsum=%lu\n",
        st.tcp_rto_retrans, st.tcp_fast_retrans, st.tcp_ooo_reassembled, st.tcp_bad_checksum);
}

void dump_arp() {
    if (sched::current()->net_ns) {
        fs::output::print("(no ARP on loopback)\n");
        return;
    }
    sync::IrqLockGuard g(g_arp_lock);
    fs::output::print("Address          HWaddress           Iface\n");
    usize count = 0;
    for (usize i = 0; i < MINIOS_NET_ARP_TABLE_ENTRIES; ++i) {
        if (!g_arp_table[i].valid) {
            continue;
        }
        char ip_str[20];
        format_ipv4(g_arp_table[i].ip, ip_str, sizeof(ip_str));
        const u8* m = g_arp_table[i].mac;
        fs::output::print("%-15s  %02x:%02x:%02x:%02x:%02x:%02x   eth0\n", ip_str, m[0], m[1], m[2], m[3], m[4], m[5]);
        ++count;
    }
    if (count == 0) {
        fs::output::print("(ARP cache empty)\n");
    }
}

}  // namespace net
