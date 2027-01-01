#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <net/detail/forward.hpp>
#include <net/detail/transport.hpp>
#include <net/ipsec.hpp>
#include <net/net.hpp>

namespace net::detail {
namespace {
using enum ForwardAction;
constexpr u8 MINIOS_NET_FORWARD_IPV4_BASE_IHL = 0x45;
constexpr u16 MINIOS_NET_FORWARD_IPV4_DF_MASK = 0x4000;
constexpr u32 MINIOS_NET_FORWARD_IPV4_LOOPBACK_MASK = 0xff000000U;
constexpr u32 MINIOS_NET_FORWARD_IPV4_LINK_MASK = 0xffff0000U;
constexpr u32 MINIOS_NET_FORWARD_IPV4_LINK_PREFIX = 0xa9fe0000U;
constexpr u32 MINIOS_NET_FORWARD_IPV4_SUBNET_MASK = 0xffffff00U;
constexpr u32 MINIOS_NET_FORWARD_IPV4_SUBNET = MINIOS_NET_IPV4_LOCAL_ADDR & MINIOS_NET_FORWARD_IPV4_SUBNET_MASK;
constexpr u32 MINIOS_NET_FORWARD_IPV4_BROADCAST = MINIOS_NET_FORWARD_IPV4_SUBNET | ~MINIOS_NET_FORWARD_IPV4_SUBNET_MASK;
constexpr u32 MINIOS_NET_FORWARD_IPV4_MULTICAST_START = 0xe0000000U;
constexpr u32 MINIOS_NET_FORWARD_IPV4_MULTICAST_MASK = 0xf0000000U;
constexpr u32 MINIOS_NET_FORWARD_IPV6_VERSION_MASK = 0xf0000000U;
constexpr u32 MINIOS_NET_FORWARD_IPV6_VERSION_VALUE = 0x60000000U;
constexpr u8 MINIOS_NET_FORWARD_IPV6_LINK_PREFIX = 0xfe;
constexpr u8 MINIOS_NET_FORWARD_IPV6_LINK_MASK = 0xc0;
constexpr u8 MINIOS_NET_FORWARD_IPV6_LINK_VALUE = 0x80;
constexpr u8 MINIOS_NET_FORWARD_OUTER_HOPS = 64;
constexpr u8 MINIOS_NET_FORWARD_ICMP_PROTOCOL = 1;
constexpr u8 MINIOS_NET_FORWARD_ICMPV6_PROTOCOL = 58;
constexpr usize MINIOS_NET_FORWARD_SHORT_HEADER_BYTES = 8;
constexpr usize MINIOS_NET_FORWARD_AH_FIXED_BYTES = 12;
constexpr usize MINIOS_NET_FORWARD_AH_LENGTH_BIAS = 2;
constexpr u8 MINIOS_NET_FORWARD_ICMPV6_ECHO_REQUEST = 128;
constexpr u8 MINIOS_NET_FORWARD_ICMPV6_ECHO_REPLY = 129;
constexpr u8 MINIOS_NET_FORWARD_ICMPV4_ECHO_REQUEST = 8;

bool loopback4(u32 address) {
    return (address & MINIOS_NET_FORWARD_IPV4_LOOPBACK_MASK) ==
           (MINIOS_NET_IPV4_LOOPBACK_ADDR & MINIOS_NET_FORWARD_IPV4_LOOPBACK_MASK);
}

bool routable4(u32 address) {
    if (!(address & MINIOS_NET_FORWARD_IPV4_LOOPBACK_MASK) || loopback4(address)) {
        return false;
    }
    if (address >= MINIOS_NET_FORWARD_IPV4_MULTICAST_START || address == MINIOS_NET_IPV4_LOCAL_ADDR) {
        return false;
    }
    if (address == MINIOS_NET_FORWARD_IPV4_SUBNET || address == MINIOS_NET_FORWARD_IPV4_BROADCAST) {
        return false;
    }
    return (address & MINIOS_NET_FORWARD_IPV4_LINK_MASK) != MINIOS_NET_FORWARD_IPV4_LINK_PREFIX;
}

bool routable6(const u8* address) {
    if (ipv6_addr_is_multicast(address) || ipv6_local_address_matches(address)) {
        return false;
    }
    if (address[0] == MINIOS_NET_FORWARD_IPV6_LINK_PREFIX &&
        (address[1] & MINIOS_NET_FORWARD_IPV6_LINK_MASK) == MINIOS_NET_FORWARD_IPV6_LINK_VALUE) {
        return false;
    }
    // IPv4-compatible, IPv4-mapped, unspecified and loopback addresses
    // are not native unicast routes.
    constexpr usize MINIOS_NET_FORWARD_IPV6_ZERO_PREFIX_BYTES = 10;
    constexpr u8 MINIOS_NET_FORWARD_IPV6_MAPPED_BYTE = 0xff;
    for (usize i = 0; i < MINIOS_NET_FORWARD_IPV6_ZERO_PREFIX_BYTES; ++i) {
        if (address[i]) {
            return true;
        }
    }
    const auto first = address[MINIOS_NET_FORWARD_IPV6_ZERO_PREFIX_BYTES];
    const auto second = address[MINIOS_NET_FORWARD_IPV6_ZERO_PREFIX_BYTES + 1];
    if (!first && !second) {
        return false;
    }
    return first != MINIOS_NET_FORWARD_IPV6_MAPPED_BYTE || second != first;
}

bool eligible(const SkBuff& packet, bool enabled) {
    if (!enabled || !packet.unicast_ingress) {
        return false;
    }
    return !packet.network.get();
}

// Reject fragments and unsupported extension chains before
// policy lookup: there must be no ambiguous transport selector.
bool valid_payload(u8 protocol, const u8* payload, usize bytes, bool ipv6) {
    if (protocol == transport::MINIOS_NET_SOCKET_TCP_PROTOCOL) {
        if (bytes < sizeof(transport::TcpHdr)) {
            return false;
        }
        const auto header = transport::header_bytes(payload[__builtin_offsetof(transport::TcpHdr, data_off)]);
        return header >= sizeof(transport::TcpHdr) && header <= bytes;
    }
    if (protocol == transport::MINIOS_NET_SOCKET_UDP_PROTOCOL) {
        if (bytes < sizeof(transport::UdpHdr)) {
            return false;
        }
        transport::UdpHdr udp{};
        memcpy(&udp, payload, sizeof(udp));
        return ntohs(udp.length) == bytes;
    }
    if (protocol == (ipv6 ? MINIOS_NET_FORWARD_ICMPV6_PROTOCOL : MINIOS_NET_FORWARD_ICMP_PROTOCOL)) {
        if (bytes < MINIOS_NET_FORWARD_SHORT_HEADER_BYTES) {
            return false;
        }
        return !ipv6 || payload[0] <= MINIOS_NET_FORWARD_ICMPV6_ECHO_REPLY;
    }
    // AH/ESP packets addressed elsewhere remain opaque. Only a previous
    // authenticated decapsulation can satisfy a required FWD template.
    if (protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
        if (bytes < MINIOS_NET_FORWARD_AH_FIXED_BYTES) {
            return false;
        }
        const auto length = (payload[1] + MINIOS_NET_FORWARD_AH_LENGTH_BIAS) * sizeof(u32);
        return length >= MINIOS_NET_FORWARD_AH_FIXED_BYTES && length <= bytes;
    }
    return protocol == MINIOS_NET_IPSEC_PROTOCOL_ESP && bytes >= MINIOS_NET_FORWARD_SHORT_HEADER_BYTES;
}

ForwardAction exception(u8 protocol, const u8* payload, bool expired) {
    if (protocol == MINIOS_NET_FORWARD_ICMP_PROTOCOL) {
        if (payload[0] != MINIOS_NET_FORWARD_ICMPV4_ECHO_REQUEST && payload[0] != 0) {
            return MINIOS_NET_FORWARD_ACTION_DROP;
        }
    }
    if (protocol == MINIOS_NET_FORWARD_ICMPV6_PROTOCOL && payload[0] < MINIOS_NET_FORWARD_ICMPV6_ECHO_REQUEST) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    return expired ? MINIOS_NET_FORWARD_ACTION_EXPIRED : MINIOS_NET_FORWARD_ACTION_TOO_BIG;
}

static_assert(MINIOS_NET_FORWARD_ETH_HEADER_BYTES + MINIOS_NET_FORWARD_MTU_BYTES <=
              SkBuff::MINIOS_NET_SKB_STORAGE_BYTES);
}  // namespace

bool local_ipv4_destination(u32 address) {
    if (address == MINIOS_NET_IPV4_LOCAL_ADDR || loopback4(address)) {
        return true;
    }
    if (address == UINT32_MAX || address == MINIOS_NET_FORWARD_IPV4_BROADCAST) {
        return true;
    }
    return (address & MINIOS_NET_FORWARD_IPV4_MULTICAST_MASK) == MINIOS_NET_FORWARD_IPV4_MULTICAST_START;
}

ForwardAction forward_ipv4(SkBuff& packet, bool enabled, u16& mtu_bytes) {
    mtu_bytes = MINIOS_NET_FORWARD_MTU_BYTES;
    if (!eligible(packet, enabled) || packet.len() < sizeof(Ipv4Hdr)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    Ipv4Hdr header{};
    memcpy(&header, packet.data, sizeof(header));
    if (header.ver_ihl != MINIOS_NET_FORWARD_IPV4_BASE_IHL || ntohs(header.total_len) != packet.len()) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    if ((ntohs(header.frag_off) & ~MINIOS_NET_FORWARD_IPV4_DF_MASK) || inet_checksum(&header, sizeof(header))) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    const auto src = ntohl(header.src_ip);
    const auto dst = ntohl(header.dst_ip);
    if (!routable4(src) || !routable4(dst)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    const auto* const payload = packet.data + sizeof(header);
    const auto bytes = packet.len() - sizeof(header);
    if (!valid_payload(header.proto, payload, bytes, false)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    const auto* const source = packet.data + __builtin_offsetof(Ipv4Hdr, src_ip);
    const auto* const destination = packet.data + __builtin_offsetof(Ipv4Hdr, dst_ip);
    if (!ipsec_forward_policy_allows(MINIOS_NET_IPSEC_FAMILY_IPV4, source, destination, header.proto, payload, bytes,
                                     packet)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    if (header.ttl <= 1 || packet.len() > MINIOS_NET_FORWARD_MTU_BYTES) {
        if (header.ttl > 1 && !(ntohs(header.frag_off) & MINIOS_NET_FORWARD_IPV4_DF_MASK)) {
            return MINIOS_NET_FORWARD_ACTION_DROP;
        }
        return exception(header.proto, payload, header.ttl <= 1);
    }
    --header.ttl;
    packet.pull(sizeof(header));
    IpsecTransit transit{reinterpret_cast<const u8*>(&header), MINIOS_NET_FORWARD_ETH_HEADER_BYTES, mtu_bytes};
    u32 outer_src = 0;
    u32 outer_dst = 0;
    u8 wire = 0;
    bool drop = false;
    if (!ipsec_outbound_prepare_ipv4(src, dst, header.proto, &packet, wire, drop, outer_src, outer_dst, &transit)) {
        if (transit.too_big && (ntohs(header.frag_off) & MINIOS_NET_FORWARD_IPV4_DF_MASK)) {
            packet.push(sizeof(header));
            mtu_bytes = static_cast<u16>(transit.mtu_bytes);
            return exception(header.proto, payload, false);
        }
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    if (drop || !routable4(outer_dst)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    auto* const output = packet.push(sizeof(header));
    if (!output || packet.len() > MINIOS_NET_FORWARD_MTU_BYTES) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    if (transit.tunneled) {
        header.ttl = MINIOS_NET_FORWARD_OUTER_HOPS;
        header.frag_off = htons(MINIOS_NET_FORWARD_IPV4_DF_MASK);
        header.id = 0;
    }
    header.total_len = htons(static_cast<u16>(packet.len()));
    header.proto = wire;
    header.src_ip = htonl(outer_src);
    header.dst_ip = htonl(outer_dst);
    header.checksum = 0;
    header.checksum = htons(inet_checksum(&header, sizeof(header)));
    memcpy(output, &header, sizeof(header));
    if (transit.added_ah && !ipsec_outbound_finish_ah_ipv4(output, &packet)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    return MINIOS_NET_FORWARD_ACTION_SEND;
}

namespace {
bool valid_ipv6_transit(const SkBuff& packet, const Ipv6Hdr& header) {
    if ((ntohl(header.version_flow) & MINIOS_NET_FORWARD_IPV6_VERSION_MASK) != MINIOS_NET_FORWARD_IPV6_VERSION_VALUE) {
        return false;
    }
    if (!routable6(header.src)) {
        return false;
    }
    const auto* const payload = packet.data + sizeof(header);
    const auto bytes = packet.len() - sizeof(header);
    return ntohs(header.payload_len) == bytes && valid_payload(header.next_header, payload, bytes, true);
}

bool ipv6_egress_allowed(const Ipv6Hdr& original, const IpsecTransit& transit, const u8* src, const u8* dst) {
    if (!ipv6_addr_is_multicast(original.dst)) {
        return routable6(dst);
    }
    if (transit.from_tunnel) {
        return !transit.tunneled && !memcmp(dst, original.dst, sizeof(original.dst));
    }
    if (!transit.tunneled || !ipv6_local_address_matches(src)) {
        return false;
    }
    return routable6(dst);
}

ForwardAction build_ipv6_egress(SkBuff& packet, Ipv6Hdr header, bool from_tunnel, u16& mtu_bytes) {
    --header.hop_limit;
    const auto* const payload = packet.data + sizeof(header);
    packet.pull(sizeof(header));
    IpsecTransit transit{reinterpret_cast<const u8*>(&header), MINIOS_NET_FORWARD_ETH_HEADER_BYTES, mtu_bytes};
    transit.from_tunnel = from_tunnel;
    u8 outer_src[MINIOS_NET_FORWARD_IPV6_ADDRESS_BYTES]{};
    u8 outer_dst[MINIOS_NET_FORWARD_IPV6_ADDRESS_BYTES]{};
    u8 wire = 0;
    bool drop = false;
    if (!ipsec_outbound_prepare(header.src, header.dst, header.next_header, &packet, wire, drop, outer_src, outer_dst,
                                &transit)) {
        if (transit.too_big) {
            packet.push(sizeof(header));
            mtu_bytes = static_cast<u16>(transit.mtu_bytes);
            return exception(header.next_header, payload, false);
        }
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    if (drop || !ipv6_egress_allowed(header, transit, outer_src, outer_dst)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    header.payload_len = htons(static_cast<u16>(packet.len()));
    auto* const output = packet.push(sizeof(header));
    if (!output || packet.len() > MINIOS_NET_FORWARD_MTU_BYTES) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    if (transit.tunneled) {
        header.hop_limit = MINIOS_NET_FORWARD_OUTER_HOPS;
        header.version_flow = htonl(MINIOS_NET_FORWARD_IPV6_VERSION_VALUE);
    }
    header.next_header = wire;
    memcpy(header.src, outer_src, sizeof(header.src));
    memcpy(header.dst, outer_dst, sizeof(header.dst));
    memcpy(output, &header, sizeof(header));
    if (transit.added_ah && !ipsec_outbound_finish_ah(output, &packet)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    return MINIOS_NET_FORWARD_ACTION_SEND;
}

bool global_udp_group(const Ipv6Hdr& header) {
    constexpr u8 MINIOS_NET_FORWARD_IPV6_GLOBAL_SCOPE = 0x0e;
    constexpr u8 MINIOS_NET_FORWARD_IPV6_TRANSIENT_SCOPE = 0x1e;
    constexpr u8 MINIOS_NET_FORWARD_IPV6_PREFIX_SCOPE = 0x3e;
    if (header.next_header != transport::MINIOS_NET_SOCKET_UDP_PROTOCOL || !ipv6_addr_is_multicast(header.dst)) {
        return false;
    }
    const auto scope = header.dst[1];
    if (scope == MINIOS_NET_FORWARD_IPV6_GLOBAL_SCOPE || scope == MINIOS_NET_FORWARD_IPV6_TRANSIENT_SCOPE) {
        return true;
    }
    return scope == MINIOS_NET_FORWARD_IPV6_PREFIX_SCOPE;
}

bool multicast_ingress_allowed(const SkBuff& original, bool source_on_link) {
    if (original.network.get() || original.len() < sizeof(Ipv6Hdr)) {
        return false;
    }
    if (original.len() > MINIOS_NET_FORWARD_MTU_BYTES) {
        return false;
    }
    if (source_on_link) {
        return original.multicast_ingress && !original.ipsec_layer_count;
    }
    return original.unicast_ingress && original.ipsec_tunnel_depth == 1;
}
}  // namespace

ForwardAction forward_ipv6(SkBuff& packet, bool enabled, u16& mtu_bytes) {
    mtu_bytes = MINIOS_NET_FORWARD_MTU_BYTES;
    if (!eligible(packet, enabled) || packet.len() < sizeof(Ipv6Hdr)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    Ipv6Hdr header{};
    memcpy(&header, packet.data, sizeof(header));
    if (!valid_ipv6_transit(packet, header) || !routable6(header.dst)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    const auto* const payload = packet.data + sizeof(header);
    const auto bytes = packet.len() - sizeof(header);
    if (!ipsec_forward_policy_allows(MINIOS_NET_IPSEC_FAMILY_IPV6, header.src, header.dst, header.next_header, payload,
                                     bytes, packet)) {
        return MINIOS_NET_FORWARD_ACTION_DROP;
    }
    if (header.hop_limit <= 1 || packet.len() > MINIOS_NET_FORWARD_MTU_BYTES) {
        return exception(header.next_header, payload, header.hop_limit <= 1);
    }
    return build_ipv6_egress(packet, header, false, mtu_bytes);
}

SkBuff* forward_ipv6_multicast(const SkBuff& original, bool source_on_link) {
    if (!multicast_ingress_allowed(original, source_on_link)) {
        return nullptr;
    }
    Ipv6Hdr header{};
    memcpy(&header, original.data, sizeof(header));
    if (header.hop_limit <= 1 || !global_udp_group(header)) {
        return nullptr;
    }
    if (!valid_ipv6_transit(original, header)) {
        return nullptr;
    }
    const auto* const payload = original.data + sizeof(header);
    const auto bytes = original.len() - sizeof(header);
    transport::UdpHdr udp{};
    memcpy(&udp, payload, sizeof(udp));
    if (!udp.checksum || ipv6_transport_checksum(header.next_header, header.src, header.dst, payload, bytes)) {
        return nullptr;
    }
    if (!ipsec_forward_policy_allows(MINIOS_NET_IPSEC_FAMILY_IPV6, header.src, header.dst, header.next_header, payload,
                                     bytes, original)) {
        return nullptr;
    }
    // Local sockets still need the original datagram and its IN decision.
    // Clone only after reverse-path, scope, checksum and FWD admission.
    lib::ScopedOwner<SkBuff, SkBuff::free> copy(SkBuff::alloc(MINIOS_NET_FORWARD_ETH_HEADER_BYTES));
    if (!copy) {
        return nullptr;
    }
    if (!copy->put_bytes(original.data, original.len())) {
        return nullptr;
    }
    copy->mark = original.mark;
    copy->multicast_ingress = original.multicast_ingress;
    u16 mtu_bytes = MINIOS_NET_FORWARD_MTU_BYTES;
    const auto result = build_ipv6_egress(*copy, header, !source_on_link, mtu_bytes);
    if (result != MINIOS_NET_FORWARD_ACTION_SEND) {
        return nullptr;
    }
    return copy.release();
}
}  // namespace net::detail
