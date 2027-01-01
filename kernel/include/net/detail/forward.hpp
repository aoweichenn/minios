#pragma once

#include <lib/types.hpp>

namespace net {
struct SkBuff;
namespace detail {
constexpr usize MINIOS_NET_FORWARD_MTU_BYTES = 1500;
constexpr usize MINIOS_NET_FORWARD_ETH_HEADER_BYTES = 14;
constexpr usize MINIOS_NET_FORWARD_IPV4_HEADER_BYTES = 20;
constexpr usize MINIOS_NET_FORWARD_IPV6_HEADER_BYTES = 40;
constexpr usize MINIOS_NET_FORWARD_IPV6_ADDRESS_BYTES = 16;

struct __attribute__((packed)) Ipv4Hdr {
    u8 ver_ihl;
    u8 tos;
    u16 total_len;
    u16 id;
    u16 frag_off;
    u8 ttl;
    u8 proto;
    u16 checksum;
    u32 src_ip;
    u32 dst_ip;
};
struct __attribute__((packed)) Ipv6Hdr {
    u32 version_flow;
    u16 payload_len;
    u8 next_header;
    u8 hop_limit;
    u8 src[MINIOS_NET_FORWARD_IPV6_ADDRESS_BYTES];
    u8 dst[MINIOS_NET_FORWARD_IPV6_ADDRESS_BYTES];
};
static_assert(sizeof(Ipv4Hdr) == MINIOS_NET_FORWARD_IPV4_HEADER_BYTES);
static_assert(sizeof(Ipv6Hdr) == MINIOS_NET_FORWARD_IPV6_HEADER_BYTES);

enum class ForwardAction : u8 {
    MINIOS_NET_FORWARD_ACTION_DROP,
    MINIOS_NET_FORWARD_ACTION_SEND,
    MINIOS_NET_FORWARD_ACTION_EXPIRED,
    MINIOS_NET_FORWARD_ACTION_TOO_BIG,
};

// Nonlocal unicast only. The caller owns an exclusively held, trimmed IP
// packet and retains ownership on every return. SEND contains a complete
// wire datagram. EXPIRED and TOO_BIG preserve the original for ICMP;
// TOO_BIG also reports the maximum original datagram size after IPsec.
// DROP can leave private scratch data in the packet. Bounded by one MTU
// and the SA/policy limits. These helpers never transmit or wait for ARP.
[[nodiscard]] ForwardAction forward_ipv4(SkBuff& packet, bool enabled, u16& mtu_bytes);
[[nodiscard]] ForwardAction forward_ipv6(SkBuff& packet, bool enabled, u16& mtu_bytes);
// Borrow a trimmed IPv6 datagram before local delivery. source_on_link
// is the reverse route from the current prefix table. On success the
// caller owns one complete packet; rejection or allocation failure
// leaves local delivery untouched. No multicast ICMP errors are sent.
[[nodiscard]] SkBuff* forward_ipv6_multicast(const SkBuff& original, bool source_on_link);
[[nodiscard]] bool local_ipv4_destination(u32 address);
}  // namespace detail
}  // namespace net
