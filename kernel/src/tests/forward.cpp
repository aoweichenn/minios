#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <net/detail/forward.hpp>
#include <net/detail/transport.hpp>
#include <net/ipsec.hpp>
#include <net/net.hpp>
#include <tests/boot.hpp>

namespace tests {
namespace {
using namespace net;
using namespace net::detail;
using enum ForwardAction;
using Packet = lib::ScopedOwner<SkBuff, SkBuff::free>;

constexpr u8 MINIOS_TEST_FORWARD_INITIAL_HOPS = 9;
constexpr u16 MINIOS_TEST_FORWARD_SOURCE_PORT = 4192;
constexpr u16 MINIOS_TEST_FORWARD_DESTINATION_PORT = 5192;
constexpr u32 MINIOS_TEST_FORWARD_IPV4_SOURCE = make_ipv4(192, 0, 2, 9);
constexpr u32 MINIOS_TEST_FORWARD_IPV4_DESTINATION = make_ipv4(198, 51, 100, 7);
constexpr u8 MINIOS_TEST_FORWARD_IPV4_HEADER = 0x45;
constexpr u16 MINIOS_TEST_FORWARD_IPV4_ID = 0x1234;
constexpr u16 MINIOS_TEST_FORWARD_IPV4_DF = 0x4000;
constexpr u16 MINIOS_TEST_FORWARD_IPV4_MORE = 0x2000;
constexpr u32 MINIOS_TEST_FORWARD_IPV6_FLOW = 0x6a501234;
constexpr u8 MINIOS_TEST_FORWARD_IPV6_SOURCE[] = {0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
constexpr u8 MINIOS_TEST_FORWARD_IPV6_DESTINATION[] = {0x20, 1, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
constexpr u8 MINIOS_TEST_FORWARD_IPV6_FRAGMENT = 44;
constexpr u8 MINIOS_TEST_FORWARD_IPV6_MULTICAST = 0xff;
constexpr u8 MINIOS_TEST_FORWARD_IPV6_LINK_LOCAL[] = {0xfe, 0x80};
constexpr u16 MINIOS_TEST_FORWARD_DATA_BYTES = 27;
constexpr u8 MINIOS_TEST_FORWARD_UDP_PROTOCOL = transport::MINIOS_NET_SOCKET_UDP_PROTOCOL;

void make_datagram(SkBuff& packet, bool ipv6, u8 hops = MINIOS_TEST_FORWARD_INITIAL_HOPS,
                   usize bytes = MINIOS_TEST_FORWARD_DATA_BYTES) {
    packet.data = packet.storage + MINIOS_NET_FORWARD_ETH_HEADER_BYTES;
    packet.tail = packet.data;
    packet.unicast_ingress = true;
    const auto header_bytes = ipv6 ? sizeof(Ipv6Hdr) : sizeof(Ipv4Hdr);
    auto* const header = packet.put(header_bytes);
    auto* const payload = packet.put(bytes);
    KASSERT(header && payload, "allocate transit datagram");
    memset(payload, 0, bytes);
    transport::UdpHdr udp{htons(MINIOS_TEST_FORWARD_SOURCE_PORT), htons(MINIOS_TEST_FORWARD_DESTINATION_PORT),
                          htons(static_cast<u16>(bytes)), 0};
    memcpy(payload, &udp, sizeof(udp));
    if (ipv6) {
        Ipv6Hdr ip{};
        ip.version_flow = htonl(MINIOS_TEST_FORWARD_IPV6_FLOW);
        ip.payload_len = udp.length;
        ip.next_header = MINIOS_TEST_FORWARD_UDP_PROTOCOL;
        ip.hop_limit = hops;
        memcpy(ip.src, MINIOS_TEST_FORWARD_IPV6_SOURCE, sizeof(ip.src));
        memcpy(ip.dst, MINIOS_TEST_FORWARD_IPV6_DESTINATION, sizeof(ip.dst));
        udp.checksum = htons(ipv6_transport_checksum(ip.next_header, ip.src, ip.dst, payload, bytes));
        memcpy(payload, &udp, sizeof(udp));
        memcpy(header, &ip, sizeof(ip));
        return;
    }
    Ipv4Hdr ip{};
    ip.ver_ihl = MINIOS_TEST_FORWARD_IPV4_HEADER;
    ip.total_len = htons(static_cast<u16>(packet.len()));
    ip.id = htons(MINIOS_TEST_FORWARD_IPV4_ID);
    ip.frag_off = htons(MINIOS_TEST_FORWARD_IPV4_DF);
    ip.ttl = hops;
    ip.proto = MINIOS_TEST_FORWARD_UDP_PROTOCOL;
    ip.src_ip = htonl(MINIOS_TEST_FORWARD_IPV4_SOURCE);
    ip.dst_ip = htonl(MINIOS_TEST_FORWARD_IPV4_DESTINATION);
    ip.checksum = htons(inet_checksum(&ip, sizeof(ip)));
    memcpy(header, &ip, sizeof(ip));
}

void check_ipv4_router() {
    Packet packet(SkBuff::alloc(0));
    KASSERT(packet, "allocate IPv4 transit test");
    u16 mtu = 0;
    make_datagram(*packet, false);
    KASSERT(forward_ipv4(*packet, false, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "IPv4 forwarding disabled");
    packet->unicast_ingress = false;
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "non-unicast ingress");
    packet->unicast_ingress = true;
    auto* const ns = proc::container::create_net_ns("transit");
    KASSERT(ns, "create private forwarding namespace");
    packet->network = NetworkRef(ns);
    proc::container::put_net_ns(ns);
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "private namespace egress");
    packet->network = NetworkRef{};
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_SEND, "IPv4 forwarding");
    auto* const ip = reinterpret_cast<Ipv4Hdr*>(packet->data);
    KASSERT(ip->ttl == MINIOS_TEST_FORWARD_INITIAL_HOPS - 1, "IPv4 hop count");
    KASSERT(ntohl(ip->src_ip) == MINIOS_TEST_FORWARD_IPV4_SOURCE, "IPv4 source changed");
    KASSERT(ntohl(ip->dst_ip) == MINIOS_TEST_FORWARD_IPV4_DESTINATION, "IPv4 destination changed");
    KASSERT(!inet_checksum(ip, sizeof(*ip)), "IPv4 forwarding checksum");
    ip->checksum ^= 1;
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "IPv4 invalid checksum");
    ip->frag_off = htons(MINIOS_TEST_FORWARD_IPV4_MORE);
    ip->checksum = 0;
    ip->checksum = htons(inet_checksum(ip, sizeof(*ip)));
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "IPv4 fragment");
    make_datagram(*packet, false, 1);
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_EXPIRED, "IPv4 TTL expired");
    KASSERT(ip->ttl == 1 && !inet_checksum(ip, sizeof(*ip)), "IPv4 ICMP quote changed");
    KASSERT(local_ipv4_destination(MINIOS_NET_IPV4_LOCAL_ADDR), "local IPv4 delivery");
    KASSERT(local_ipv4_destination(UINT32_MAX), "IPv4 broadcast delivery");
    KASSERT(!local_ipv4_destination(MINIOS_TEST_FORWARD_IPV4_DESTINATION), "nonlocal IPv4 delivery");
}

void check_ipv6_router() {
    Packet packet(SkBuff::alloc(0));
    KASSERT(packet, "allocate IPv6 transit test");
    u16 mtu = 0;
    make_datagram(*packet, true);
    KASSERT(forward_ipv6(*packet, false, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "IPv6 forwarding disabled");
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_SEND, "IPv6 forwarding");
    auto* const ip = reinterpret_cast<Ipv6Hdr*>(packet->data);
    KASSERT(ip->hop_limit == MINIOS_TEST_FORWARD_INITIAL_HOPS - 1, "IPv6 hop count");
    KASSERT(ntohl(ip->version_flow) == MINIOS_TEST_FORWARD_IPV6_FLOW, "IPv6 flow label changed");
    KASSERT(!memcmp(ip->src, MINIOS_TEST_FORWARD_IPV6_SOURCE, sizeof(ip->src)), "IPv6 source changed");
    KASSERT(!memcmp(ip->dst, MINIOS_TEST_FORWARD_IPV6_DESTINATION, sizeof(ip->dst)), "IPv6 destination changed");
    KASSERT(!ipv6_transport_checksum(ip->next_header, ip->src, ip->dst, packet->data + sizeof(*ip),
                                     ntohs(ip->payload_len)),
            "IPv6 UDP payload changed");
    ip->next_header = MINIOS_TEST_FORWARD_IPV6_FRAGMENT;
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "IPv6 fragment");
    ip->next_header = MINIOS_TEST_FORWARD_UDP_PROTOCOL;
    ip->dst[0] = MINIOS_TEST_FORWARD_IPV6_MULTICAST;
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "IPv6 multicast on unicast path");
    make_datagram(*packet, true, 1);
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_EXPIRED, "IPv6 hop limit expired");
    memcpy(ip->src, MINIOS_TEST_FORWARD_IPV6_LINK_LOCAL, sizeof(MINIOS_TEST_FORWARD_IPV6_LINK_LOCAL));
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "IPv6 link-local source");
    make_datagram(*packet, true, MINIOS_TEST_FORWARD_INITIAL_HOPS, MINIOS_NET_FORWARD_MTU_BYTES + 1 - sizeof(*ip));
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_TOO_BIG, "IPv6 MTU limit");
    KASSERT(mtu == MINIOS_NET_FORWARD_MTU_BYTES && packet->len() == mtu + 1U, "IPv6 packet-too-big quote");
}

void check_forward_policy() {
    Packet packet(SkBuff::alloc(0));
    KASSERT(packet, "allocate FWD selector test");
    make_datagram(*packet, true);
    u16 mtu = 0;
    ipsec_set_default_policy(false, true, false);
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "FWD default deny");
    KASSERT(ipsec_inbound_policy_allows(MINIOS_TEST_FORWARD_IPV6_SOURCE, MINIOS_TEST_FORWARD_IPV6_DESTINATION,
                                        MINIOS_TEST_FORWARD_UDP_PROTOCOL, packet->data + sizeof(Ipv6Hdr),
                                        MINIOS_TEST_FORWARD_DATA_BYTES, packet.get()),
            "FWD default leaked to IN");
    IpsecPolicySnapshot policy{};
    policy.used = true;
    policy.family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    policy.protocol = MINIOS_TEST_FORWARD_UDP_PROTOCOL;
    policy.destination_port = MINIOS_TEST_FORWARD_DESTINATION_PORT;
    policy.action = MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW;
    policy.direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_BOTH;
    usize slot = 0;
    KASSERT(!ipsec_store_policy(policy, false, slot), "install BOTH policy");
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "BOTH matched FWD");
    KASSERT(ipsec_delete_policy_slot(slot), "remove BOTH policy");
    policy.direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD;
    KASSERT(!ipsec_store_policy(policy, false, slot), "install IPv6 FWD allow");
    auto* const udp = reinterpret_cast<transport::UdpHdr*>(packet->data + sizeof(Ipv6Hdr));
    udp->dst_port = htons(MINIOS_TEST_FORWARD_DESTINATION_PORT + 1);
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "FWD port mismatch");
    udp->dst_port = htons(MINIOS_TEST_FORWARD_DESTINATION_PORT);
    ipsec_set_default_policy(true, true, false);
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_SEND, "FWD allow independent of IN");
    KASSERT(ipsec_policy_snapshot(slot, policy), "read FWD accounting");
    KASSERT(policy.current_packets == 1 && policy.current_bytes == MINIOS_TEST_FORWARD_DATA_BYTES, "FWD accounting");
    policy.action = MINIOS_NET_IPSEC_POLICY_ACTION_BLOCK;
    KASSERT(!ipsec_store_policy(policy, true, slot), "replace FWD action");
    ipsec_set_default_policy(false, false, false);
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "explicit FWD block");
    KASSERT(ipsec_delete_policy_slot(slot), "remove FWD block");
    ipsec_set_default_policy(false, false, true);
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "OUT veto after FWD");
    ipsec_set_default_policy(false, false, false);
}

void check_forward_tunnel() {
    constexpr u32 MINIOS_TEST_FORWARD_TUNNEL_SOURCE = htonl(make_ipv4(203, 0, 113, 1));
    constexpr u32 MINIOS_TEST_FORWARD_TUNNEL_DESTINATION = htonl(make_ipv4(203, 0, 113, 2));
    constexpr u32 MINIOS_TEST_FORWARD_TUNNEL_SPI = 0x1200;
    constexpr u32 MINIOS_TEST_FORWARD_TUNNEL_REQID = 42;
    constexpr IpsecMark MINIOS_TEST_FORWARD_TUNNEL_MARK{0x70, 0xf0};
    constexpr u8 MINIOS_TEST_FORWARD_TUNNEL_ICV_BYTES = 12;
    constexpr usize MINIOS_TEST_FORWARD_TUNNEL_AH_BYTES = 12 + MINIOS_TEST_FORWARD_TUNNEL_ICV_BYTES;
    constexpr u8 MINIOS_TEST_FORWARD_TUNNEL_INNER_PROTOCOL = 4;
    IpsecStateSnapshot state{};
    state.used = true;
    state.family = MINIOS_NET_IPSEC_FAMILY_IPV4;
    state.protocol = MINIOS_NET_IPSEC_PROTOCOL_AH;
    state.spi = MINIOS_TEST_FORWARD_TUNNEL_SPI;
    state.reqid = MINIOS_TEST_FORWARD_TUNNEL_REQID;
    state.set_mark = MINIOS_TEST_FORWARD_TUNNEL_MARK;
    state.mode = MINIOS_NET_IPSEC_MODE_TUNNEL;
    state.auth_key_length = MINIOS_NET_IPSEC_AUTH_HMAC_SHA256_BYTES;
    state.auth_trunc_length = MINIOS_TEST_FORWARD_TUNNEL_ICV_BYTES;
    memcpy(state.source, &MINIOS_TEST_FORWARD_TUNNEL_SOURCE, sizeof(u32));
    memcpy(state.destination, &MINIOS_TEST_FORWARD_TUNNEL_DESTINATION, sizeof(u32));
    memcpy(state.tunnel_source, state.source, sizeof(state.source));
    memcpy(state.tunnel_destination, state.destination, sizeof(state.destination));
    KASSERT(!ipsec_add_state(state, false), "install transit AH state");
    IpsecPolicySnapshot policy{};
    policy.used = true;
    policy.family = state.family;
    policy.direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT;
    policy.protocol = MINIOS_TEST_FORWARD_UDP_PROTOCOL;
    policy.action = MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC;
    policy.template_count = 1;
    auto& tmpl = policy.templates[0];
    tmpl.mode = state.mode;
    tmpl.protocol = state.protocol;
    tmpl.spi = state.spi;
    tmpl.reqid = state.reqid;
    memcpy(tmpl.source, state.source, sizeof(tmpl.source));
    memcpy(tmpl.destination, state.destination, sizeof(tmpl.destination));
    usize slot = 0;
    KASSERT(!ipsec_store_policy(policy, false, slot), "install transit tunnel policy");
    Packet packet(SkBuff::alloc(0));
    KASSERT(packet, "allocate transit AH datagram");
    u16 mtu = 0;
    make_datagram(*packet, false, MINIOS_TEST_FORWARD_INITIAL_HOPS, MINIOS_NET_FORWARD_MTU_BYTES - sizeof(Ipv4Hdr));
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_TOO_BIG, "AH overhead exceeds MTU");
    KASSERT(mtu + sizeof(Ipv4Hdr) + MINIOS_TEST_FORWARD_TUNNEL_AH_BYTES == MINIOS_NET_FORWARD_MTU_BYTES,
            "AH effective inner MTU");
    KASSERT(packet->len() == MINIOS_NET_FORWARD_MTU_BYTES && !inet_checksum(packet->data, sizeof(Ipv4Hdr)),
            "AH path MTU quote corrupted");
    make_datagram(*packet, false);
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_SEND, "AH tunnel egress");
    KASSERT(packet->headroom() >= MINIOS_NET_FORWARD_ETH_HEADER_BYTES, "missing link headroom");
    const auto* const outer = packet->pull(sizeof(Ipv4Hdr));
    auto* borrowed = packet.get();
    u8 next = MINIOS_NET_IPSEC_PROTOCOL_AH;
    KASSERT(ipsec_inbound_ah_ipv4(borrowed, next, outer), "verify forwarded AH packet");
    KASSERT(packet->mark == MINIOS_TEST_FORWARD_TUNNEL_MARK.value, "missing authenticated packet mark");
    KASSERT(next == MINIOS_TEST_FORWARD_TUNNEL_INNER_PROTOCOL, "AH tunnel protocol");
    ++packet->ipsec_tunnel_depth;
    const auto* const inner = reinterpret_cast<const Ipv4Hdr*>(packet->data);
    KASSERT(inner->ttl == MINIOS_TEST_FORWARD_INITIAL_HOPS - 1 && !inet_checksum(inner, sizeof(*inner)),
            "inner TTL and checksum");
    KASSERT(ntohs(inner->id) == MINIOS_TEST_FORWARD_IPV4_ID, "inner IPv4 identity changed");
    KASSERT(ipsec_delete_policy_slot(slot), "remove transit tunnel policy");
    policy.direction = MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD;
    policy.mark = MINIOS_TEST_FORWARD_TUNNEL_MARK;
    ipsec_set_default_policy(false, true, false);
    ++tmpl.reqid;
    KASSERT(!ipsec_store_policy(policy, false, slot), "install authenticated FWD policy");
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "FWD accepted wrong reqid");
    --tmpl.reqid;
    KASSERT(!ipsec_store_policy(policy, true, slot), "restore FWD reqid");
    packet->mark = 0;
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "FWD accepted wrong mark");
    packet->mark = MINIOS_TEST_FORWARD_TUNNEL_MARK.value;
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_SEND, "authenticated FWD");
    KASSERT(!ipsec_add_state(state, true), "replace transit AH state");
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "FWD accepted retired SA");
    packet->ipsec_tunnel_depth = 0;
    packet->ipsec_layer_count = 0;
    KASSERT(forward_ipv4(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "FWD accepted plaintext");
    KASSERT(ipsec_delete_policy_slot(slot), "remove authenticated FWD policy");
    ipsec_set_default_policy(false, false, false);
    KASSERT(ipsec_delete_state(state.family, state.protocol, state.destination, state.spi), "remove transit AH state");
}
}  // namespace

void check_forwarding() {
    check_ipv4_router();
    check_ipv6_router();
    check_forward_policy();
    check_forward_tunnel();
    lib::kprintf("[phase7] IPv4 and IPv6 forwarding with IPsec: PASS\n");
}
}  // namespace tests
