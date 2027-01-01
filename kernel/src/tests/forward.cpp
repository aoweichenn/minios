#include <drivers/random.hpp>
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
constexpr u8 MINIOS_TEST_FORWARD_IPV6_GROUP[] = {0xff, 0x3e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 1};
constexpr u8 MINIOS_TEST_FORWARD_IPV6_LINK_GROUP[] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
constexpr u8 MINIOS_TEST_FORWARD_IPV6_FRAGMENT = 44;
constexpr u8 MINIOS_TEST_FORWARD_IPV6_MULTICAST = 0xff;
constexpr u8 MINIOS_TEST_FORWARD_IPV6_LINK_LOCAL[] = {0xfe, 0x80};
constexpr u16 MINIOS_TEST_FORWARD_DATA_BYTES = 27;
constexpr u8 MINIOS_TEST_FORWARD_UDP_PROTOCOL = transport::MINIOS_NET_SOCKET_UDP_PROTOCOL;

void make_datagram(SkBuff& packet, bool ipv6, u8 hops = MINIOS_TEST_FORWARD_INITIAL_HOPS,
                   usize bytes = MINIOS_TEST_FORWARD_DATA_BYTES, const u8* group = nullptr) {
    packet.data = packet.storage + MINIOS_NET_FORWARD_ETH_HEADER_BYTES;
    packet.tail = packet.data;
    packet.unicast_ingress = !group;
    packet.multicast_ingress = group != nullptr;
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
        memcpy(ip.dst, group ? group : MINIOS_TEST_FORWARD_IPV6_DESTINATION, sizeof(ip.dst));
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
void check_ctr_esp() {
    constexpr char MINIOS_TEST_FORWARD_CTR_COMMAND[] =
        "add esp 20010db8000200000000000000000001 00123456 00112233445566778899aabbccddeeff "
        "7691be035e5020a8ac6e618529f9a0dc00e0017b 128 ctr";
    constexpr u32 MINIOS_TEST_FORWARD_CTR_SPI = 0x123456;
    constexpr usize MINIOS_TEST_FORWARD_CTR_IV_BYTES = 8;
    constexpr usize MINIOS_TEST_FORWARD_CTR_HEADER_BYTES = 8;
    constexpr usize MINIOS_TEST_FORWARD_CTR_ICV_BYTES = 16;
    constexpr usize MINIOS_TEST_FORWARD_CTR_TRAILER_BYTES = 2;
    constexpr usize MINIOS_TEST_FORWARD_CTR_OVERHEAD =
        MINIOS_TEST_FORWARD_CTR_HEADER_BYTES + MINIOS_TEST_FORWARD_CTR_IV_BYTES + MINIOS_TEST_FORWARD_CTR_ICV_BYTES +
        MINIOS_TEST_FORWARD_CTR_TRAILER_BYTES;
    constexpr usize MINIOS_TEST_FORWARD_CTR_PAYLOAD_BYTES = 19;
    constexpr usize MINIOS_TEST_FORWARD_CTR_PADDING_BYTES = 3;
    constexpr usize MINIOS_TEST_FORWARD_CTR_WIRE_BYTES = MINIOS_TEST_FORWARD_CTR_OVERHEAD +
                                                         MINIOS_TEST_FORWARD_CTR_PAYLOAD_BYTES +
                                                         MINIOS_TEST_FORWARD_CTR_PADDING_BYTES;
    const auto install = [&] {
        return !ipsec_apply_config_text(MINIOS_TEST_FORWARD_CTR_COMMAND, sizeof(MINIOS_TEST_FORWARD_CTR_COMMAND) - 1);
    };
    const auto remove = [&] {
        return ipsec_delete_state(MINIOS_NET_IPSEC_FAMILY_IPV6, MINIOS_NET_IPSEC_PROTOCOL_ESP,
                                  MINIOS_TEST_FORWARD_IPV6_DESTINATION, MINIOS_TEST_FORWARD_CTR_SPI);
    };
    KASSERT(install(), "install RFC 3686 SA");
    Packet packet(SkBuff::alloc(0));
    KASSERT(packet, "allocate AES-CTR packet");
    u16 mtu = 0;
    make_datagram(*packet, true, MINIOS_TEST_FORWARD_INITIAL_HOPS, MINIOS_NET_FORWARD_MTU_BYTES - sizeof(Ipv6Hdr));
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_TOO_BIG, "CTR MTU rejection");
    KASSERT(mtu + MINIOS_TEST_FORWARD_CTR_OVERHEAD == MINIOS_NET_FORWARD_MTU_BYTES, "CTR effective MTU");
    // Repeat the first sequence number on each installation, so an IV
    // derived solely from the SA sequence would fail the comparison.
    KASSERT(remove() && install(), "restart CTR state after MTU probe");
    make_datagram(*packet, true, MINIOS_TEST_FORWARD_INITIAL_HOPS, MINIOS_TEST_FORWARD_CTR_PAYLOAD_BYTES);
    u8 probe = 0;
    if (!drivers::random::fill(&probe, 1)) {
        KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "unseeded CTR egress");
        KASSERT(remove(), "remove unseeded CTR state");
        return;
    }
    u8 original[MINIOS_TEST_FORWARD_CTR_PAYLOAD_BYTES]{};
    memcpy(original, packet->data + sizeof(Ipv6Hdr), sizeof(original));
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_SEND, "CTR egress");
    packet->pull(sizeof(Ipv6Hdr));
    KASSERT(packet->len() == MINIOS_TEST_FORWARD_CTR_WIRE_BYTES, "CTR wire length");
    memcpy(packet->dst_ip6, MINIOS_TEST_FORWARD_IPV6_DESTINATION, sizeof(packet->dst_ip6));
    u8 wire[MINIOS_TEST_FORWARD_CTR_WIRE_BYTES]{};
    memcpy(wire, packet->data, sizeof(wire));
    auto* borrowed = packet.get();
    auto next = MINIOS_NET_IPSEC_PROTOCOL_ESP;
    packet->data[MINIOS_TEST_FORWARD_CTR_HEADER_BYTES] ^= 1;
    KASSERT(!ipsec_inbound_esp(borrowed, next), "CTR accepted a modified IV");
    packet->data[MINIOS_TEST_FORWARD_CTR_HEADER_BYTES] ^= 1;
    KASSERT(!memcmp(packet->data, wire, sizeof(wire)), "CTR decrypted before authentication");
    KASSERT(ipsec_inbound_esp(borrowed, next), "CTR authentication and decryption");
    KASSERT(next == MINIOS_TEST_FORWARD_UDP_PROTOCOL && packet->len() == sizeof(original), "CTR trailer");
    KASSERT(!memcmp(packet->data, original, sizeof(original)), "CTR payload changed");
    memcpy(packet->data, wire, sizeof(wire));
    packet->tail = packet->data + sizeof(wire);
    next = MINIOS_NET_IPSEC_PROTOCOL_ESP;
    KASSERT(!ipsec_inbound_esp(borrowed, next), "CTR accepted a replay");
    KASSERT(remove() && install(), "replace CTR state");
    packet->ipsec_layer_count = 0;
    make_datagram(*packet, true, MINIOS_TEST_FORWARD_INITIAL_HOPS, MINIOS_TEST_FORWARD_CTR_PAYLOAD_BYTES);
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_SEND, "CTR egress after replacement");
    const auto* const iv = packet->data + sizeof(Ipv6Hdr) + MINIOS_TEST_FORWARD_CTR_HEADER_BYTES;
    KASSERT(memcmp(iv, wire + MINIOS_TEST_FORWARD_CTR_HEADER_BYTES, MINIOS_TEST_FORWARD_CTR_IV_BYTES),
            "CTR IV repeated after replacement");
    IpsecAeUpdate update{};
    update.mask = MINIOS_NET_IPSEC_AE_UPDATE_REPLAY;
    update.replay_oseq = UINT32_MAX;
    KASSERT(!ipsec_update_ae(MINIOS_NET_IPSEC_FAMILY_IPV6, MINIOS_NET_IPSEC_PROTOCOL_ESP,
                             MINIOS_TEST_FORWARD_IPV6_DESTINATION, MINIOS_TEST_FORWARD_CTR_SPI, {}, update),
            "set CTR sequence limit");
    make_datagram(*packet, true);
    KASSERT(forward_ipv6(*packet, true, mtu) == MINIOS_NET_FORWARD_ACTION_DROP, "CTR sequence wrapped");
    KASSERT(remove(), "remove CTR state");
}

void check_gcm_esp() {
    constexpr char MINIOS_TEST_FORWARD_GCM_COMMAND[] =
        "add esp 20010db8000200000000000000000001 00123457 - "
        "02bf391ee8ecb159b959617b0965279bf59b60a786d3e0fe0007bdfd 96 gcm esn";
    constexpr char MINIOS_TEST_FORWARD_GCM_MIXED[] =
        "add esp 20010db8000200000000000000000001 00123457 00112233445566778899aabbccddeeff "
        "02bf391ee8ecb159b959617b0965279bf59b60a786d3e0fe0007bdfd 96 gcm";
    constexpr u32 MINIOS_TEST_FORWARD_GCM_SPI = 0x123457;
    constexpr usize MINIOS_TEST_FORWARD_GCM_SEQUENCE_OFFSET = 4;
    constexpr usize MINIOS_TEST_FORWARD_GCM_WIRE_BYTES = 8 + 8 + 32 + 12;
    KASSERT(ipsec_apply_config_text(MINIOS_TEST_FORWARD_GCM_MIXED, sizeof(MINIOS_TEST_FORWARD_GCM_MIXED) - 1) ==
                MINIOS_NET_IPSEC_ERR_EINVAL,
            "GCM accepted an extra authentication key");
    KASSERT(!ipsec_apply_config_text(MINIOS_TEST_FORWARD_GCM_COMMAND, sizeof(MINIOS_TEST_FORWARD_GCM_COMMAND) - 1),
            "install GCM with ESN");
    IpsecAeUpdate update{};
    update.mask = MINIOS_NET_IPSEC_AE_UPDATE_REPLAY;
    update.replay_oseq = UINT32_MAX;
    update.replay_seq = UINT32_MAX;
    update.replay_bitmap = 1;
    KASSERT(!ipsec_update_ae(MINIOS_NET_IPSEC_FAMILY_IPV6, MINIOS_NET_IPSEC_PROTOCOL_ESP,
                             MINIOS_TEST_FORWARD_IPV6_DESTINATION, MINIOS_TEST_FORWARD_GCM_SPI, {}, update),
            "set GCM ESN rollover");
    Packet packet(SkBuff::alloc(0));
    KASSERT(packet, "allocate GCM test packet");
    make_datagram(*packet, true);
    u8 original[MINIOS_TEST_FORWARD_DATA_BYTES]{};
    memcpy(original, packet->data + sizeof(Ipv6Hdr), sizeof(original));
    u16 mtu = 0;
    u8 probe = 0;
    const auto seeded = drivers::random::fill(&probe, 1);
    const auto result = forward_ipv6(*packet, true, mtu);
    if (seeded) {
        KASSERT(result == MINIOS_NET_FORWARD_ACTION_SEND, "GCM ESN egress");
        packet->pull(sizeof(Ipv6Hdr));
        KASSERT(packet->len() == MINIOS_TEST_FORWARD_GCM_WIRE_BYTES, "GCM tag length");
        u32 low = 1;
        memcpy(&low, packet->data + MINIOS_TEST_FORWARD_GCM_SEQUENCE_OFFSET, sizeof(low));
        KASSERT(!low, "missing ESN rollover");
        memcpy(packet->dst_ip6, MINIOS_TEST_FORWARD_IPV6_DESTINATION, sizeof(packet->dst_ip6));
        auto* borrowed = packet.get();
        auto next = MINIOS_NET_IPSEC_PROTOCOL_ESP;
        packet->tail[-1] ^= 1;
        KASSERT(!ipsec_inbound_esp(borrowed, next), "GCM accepted a modified tag");
        packet->tail[-1] ^= 1;
        KASSERT(ipsec_inbound_esp(borrowed, next), "GCM ESN authentication");
        KASSERT(next == MINIOS_TEST_FORWARD_UDP_PROTOCOL && packet->len() == sizeof(original), "GCM trailer");
        KASSERT(!memcmp(original, packet->data, sizeof(original)), "GCM payload changed");
    } else {
        KASSERT(result == MINIOS_NET_FORWARD_ACTION_DROP, "unseeded GCM egress");
    }
    KASSERT(ipsec_delete_state(MINIOS_NET_IPSEC_FAMILY_IPV6, MINIOS_NET_IPSEC_PROTOCOL_ESP,
                               MINIOS_TEST_FORWARD_IPV6_DESTINATION, MINIOS_TEST_FORWARD_GCM_SPI),
            "remove GCM SA");
}

void group_policy(const IpsecStateSnapshot& sa, u8 direction, bool tunnel, bool replace, usize& slot) {
    constexpr u8 MINIOS_TEST_FORWARD_GROUP_HOST_BITS = 128;
    IpsecPolicySnapshot policy{};
    policy.used = true;
    policy.family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    policy.direction = direction;
    policy.protocol = MINIOS_TEST_FORWARD_UDP_PROTOCOL;
    policy.action = MINIOS_NET_IPSEC_POLICY_ACTION_ALLOW;
    policy.source_prefix = MINIOS_TEST_FORWARD_GROUP_HOST_BITS;
    policy.destination_prefix = MINIOS_TEST_FORWARD_GROUP_HOST_BITS;
    memcpy(policy.source, MINIOS_TEST_FORWARD_IPV6_SOURCE, sizeof(policy.source));
    memcpy(policy.destination, MINIOS_TEST_FORWARD_IPV6_GROUP, sizeof(policy.destination));
    if (tunnel) {
        policy.action = MINIOS_NET_IPSEC_POLICY_ACTION_IPSEC;
        policy.template_count = 1;
        auto& tmpl = policy.templates[0];
        tmpl.protocol = sa.protocol;
        tmpl.mode = sa.mode;
        tmpl.spi = sa.spi;
        memcpy(tmpl.source, sa.tunnel_source, sizeof(tmpl.source));
        memcpy(tmpl.destination, sa.tunnel_destination, sizeof(tmpl.destination));
    }
    KASSERT(!ipsec_store_policy(policy, replace, slot), "configure IPv6 multicast route");
}

void check_group_ingress(SkBuff& packet) {
    make_datagram(packet, true, MINIOS_TEST_FORWARD_INITIAL_HOPS, MINIOS_TEST_FORWARD_DATA_BYTES,
                  MINIOS_TEST_FORWARD_IPV6_LINK_GROUP);
    KASSERT(!forward_ipv6_multicast(packet, true), "link-local group crossed router");
    make_datagram(packet, true, 1, MINIOS_TEST_FORWARD_DATA_BYTES, MINIOS_TEST_FORWARD_IPV6_GROUP);
    KASSERT(!forward_ipv6_multicast(packet, true), "multicast hop limit exhausted");
    make_datagram(packet, true, MINIOS_TEST_FORWARD_INITIAL_HOPS, MINIOS_TEST_FORWARD_DATA_BYTES,
                  MINIOS_TEST_FORWARD_IPV6_GROUP);
    KASSERT(!forward_ipv6_multicast(packet, false), "multicast wrong reverse route");
    packet.tail[-1] ^= 1;
    KASSERT(!forward_ipv6_multicast(packet, true), "multicast UDP checksum");
    packet.tail[-1] ^= 1;
}

// Model the two routers in sequence. Each has one Ethernet port; the
// source is on-link at the first and behind the tunnel at the second.
void check_group_router() {
    constexpr u32 MINIOS_TEST_FORWARD_GROUP_SPI = 0x6801;
    constexpr u8 MINIOS_TEST_FORWARD_GROUP_ICV_BYTES = 12;
    constexpr u8 MINIOS_TEST_FORWARD_GROUP_INNER_PROTOCOL = 41;
    constexpr u8 MINIOS_TEST_FORWARD_GROUP_ROUTER_COUNT = 2;
    IpsecStateSnapshot sa{};
    sa.used = true;
    sa.family = MINIOS_NET_IPSEC_FAMILY_IPV6;
    sa.protocol = MINIOS_NET_IPSEC_PROTOCOL_AH;
    sa.spi = MINIOS_TEST_FORWARD_GROUP_SPI;
    sa.mode = MINIOS_NET_IPSEC_MODE_TUNNEL;
    sa.auth_key_length = MINIOS_NET_IPSEC_AUTH_HMAC_SHA256_BYTES;
    sa.auth_trunc_length = MINIOS_TEST_FORWARD_GROUP_ICV_BYTES;
    ipv6_local_address(sa.source);
    memcpy(sa.destination, MINIOS_TEST_FORWARD_IPV6_DESTINATION, sizeof(sa.destination));
    memcpy(sa.tunnel_source, sa.source, sizeof(sa.source));
    memcpy(sa.tunnel_destination, sa.destination, sizeof(sa.destination));
    KASSERT(!ipsec_add_state(sa, false), "install multicast tunnel");
    Packet original(SkBuff::alloc(0));
    KASSERT(original, "allocate multicast packet");
    make_datagram(*original, true, MINIOS_TEST_FORWARD_INITIAL_HOPS, MINIOS_TEST_FORWARD_DATA_BYTES,
                  MINIOS_TEST_FORWARD_IPV6_GROUP);
    KASSERT(!forward_ipv6_multicast(*original, true), "multicast default allow created a route");
    usize fwd = 0;
    usize out = 0;
    group_policy(sa, MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD, false, false, fwd);
    KASSERT(!forward_ipv6_multicast(*original, true), "missing multicast egress");
    group_policy(sa, MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT, false, false, out);
    KASSERT(!forward_ipv6_multicast(*original, true), "multicast reflected onto ingress link");
    group_policy(sa, MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT, true, true, out);
    check_group_ingress(*original);
    Packet tunnel(forward_ipv6_multicast(*original, true));
    KASSERT(tunnel, "IPv6 group did not enter tunnel");
    const auto* const local = reinterpret_cast<const Ipv6Hdr*>(original->data);
    KASSERT(local->hop_limit == MINIOS_TEST_FORWARD_INITIAL_HOPS, "multicast local delivery changed");
    const auto* const outer = tunnel->pull(sizeof(Ipv6Hdr));
    KASSERT(outer, "missing multicast tunnel header");
    auto* borrowed = tunnel.get();
    u8 next = 0;
    tunnel->unicast_ingress = true;
    tunnel->multicast_ingress = false;
    KASSERT(ipsec_inbound_ah(borrowed, next, outer), "authenticate multicast tunnel");
    KASSERT(next == MINIOS_TEST_FORWARD_GROUP_INNER_PROTOCOL, "multicast tunnel protocol");
    ++tunnel->ipsec_tunnel_depth;
    KASSERT(!forward_ipv6_multicast(*tunnel, false), "unprotected multicast FWD policy accepted tunnel traffic");
    group_policy(sa, MINIOS_NET_IPSEC_POLICY_DIRECTION_FWD, true, true, fwd);
    KASSERT(!forward_ipv6_multicast(*tunnel, false), "multicast reflected into tunnel");
    group_policy(sa, MINIOS_NET_IPSEC_POLICY_DIRECTION_OUT, false, true, out);
    KASSERT(!forward_ipv6_multicast(*tunnel, true), "tunnel source also on local link");
    Packet delivered(forward_ipv6_multicast(*tunnel, false));
    KASSERT(delivered, "IPv6 group did not leave tunnel");
    const auto* const ip = reinterpret_cast<const Ipv6Hdr*>(delivered->data);
    KASSERT(ip->hop_limit == MINIOS_TEST_FORWARD_INITIAL_HOPS - MINIOS_TEST_FORWARD_GROUP_ROUTER_COUNT,
            "multicast router hop count");
    KASSERT(!memcmp(ip->dst, local->dst, sizeof(ip->dst)), "multicast group changed");
    KASSERT(!memcmp(ip->src, local->src, sizeof(ip->src)), "multicast sender changed");
    KASSERT(delivered->len() == original->len(), "multicast packet length changed");
    KASSERT(!memcmp(delivered->data + sizeof(*ip), original->data + sizeof(*ip), MINIOS_TEST_FORWARD_DATA_BYTES),
            "multicast UDP data changed");
    KASSERT(ipsec_delete_policy_slot(fwd), "delete multicast FWD policy");
    KASSERT(ipsec_delete_policy_slot(out), "delete multicast OUT policy");
    KASSERT(ipsec_delete_state(sa.family, sa.protocol, sa.destination, sa.spi), "remove multicast tunnel");
}
}  // namespace

void check_forwarding() {
    check_ipv4_router();
    check_ipv6_router();
    check_forward_policy();
    check_forward_tunnel();
    check_ctr_esp();
    check_gcm_esp();
    lib::kprintf("[phase7] IPv4 and IPv6 forwarding with IPsec: PASS\n");
    check_group_router();
    lib::kprintf("[phase7] IPv6 multicast across an authenticated tunnel: PASS\n");
}
}  // namespace tests
