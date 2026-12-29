#include <arch/timer.hpp>
#include <drivers/virtio_net.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace net {

namespace {

constexpr u16 MINIOS_NET_ETH_IPV4_TYPE = 0x0800;
constexpr u16 MINIOS_NET_ETH_ARP_TYPE = 0x0806;

constexpr u8 MINIOS_NET_IP_ICMP_PROTOCOL = 1;
constexpr u8 MINIOS_NET_IP_TCP_PROTOCOL = 6;
constexpr u8 MINIOS_NET_IP_UDP_PROTOCOL = 17;

struct __attribute__((packed)) EthHdr {
    u8 dst[6];
    u8 src[6];
    u16 ethertype;
};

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

constexpr usize MINIOS_NET_ARP_TABLE_ENTRIES = 16;

sync::IrqSpinLock g_arp_lock;
ArpEntry g_arp_table[MINIOS_NET_ARP_TABLE_ENTRIES];
u8 g_local_mac[6]{};
lib::Atomic<u16> g_ip_id{1};

// Ping reply rendezvous
sched::WaitQueueHead g_ping_wq;
lib::Atomic<u16> g_ping_reply_seq{0};
lib::Atomic<u64> g_ping_reply_tick{0};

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
}

bool arp_lookup(u32 ip, u8 out_mac[6]) {
    sync::IrqLockGuard g(g_arp_lock);
    for (usize i = 0; i < MINIOS_NET_ARP_TABLE_ENTRIES; ++i) {
        if (g_arp_table[i].valid && g_arp_table[i].ip == ip) {
            memcpy(out_mac, g_arp_table[i].mac, 6);
            return true;
        }
    }
    return false;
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

    drivers::virtio_net::send_frame(skb->data, skb->len());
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

    arp_update(spa, arp->sha);

    if (oper == 1 && tpa == MINIOS_NET_IPV4_LOCAL_ADDR) {
        // Send ARP Reply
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
            drivers::virtio_net::send_frame(rep->data, rep->len());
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
    if (hdr->type == 0) {
        // Echo Reply!
        g_ping_reply_tick.store(arch::timer::ticks(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        g_ping_reply_seq.store(ntohs(hdr->seq), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        g_ping_wq.wake_all();
    } else if (hdr->type == 8) {
        // Echo Request -> bounce back Echo Reply
        hdr->type = 0;
        hdr->checksum = 0;
        hdr->checksum = htons(inet_checksum(skb->data, skb->len()));
        ipv4_send(src_ip, MINIOS_NET_IP_ICMP_PROTOCOL, skb);
        return;
    }
    SkBuff::free(skb);
}

void ipv4_input(SkBuff* skb) {
    if (skb->len() < sizeof(Ipv4Hdr)) {
        SkBuff::free(skb);
        return;
    }
    auto* ip = reinterpret_cast<const Ipv4Hdr*>(skb->data);
    usize ihl = static_cast<usize>(ip->ver_ihl & 0x0FU) * 4ULL;
    u16 total_len = ntohs(ip->total_len);
    if (ihl < sizeof(Ipv4Hdr)) {
        SkBuff::free(skb);
        return;
    }
    if (total_len < ihl || total_len > skb->len()) {
        SkBuff::free(skb);
        return;
    }

    // Trim any Ethernet padding beyond IPv4 total_len
    skb->tail = skb->data + total_len;
    u32 src_ip = ntohl(ip->src_ip);
    u32 dst_ip = ntohl(ip->dst_ip);
    u8 proto = ip->proto;
    skb->pull(ihl);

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

void eth_input(SkBuff* skb) {
    if (skb->len() < sizeof(EthHdr)) {
        SkBuff::free(skb);
        return;
    }
    auto* eth = reinterpret_cast<const EthHdr*>(skb->data);
    u16 etype = ntohs(eth->ethertype);
    skb->pull(sizeof(EthHdr));

    if (etype == MINIOS_NET_ETH_ARP_TYPE) {
        arp_input(skb);
    } else if (etype == MINIOS_NET_ETH_IPV4_TYPE) {
        ipv4_input(skb);
    } else {
        SkBuff::free(skb);
    }
}

void net_rx_thread(void*) {
    for (;;) {
        poll_rx();
        sched::sleep_ticks(1);
    }
}

}  // namespace

void init() {
    g_ping_wq.init();
    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf("[net] Initializing Network Stack (SkBuff / ARP / IPv4 / ICMP / UDP / TCP)\n");
    lib::kprintf("------------------------------------------------------------\n");

    if (drivers::virtio_net::init()) {
        drivers::virtio_net::get_mac(g_local_mac);
        sched::kthread_create("net-rx", net_rx_thread, nullptr, sched::MINIOS_SCHED_TASK_NICE0_WEIGHT);
    }
    lib::kprintf("[net] Interfaces: lo=127.0.0.1, eth0=10.0.2.15 (gw=10.0.2.2, virtio=%s)\n",
                 drivers::virtio_net::is_available() ? "up" : "off");
}

void poll_rx() {
    if (!drivers::virtio_net::is_available()) {
        return;
    }
    for (i32 budget = 0; budget < 16; ++budget) {
        SkBuff* skb = SkBuff::alloc(0);
        if (!skb) {
            break;
        }
        usize n = drivers::virtio_net::recv_frame(skb->storage, SkBuff::MINIOS_NET_SKB_STORAGE_BYTES);
        if (n == 0) {
            SkBuff::free(skb);
            break;
        }
        skb->data = skb->storage;
        skb->tail = skb->storage + n;
        eth_input(skb);
    }
}

bool ipv4_send(u32 dst_ip, u8 proto, SkBuff* skb) {
    bool is_loopback = ((dst_ip >> 24) == 127) || (dst_ip == MINIOS_NET_IPV4_LOCAL_ADDR);
    u32 src_ip = is_loopback ? MINIOS_NET_IPV4_LOOPBACK_ADDR : MINIOS_NET_IPV4_LOCAL_ADDR;

    auto* ip = reinterpret_cast<Ipv4Hdr*>(skb->push(sizeof(Ipv4Hdr)));
    if (!ip) {
        SkBuff::free(skb);
        return false;
    }

    ip->ver_ihl = 0x45;
    ip->tos = 0;
    ip->total_len = htons(static_cast<u16>(skb->len()));
    ip->id = htons(g_ip_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER));
    ip->frag_off = htons(0x4000);  // DF
    ip->ttl = 64;
    ip->proto = proto;
    ip->checksum = 0;
    ip->src_ip = htonl(src_ip);
    ip->dst_ip = htonl(dst_ip);
    ip->checksum = htons(inet_checksum(ip, sizeof(Ipv4Hdr)));

    if (is_loopback) {
        // Direct loopback delivery straight into ipv4_input() (zero copies!)
        ipv4_input(skb);
        return true;
    }

    if (!drivers::virtio_net::is_available()) {
        SkBuff::free(skb);
        return false;
    }

    constexpr u32 MINIOS_NET_IPV4_SUBNET_MASK = 0xffffff00U;
    constexpr usize MINIOS_NET_ARP_REQUEST_LIMIT = 5;
    constexpr usize MINIOS_NET_ARP_POLL_LIMIT = 5;
    // Route off-subnet destinations via default gateway 10.0.2.2
    u32 next_hop =
        ((dst_ip & MINIOS_NET_IPV4_SUBNET_MASK) == (MINIOS_NET_IPV4_LOCAL_ADDR & MINIOS_NET_IPV4_SUBNET_MASK))
            ? dst_ip
            : MINIOS_NET_IPV4_GATEWAY_ADDR;
    u8 dst_mac[6]{};
    auto resolved = arp_lookup(next_hop, dst_mac);
    for (usize attempt = 0; attempt < MINIOS_NET_ARP_REQUEST_LIMIT && !resolved; ++attempt) {
        arp_send_request(next_hop);
        resolved = arp_lookup(next_hop, dst_mac);
        for (usize poll = 0; poll < MINIOS_NET_ARP_POLL_LIMIT && !resolved; ++poll) {
            poll_rx();
            sched::sleep_ticks(1);
            resolved = arp_lookup(next_hop, dst_mac);
        }
    }
    if (!resolved) {
        SkBuff::free(skb);
        return false;
    }

    auto* eth = reinterpret_cast<EthHdr*>(skb->push(sizeof(EthHdr)));
    if (!eth) {
        SkBuff::free(skb);
        return false;
    }
    memcpy(eth->dst, dst_mac, 6);
    memcpy(eth->src, g_local_mac, 6);
    eth->ethertype = htons(MINIOS_NET_ETH_IPV4_TYPE);

    bool ok = drivers::virtio_net::send_frame(skb->data, skb->len());
    SkBuff::free(skb);
    return ok;
}

i64 ping(u32 dst_ip, u16 seq, u64 timeout_ticks) {
    g_ping_reply_seq.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    u64 start_tick = arch::timer::ticks();

    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return -1;
    }

    auto* hdr = reinterpret_cast<IcmpHdr*>(skb->put(sizeof(IcmpHdr)));
    hdr->type = 8;  // Echo Request
    hdr->code = 0;
    hdr->checksum = 0;
    hdr->id = htons(0x1337);
    hdr->seq = htons(seq);
    const char* payload = "minios-icmp-ping";
    skb->put_bytes(payload, 16);
    hdr->checksum = htons(inet_checksum(skb->data, skb->len()));

    if (!ipv4_send(dst_ip, MINIOS_NET_IP_ICMP_PROTOCOL, skb)) {
        return -1;
    }

    u64 deadline = start_tick + timeout_ticks;
    while (g_ping_reply_seq.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) != seq &&
           arch::timer::ticks() < deadline) {
        poll_rx();
        sched::sleep_ticks(1);
    }

    if (g_ping_reply_seq.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == seq) {
        u64 end_tick = g_ping_reply_tick.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        return static_cast<i64>(end_tick >= start_tick ? end_tick - start_tick : 0);
    }
    return -1;
}

}  // namespace net
