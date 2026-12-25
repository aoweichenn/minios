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

constexpr u16 kEthPIpv4 = 0x0800;
constexpr u16 kEthPArp = 0x0806;

constexpr u8 kIpprotoIcmp = 1;
constexpr u8 kIpprotoTcp = 6;
constexpr u8 kIpprotoUdp = 17;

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

constexpr usize kArpTableSize = 16;

sync::IrqSpinLock g_arp_lock;
ArpEntry g_arp_table[kArpTableSize];
u8 g_local_mac[6]{};
lib::Atomic<u16> g_ip_id{1};

// Ping reply rendezvous
sched::WaitQueueHead g_ping_wq;
lib::Atomic<u16> g_ping_reply_seq{0};
lib::Atomic<u64> g_ping_reply_tick{0};

void arp_update(u32 ip, const u8 mac[6]) {
    sync::IrqLockGuard g(g_arp_lock);
    for (usize i = 0; i < kArpTableSize; ++i) {
        if (g_arp_table[i].valid && g_arp_table[i].ip == ip) {
            memcpy(g_arp_table[i].mac, mac, 6);
            return;
        }
    }
    for (usize i = 0; i < kArpTableSize; ++i) {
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
    for (usize i = 0; i < kArpTableSize; ++i) {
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
    arp->ptype = htons(kEthPIpv4);
    arp->hlen = 6;
    arp->plen = 4;
    arp->oper = htons(1);  // Request
    memcpy(arp->sha, g_local_mac, 6);
    arp->spa = htonl(kIpLocal);
    memset(arp->tha, 0, 6);
    arp->tpa = htonl(target_ip);

    auto* eth = reinterpret_cast<EthHdr*>(skb->push(sizeof(EthHdr)));
    memset(eth->dst, 0xFF, 6);
    memcpy(eth->src, g_local_mac, 6);
    eth->ethertype = htons(kEthPArp);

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

    if (oper == 1 && tpa == kIpLocal) {
        // Send ARP Reply
        SkBuff* rep = SkBuff::alloc();
        if (rep) {
            auto* r = reinterpret_cast<ArpPkt*>(rep->put(sizeof(ArpPkt)));
            r->htype = htons(1);
            r->ptype = htons(kEthPIpv4);
            r->hlen = 6;
            r->plen = 4;
            r->oper = htons(2);  // Reply
            memcpy(r->sha, g_local_mac, 6);
            r->spa = htonl(kIpLocal);
            memcpy(r->tha, arp->sha, 6);
            r->tpa = htonl(spa);

            auto* eth = reinterpret_cast<EthHdr*>(rep->push(sizeof(EthHdr)));
            memcpy(eth->dst, arp->sha, 6);
            memcpy(eth->src, g_local_mac, 6);
            eth->ethertype = htons(kEthPArp);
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
        g_ping_reply_tick.store(arch::timer::ticks(), lib::MemoryOrder::Release);
        g_ping_reply_seq.store(ntohs(hdr->seq), lib::MemoryOrder::Release);
        g_ping_wq.wake_all();
    } else if (hdr->type == 8) {
        // Echo Request -> bounce back Echo Reply
        hdr->type = 0;
        hdr->checksum = 0;
        hdr->checksum = htons(inet_checksum(skb->data, skb->len()));
        ipv4_send(src_ip, kIpprotoIcmp, skb);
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
    if (ihl < sizeof(Ipv4Hdr) || total_len < ihl || total_len > skb->len()) {
        SkBuff::free(skb);
        return;
    }

    // Trim any Ethernet padding beyond IPv4 total_len
    skb->tail = skb->data + total_len;
    u32 src_ip = ntohl(ip->src_ip);
    u32 dst_ip = ntohl(ip->dst_ip);
    u8 proto = ip->proto;
    skb->pull(ihl);

    if (proto == kIpprotoIcmp) {
        icmp_input(src_ip, skb);
    } else if (proto == kIpprotoUdp) {
        udp_input(src_ip, dst_ip, skb);
    } else if (proto == kIpprotoTcp) {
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

    if (etype == kEthPArp) {
        arp_input(skb);
    } else if (etype == kEthPIpv4) {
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
        sched::kthread_create("net-rx", net_rx_thread, nullptr, sched::kNice0Weight);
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
        usize n = drivers::virtio_net::recv_frame(skb->storage, SkBuff::kCapacity);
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
    bool is_loopback = ((dst_ip >> 24) == 127) || (dst_ip == kIpLocal);
    u32 src_ip = is_loopback ? kIpLoopback : kIpLocal;

    auto* ip = reinterpret_cast<Ipv4Hdr*>(skb->push(sizeof(Ipv4Hdr)));
    if (!ip) {
        SkBuff::free(skb);
        return false;
    }

    ip->ver_ihl = 0x45;
    ip->tos = 0;
    ip->total_len = htons(static_cast<u16>(skb->len()));
    ip->id = htons(g_ip_id.fetch_add(1, lib::MemoryOrder::Relaxed));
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

    // Route off-subnet destinations via default gateway 10.0.2.2
    u32 next_hop = ((dst_ip & 0xFFFFFF00U) == (kIpLocal & 0xFFFFFF00U)) ? dst_ip : kIpGateway;
    u8 dst_mac[6]{};
    if (!arp_lookup(next_hop, dst_mac)) {
        for (i32 attempt = 0; attempt < 5 && !arp_lookup(next_hop, dst_mac); ++attempt) {
            arp_send_request(next_hop);
            for (i32 w = 0; w < 5 && !arp_lookup(next_hop, dst_mac); ++w) {
                poll_rx();
                sched::sleep_ticks(1);
            }
        }
        if (!arp_lookup(next_hop, dst_mac)) {
            SkBuff::free(skb);
            return false;
        }
    }

    auto* eth = reinterpret_cast<EthHdr*>(skb->push(sizeof(EthHdr)));
    if (!eth) {
        SkBuff::free(skb);
        return false;
    }
    memcpy(eth->dst, dst_mac, 6);
    memcpy(eth->src, g_local_mac, 6);
    eth->ethertype = htons(kEthPIpv4);

    bool ok = drivers::virtio_net::send_frame(skb->data, skb->len());
    SkBuff::free(skb);
    return ok;
}

i64 ping(u32 dst_ip, u16 seq, u64 timeout_ticks) {
    g_ping_reply_seq.store(0, lib::MemoryOrder::Release);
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

    if (!ipv4_send(dst_ip, kIpprotoIcmp, skb)) {
        return -1;
    }

    u64 deadline = start_tick + timeout_ticks;
    while (g_ping_reply_seq.load(lib::MemoryOrder::Acquire) != seq && arch::timer::ticks() < deadline) {
        poll_rx();
        sched::sleep_ticks(1);
    }

    if (g_ping_reply_seq.load(lib::MemoryOrder::Acquire) == seq) {
        u64 end_tick = g_ping_reply_tick.load(lib::MemoryOrder::Acquire);
        return static_cast<i64>(end_tick >= start_tick ? end_tick - start_tick : 0);
    }
    return -1;
}

}  // namespace net
