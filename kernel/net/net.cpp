#include <net/net.hpp>

#include <arch/timer.hpp>
#include <drivers/virtio_net.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace net {

namespace {

constexpr u16 ETH_P_IPV4 = 0x0800;
constexpr u16 ETH_P_ARP = 0x0806;

constexpr u8 IPPROTO_ICMP = 1;
constexpr u8 IPPROTO_TCP = 6;
constexpr u8 IPPROTO_UDP = 17;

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

constexpr usize ARP_TABLE_SIZE = 16;

sync::IrqSpinLock g_arp_lock;
ArpEntry g_arp_table[ARP_TABLE_SIZE];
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

// Ping reply rendezvous
sched::WaitQueueHead g_ping_wq;
lib::Atomic<u16> g_ping_reply_seq{0};
lib::Atomic<u64> g_ping_reply_tick{0};

void arp_update(u32 ip, const u8 mac[6]) {
    sync::IrqLockGuard g(g_arp_lock);
    for (usize i = 0; i < ARP_TABLE_SIZE; ++i) {
        if (g_arp_table[i].valid && g_arp_table[i].ip == ip) {
            memcpy(g_arp_table[i].mac, mac, 6);
            return;
        }
    }
    for (usize i = 0; i < ARP_TABLE_SIZE; ++i) {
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

bool arp_lookup(u32 ip, u8 out_mac[6]) {
    sync::IrqLockGuard g(g_arp_lock);
    for (usize i = 0; i < ARP_TABLE_SIZE; ++i) {
        if (g_arp_table[i].valid && g_arp_table[i].ip == ip) {
            memcpy(out_mac, g_arp_table[i].mac, 6);
            return true;
        }
    }
    return false;
}

void arp_send_request(u32 target_ip) {
    SkBuff *skb = SkBuff::alloc();
    if (!skb)
        return;

    auto *arp = reinterpret_cast<ArpPkt *>(skb->put(sizeof(ArpPkt)));
    arp->htype = htons(1);
    arp->ptype = htons(ETH_P_IPV4);
    arp->hlen = 6;
    arp->plen = 4;
    arp->oper = htons(1); // Request
    memcpy(arp->sha, g_local_mac, 6);
    arp->spa = htonl(IP_LOCAL);
    memset(arp->tha, 0, 6);
    arp->tpa = htonl(target_ip);

    auto *eth = reinterpret_cast<EthHdr *>(skb->push(sizeof(EthHdr)));
    memset(eth->dst, 0xFF, 6);
    memcpy(eth->src, g_local_mac, 6);
    eth->ethertype = htons(ETH_P_ARP);

    if (drivers::virtio_net::send_frame(skb->data, skb->len())) {
        g_tx_packets.fetch_add(1, lib::MemoryOrder::Relaxed);
        g_tx_bytes.fetch_add(skb->len(), lib::MemoryOrder::Relaxed);
    }
    SkBuff::free(skb);
}

void arp_input(SkBuff *skb) {
    if (skb->len() < sizeof(ArpPkt)) {
        SkBuff::free(skb);
        return;
    }
    auto *arp = reinterpret_cast<const ArpPkt *>(skb->data);
    u16 oper = ntohs(arp->oper);
    u32 spa = ntohl(arp->spa);
    u32 tpa = ntohl(arp->tpa);

    arp_update(spa, arp->sha);

    if (oper == 1 && tpa == IP_LOCAL) {
        SkBuff *rep = SkBuff::alloc();
        if (rep) {
            auto *r = reinterpret_cast<ArpPkt *>(rep->put(sizeof(ArpPkt)));
            r->htype = htons(1);
            r->ptype = htons(ETH_P_IPV4);
            r->hlen = 6;
            r->plen = 4;
            r->oper = htons(2); // Reply
            memcpy(r->sha, g_local_mac, 6);
            r->spa = htonl(IP_LOCAL);
            memcpy(r->tha, arp->sha, 6);
            r->tpa = htonl(spa);

            auto *eth = reinterpret_cast<EthHdr *>(rep->push(sizeof(EthHdr)));
            memcpy(eth->dst, arp->sha, 6);
            memcpy(eth->src, g_local_mac, 6);
            eth->ethertype = htons(ETH_P_ARP);
            if (drivers::virtio_net::send_frame(rep->data, rep->len())) {
                g_tx_packets.fetch_add(1, lib::MemoryOrder::Relaxed);
                g_tx_bytes.fetch_add(rep->len(), lib::MemoryOrder::Relaxed);
            }
            SkBuff::free(rep);
        }
    }
    SkBuff::free(skb);
}

void icmp_input(u32 src_ip, SkBuff *skb) {
    if (skb->len() < sizeof(IcmpHdr)) {
        SkBuff::free(skb);
        return;
    }
    auto *hdr = reinterpret_cast<IcmpHdr *>(skb->data);
    if (hdr->type == 0) {
        g_ping_reply_tick.store(arch::timer::ticks(),
                                lib::MemoryOrder::Release);
        g_ping_reply_seq.store(ntohs(hdr->seq), lib::MemoryOrder::Release);
        g_ping_wq.wake_all();
    } else if (hdr->type == 8) {
        hdr->type = 0;
        hdr->checksum = 0;
        hdr->checksum = htons(inet_checksum(skb->data, skb->len()));
        ipv4_send(src_ip, IPPROTO_ICMP, skb);
        return;
    }
    SkBuff::free(skb);
}

void ipv4_input(SkBuff *skb) {
    if (skb->len() < sizeof(Ipv4Hdr)) {
        SkBuff::free(skb);
        return;
    }
    auto *ip = reinterpret_cast<const Ipv4Hdr *>(skb->data);
    usize ihl = static_cast<usize>(ip->ver_ihl & 0x0FU) * 4ULL;
    u16 total_len = ntohs(ip->total_len);
    if (ihl < sizeof(Ipv4Hdr) || total_len < ihl || total_len > skb->len()) {
        SkBuff::free(skb);
        return;
    }

    skb->tail = skb->data + total_len;
    u32 src_ip = ntohl(ip->src_ip);
    u32 dst_ip = ntohl(ip->dst_ip);
    u8 proto = ip->proto;
    skb->pull(ihl);

    if (proto == IPPROTO_ICMP) {
        icmp_input(src_ip, skb);
    } else if (proto == IPPROTO_UDP) {
        udp_input(src_ip, dst_ip, skb);
    } else if (proto == IPPROTO_TCP) {
        tcp_input(src_ip, dst_ip, skb);
    } else {
        SkBuff::free(skb);
    }
}

void eth_input(SkBuff *skb) {
    if (skb->len() < sizeof(EthHdr)) {
        SkBuff::free(skb);
        return;
    }
    auto *eth = reinterpret_cast<const EthHdr *>(skb->data);
    u16 etype = ntohs(eth->ethertype);
    skb->pull(sizeof(EthHdr));

    if (etype == ETH_P_ARP) {
        arp_input(skb);
    } else if (etype == ETH_P_IPV4) {
        ipv4_input(skb);
    } else {
        SkBuff::free(skb);
    }
}

// Called directly from PLIC VirtIO-Net IRQ handler (masks device IRQ &
// schedules NAPI!)
void napi_irq_callback() {
    g_napi_scheduled.store(true, lib::MemoryOrder::Release);
    g_napi_wq.wake_all();
}

// Drain up to `budget` Ethernet frames in a single NAPI poll cycle
int napi_poll(int budget) {
    if (!drivers::virtio_net::is_available())
        return 0;
    int work = 0;
    for (; work < budget; ++work) {
        SkBuff *skb = SkBuff::alloc(0);
        if (!skb)
            break;
        usize n =
            drivers::virtio_net::recv_frame(skb->storage, SkBuff::CAPACITY);
        if (n == 0) {
            SkBuff::free(skb);
            break;
        }
        g_rx_packets.fetch_add(1, lib::MemoryOrder::Relaxed);
        g_rx_bytes.fetch_add(n, lib::MemoryOrder::Relaxed);
        skb->data = skb->storage;
        skb->tail = skb->storage + n;
        eth_input(skb);
    }
    if (work > 0) {
        g_napi_polls.fetch_add(1, lib::MemoryOrder::Relaxed);
    }
    return work;
}

// Linux-style NAPI softirq worker + periodic TCP RTO timer driver
void net_napi_thread(void *) {
    constexpr int NAPI_BUDGET = 64;
    u64 last_timer_tick = arch::timer::ticks();

    for (;;) {
        // 1. Drain RX burst in polling mode while IRQs stay suppressed
        g_napi_scheduled.store(false, lib::MemoryOrder::AcqRel);
        int done = napi_poll(NAPI_BUDGET);

        // 2. Drive TCP RTO retransmission timer every ~5 ticks (50 ms)
        u64 now = arch::timer::ticks();
        if (now - last_timer_tick >= 5ULL) {
            last_timer_tick = now;
            tcp_timer_tick();
        }

        if (done >= NAPI_BUDGET) {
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
                g_napi_scheduled.load(lib::MemoryOrder::Acquire)) {
                drivers::virtio_net::set_rx_irq_enabled(false);
                continue;
            }
        }

        // Sleep briefly (1 tick = 10 ms) so both NAPI IRQ wakeups and TCP
        // timers remain responsive
        sched::sleep_ticks(1);
    }
}

} // namespace

void format_ipv4(u32 ip, char *buf, usize cap) {
    ksnprintf(buf, cap, "%u.%u.%u.%u", (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU,
              (ip >> 8) & 0xFFU, ip & 0xFFU);
}

void init() {
    g_ping_wq.init();
    g_napi_wq.init();
    kprintf("\n------------------------------------------------------------\n");
    kprintf(
        "[net] Initializing Network Stack (SkBuff / NAPI / ARP / IPv4 / ICMP "
        "/ UDP / TCP / DNS)\n");
    kprintf("------------------------------------------------------------\n");

    if (drivers::virtio_net::init()) {
        drivers::virtio_net::get_mac(g_local_mac);
        drivers::virtio_net::set_napi_callback(napi_irq_callback);
    }
    // Always launch `net-napi` thread (drives both NAPI RX & TCP RTO
    // retransmission timers!)
    sched::kthread_create("net-napi", net_napi_thread, nullptr,
                          sched::NICE_0_WEIGHT);

    kprintf("[net] Interfaces: lo=127.0.0.1, eth0=10.0.2.15 (gw=10.0.2.2, "
            "dns=10.0.2.3, virtio=%s)\n",
            drivers::virtio_net::is_available() ? "up" : "off");
}

void poll_rx() { (void)napi_poll(32); }

bool ipv4_send(u32 dst_ip, u8 proto, SkBuff *skb) {
    bool is_loopback = ((dst_ip >> 24) == 127) || (dst_ip == IP_LOCAL);
    u32 src_ip = is_loopback ? IP_LOOPBACK : IP_LOCAL;

    auto *ip = reinterpret_cast<Ipv4Hdr *>(skb->push(sizeof(Ipv4Hdr)));
    if (!ip) {
        SkBuff::free(skb);
        return false;
    }

    ip->ver_ihl = 0x45;
    ip->tos = 0;
    ip->total_len = htons(static_cast<u16>(skb->len()));
    ip->id = htons(g_ip_id.fetch_add(1, lib::MemoryOrder::Relaxed));
    ip->frag_off = htons(0x4000); // DF
    ip->ttl = 64;
    ip->proto = proto;
    ip->checksum = 0;
    ip->src_ip = htonl(src_ip);
    ip->dst_ip = htonl(dst_ip);
    ip->checksum = htons(inet_checksum(ip, sizeof(Ipv4Hdr)));

    if (is_loopback) {
        g_tx_packets.fetch_add(1, lib::MemoryOrder::Relaxed);
        g_tx_bytes.fetch_add(skb->len(), lib::MemoryOrder::Relaxed);
        g_rx_packets.fetch_add(1, lib::MemoryOrder::Relaxed);
        g_rx_bytes.fetch_add(skb->len(), lib::MemoryOrder::Relaxed);
        ipv4_input(skb);
        return true;
    }

    if (!drivers::virtio_net::is_available()) {
        SkBuff::free(skb);
        return false;
    }

    // Route off-subnet destinations via default gateway 10.0.2.2
    u32 next_hop = ((dst_ip & 0xFFFFFF00U) == (IP_LOCAL & 0xFFFFFF00U))
                       ? dst_ip
                       : IP_GATEWAY;
    u8 dst_mac[6]{};
    if (!arp_lookup(next_hop, dst_mac)) {
        for (int attempt = 0; attempt < 5 && !arp_lookup(next_hop, dst_mac);
             ++attempt) {
            arp_send_request(next_hop);
            for (int w = 0; w < 5 && !arp_lookup(next_hop, dst_mac); ++w) {
                poll_rx();
                sched::sleep_ticks(1);
            }
        }
        if (!arp_lookup(next_hop, dst_mac)) {
            SkBuff::free(skb);
            return false;
        }
    }

    auto *eth = reinterpret_cast<EthHdr *>(skb->push(sizeof(EthHdr)));
    if (!eth) {
        SkBuff::free(skb);
        return false;
    }
    memcpy(eth->dst, dst_mac, 6);
    memcpy(eth->src, g_local_mac, 6);
    eth->ethertype = htons(ETH_P_IPV4);

    bool ok = drivers::virtio_net::send_frame(skb->data, skb->len());
    if (ok) {
        g_tx_packets.fetch_add(1, lib::MemoryOrder::Relaxed);
        g_tx_bytes.fetch_add(skb->len(), lib::MemoryOrder::Relaxed);
    }
    SkBuff::free(skb);
    return ok;
}

i64 ping(u32 dst_ip, u16 seq, u64 timeout_ticks) {
    g_ping_reply_seq.store(0, lib::MemoryOrder::Release);
    u64 start_tick = arch::timer::ticks();

    SkBuff *skb = SkBuff::alloc();
    if (!skb)
        return -1;

    auto *hdr = reinterpret_cast<IcmpHdr *>(skb->put(sizeof(IcmpHdr)));
    hdr->type = 8; // Echo Request
    hdr->code = 0;
    hdr->checksum = 0;
    hdr->id = htons(0x1337);
    hdr->seq = htons(seq);
    const char *payload = "minios-icmp-ping";
    skb->put_bytes(payload, 16);
    hdr->checksum = htons(inet_checksum(skb->data, skb->len()));

    if (!ipv4_send(dst_ip, IPPROTO_ICMP, skb)) {
        return -1;
    }

    u64 deadline = start_tick + timeout_ticks;
    while (g_ping_reply_seq.load(lib::MemoryOrder::Acquire) != seq &&
           arch::timer::ticks() < deadline) {
        poll_rx();
        sched::sleep_ticks(1);
    }

    if (g_ping_reply_seq.load(lib::MemoryOrder::Acquire) == seq) {
        u64 end_tick = g_ping_reply_tick.load(lib::MemoryOrder::Acquire);
        return static_cast<i64>(end_tick >= start_tick ? end_tick - start_tick
                                                       : 0);
    }
    return -1;
}

NetStats get_stats() {
    NetStats st{};
    st.rx_packets = g_rx_packets.load(lib::MemoryOrder::Relaxed);
    st.rx_bytes = g_rx_bytes.load(lib::MemoryOrder::Relaxed);
    st.tx_packets = g_tx_packets.load(lib::MemoryOrder::Relaxed);
    st.tx_bytes = g_tx_bytes.load(lib::MemoryOrder::Relaxed);
    st.rx_irqs = drivers::virtio_net::irq_count();
    st.napi_polls = g_napi_polls.load(lib::MemoryOrder::Relaxed);
    get_tcp_stats(st.tcp_rto_retrans, st.tcp_fast_retrans,
                  st.tcp_ooo_reassembled, st.tcp_bad_checksum);
    return st;
}

void dump_ifconfig() {
    NetStats st = get_stats();
    kprintf("lo: flags=UP,LOOPBACK  mtu 65536\n");
    kprintf("    inet 127.0.0.1  netmask 255.0.0.0\n\n");

    kprintf("eth0: flags=%s  mtu 1500  (VirtIO-Net PLIC IRQ %u, NAPI)\n",
            drivers::virtio_net::is_available() ? "UP,BROADCAST,RUNNING"
                                                : "DOWN",
            drivers::virtio_net::irq_num());
    kprintf("    inet 10.0.2.15  netmask 255.255.255.0  gateway 10.0.2.2  dns "
            "10.0.2.3\n");
    kprintf("    ether %02x:%02x:%02x:%02x:%02x:%02x\n", g_local_mac[0],
            g_local_mac[1], g_local_mac[2], g_local_mac[3], g_local_mac[4],
            g_local_mac[5]);
    kprintf("    RX packets %lu  bytes %lu  (PLIC irqs=%lu, NAPI polls=%lu)\n",
            st.rx_packets, st.rx_bytes, st.rx_irqs, st.napi_polls);
    kprintf("    TX packets %lu  bytes %lu\n", st.tx_packets, st.tx_bytes);
    kprintf("    TCP reliability: RTO_retrans=%lu  FastRetrans=%lu  "
            "OOO_reassembled=%lu  BadCsum=%lu\n",
            st.tcp_rto_retrans, st.tcp_fast_retrans, st.tcp_ooo_reassembled,
            st.tcp_bad_checksum);
}

void dump_arp() {
    sync::IrqLockGuard g(g_arp_lock);
    kprintf("Address          HWaddress           Iface\n");
    usize count = 0;
    for (usize i = 0; i < ARP_TABLE_SIZE; ++i) {
        if (!g_arp_table[i].valid)
            continue;
        char ip_str[20];
        format_ipv4(g_arp_table[i].ip, ip_str, sizeof(ip_str));
        const u8 *m = g_arp_table[i].mac;
        kprintf("%-15s  %02x:%02x:%02x:%02x:%02x:%02x   eth0\n", ip_str, m[0],
                m[1], m[2], m[3], m[4], m[5]);
        ++count;
    }
    if (count == 0) {
        kprintf("(ARP cache empty)\n");
    }
}

} // namespace net
