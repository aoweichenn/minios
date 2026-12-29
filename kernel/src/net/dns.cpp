#include <abi/number.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <net/detail/dns.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace net {

namespace {

// ===========================================================================
// RFC 1035 UDP DNS Resolver (queries QEMU/UTM SLIRP 10.0.2.3:53 -> 8.8.8.8:53)
// ===========================================================================

constexpr usize MINIOS_NET_DNS_QUERY_BYTES = 256;
constexpr usize MINIOS_NET_DNS_REPLY_BYTES = 512;
constexpr u16 MINIOS_NET_DNS_SERVER_PORT = 53;
// 根标签终止字节及 QTYPE、QCLASS。
constexpr usize MINIOS_NET_DNS_TRAILER_BYTES = 1 + 2 * sizeof(u16);
constexpr usize MINIOS_NET_DNS_CACHE_ENTRIES = 16;

struct __attribute__((packed)) DnsHdr {
    u16 id;
    u16 flags;
    u16 qdcount;
    u16 ancount;
    u16 nscount;
    u16 arcount;
};

struct DnsCacheEntry {
    char host[64];
    u32 ip;
    bool valid;
};

sync::IrqSpinLock g_dns_lock;
DnsCacheEntry g_dns_cache[MINIOS_NET_DNS_CACHE_ENTRIES]{};
lib::Atomic<u16> g_dns_txid{0x1200};

bool dns_cache_lookup(const char* host, u32& out_ip) {
    sync::IrqLockGuard g(g_dns_lock);
    for (usize i = 0; i < MINIOS_NET_DNS_CACHE_ENTRIES; ++i) {
        if (g_dns_cache[i].valid && strcmp(g_dns_cache[i].host, host) == 0) {
            out_ip = g_dns_cache[i].ip;
            return true;
        }
    }
    return false;
}

void dns_cache_store(const char* host, u32 ip) {
    // 键必须完整且有终止符，避免截断后命中不同域名。
    if (strlen(host) >= sizeof(DnsCacheEntry::host)) {
        return;
    }
    sync::IrqLockGuard g(g_dns_lock);
    for (usize i = 0; i < MINIOS_NET_DNS_CACHE_ENTRIES; ++i) {
        if (g_dns_cache[i].valid && strcmp(g_dns_cache[i].host, host) == 0) {
            g_dns_cache[i].ip = ip;
            return;
        }
    }
    for (usize i = 0; i < MINIOS_NET_DNS_CACHE_ENTRIES; ++i) {
        if (!g_dns_cache[i].valid) {
            memcpy(g_dns_cache[i].host, host, strlen(host) + 1);
            g_dns_cache[i].ip = ip;
            g_dns_cache[i].valid = true;
            return;
        }
    }
    memcpy(g_dns_cache[0].host, host, strlen(host) + 1);
    g_dns_cache[0].ip = ip;
    g_dns_cache[0].valid = true;
}

bool dns_query_server(const char* hostname, u32 dns_server_ip, u32& out_ip, u64 timeout_ticks) {
    u8 query[MINIOS_NET_DNS_QUERY_BYTES]{};
    u16 txid = g_dns_txid.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);

    auto* hdr = reinterpret_cast<DnsHdr*>(query);
    hdr->id = htons(txid);
    hdr->flags = htons(0x0100U);  // Standard query, RD=1 (Recursion Desired)
    hdr->qdcount = htons(1);
    hdr->ancount = 0;
    hdr->nscount = 0;
    hdr->arcount = 0;

    // Encode QNAME labels: "example.com" -> [7]example[3]com[0]
    usize pos = sizeof(DnsHdr);
    const char* p = hostname;
    while (*p != '\0') {
        const char* dot = p;
        while (*dot != '\0' && *dot != '.') {
            ++dot;
        }
        usize lbl_len = static_cast<usize>(dot - p);
        if (!lbl_len || lbl_len > dns::MINIOS_NET_DNS_LABEL_LIMIT) {
            return false;
        }
        if (pos + 1 + lbl_len + MINIOS_NET_DNS_TRAILER_BYTES >= sizeof(query)) {
            return false;
        }
        query[pos++] = static_cast<u8>(lbl_len);
        memcpy(query + pos, p, lbl_len);
        pos += lbl_len;
        p = (*dot == '.') ? (dot + 1) : dot;
    }
    query[pos++] = 0;  // Root label terminator

    // QTYPE = A (1), QCLASS = IN (1)
    query[pos++] = 0;
    query[pos++] = 1;
    query[pos++] = 0;
    query[pos++] = 1;

    fs::File* sock = sock_create(MINIOS_NET_SOCKET_DGRAM_TYPE);
    if (!sock) {
        return false;
    }

    if (sock_sendto(sock, query, pos, SockAddr{dns_server_ip, MINIOS_NET_DNS_SERVER_PORT}) != static_cast<isize>(pos)) {
        sock_close(sock);
        return false;
    }

    auto* resp = new u8[MINIOS_NET_DNS_REPLY_BYTES];
    if (!resp) {
        sock_close(sock);
        return false;
    }
    SockAddr from{};
    isize n = sock_recvfrom_timeout(sock, resp, MINIOS_NET_DNS_REPLY_BYTES, &from, timeout_ticks);
    sock_close(sock);

    bool found = false;
    const auto source_matches = from.ip == dns_server_ip && from.port == MINIOS_NET_DNS_SERVER_PORT;
    if (n > 0 && source_matches) {
        found = dns::read_address(resp, static_cast<usize>(n), txid, out_ip);
    }
    delete[] resp;
    return found;
}

}  // namespace

bool dns_resolve(const char* hostname, u32& out_ip, u64 timeout_ticks) {
    if (!hostname || hostname[0] == '\0') {
        return false;
    }
    if (strcmp(hostname, "localhost") == 0) {
        out_ip = MINIOS_NET_IPV4_LOOPBACK_ADDR;
        return true;
    }
    if (numbers::parse_ipv4(hostname, out_ip)) {
        return true;
    }
    if (dns_cache_lookup(hostname, out_ip)) {
        return true;
    }

    // Primary: QEMU/UTM SLIRP built-in DNS forwarder (10.0.2.3:53)
    if (dns_query_server(hostname, MINIOS_NET_IPV4_DNS_ADDR, out_ip, timeout_ticks)) {
        dns_cache_store(hostname, out_ip);
        return true;
    }
    // Fallback: Public DNS 8.8.8.8:53 via SLIRP NAT
    if (dns_query_server(hostname, make_ipv4(8, 8, 8, 8), out_ip, timeout_ticks)) {
        dns_cache_store(hostname, out_ip);
        return true;
    }
    return false;
}

}  // namespace net
