#pragma once

#include <fs/vfs.hpp>
#include <lib/types.hpp>
#include <net/skbuff.hpp>

namespace net {

// Standard QEMU / UTM SLIRP user-mode networking defaults
constexpr u32 IP_LOOPBACK = make_ipv4(127, 0, 0, 1);
constexpr u32 IP_LOCAL = make_ipv4(10, 0, 2, 15);
constexpr u32 IP_GATEWAY = make_ipv4(10, 0, 2, 2);
constexpr u32 IP_DNS = make_ipv4(10, 0, 2, 3);

// Socket types
constexpr int SOCK_STREAM = 1; // TCP
constexpr int SOCK_DGRAM = 2;  // UDP

struct SockAddr {
    u32 ip = 0;   // Host byte order (use make_ipv4)
    u16 port = 0; // Host byte order
};

struct NetStats {
    u64 rx_packets;
    u64 rx_bytes;
    u64 tx_packets;
    u64 tx_bytes;
    u64 rx_irqs;
    u64 napi_polls;
    u64 tcp_rto_retrans;
    u64 tcp_fast_retrans;
    u64 tcp_ooo_reassembled;
    u64 tcp_bad_checksum;
};

// Initialize VirtIO-Net (PLIC IRQ + NAPI), ARP/IPv4/ICMP/UDP/TCP stack, and
// `net-napi` thread
void init();

// Pump RX packets once (also driven by PLIC IRQ -> NAPI budget loop)
void poll_rx();

// Send an IPv4 packet (routes 127.x.x.x via loopback, others via VirtIO-Net +
// ARP)
bool ipv4_send(u32 dst_ip, u8 proto, SkBuff *skb);

// ICMP Echo ping (returns RTT in ticks >= 0 on reply, or -1 on timeout)
i64 ping(u32 dst_ip, u16 seq = 1, u64 timeout_ticks = 100);

// ---------------------------------------------------------------------------
// BSD Socket API (backed by VFS fs::File* so sockets work with epoll &
// io_uring!)
// ---------------------------------------------------------------------------
fs::File *sock_create(int sock_type);
bool sock_bind(fs::File *sock_file, SockAddr addr);
bool sock_listen(fs::File *sock_file, int backlog = 16);
fs::File *sock_accept(fs::File *listen_file, SockAddr *out_peer = nullptr);
bool sock_connect(fs::File *sock_file, SockAddr peer, u64 timeout_ticks = 500);
isize sock_send(fs::File *sock_file, const void *buf, usize len);
isize sock_recv(fs::File *sock_file, void *buf, usize len);
isize sock_recv_timeout(fs::File *sock_file, void *buf, usize len,
                        u64 timeout_ticks);
isize sock_sendto(fs::File *sock_file, const void *buf, usize len,
                  SockAddr dst);
isize sock_recvfrom(fs::File *sock_file, void *buf, usize len,
                    SockAddr *out_src = nullptr);
isize sock_recvfrom_timeout(fs::File *sock_file, void *buf, usize len,
                            SockAddr *out_src, u64 timeout_ticks);
void sock_close(fs::File *sock_file);

// Internal L4 receive & timer hooks
void udp_input(u32 src_ip, u32 dst_ip, SkBuff *skb);
void tcp_input(u32 src_ip, u32 dst_ip, SkBuff *skb);
void tcp_timer_tick();
void get_tcp_stats(u64 &rto_retrans, u64 &fast_retrans, u64 &ooo_reassembled,
                   u64 &bad_csum);

// ---------------------------------------------------------------------------
// Application-Layer Internet Services (UDP DNS, HTTP/1.1 curl, Built-in httpd)
// ---------------------------------------------------------------------------
bool dns_resolve(const char *hostname, u32 &out_ip, u64 timeout_ticks = 300);
bool http_get(const char *url, bool show_headers = false,
              bool head_only = false, const char *save_path = nullptr);
bool start_httpd(u16 port = 8088);

// Diagnostics & Linux CLI inspection helpers
NetStats get_stats();
void format_ipv4(u32 ip, char *buf, usize cap);
void dump_ifconfig();
void dump_arp();
void dump_netstat();

// Phase 7 full protocol stack verification suite (ARP/ICMP + UDP + TCP +
// RTO/OOO/Reno)
void run_phase7_selftests();

} // namespace net
