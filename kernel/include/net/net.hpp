#pragma once

#include <fs/vfs.hpp>
#include <lib/types.hpp>
#include <net/skbuff.hpp>

namespace net {

// Standard QEMU SLIRP user-mode networking defaults
constexpr u32 MINIOS_NET_IPV4_LOOPBACK_ADDR = make_ipv4(127, 0, 0, 1);
constexpr u32 MINIOS_NET_IPV4_LOCAL_ADDR = make_ipv4(10, 0, 2, 15);
constexpr u32 MINIOS_NET_IPV4_GATEWAY_ADDR = make_ipv4(10, 0, 2, 2);

// Socket types
constexpr i32 MINIOS_NET_SOCKET_STREAM_TYPE = 1;  // TCP
constexpr i32 MINIOS_NET_SOCKET_DGRAM_TYPE = 2;   // UDP

struct SockAddr {
    u32 ip = 0;    // Host byte order (use make_ipv4)
    u16 port = 0;  // Host byte order
};

// Initialize VirtIO-Net, ARP/IPv4/ICMP/UDP/TCP stack, and background RX polling thread
void init();

// Pump RX packets once (also run continuously by background `net-rx` thread)
void poll_rx();

// Send an IPv4 packet (routes 127.x.x.x via loopback, others via VirtIO-Net + ARP)
bool ipv4_send(u32 dst_ip, u8 proto, SkBuff* skb);

// ICMP Echo ping (returns RTT in ticks >= 0 on reply, or -1 on timeout)
i64 ping(u32 dst_ip, u16 seq = 1, u64 timeout_ticks = 100);

// ---------------------------------------------------------------------------
// BSD Socket API (backed by VFS fs::File* so sockets work with epoll & io_uring!)
// ---------------------------------------------------------------------------
fs::File* sock_create(i32 sock_type);
bool sock_bind(fs::File* sock_file, SockAddr addr);
// 课程中半连接和待 accept 连接共用队列。有效长度限制在 1 到 MINIOS_NET_SOCKET_BACKLOG_LIMIT。
constexpr i32 MINIOS_NET_SOCKET_BACKLOG_LIMIT = 4096;
bool sock_listen(fs::File* sock_file, i32 backlog = MINIOS_NET_SOCKET_BACKLOG_LIMIT);
fs::File* sock_accept(fs::File* listen_file, SockAddr* out_peer = nullptr);
bool sock_connect(fs::File* sock_file, SockAddr peer);
isize sock_send(fs::File* sock_file, const void* buf, usize len);
isize sock_recv(fs::File* sock_file, void* buf, usize len);
isize sock_sendto(fs::File* sock_file, const void* buf, usize len, SockAddr dst);
isize sock_recvfrom(fs::File* sock_file, void* buf, usize len, SockAddr* out_src = nullptr);
void sock_close(fs::File* sock_file);

// Internal L4 receive hooks (called by ipv4_input)
void udp_input(u32 src_ip, u32 dst_ip, SkBuff* skb);
void tcp_input(u32 src_ip, u32 dst_ip, SkBuff* skb);

// Phase 7 full protocol stack verification suite (ARP/ICMP ping + UDP + TCP 3-way/data/4-way)
void run_phase7_selftests();

}  // namespace net
