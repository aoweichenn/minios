#pragma once

#include <fs/vfs.hpp>
#include <lib/receive_copy.hpp>
#include <lib/types.hpp>
#include <net/skbuff.hpp>

namespace net {

// Standard QEMU / UTM SLIRP user-mode networking defaults
constexpr u32 MINIOS_NET_IPV4_LOOPBACK_ADDR = make_ipv4(127, 0, 0, 1);
constexpr u32 MINIOS_NET_IPV4_LOCAL_ADDR = make_ipv4(10, 0, 2, 15);
constexpr u32 MINIOS_NET_IPV4_GATEWAY_ADDR = make_ipv4(10, 0, 2, 2);
constexpr u32 MINIOS_NET_IPV4_DNS_ADDR = make_ipv4(10, 0, 2, 3);

// Socket types
constexpr i32 MINIOS_NET_SOCKET_STREAM_TYPE = 1;  // TCP
constexpr i32 MINIOS_NET_SOCKET_DGRAM_TYPE = 2;   // UDP
constexpr u8 MINIOS_NET_SOCKET_FAMILY_IPV4 = 4;
constexpr u8 MINIOS_NET_SOCKET_FAMILY_IPV6 = 6;
constexpr u32 MINIOS_NET_SOCKET_IPV6_LOOPBACK_KEY = 1;
constexpr u32 MINIOS_NET_SOCKET_UDP_ENCAP_NONE = 0;
constexpr u32 MINIOS_NET_SOCKET_UDP_ENCAP_ESPINUDP = 2;

constexpr usize MINIOS_NET_SOCKET_IPV6_ADDR_BYTES = 16;

struct SockAddr {
    u32 ip = 0;    // IPv4 主机字节序；IPv6 回环继续保留兼容键值。
    u16 port = 0;  // Host byte order
    u8 family = MINIOS_NET_SOCKET_FAMILY_IPV4;
    u8 ipv6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]{};
};

inline bool ipv6_addr_is_zero(const u8 addr[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    for (usize i = 0; i < MINIOS_NET_SOCKET_IPV6_ADDR_BYTES; ++i) {
        if (addr[i]) {
            return false;
        }
    }
    return true;
}

inline bool ipv6_addr_is_multicast(const u8 addr[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    return addr[0] == 0xFF;
}

inline bool ipv6_addr_is_loopback(const u8 addr[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    for (usize i = 0; i < MINIOS_NET_SOCKET_IPV6_ADDR_BYTES - 1; ++i) {
        if (addr[i]) {
            return false;
        }
    }
    return addr[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES - 1] == 1;
}

inline bool sockaddr_is_ipv6_loopback(const SockAddr& addr) {
    if (addr.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
        return false;
    }
    return addr.ip == MINIOS_NET_SOCKET_IPV6_LOOPBACK_KEY || ipv6_addr_is_loopback(addr.ipv6);
}

inline bool sockaddr_is_unspecified(const SockAddr& addr) {
    if (addr.family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
        return addr.ip != MINIOS_NET_SOCKET_IPV6_LOOPBACK_KEY && ipv6_addr_is_zero(addr.ipv6);
    }
    return addr.ip == 0;
}

inline bool sockaddr_equal(const SockAddr& left, const SockAddr& right) {
    if (left.family != right.family) {
        return false;
    }
    if (left.family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
        if (sockaddr_is_ipv6_loopback(left) || sockaddr_is_ipv6_loopback(right)) {
            return sockaddr_is_ipv6_loopback(left) && sockaddr_is_ipv6_loopback(right);
        }
        for (usize i = 0; i < MINIOS_NET_SOCKET_IPV6_ADDR_BYTES; ++i) {
            if (left.ipv6[i] != right.ipv6[i]) {
                return false;
            }
        }
        return true;
    }
    return left.ip == right.ip;
}

inline void sockaddr_fill_ipv6(SockAddr& addr, const u8 bytes[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    addr.family = MINIOS_NET_SOCKET_FAMILY_IPV6;
    addr.ip = ipv6_addr_is_loopback(bytes) ? MINIOS_NET_SOCKET_IPV6_LOOPBACK_KEY : 0;
    for (usize i = 0; i < MINIOS_NET_SOCKET_IPV6_ADDR_BYTES; ++i) {
        addr.ipv6[i] = bytes[i];
    }
}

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

// 接管 skb，失败时也释放。成功表示直接发送或进入有界 ARP 等待队列。
// 缺少地址时不阻塞调用方，队列已满返回 false，重试耗尽时由 NAPI 丢弃。
bool ipv4_send(u32 dst_ip, u8 proto, SkBuff* skb);
// IPv6 回环 ::1 构建 IPv6 首部后同步送入本机套接字层。
bool ipv6_send_loopback(u8 proto, SkBuff* skb);
// 外部 IPv6 使用静态本地地址 fd00::1/64、RA/SLAAC 动态前缀地址和 NDP 邻居解析。
bool ipv6_send(const u8 dst[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u8 proto, SkBuff* skb, u8 hop_limit = 0);
// IPsec NAT-T keepalive：构造单字节 0xff UDP 负载并直接走 IP 输出，绕过 XFRM 封装。
bool ipv4_send_nat_keepalive(u32 source_ip, u32 destination_ip, u16 source_port, u16 destination_port, u32 mark);
bool ipv6_send_nat_keepalive(const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                             const u8 destination[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u16 source_port,
                             u16 destination_port, u32 mark);
void ipv6_local_address(u8 out[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]);
// 根据目的地址选择静态地址或 RA/SLAAC 学到的前缀地址；未知前缀回退静态地址。
void ipv6_source_address(const u8 dst[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u8 out[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]);
bool ipv6_local_address_matches(const u8 addr[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]);
u16 ipv6_transport_checksum(u8 proto, const u8 src[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                            const u8 dst[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], const void* data, usize len);

// ICMP Echo ping (returns RTT in ticks >= 0 on reply, or -1 on timeout)
i64 ping(u32 dst_ip, u16 seq = 1, u64 timeout_ticks = 100);

// ---------------------------------------------------------------------------
// BSD Socket API (backed by VFS fs::File* so sockets work with epoll &
// io_uring!)
// ---------------------------------------------------------------------------
fs::File* sock_create(i32 sock_type);
fs::File* sock_create_family(i32 sock_type, u8 family);
bool sock_bind(fs::File* sock_file, SockAddr addr);
// 半连接和待 accept 连接分别排队，共用总容量。有效长度限制在 1 到 MINIOS_NET_SOCKET_BACKLOG_LIMIT。
constexpr i32 MINIOS_NET_SOCKET_BACKLOG_LIMIT = 4096;
bool sock_listen(fs::File* sock_file, i32 backlog = MINIOS_NET_SOCKET_BACKLOG_LIMIT);
fs::File* sock_accept(fs::File* listen_file, SockAddr* out_peer = nullptr);
// file 由调用线程持有。套接字地址按主机字节序返回，读取快照不分配。
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
struct LookupSample {
    u64 searches;
    u64 probes;
    u64 contended;
    usize buckets;
    usize bytes;
};
LookupSample take_lookup_sample();
struct SocketUsageSample {
    u64 active;
    u64 peak_active;
    u64 baseline_active;
    u64 rx_rings;
    u64 peak_rx_rings;
    u64 baseline_rx_rings;
    usize socket_bytes;
    usize rx_ring_bytes;
};
SocketUsageSample take_socket_usage();
#endif
enum class SocketError : u8 {
    MINIOS_NET_SOCKET_ERROR_NONE,
    MINIOS_NET_SOCKET_ERROR_REFUSED,
    MINIOS_NET_SOCKET_ERROR_RESET,
    MINIOS_NET_SOCKET_ERROR_TIMEOUT,
    MINIOS_NET_SOCKET_ERROR_RESOURCE,
};
// 调用者持有套接字文件。读错误会原子清空记录，选项操作不分配内存。
[[nodiscard]] SocketError take_socket_error(fs::File& file);
void set_reuse_address(fs::File& file, bool enabled);
// 出站套接字 mark（SO_MARK）：用于 IPsec 策略与状态匹配，未设置时为 0。
void set_socket_mark(fs::File& file, u32 mark);
[[nodiscard]] bool get_socket_mark(fs::File& file, u32& mark);
// UDP_ENCAP（SOL_UDP=17, option=100）：当前仅保存并处理 UDP_ENCAP_ESPINUDP（2）。
[[nodiscard]] bool set_udp_encap(fs::File& file, u32 type);
[[nodiscard]] bool get_udp_encap(fs::File& file, u32& type);
[[nodiscard]] bool udp_encap_destination(const NetworkRef& network, const SockAddr& dest, u32& type);
constexpr usize MINIOS_NET_SOCKET_MULTICAST_GROUP_LIMIT = 8;
constexpr usize MINIOS_NET_SOCKET_MULTICAST_SOURCE_LIMIT = 4;
constexpr usize MINIOS_NET_IPV6_MLD_GROUP_LIMIT = 16;
constexpr u8 MINIOS_NET_IPV6_MULTICAST_DEFAULT_HOPS = 1;
constexpr u32 MINIOS_NET_SOCKET_IFINDEX_LOOPBACK = 1;
constexpr u32 MINIOS_NET_SOCKET_IFINDEX_ETHERNET = 2;
enum class MulticastOptionResult : u8 {
    MINIOS_NET_MULTICAST_RESULT_OK,
    MINIOS_NET_MULTICAST_RESULT_INVALID,
    MINIOS_NET_MULTICAST_RESULT_NO_DEVICE,
    MINIOS_NET_MULTICAST_RESULT_ADDRESS_IN_USE,
    MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE,
    MINIOS_NET_MULTICAST_RESULT_RESOURCE,
    MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED
};
enum class Ipv6MulticastOption : u8 {
    MINIOS_NET_IPV6_MULTICAST_OPTION_INTERFACE,
    MINIOS_NET_IPV6_MULTICAST_OPTION_HOPS,
    MINIOS_NET_IPV6_MULTICAST_OPTION_LOOP
};
// 仅支持单外部接口；ifindex 0/1/2 分别表示默认、lo 与 eth0，成员按组记录。
MulticastOptionResult join_ipv6_multicast(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                          u32 ifindex);
MulticastOptionResult leave_ipv6_multicast(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                           u32 ifindex);
// 源特定组播通道加入/离开（MCAST_JOIN_SOURCE_GROUP/MCAST_LEAVE_SOURCE_GROUP）。
MulticastOptionResult join_ipv6_multicast_source(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                                 const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex);
MulticastOptionResult leave_ipv6_multicast_source(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                                  const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex);
MulticastOptionResult block_ipv6_multicast_source(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                                  const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex);
MulticastOptionResult unblock_ipv6_multicast_source(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                                    const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex);
MulticastOptionResult filter_ipv6_multicast_sources(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                                    const u8* sources, usize source_count, bool include, u32 ifindex);
// 首个/最后一个外部接口组成员触发 MLDv2 Join/Leave 报告；只跟踪 eth0（ifindex=2）。
void ipv6_multicast_membership_join(const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex);
void ipv6_multicast_membership_leave(const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex);
void ipv6_multicast_membership_join_sources(const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex,
                                            const u8* sources, usize source_count);
void ipv6_multicast_source_filter_report(const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex, u8 record_type,
                                         const u8* sources, usize source_count);
bool set_ipv6_multicast_option(fs::File& file, Ipv6MulticastOption option, u32 value);
bool get_ipv6_multicast_option(fs::File& file, Ipv6MulticastOption option, u32& value);

struct SocketInfo {
    i32 type;
    SockAddr local;
    SockAddr peer;
    bool listening;
    bool connecting;
    bool connected;
    bool reuse;
    SocketError error;
};
SocketInfo socket_info(fs::File& file);
enum class AcceptStatus : u8 {
    MINIOS_NET_ACCEPT_READY_STATUS,
    MINIOS_NET_ACCEPT_AGAIN_STATUS,
    MINIOS_NET_ACCEPT_ABORTED_STATUS,
    MINIOS_NET_ACCEPT_INTERRUPTED_STATUS,
    MINIOS_NET_ACCEPT_NOMEMORY_STATUS,
    MINIOS_NET_ACCEPT_INVALID_STATUS
};
// 成功时调用者接管新文件。等待期间不持锁，非阻塞模式只消费已完成握手的连接。
[[nodiscard]] AcceptStatus accept_stream(fs::File& listener, bool nonblocking, fs::File*& result);
// 返回 false 表示等待被取消。可写和终止状态都由发送方在获取锁后复查。
[[nodiscard]] bool wait_writable(fs::File& file);
// 半关闭不转移文件所有权。发送 FIN 需要分配重传记录。
[[nodiscard]] bool shutdown_stream(fs::File& file, bool read_end, bool write_end);
using ReceiveCopy = lib::ReceiveCopy;
constexpr isize MINIOS_NET_RECEIVE_RETRY_RESULT = -2;
constexpr isize MINIOS_NET_RECEIVE_FAULT_RESULT = -3;
// copy 在套接字锁下执行，要求不睡眠、不分配。失败保留数据。UDP 一次至多消费一个报文。
[[nodiscard]] isize receive_into(fs::File& file, vaddr_t dst, usize len, ReceiveCopy copy, SockAddr* source,
                                 bool nonblocking);
bool sock_connect(fs::File* sock_file, SockAddr peer, u64 timeout_ticks = 500);
constexpr isize MINIOS_NET_SEND_NOBUFS_RESULT = -2;
// Returns bytes owned by the retransmission queue. A full window gives
// a short write or zero. Retry the unsent suffix after POLLOUT.
isize sock_send(fs::File* sock_file, const void* buf, usize len);
isize sock_recv(fs::File* sock_file, void* buf, usize len);
isize sock_recv_timeout(fs::File* sock_file, void* buf, usize len, u64 timeout_ticks);
isize sock_sendto(fs::File* sock_file, const void* buf, usize len, SockAddr dst);
isize sock_recvfrom(fs::File* sock_file, void* buf, usize len, SockAddr* out_src = nullptr);
isize sock_recvfrom_timeout(fs::File* sock_file, void* buf, usize len, SockAddr* out_src, u64 timeout_ticks);
void sock_close(fs::File* sock_file);

// Internal L4 receive & timer hooks
void udp_input(u32 src_ip, u32 dst_ip, SkBuff* skb, u8 family = MINIOS_NET_SOCKET_FAMILY_IPV4);
void udp_input6(const u8 src[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], const u8 dst[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                SkBuff* skb);
void tcp_input(u32 src_ip, u32 dst_ip, SkBuff* skb, u8 family = MINIOS_NET_SOCKET_FAMILY_IPV4);
void tcp_input6(const u8 src[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], const u8 dst[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                SkBuff* skb);
void tcp_timer_tick();
void get_tcp_stats(u64& rto_retrans, u64& fast_retrans, u64& ooo_reassembled, u64& bad_csum);

// ---------------------------------------------------------------------------
// Application-Layer Internet Services (UDP DNS, HTTP/1.1 curl, Built-in httpd)
// ---------------------------------------------------------------------------
bool dns_resolve(const char* hostname, u32& out_ip, u64 timeout_ticks = 300);
// 借用已终止的 URL 与可选路径，仅在允许阻塞的线程调用。只支持明文 HTTP/1.x。
// 每次独占 socket 和固定大小的接收区，按传输量线性处理。头部超限或格式错误时不打开目标。
// 超时、正文不完整、写回失败返回 false。中途失败可能留下部分文件，同路径写入由调用者串行化。
bool http_get(const char* url, bool show_headers = false, bool head_only = false, const char* save_path = nullptr);
constexpr u16 MINIOS_NET_HTTP_SERVER_PORT = 8088;
// 仅允许一个回环服务。返回 true 时已监听指定端口，同端口重复请求幂等。启动中或端口不符返回 false。
bool start_httpd(u16 port = MINIOS_NET_HTTP_SERVER_PORT);

// Diagnostics & Linux CLI inspection helpers
NetStats get_stats();
void format_ipv4(u32 ip, char* buf, usize cap);
void dump_ifconfig();
void dump_arp();
void dump_netstat();

}  // namespace net
