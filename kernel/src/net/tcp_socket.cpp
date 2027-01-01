#include <arch/timer.hpp>
#include <drivers/virtio_net.hpp>
#include <fs/output.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/list.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <net/detail/receive.hpp>
#include <net/detail/test_link.hpp>
#include <net/detail/transport.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <sync/intrusive_index.hpp>
#include <sync/spinlock.hpp>

namespace net {

namespace {

using namespace transport;

enum class TcpState : u8 {
    MINIOS_NET_TCP_CLOSED_STATE = 0,
    MINIOS_NET_TCP_LISTEN_STATE = 1,
    MINIOS_NET_TCP_SYN_SENT_STATE = 2,
    MINIOS_NET_TCP_SYN_RCVD_STATE = 3,
    MINIOS_NET_TCP_ESTABLISHED_STATE = 4,
    MINIOS_NET_TCP_FIN_WAIT1_STATE = 5,
    MINIOS_NET_TCP_FIN_WAIT2_STATE = 6,
    MINIOS_NET_TCP_CLOSE_WAIT_STATE = 7,
    MINIOS_NET_TCP_LAST_ACK_STATE = 8,
    MINIOS_NET_TCP_TIME_WAIT_STATE = 9,
    MINIOS_NET_TCP_CLOSING_STATE = 10,
};

const char* tcp_state_name(TcpState st) {
    switch (st) {
        case TcpState::MINIOS_NET_TCP_CLOSED_STATE: {
            return "CLOSED";
        }
        case TcpState::MINIOS_NET_TCP_LISTEN_STATE: {
            return "LISTEN";
        }
        case TcpState::MINIOS_NET_TCP_SYN_SENT_STATE: {
            return "SYN_SENT";
        }
        case TcpState::MINIOS_NET_TCP_SYN_RCVD_STATE: {
            return "SYN_RCVD";
        }
        case TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE: {
            return "ESTABLISHED";
        }
        case TcpState::MINIOS_NET_TCP_FIN_WAIT1_STATE: {
            return "FIN_WAIT1";
        }
        case TcpState::MINIOS_NET_TCP_FIN_WAIT2_STATE: {
            return "FIN_WAIT2";
        }
        case TcpState::MINIOS_NET_TCP_CLOSE_WAIT_STATE: {
            return "CLOSE_WAIT";
        }
        case TcpState::MINIOS_NET_TCP_LAST_ACK_STATE: {
            return "LAST_ACK";
        }
        case TcpState::MINIOS_NET_TCP_CLOSING_STATE: {
            return "CLOSING";
        }
        case TcpState::MINIOS_NET_TCP_TIME_WAIT_STATE: {
            return "TIME_WAIT";
        }
        default: {
            return "UNKNOWN";
        }
    }
}

constexpr usize MINIOS_NET_SOCKET_RX_BYTES = 32768;  // 32 KiB per-socket RX stream ring buffer
constexpr usize MINIOS_NET_UDP_QUEUE_LIMIT = 64;
constexpr u64 MINIOS_NET_TCP_CLOSE_TIMEOUT_TICKS = 30 * arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
constexpr usize MINIOS_NET_TCP_OOO_LIMIT = 16;

// Unacknowledged outgoing segment tracked for RTO & Fast Retransmit
struct TcpRetransSeg {
    lib::ListHead link{};
    u32 seq = 0;
    u32 seq_len = 0;  // payload_len + (SYN?1:0) + (FIN?1:0)
    u32 mark = 0;
    u8 flags = 0;
    u64 sent_tick = 0;
    u32 retries = 0;
    u16 payload_len = 0;
    u8* payload = nullptr;  // Heap copy of payload bytes (if payload_len > 0)

    ~TcpRetransSeg() { delete[] this->payload; }
};

// Out-of-order received segment buffered until missing gap arrives
struct TcpOooSeg {
    lib::ListHead link{};
    u32 seq = 0;
    u16 len = 0;
    u8* data = nullptr;

    ~TcpOooSeg() { delete[] this->data; }
};

using StreamBuffer = detail::ReceiveRing<MINIOS_NET_SOCKET_RX_BYTES>;
struct Congestion {
    u32 cwnd = MINIOS_NET_TCP_MSS_BYTES * 2;  // Initial congestion window (2 MSS)
    u32 ssthresh = MINIOS_NET_TCP_INITIAL_THRESHOLD;
    u16 peer_win = MINIOS_NET_TCP_DEFAULT_WINDOW;
    u64 rto_ticks = MINIOS_NET_TCP_INITIAL_RTO_TICKS;
    u32 dup_ack_cnt = 0;
};
struct AcceptQueue {
    lib::ListHead ready{};
    lib::ListHead pending{};
    usize backlog = 0;
    usize count = 0;
};
struct PendingFin {
    bool received = false;
    bool delivered = false;
    u32 sequence = 0;
};

#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
lib::Atomic<u64> g_active_sockets{0};
lib::Atomic<u64> g_peak_sockets{0};
lib::Atomic<u64> g_active_rx_rings{0};
lib::Atomic<u64> g_peak_rx_rings{0};
u64 g_usage_baseline_active = 0;
u64 g_usage_baseline_rx_rings = 0;

void update_socket_peak(lib::Atomic<u64>& peak, u64 value) {
    auto current = peak.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    while (value > current) {
        if (peak.compare_exchange_weak(current, value, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER,
                                       lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER)) {
            return;
        }
    }
}
#endif

struct Socket {
    NetworkRef network;
    i32 type = MINIOS_NET_SOCKET_STREAM_TYPE;
    u8 family = MINIOS_NET_SOCKET_FAMILY_IPV4;
    bool bound = false;
    bool accepted_child = false;
    bool detached = false;  // Last file reference transferred to the TCP timer.
    u64 close_tick = 0;
    SockAddr local{};
    SockAddr peer{};

    // TCP state machine, flow control & Reno congestion control
    TcpState tcp_state = TcpState::MINIOS_NET_TCP_CLOSED_STATE;
    u32 snd_nxt = MINIOS_NET_TCP_CLIENT_ISN;
    u32 snd_una = MINIOS_NET_TCP_CLIENT_ISN;
    u32 rcv_nxt = 0;
    Congestion congestion{};

    // Deferred FIN tracking (ensures FIN isn't delivered before buffered OOO
    // data!)
    PendingFin fin{};

    // Heap-allocated 32 KiB stream RX ring buffer (TCP)
    sync::IrqSpinLock lock;
    StreamBuffer* rx = nullptr;
    bool peer_closed = false;
    bool reuse = false;
    lib::Atomic<u32> mark{0};
    bool udp_connected = false;
    u32 udp_encap = MINIOS_NET_SOCKET_UDP_ENCAP_NONE;
    u8 multicast_loop = 1;
    u8 multicast_hops = MINIOS_NET_IPV6_MULTICAST_DEFAULT_HOPS;
    u32 multicast_ifindex = 0;
    u8 multicast_groups[MINIOS_NET_SOCKET_MULTICAST_GROUP_LIMIT][MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]{};
    u8 multicast_group_ifindex[MINIOS_NET_SOCKET_MULTICAST_GROUP_LIMIT]{};
    bool multicast_group_include[MINIOS_NET_SOCKET_MULTICAST_GROUP_LIMIT]{};
    u8 multicast_group_source_count[MINIOS_NET_SOCKET_MULTICAST_GROUP_LIMIT]{};
    u8 multicast_group_sources[MINIOS_NET_SOCKET_MULTICAST_GROUP_LIMIT][MINIOS_NET_SOCKET_MULTICAST_SOURCE_LIMIT]
                              [MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]{};
    usize multicast_group_count = 0;
    SocketError error = SocketError::MINIOS_NET_SOCKET_ERROR_NONE;
    bool read_shutdown = false;
    bool write_shutdown = false;
    Socket* listener = nullptr;  // 半连接持有，转入就绪队列或监听端关闭时归还一次。

    // Retransmission queue & Out-of-Order reassembly queue
    lib::ListHead retrans_queue{};
    lib::ListHead ooo_queue{};
    usize ooo_count = 0;

    // UDP datagram RX queue
    lib::ListHead udp_rx_queue{};
    usize udp_queued = 0;

    // TCP listen accept backlog
    // 等待 accept 的子连接直接挂在监听者上，无需每个套接字预留 4096 个指针。
    AcceptQueue accept{};
    lib::ListHead accept_link{};

    // Unified WaitQueue for blocking recv/accept AND Phase 8 epoll poll_table!
    sched::WaitQueueHead poll_wq;
    lib::Atomic<i32> refcnt{1};  // Linux sock_hold() / sock_put() lifetime guard
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    bool tracked_usage = false;
#endif
    lib::ListHead table_link{};
    lib::ListHead route_link{};

    void init_fields(i32 t) {
        this->type = t;
        if (t == MINIOS_NET_SOCKET_STREAM_TYPE) {
            this->rx = new StreamBuffer;
        }
        this->retrans_queue.init();
        this->ooo_queue.init();
        this->udp_rx_queue.init();
        this->poll_wq.init("socket");
    }

    void clear_segments() {
        while (!this->retrans_queue.empty()) {
            auto* seg = lib::container_of(this->retrans_queue.pop_front(), &TcpRetransSeg::link);
            delete seg;
        }
        while (!this->ooo_queue.empty()) {
            auto* seg = lib::container_of(this->ooo_queue.pop_front(), &TcpOooSeg::link);
            delete seg;
        }
        this->ooo_count = 0;
    }

    ~Socket() {
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
        if (this->tracked_usage) {
            if (this->rx) {
                g_active_rx_rings.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
            g_active_sockets.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
#endif
        delete this->rx;
        this->clear_segments();
        while (!this->udp_rx_queue.empty()) {
            auto* skb = lib::container_of(this->udp_rx_queue.pop_front(), &SkBuff::link);
            SkBuff::free(skb);
        }
    }
};

sync::IrqSpinLock g_sock_table_lock;
lib::ListHead g_sockets{};
// 主动端和监听端按本地端口查找。被动子连接加入远端端口，防止同一服务的连接挤入同一桶。
struct Routes {
#ifdef MINIOS_NET_INDEX_SERIAL_ENABLED
    static constexpr usize MINIOS_SYNC_INDEX_BUCKET_COUNT = 1;
#else
    static constexpr usize MINIOS_SYNC_INDEX_BUCKET_COUNT = 128;
#endif
    static usize local(u16 port) { return static_cast<usize>(port) * 2; }
    static usize child(u16 port, u16 peer) { return local(port ^ peer) + 1; }
    static usize key(const Socket& socket) {
        if (socket.accepted_child) {
            return child(socket.local.port, socket.peer.port);
        }
        return local(socket.local.port);
    }
};
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
constexpr bool MINIOS_NET_INDEX_MEASURE_ENABLED = true;
#else
constexpr bool MINIOS_NET_INDEX_MEASURE_ENABLED = false;
#endif
constinit sync::IntrusiveIndex<Socket, &Socket::route_link, Routes, MINIOS_NET_INDEX_MEASURE_ENABLED> g_routes;
u16 g_ephemeral_port = MINIOS_NET_SOCKET_EPHEMERAL_START;  // guarded by g_sock_table_lock

// Global TCP reliability telemetry
lib::Atomic<u64> g_tcp_rto_retrans{0};
lib::Atomic<u64> g_tcp_fast_retrans{0};
lib::Atomic<u64> g_tcp_ooo_reassembled{0};
lib::Atomic<u64> g_tcp_bad_csum{0};

#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
lib::Atomic<bool> g_drop_next_tx_data{false};
lib::Atomic<u64> g_final_acks{0};
#endif

bool matches_address_sock(const Socket& s, const SockAddr& addr) {
    if (s.family != addr.family) {
        return false;
    }
    if (!s.bound || s.local.port != addr.port) {
        return false;
    }
    if (sockaddr_is_unspecified(s.local)) {
        return true;
    }
    return sockaddr_equal(s.local, addr);
}

// The table lock serializes all address reservations, including automatic binds.
bool multicast_interface_allowed(u32 ifindex) {
    if (ifindex == 0 || ifindex == MINIOS_NET_SOCKET_IFINDEX_LOOPBACK) {
        return true;
    }
    return ifindex == MINIOS_NET_SOCKET_IFINDEX_ETHERNET;
}

u32 effective_multicast_ifindex(u32 ifindex) {
    return ifindex ? ifindex : MINIOS_NET_SOCKET_IFINDEX_ETHERNET;
}

bool socket_multicast_group_index_locked(const Socket& socket, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                         usize& index) {
    for (usize i = 0; i < socket.multicast_group_count; ++i) {
        if (memcmp(socket.multicast_groups[i], group, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES) == 0) {
            index = i;
            return true;
        }
    }
    return false;
}

bool socket_has_multicast_group_locked(const Socket& socket, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    usize index = 0;
    return socket_multicast_group_index_locked(socket, group, index);
}

bool socket_accepts_multicast_source_locked(const Socket& socket, usize index,
                                            const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    bool listed = false;
    for (usize i = 0; i < socket.multicast_group_source_count[index]; ++i) {
        if (memcmp(socket.multicast_group_sources[index][i], source, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES) == 0) {
            listed = true;
            break;
        }
    }
    return socket.multicast_group_include[index] ? listed : !listed;
}

bool port_busy_locked(const Socket& socket, SockAddr addr, bool reuse) {
    return g_routes.find(
        Routes::local(addr.port),
        [&](Socket& other) {
            if (other.network != socket.network || other.type != socket.type) {
                return false;
            }
            if (other.family != socket.family) {
                return false;
            }
            if (other.accepted_child || other.local.port != addr.port) {
                return false;
            }
            sync::IrqLockGuard guard(other.lock);
            if (other.detached && reuse) {
                return false;
            }
            // 已经监听的 TCP 端口始终排他。显式 UDP 绑定要求双方均允许地址复用。
            if (reuse && other.reuse) {
                if (socket.type == MINIOS_NET_SOCKET_DGRAM_TYPE) {
                    return false;
                }
            }
            return sockaddr_is_unspecified(addr) || matches_address_sock(other, addr);
        },
        [](Socket&) {});
}

bool bind_local(Socket& socket, SockAddr addr, bool automatic) {
    if (addr.family != socket.family) {
        return false;
    }
    auto* const network = socket.network.get();
    if (socket.family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
        if (!sockaddr_is_unspecified(addr) && !sockaddr_is_ipv6_loopback(addr)) {
            if (!ipv6_local_address_matches(addr.ipv6)) {
                return false;
            }
        }
    } else if (network && addr.ip) {
        if ((addr.ip >> 24) != 127) {
            return false;
        }
    }
    sync::IrqLockGuard table(g_sock_table_lock);
    if (socket.bound) {
        return automatic;
    }
    if (addr.port) {
        if (port_busy_locked(socket, addr, socket.reuse)) {
            return false;
        }
    } else {
        auto& cursor = network ? network->next_port : g_ephemeral_port;
        if (!cursor) {
            cursor = MINIOS_NET_SOCKET_EPHEMERAL_START;
        }
        const auto start = cursor;
        do {
            addr.port = cursor++;
            if (!cursor) {
                cursor = MINIOS_NET_SOCKET_EPHEMERAL_START;
            }
            if (!port_busy_locked(socket, addr, false)) {
                break;
            }
            addr.port = 0;
        } while (cursor != start);
        if (!addr.port) {
            return false;
        }
    }
    {
        sync::IrqLockGuard guard(socket.lock);
        socket.local = addr;
        socket.bound = true;
    }
    g_routes.insert(socket);
    return true;
}

bool bind_for_peer(Socket& socket, SockAddr peer) {
    if (peer.family != socket.family) {
        return false;
    }
    if (socket.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
        if (socket.network.get() && (peer.ip >> 24) != 127) {
            return false;
        }
    }
    // 首次绑定后本地地址保持不变。已绑定的 UDP 发送不再进入端口分配器。
    {
        sync::IrqLockGuard guard(socket.lock);
        if (socket.bound) {
            return true;
        }
    }
    if (socket.family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
        SockAddr local{};
        local.family = MINIOS_NET_SOCKET_FAMILY_IPV6;
        if (sockaddr_is_ipv6_loopback(peer)) {
            local.ip = MINIOS_NET_SOCKET_IPV6_LOOPBACK_KEY;
            local.ipv6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES - 1] = 1;
        } else {
            u8 local_bytes[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES];
            u8 peer_bytes[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES];
            memcpy(peer_bytes, peer.ipv6, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
            ipv6_source_address(peer_bytes, local_bytes);
            sockaddr_fill_ipv6(local, local_bytes);
        }
        local.port = 0;
        return bind_local(socket, local, true);
    }
    const auto loopback = (peer.ip >> 24) == 127 || peer.ip == MINIOS_NET_IPV4_LOCAL_ADDR;
    return bind_local(socket, SockAddr{loopback ? MINIOS_NET_IPV4_LOOPBACK_ADDR : MINIOS_NET_IPV4_LOCAL_ADDR, 0}, true);
}

constexpr bool accepts_segment(TcpState state) {
    using enum TcpState;
    switch (state) {
        case MINIOS_NET_TCP_ESTABLISHED_STATE: {
            [[fallthrough]];
        }
        case MINIOS_NET_TCP_FIN_WAIT1_STATE: {
            [[fallthrough]];
        }
        case MINIOS_NET_TCP_FIN_WAIT2_STATE: {
            [[fallthrough]];
        }
        case MINIOS_NET_TCP_CLOSE_WAIT_STATE: {
            return true;
        }
        default: {
            return false;
        }
    }
}

bool duplicate_ack_locked(const Socket& socket, u32 ack, usize payload_bytes, u8 flags) {
    if (ack != socket.snd_una || payload_bytes != 0) {
        return false;
    }
    if (flags & (MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_FIN_MASK)) {
        return false;
    }
    return !socket.retrans_queue.empty();
}

void advance_ack_locked(Socket& socket, u32 ack) {
    socket.snd_una = ack;
    socket.congestion.dup_ack_cnt = 0;
    socket.congestion.rto_ticks = MINIOS_NET_TCP_INITIAL_RTO_TICKS;

    while (!socket.retrans_queue.empty()) {
        auto* seg = lib::container_of(socket.retrans_queue.next, &TcpRetransSeg::link);
        if (seq_le(seg->seq + seg->seq_len, socket.snd_una)) {
            seg->link.unlink();
            delete seg;
        } else {
            break;
        }
    }

    // Reno Slow Start / Congestion Avoidance
    if (socket.congestion.cwnd < socket.congestion.ssthresh) {
        socket.congestion.cwnd += MINIOS_NET_TCP_MSS_BYTES;
    } else {
        u32 inc = (MINIOS_NET_TCP_MSS_BYTES * MINIOS_NET_TCP_MSS_BYTES) /
                  (socket.congestion.cwnd ? socket.congestion.cwnd : MINIOS_NET_TCP_MSS_BYTES);
        socket.congestion.cwnd += (inc > 0 ? inc : 1);
    }
    if (socket.congestion.cwnd > MINIOS_NET_TCP_WINDOW_LIMIT) {
        socket.congestion.cwnd = MINIOS_NET_TCP_WINDOW_LIMIT;
    }
}

void sock_get(Socket* s) {
    if (s) {
        s->refcnt.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void sock_put(Socket* s) {
    if (!s) {
        return;
    }
    const auto previous = s->refcnt.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        for (usize i = 0; i < s->multicast_group_count; ++i) {
            ipv6_multicast_membership_leave(s->multicast_groups[i], s->multicast_group_ifindex[i]);
        }
        delete s;
    }
}

void unregister_socket(Socket* s) {
    sync::IrqLockGuard guard(g_sock_table_lock);
    if (s->bound) {
        g_routes.erase(*s);
    }
    s->table_link.unlink();
}

// 同时发布到全局查找表和监听队列。先取表锁，顺序与定时器扫描相同。
bool enqueue_child(Socket* listener, Socket* child) {
    sync::IrqLockGuard table_guard(g_sock_table_lock);
    {
        sync::IrqLockGuard guard(listener->lock);
        if (listener->table_link.empty() || listener->accept.count >= listener->accept.backlog) {
            return false;
        }
        g_sockets.push_back(&child->table_link);
        sock_get(listener);
        child->listener = listener;
        listener->accept.pending.push_back(&child->accept_link);
        ++listener->accept.count;
    }
    if (child->bound) {
        g_routes.insert(*child);
    }
    return true;
}

// 调用者持有 child 引用。先摘走父引用，再取父锁，避免反向嵌套锁。
void finish_handshake(Socket& child) {
    Socket* listener = nullptr;
    {
        sync::IrqLockGuard guard(child.lock);
        listener = child.listener;
        child.listener = nullptr;
    }
    if (!listener) {
        return;
    }
    {
        sync::IrqLockGuard guard(listener->lock);
        if (!child.accept_link.empty()) {
            child.accept_link.unlink();
            listener->accept.ready.push_back(&child.accept_link);
        }
    }
    listener->poll_wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
    sock_put(listener);
}

Socket* dequeue_child(Socket* listener, bool draining = false) {
    sync::IrqLockGuard guard(listener->lock);
    auto* node = listener->accept.ready.pop_front();
    if (!node && draining) {
        node = listener->accept.pending.pop_front();
    }
    if (!node) {
        return nullptr;
    }
    --listener->accept.count;
    return lib::container_of(node, &Socket::accept_link);
}

Socket* allocate_socket(i32 type, u8 family = MINIOS_NET_SOCKET_FAMILY_IPV4) {
    auto* s = new Socket();
    if (!s) {
        return nullptr;
    }
    s->init_fields(type);
    s->family = family;
    s->local.family = family;
    s->peer.family = family;
    if (type == MINIOS_NET_SOCKET_STREAM_TYPE && !s->rx) {
        delete s;
        return nullptr;
    }
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    s->tracked_usage = true;
    const auto active = g_active_sockets.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER) + 1;
    update_socket_peak(g_peak_sockets, active);
    if (s->rx) {
        const auto rings = g_active_rx_rings.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER) + 1;
        update_socket_peak(g_peak_rx_rings, rings);
    }
#endif
    return s;
}

u16 l4_checksum(u32 src_ip, u32 dst_ip, u8 proto, const void* seg, usize len) {
    struct __attribute__((packed)) PseudoHdr {
        u32 src;
        u32 dst;
        u8 zero;
        u8 proto;
        u16 l4_len;
    } ph{htonl(src_ip), htonl(dst_ip), 0, proto, htons(static_cast<u16>(len))};
    static_assert(sizeof(PseudoHdr) == 12, "IPv4 pseudo-header must be packed");

    u32 sum = 0;
    const auto* p = reinterpret_cast<const u8*>(&ph);
    for (usize i = 0; i < sizeof(ph); i += 2) {
        // All 12 bytes are initialized above, including the reserved zero byte.
        // NOLINTNEXTLINE(clang-analyzer-core.UndefinedBinaryOperatorResult)
        sum += static_cast<u16>((static_cast<u16>(p[i]) << 8) | p[i + 1]);
    }
    return inet_checksum(seg, len, sum);
}

u16 l4_checksum6(u8 proto, const void* seg, usize len) {
    u8 pseudo[40]{};
    pseudo[15] = 1;
    pseudo[31] = 1;
    pseudo[32] = static_cast<u8>((len >> 24) & 0xFFU);
    pseudo[33] = static_cast<u8>((len >> 16) & 0xFFU);
    pseudo[34] = static_cast<u8>((len >> 8) & 0xFFU);
    pseudo[35] = static_cast<u8>(len & 0xFFU);
    pseudo[39] = proto;
    u32 sum = 0;
    for (usize i = 0; i < sizeof(pseudo); i += 2) {
        sum += static_cast<u16>((static_cast<u16>(pseudo[i]) << 8) | pseudo[i + 1]);
    }
    return inet_checksum(seg, len, sum);
}

void sockaddr_ipv6_bytes(const SockAddr& addr, u8 out[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    if (sockaddr_is_ipv6_loopback(addr)) {
        memset(out, 0, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        out[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES - 1] = 1;
        return;
    }
    memcpy(out, addr.ipv6, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
}

u16 advertised_window_locked(const Socket* s) {
    return static_cast<u16>(s->rx->space());
}

bool tcp_send_segment(const NetworkRef& network, const SockAddr& local, const SockAddr& peer, u32 seq, u32 ack,
                      u8 flags, u16 win, const void* payload = nullptr, usize payload_len = 0, u32 mark = 0) {
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    if (payload_len > 0) {
        const auto simulate_loss = g_drop_next_tx_data.exchange(false);
        if (simulate_loss) {
            return true;
        }
    }
#endif

    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return false;
    }

    skb->network = network;
    skb->mark = mark;
    // Include standard 4-byte MSS=1460 TCP option on SYN segments for real
    // Internet servers
    bool add_mss = ((flags & MINIOS_NET_TCP_SYN_MASK) != 0 && payload_len == 0);
    usize hdr_len = sizeof(TcpHdr) + (add_mss ? MINIOS_NET_TCP_MSS_OPTION_BYTES : 0);

    if (payload && payload_len > 0) {
        if (!skb->put_bytes(payload, payload_len)) {
            SkBuff::free(skb);
            return false;
        }
    }

    u8* hdr_ptr = skb->push(hdr_len);
    auto* th = reinterpret_cast<TcpHdr*>(hdr_ptr);
    th->src_port = htons(local.port);
    th->dst_port = htons(peer.port);
    th->seq = htonl(seq);
    th->ack = htonl(ack);
    th->data_off = data_offset(hdr_len);
    th->flags = flags;
    th->window = htons(win);
    th->checksum = 0;
    th->urgent = 0;

    if (add_mss) {
        u8* opt = hdr_ptr + sizeof(TcpHdr);
        opt[0] = MINIOS_NET_TCP_MSS_KIND;          // Kind = MSS
        opt[1] = MINIOS_NET_TCP_MSS_OPTION_BYTES;  // Length = 4
        opt[2] = static_cast<u8>((MINIOS_NET_TCP_MSS_BYTES >> 8) & 0xFF);
        opt[3] = static_cast<u8>(MINIOS_NET_TCP_MSS_BYTES & 0xFF);
    }

    if (peer.family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
        if (sockaddr_is_ipv6_loopback(peer) && sockaddr_is_ipv6_loopback(local)) {
            th->checksum = htons(l4_checksum6(MINIOS_NET_SOCKET_TCP_PROTOCOL, th, skb->len()));
            return ipv6_send_loopback(MINIOS_NET_SOCKET_TCP_PROTOCOL, skb);
        }
        u8 src6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES];
        u8 dst6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES];
        sockaddr_ipv6_bytes(peer, dst6);
        if (sockaddr_is_unspecified(local) || sockaddr_is_ipv6_loopback(local)) {
            ipv6_source_address(dst6, src6);
        } else {
            sockaddr_ipv6_bytes(local, src6);
        }
        const auto csum = ipv6_transport_checksum(MINIOS_NET_SOCKET_TCP_PROTOCOL, src6, dst6, th, skb->len());
        th->checksum = htons(csum);
        return ipv6_send(dst6, MINIOS_NET_SOCKET_TCP_PROTOCOL, skb);
    }
    const auto dst_ip = peer.ip;
    const auto src_ip = ((dst_ip >> 24) == 127 || dst_ip == MINIOS_NET_IPV4_LOCAL_ADDR) ? MINIOS_NET_IPV4_LOOPBACK_ADDR
                                                                                        : MINIOS_NET_IPV4_LOCAL_ADDR;
    th->checksum = htons(l4_checksum(src_ip, dst_ip, MINIOS_NET_SOCKET_TCP_PROTOCOL, th, skb->len()));
    return ipv4_send(dst_ip, MINIOS_NET_SOCKET_TCP_PROTOCOL, skb);
}
[[nodiscard]] bool enqueue_retrans_locked(Socket* s, u32 seq, u8 flags, const void* payload, usize payload_len) {
    u32 seq_len = static_cast<u32>(payload_len) + ((flags & MINIOS_NET_TCP_SYN_MASK) ? 1U : 0U) +
                  ((flags & MINIOS_NET_TCP_FIN_MASK) ? 1U : 0U);
    if (seq_len == 0) {
        return false;
    }

    auto* seg = new TcpRetransSeg();
    if (!seg) {
        return false;
    }
    seg->link.init();
    seg->seq = seq;
    seg->seq_len = seq_len;
    seg->mark = s->mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    seg->flags = flags;
    seg->sent_tick = arch::timer::ticks();
    seg->retries = 0;
    seg->payload_len = static_cast<u16>(payload_len);
    if (payload && payload_len > 0) {
        seg->payload = new u8[payload_len];
        if (!seg->payload) {
            delete seg;
            return false;
        }
        memcpy(seg->payload, payload, payload_len);
    }
    s->retrans_queue.push_back(&seg->link);
    return true;
}

// Append bytes into socket's 32 KiB RX ring buffer (caller holds s->lock)
usize deliver_rx_bytes_locked(Socket* s, const u8* data, usize len) {
    const auto take = s->rx->write(data, len);
    s->rcv_nxt += static_cast<u32>(take);
    return take;
}

// Drain any out-of-order buffered segments that are now contiguous with
// s->rcv_nxt
bool drain_ooo_queue_locked(Socket* s) {
    bool delivered_any = false;
    while (!s->ooo_queue.empty()) {
        auto* seg = lib::container_of(s->ooo_queue.next, &TcpOooSeg::link);
        if (seq_gt(seg->seq, s->rcv_nxt)) {
            break;  // Still a gap before this segment
        }
        seg->link.unlink();
        --s->ooo_count;

        u32 seg_end = seg->seq + seg->len;
        if (seq_gt(seg_end, s->rcv_nxt)) {
            u32 skip = s->rcv_nxt - seg->seq;
            usize remain = seg->len - skip;
            usize taken = deliver_rx_bytes_locked(s, seg->data + skip, remain);
            if (taken > 0) {
                delivered_any = true;
                auto* const domain = s->network.get();
                auto& counter = domain ? domain->ooo_reassembled : g_tcp_ooo_reassembled;
                counter.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
        }
        delete seg;
    }
    return delivered_any;
}

// Buffer an out-of-order segment in sorted sequence order (caller holds
// s->lock)
void insert_ooo_segment_locked(Socket* s, u32 seq, const u8* data, usize len) {
    if (len == 0 || s->ooo_count >= MINIOS_NET_TCP_OOO_LIMIT) {
        return;
    }

    // Locate sorted insertion spot & skip exact duplicates
    lib::ListHead* cur = s->ooo_queue.next;
    while (cur != &s->ooo_queue) {
        auto* existing = lib::container_of(cur, &TcpOooSeg::link);
        if (existing->seq == seq && existing->len >= len) {
            return;  // Duplicate OOO segment
        }
        if (seq_lt(seq, existing->seq)) {
            break;
        }
        cur = cur->next;
    }

    auto* seg = new TcpOooSeg();
    if (!seg) {
        return;
    }
    seg->link.init();
    seg->seq = seq;
    seg->len = static_cast<u16>(len);
    seg->data = new u8[len];
    if (!seg->data) {
        delete seg;
        return;
    }
    memcpy(seg->data, data, len);

    // Insert before `cur`
    seg->link.next = cur;
    seg->link.prev = cur->prev;
    cur->prev->next = &seg->link;
    cur->prev = &seg->link;
    ++s->ooo_count;
}

// ---------------------------------------------------------------------------
// VFS FileOps bridge for BSD Sockets (enables unified
// read/write/poll/epoll/io_uring!)
// ---------------------------------------------------------------------------

bool can_send(const Socket& s) {
    return s.tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE ||
           s.tcp_state == TcpState::MINIOS_NET_TCP_CLOSE_WAIT_STATE;
}

u32 send_capacity_locked(const Socket& s) {
    const auto& cc = s.congestion;
    const auto limit = cc.cwnd < cc.peer_win ? cc.cwnd : cc.peer_win;
    const auto outstanding = s.snd_nxt - s.snd_una;
    return outstanding < limit ? limit - outstanding : 0;
}

void abort_connection_locked(Socket& s, SocketError reason) {
    s.error = reason;
    s.tcp_state = TcpState::MINIOS_NET_TCP_CLOSED_STATE;
    s.peer_closed = true;
    s.clear_segments();
}

isize sock_fops_read(fs::File* f, void* buf, usize len) {
    return sock_recv(f, buf, len);
}

isize sock_fops_write(fs::File* f, const void* buf, usize len) {
    return sock_send(f, buf, len);
}

u32 sock_fops_poll(fs::File* f, sched::WaitQueueHead** out_wq) {
    auto* s = static_cast<Socket*>(f->priv);
    if (!s) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    if (out_wq) {
        *out_wq = &s->poll_wq;
    }

    sync::IrqLockGuard g(s->lock);
    u32 events = s->error == SocketError::MINIOS_NET_SOCKET_ERROR_NONE ? 0 : fs::MINIOS_FS_POLL_ERR_MASK;
    if (s->type == MINIOS_NET_SOCKET_DGRAM_TYPE) {
        if (!s->udp_rx_queue.empty()) {
            events |= fs::MINIOS_FS_POLL_IN_MASK;
        }
        events |= fs::MINIOS_FS_POLL_OUT_MASK;
    } else {
        if (s->tcp_state == TcpState::MINIOS_NET_TCP_LISTEN_STATE) {
            if (!s->accept.ready.empty()) {
                events |= fs::MINIOS_FS_POLL_IN_MASK;
            }
        } else {
            const auto eof = s->peer_closed || s->read_shutdown;
            if (s->rx->size() > 0 || eof) {
                events |= fs::MINIOS_FS_POLL_IN_MASK;
            }
            if (can_send(*s) && send_capacity_locked(*s)) {
                events |= fs::MINIOS_FS_POLL_OUT_MASK;
            }
            if (s->peer_closed || s->tcp_state == TcpState::MINIOS_NET_TCP_CLOSED_STATE) {
                events |= fs::MINIOS_FS_POLL_HUP_MASK;
            }
        }
    }
    return events;
}

bool send_fin(Socket* s) {
    SockAddr local{};
    SockAddr peer{};
    u32 seq = 0;
    u32 ack = 0;
    u16 window = 0;
    u32 mark = 0;
    bool queued = false;
    constexpr u8 MINIOS_NET_TCP_CLOSE_FLAGS = MINIOS_NET_TCP_FIN_MASK | MINIOS_NET_TCP_ACK_MASK;
    {
        sync::IrqLockGuard guard(s->lock);
        mark = s->mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        if (s->write_shutdown) {
            return true;
        }
        if (s->type == MINIOS_NET_SOCKET_STREAM_TYPE && can_send(*s)) {
            seq = s->snd_nxt;
            queued = enqueue_retrans_locked(s, seq, MINIOS_NET_TCP_CLOSE_FLAGS, nullptr, 0);
            if (queued) {
                ++s->snd_nxt;
                ack = s->rcv_nxt;
                window = advertised_window_locked(s);
                local = s->local;
                peer = s->peer;
                s->tcp_state =
                    s->peer_closed ? TcpState::MINIOS_NET_TCP_LAST_ACK_STATE : TcpState::MINIOS_NET_TCP_FIN_WAIT1_STATE;
                s->write_shutdown = true;
            }
        }
    }
    if (queued) {
        // Loopback can synchronously deliver both FIN and its ACK.
        tcp_send_segment(s->network, local, peer, seq, ack, MINIOS_NET_TCP_CLOSE_FLAGS, window, nullptr, 0, mark);
        s->poll_wq.wake_all(fs::MINIOS_FS_POLL_OUT_MASK);
    }
    return queued;
}

void sock_fops_close(fs::File* f) {
    auto* const s = static_cast<Socket*>(f->priv);
    if (!s) {
        return;
    }
    f->priv = nullptr;
    const auto sent = send_fin(s);
    if (sent) {
        sync::IrqLockGuard guard(s->lock);
        if (s->tcp_state != TcpState::MINIOS_NET_TCP_CLOSED_STATE) {
            s->close_tick = arch::timer::ticks();
            s->detached = true;
            return;
        }
    }
    unregister_socket(s);
    // 从表中摘除后不再接收新连接。逐个归还队列持有的引用。
    for (;;) {
        auto* const child = dequeue_child(s, true);
        if (!child) {
            break;
        }
        finish_handshake(*child);
        unregister_socket(child);
        sock_put(child);
    }
    sock_put(s);
}

const fs::FileOps MINIOS_NET_SOCKET_FILE_OPS = {
    .read = sock_fops_read,
    .write = sock_fops_write,
    .poll = sock_fops_poll,
    .sync = nullptr,
    .close = sock_fops_close,
};

}  // namespace

// ---------------------------------------------------------------------------
// L4 Demux Hooks & TCP Retransmission Timer
// ---------------------------------------------------------------------------

SkBuff* duplicate_skb(const SkBuff& origin) {
    auto* const copy = SkBuff::alloc(0);
    if (!copy) {
        return nullptr;
    }
    if (!copy->put_bytes(origin.data, origin.len())) {
        SkBuff::free(copy);
        return nullptr;
    }
    copy->network = origin.network;
    copy->src_ip = origin.src_ip;
    copy->dst_ip = origin.dst_ip;
    copy->src_port = origin.src_port;
    copy->dst_port = origin.dst_port;
    memcpy(copy->src_mac, origin.src_mac, sizeof(copy->src_mac));
    memcpy(copy->src_ip6, origin.src_ip6, sizeof(copy->src_ip6));
    memcpy(copy->dst_ip6, origin.dst_ip6, sizeof(copy->dst_ip6));
    copy->ipsec_decapsulated = origin.ipsec_decapsulated;
    copy->ipsec_protocol = origin.ipsec_protocol;
    copy->ipsec_tunnel_depth = origin.ipsec_tunnel_depth;
    copy->ipsec_layer_count = origin.ipsec_layer_count;
    for (usize i = 0; i < SkBuff::MINIOS_NET_SKB_IPSEC_LAYERS_MAX; ++i) {
        copy->ipsec_layer_protocol[i] = origin.ipsec_layer_protocol[i];
        copy->ipsec_layer_mode[i] = origin.ipsec_layer_mode[i];
        copy->ipsec_layer_identity[i] = origin.ipsec_layer_identity[i];
    }
    copy->ipsec_esn_high = origin.ipsec_esn_high;
    copy->mark = origin.mark;
    return copy;
}

void udp_deliver_multicast(SkBuff* skb, const SockAddr& source, const SockAddr& dest) {
    Socket* targets[MINIOS_NET_SOCKET_MULTICAST_GROUP_LIMIT]{};
    usize count = 0;
    {
        sync::IrqLockGuard table(g_sock_table_lock);
        for (auto* node = g_sockets.next; node != &g_sockets; node = node->next) {
            auto* const s = lib::container_of(node, &Socket::table_link);
            if (s->type != MINIOS_NET_SOCKET_DGRAM_TYPE || s->family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
                continue;
            }
            if (s->network != skb->network) {
                continue;
            }
            sync::IrqLockGuard guard(s->lock);
            if (!s->bound || s->local.port != dest.port) {
                continue;
            }
            if (!sockaddr_is_unspecified(s->local) && !sockaddr_equal(s->local, dest)) {
                continue;
            }
            if (s->udp_connected && !sockaddr_equal(s->peer, source)) {
                continue;
            }
            usize group_index = 0;
            if (!socket_multicast_group_index_locked(*s, dest.ipv6, group_index)) {
                continue;
            }
            if (!socket_accepts_multicast_source_locked(*s, group_index, source.ipv6)) {
                continue;
            }
            sock_get(s);
            targets[count++] = s;
            if (count == MINIOS_NET_SOCKET_MULTICAST_GROUP_LIMIT) {
                break;
            }
        }
    }
    for (usize i = 0; i < count; ++i) {
        auto* const target = targets[i];
        auto* const copy = duplicate_skb(*skb);
        bool queued = false;
        if (copy) {
            {
                sync::IrqLockGuard guard(target->lock);
                if (target->udp_queued < MINIOS_NET_UDP_QUEUE_LIMIT) {
                    target->udp_rx_queue.push_back(&copy->link);
                    ++target->udp_queued;
                    queued = true;
                }
            }
            if (queued) {
                target->poll_wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
            } else {
                SkBuff::free(copy);
            }
        }
        sock_put(target);
    }
    SkBuff::free(skb);
}

void udp_deliver(SkBuff* skb, SockAddr source, SockAddr dest) {
    skb->pull(sizeof(UdpHdr));
    skb->src_ip = source.ip;
    skb->src_port = source.port;
    skb->dst_port = dest.port;
    if (source.family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
        memcpy(skb->src_ip6, source.ipv6, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        memcpy(skb->dst_ip6, dest.ipv6, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        if (ipv6_addr_is_multicast(dest.ipv6)) {
            udp_deliver_multicast(skb, source, dest);
            return;
        }
    }
    Socket* target = nullptr;
    const auto found = g_routes.find(
        Routes::local(dest.port),
        [&](Socket& s) {
            if (s.network != skb->network || s.type != MINIOS_NET_SOCKET_DGRAM_TYPE) {
                return false;
            }
            return matches_address_sock(s, dest);
        },
        [&](Socket& s) {
            sock_get(&s);
            target = &s;
        });

    if (!found) {
        SkBuff::free(skb);
        return;
    }

    bool queued = false;
    {
        sync::IrqLockGuard g(target->lock);
        bool accepted = true;
        if (target->udp_connected) {
            if (!sockaddr_equal(target->peer, source)) {
                accepted = false;
            }
        }
        if (accepted && target->udp_queued < MINIOS_NET_UDP_QUEUE_LIMIT) {
            target->udp_rx_queue.push_back(&skb->link);
            ++target->udp_queued;
            queued = true;
        }
    }
    if (queued) {
        target->poll_wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
    } else {
        SkBuff::free(skb);
    }
    sock_put(target);
}

void udp_input(u32 src_ip, u32 dst_ip, SkBuff* skb, u8 family) {
    if (skb->len() < sizeof(UdpHdr)) {
        SkBuff::free(skb);
        return;
    }
    auto* uh = reinterpret_cast<const UdpHdr*>(skb->data);
    const auto sport = ntohs(uh->src_port);
    const auto dport = ntohs(uh->dst_port);
    const auto ulen = ntohs(uh->length);
    if (ulen < sizeof(UdpHdr) || ulen > skb->len()) {
        SkBuff::free(skb);
        return;
    }
    const auto checksum_ok =
        family == MINIOS_NET_SOCKET_FAMILY_IPV6
            ? (!uh->checksum || l4_checksum6(MINIOS_NET_SOCKET_UDP_PROTOCOL, skb->data, ulen) == 0)
            : (!uh->checksum || l4_checksum(src_ip, dst_ip, MINIOS_NET_SOCKET_UDP_PROTOCOL, skb->data, ulen) == 0);
    if (!checksum_ok) {
        SkBuff::free(skb);
        return;
    }
    skb->tail = skb->data + ulen;
    SockAddr source{};
    source.ip = src_ip;
    source.port = sport;
    source.family = family;
    SockAddr dest{};
    dest.ip = dst_ip;
    dest.port = dport;
    dest.family = family;
    if (family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
        source.ipv6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES - 1] = 1;
        dest.ipv6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES - 1] = 1;
    }
    udp_deliver(skb, source, dest);
}

void udp_input6(const u8 src[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], const u8 dst[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                SkBuff* skb) {
    if (skb->len() < sizeof(UdpHdr)) {
        SkBuff::free(skb);
        return;
    }
    auto* uh = reinterpret_cast<const UdpHdr*>(skb->data);
    const auto sport = ntohs(uh->src_port);
    const auto dport = ntohs(uh->dst_port);
    const auto ulen = ntohs(uh->length);
    if (ulen < sizeof(UdpHdr) || ulen > skb->len()) {
        SkBuff::free(skb);
        return;
    }
    if (uh->checksum && ipv6_transport_checksum(MINIOS_NET_SOCKET_UDP_PROTOCOL, src, dst, skb->data, ulen) != 0) {
        SkBuff::free(skb);
        return;
    }
    skb->tail = skb->data + ulen;
    SockAddr source{};
    sockaddr_fill_ipv6(source, src);
    source.port = sport;
    SockAddr dest{};
    sockaddr_fill_ipv6(dest, dst);
    dest.port = dport;
    udp_deliver(skb, source, dest);
}

namespace {
struct IncomingSegment {
    SockAddr source;
    SockAddr dest;
    u16 sport;
    u16 dport;
    u32 seq;
    u32 ack;
    u8 flags;
    u16 win;
    u8 family;
};
struct ConnectionMatch {
    Socket* socket;
    bool passive;
};
struct PendingAck {
    bool pending;
    u32 sequence;
    u32 number;
    u16 window;
};
struct FastRetransmit {
    bool pending = false;
    u32 sequence = 0;
    u32 ack = 0;
    u32 mark = 0;
    u8 flags = 0;
    u16 window = 0;
    u16 length = 0;
    u8* payload = nullptr;
    FastRetransmit() = default;
    FastRetransmit(const FastRetransmit&) = delete;
    FastRetransmit& operator=(const FastRetransmit&) = delete;
    ~FastRetransmit() { delete[] this->payload; }
};

bool decode_segment(const SockAddr& source, const SockAddr& dest, SkBuff* skb, IncomingSegment& segment) {
    if (skb->len() < sizeof(TcpHdr)) {
        return false;
    }
    bool checksum_bad = false;
    if (source.family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
        u8 src6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES];
        u8 dst6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES];
        sockaddr_ipv6_bytes(source, src6);
        sockaddr_ipv6_bytes(dest, dst6);
        checksum_bad = ipv6_transport_checksum(MINIOS_NET_SOCKET_TCP_PROTOCOL, src6, dst6, skb->data, skb->len()) != 0;
    } else {
        checksum_bad = l4_checksum(source.ip, dest.ip, MINIOS_NET_SOCKET_TCP_PROTOCOL, skb->data, skb->len()) != 0;
    }
    if (checksum_bad) {
        auto* const domain = skb->network.get();
        auto& counter = domain ? domain->bad_checksum : g_tcp_bad_csum;
        counter.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        return false;
    }

    auto* th = reinterpret_cast<const TcpHdr*>(skb->data);
    usize hlen = header_bytes(th->data_off);
    if (hlen < sizeof(TcpHdr) || hlen > skb->len()) {
        return false;
    }

    const auto sport = ntohs(th->src_port);
    const auto dport = ntohs(th->dst_port);
    const auto seq = ntohl(th->seq);
    const auto ack = ntohl(th->ack);
    const auto flags = th->flags;
    const auto win = ntohs(th->window);
    skb->pull(hlen);
    SockAddr src = source;
    src.port = sport;
    SockAddr dst = dest;
    dst.port = dport;
    segment = {src, dst, sport, dport, seq, ack, flags, win, source.family};
    return true;
}
// 命中时在桶锁内固定引用，释放桶锁以后才发送回复或唤醒等待者。
ConnectionMatch match_connection(const IncomingSegment& segment, const SockAddr& dest, const NetworkRef& network) {
    ConnectionMatch result{};
    const auto select = [&](Socket& s) {
        sock_get(&s);
        result.socket = &s;
    };
    const auto matches = [&](Socket& s, bool child) {
        if (s.network != network || s.type != MINIOS_NET_SOCKET_STREAM_TYPE) {
            return false;
        }
        if (s.family != segment.family) {
            return false;
        }
        if (s.accepted_child != child || !matches_address_sock(s, dest)) {
            return false;
        }
        if (child && s.peer.port != segment.sport) {
            return false;
        }
        sync::IrqLockGuard guard(s.lock);
        if (s.tcp_state == TcpState::MINIOS_NET_TCP_CLOSED_STATE) {
            return false;
        }
        if (s.tcp_state == TcpState::MINIOS_NET_TCP_LISTEN_STATE) {
            return true;
        }
        return sockaddr_equal(s.peer, segment.source);
    };
    const auto found =
        g_routes.find(Routes::child(segment.dport, segment.sport), [&](Socket& s) { return matches(s, true); }, select);
    if (!found) {
        const auto bound =
            g_routes.find(Routes::local(segment.dport), [&](Socket& s) { return matches(s, false); }, select);
        if (!bound) {
            return {};
        }
        sync::IrqLockGuard guard(result.socket->lock);
        result.passive = result.socket->tcp_state == TcpState::MINIOS_NET_TCP_LISTEN_STATE;
    }
    return result;
}

void accept_syn(Socket* listener, const IncomingSegment& segment) {
    const auto sport = segment.sport;
    const auto dport = segment.dport;
    const auto seq = segment.seq;
    const auto flags = segment.flags;
    const auto win = segment.win;
    constexpr u8 MINIOS_NET_TCP_OPEN_FLAGS = MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK;
    if ((flags & MINIOS_NET_TCP_OPEN_FLAGS) != MINIOS_NET_TCP_SYN_MASK) {
        return;
    }
    auto* const child = allocate_socket(MINIOS_NET_SOCKET_STREAM_TYPE, listener->family);
    if (!child) {
        return;
    }
    child->network = listener->network;
    child->bound = true;
    child->accepted_child = true;
    child->mark.store(listener->mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
                      lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    child->local = listener->local;
    if (sockaddr_is_unspecified(child->local)) {
        child->local = segment.dest;
    }
    child->local.port = dport;
    child->peer = segment.source;
    child->peer.port = sport;
    child->tcp_state = TcpState::MINIOS_NET_TCP_SYN_RCVD_STATE;
    child->rcv_nxt = seq + 1;
    u32 isn =
        static_cast<u32>((arch::timer::ticks() * MINIOS_NET_TCP_ISN_PER_TICK) + sport + MINIOS_NET_TCP_SERVER_ISN);
    child->snd_nxt = isn;
    child->snd_una = isn;
    child->congestion.peer_win = win;

    u32 synack_seq = child->snd_nxt++;
    u32 synack_ack = child->rcv_nxt;
    u16 synack_win = advertised_window_locked(child);
    // Child is still private, publish only after the SYN-ACK is tracked.
    const auto queued = enqueue_retrans_locked(child, synack_seq, MINIOS_NET_TCP_OPEN_FLAGS, nullptr, 0);
    if (!queued) {
        sock_put(child);
        return;
    }
    const auto published = enqueue_child(listener, child);
    if (!published) {
        sock_put(child);

        return;
    }
    tcp_send_segment(listener->network, child->local, child->peer, synack_seq, synack_ack,
                     MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK, synack_win, nullptr, 0,
                     child->mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER));
    return;
}

// Validate acknowledgement range before changing either window or state.
bool valid_ack_locked(const Socket& s, const IncomingSegment& in) {
    if (!(in.flags & MINIOS_NET_TCP_ACK_MASK)) {
        return false;
    }
    if (seq_gt(in.ack, s.snd_nxt) || seq_lt(in.ack, s.snd_una)) {
        return false;
    }
    if (s.tcp_state == TcpState::MINIOS_NET_TCP_SYN_SENT_STATE) {
        return (in.flags & MINIOS_NET_TCP_SYN_MASK) && in.ack == s.snd_nxt;
    }
    if (s.tcp_state == TcpState::MINIOS_NET_TCP_SYN_RCVD_STATE) {
        return in.ack == s.snd_nxt && in.seq == s.rcv_nxt;
    }
    return true;
}

bool valid_reset_locked(const Socket& s, const IncomingSegment& in) {
    if (s.tcp_state == TcpState::MINIOS_NET_TCP_SYN_SENT_STATE) {
        return (in.flags & MINIOS_NET_TCP_ACK_MASK) && in.ack == s.snd_nxt;
    }
    return in.seq == s.rcv_nxt;
}

// 握手有自己的序号规则。零窗口仍允许恰好位于下一序号的纯确认。
bool in_receive_window_locked(const Socket& s, const IncomingSegment& in, usize bytes) {
    if (s.tcp_state == TcpState::MINIOS_NET_TCP_SYN_SENT_STATE) {
        return true;
    }
    if (in.flags & MINIOS_NET_TCP_SYN_MASK) {
        return false;
    }
    if (in.seq == s.rcv_nxt) {
        return true;
    }
    if (seq_lt(in.seq, s.rcv_nxt)) {
        // 旧数据或重复 FIN 需要重新发送累计确认。纯 ACK 不可回退窗口。
        return bytes || (in.flags & MINIOS_NET_TCP_FIN_MASK);
    }
    return in.seq - s.rcv_nxt < advertised_window_locked(&s);
}

void acknowledge_close_locked(Socket& s, u32 ack) {
    if (ack != s.snd_nxt) {
        return;
    }
    if (s.tcp_state == TcpState::MINIOS_NET_TCP_FIN_WAIT1_STATE) {
        s.tcp_state = TcpState::MINIOS_NET_TCP_FIN_WAIT2_STATE;
    } else if (s.tcp_state == TcpState::MINIOS_NET_TCP_CLOSING_STATE) {
        advance_ack_locked(s, ack);
        s.tcp_state = TcpState::MINIOS_NET_TCP_TIME_WAIT_STATE;
    } else if (s.tcp_state == TcpState::MINIOS_NET_TCP_LAST_ACK_STATE) {
        advance_ack_locked(s, ack);
        s.tcp_state = TcpState::MINIOS_NET_TCP_CLOSED_STATE;
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
        g_final_acks.fetch_add(1);
#endif
    }
}

void handle_segment(Socket* exact, const IncomingSegment& segment, SkBuff* skb) {
    const auto seq = segment.seq;
    const auto ack = segment.ack;
    const auto flags = segment.flags;
    const auto win = segment.win;
    u32 wake_events = 0;
    bool completed = false;
    PendingAck reply{};
    FastRetransmit retry{};
    {
        sync::IrqLockGuard g(exact->lock);
        if (flags & MINIOS_NET_TCP_RST_MASK) {
            if (!valid_reset_locked(*exact, segment)) {
                return;
            }
            completed = exact->listener != nullptr;
            const auto opening = exact->tcp_state == TcpState::MINIOS_NET_TCP_SYN_SENT_STATE;
            const auto reason =
                opening ? SocketError::MINIOS_NET_SOCKET_ERROR_REFUSED : SocketError::MINIOS_NET_SOCKET_ERROR_RESET;
            abort_connection_locked(*exact, reason);
            wake_events |= fs::MINIOS_FS_POLL_IN_MASK | fs::MINIOS_FS_POLL_HUP_MASK | fs::MINIOS_FS_POLL_ERR_MASK;
        } else {
            if (!valid_ack_locked(*exact, segment)) {
                return;
            }
            if (!in_receive_window_locked(*exact, segment, skb->len())) {
                return;
            }
            const auto was_blocked = !send_capacity_locked(*exact);
            const auto window_changed = win != exact->congestion.peer_win;
            // 相同累计确认号下窗口只会因对端读取而扩大，旧的零窗报告可能乱序到达。
            // 握手和新的累计确认更新基准，允许窗口缩小到零。
            const auto advanced = ack != exact->snd_una || (flags & MINIOS_NET_TCP_SYN_MASK);
            if (advanced || win > exact->congestion.peer_win) {
                exact->congestion.peer_win = win;
            }
            const auto active_open = exact->tcp_state == TcpState::MINIOS_NET_TCP_SYN_SENT_STATE;
            if (active_open || exact->tcp_state == TcpState::MINIOS_NET_TCP_SYN_RCVD_STATE) {
                if (active_open) {
                    exact->rcv_nxt = seq + 1;
                    reply = {true, exact->snd_nxt, exact->rcv_nxt, advertised_window_locked(exact)};
                }
                advance_ack_locked(*exact, ack);
                completed = !active_open;
                exact->tcp_state = TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE;
                wake_events |= fs::MINIOS_FS_POLL_OUT_MASK;
            }
            acknowledge_close_locked(*exact, ack);
            if (exact->fin.delivered && (flags & MINIOS_NET_TCP_FIN_MASK)) {
                reply = {true, exact->snd_nxt, exact->rcv_nxt, advertised_window_locked(exact)};
            }
            if (accepts_segment(exact->tcp_state)) {
                // --- 1. Cumulative ACK processing + Retrans Queue pruning +
                // Reno CC
                // ---
                if (flags & MINIOS_NET_TCP_ACK_MASK) {
                    if (seq_gt(ack, exact->snd_una)) {
                        advance_ack_locked(*exact, ack);
                    } else if (!window_changed && duplicate_ack_locked(*exact, ack, skb->len(), flags)) {
                        // Duplicate ACK -> Fast Retransmit on 3rd dup ACK!
                        ++exact->congestion.dup_ack_cnt;
                        if (exact->congestion.dup_ack_cnt == MINIOS_NET_TCP_DUP_ACK_THRESHOLD) {
                            exact->congestion.ssthresh = (exact->congestion.cwnd / 2 > 2 * MINIOS_NET_TCP_MSS_BYTES)
                                                             ? (exact->congestion.cwnd / 2)
                                                             : (2 * MINIOS_NET_TCP_MSS_BYTES);
                            exact->congestion.cwnd = exact->congestion.ssthresh +
                                                     MINIOS_NET_TCP_DUP_ACK_THRESHOLD * MINIOS_NET_TCP_MSS_BYTES;

                            auto* head = lib::container_of(exact->retrans_queue.next, &TcpRetransSeg::link);
                            head->sent_tick = arch::timer::ticks();
                            retry.pending = true;
                            retry.sequence = head->seq;
                            retry.ack = exact->rcv_nxt;
                            retry.mark = head->mark;
                            retry.flags = head->flags;
                            retry.window = advertised_window_locked(exact);
                            retry.length = head->payload_len;
                            if (retry.length > 0 && head->payload) {
                                retry.payload = new u8[retry.length];
                                if (retry.payload) {
                                    memcpy(retry.payload, head->payload, retry.length);
                                } else {
                                    retry.pending = false;
                                }
                            }
                            auto* const domain = exact->network.get();
                            auto& counter = domain ? domain->fast_retrans : g_tcp_fast_retrans;
                            counter.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
                        }
                    }
                }

                if (was_blocked && send_capacity_locked(*exact)) {
                    wake_events |= fs::MINIOS_FS_POLL_OUT_MASK;
                }
                // --- 2. Payload Delivery (In-Order + Out-of-Order Reassembly!)
                // ---
                u32 payload_len = static_cast<u32>(skb->len());
                if (payload_len > 0 && !exact->fin.delivered) {
                    u32 seg_end = seq + payload_len;
                    if (seq_le(seq, exact->rcv_nxt) && seq_gt(seg_end, exact->rcv_nxt)) {
                        // In-order (or partially overlapping retransmission)
                        u32 skip = exact->rcv_nxt - seq;
                        usize taken = deliver_rx_bytes_locked(exact, skb->data + skip, payload_len - skip);
                        bool drained = drain_ooo_queue_locked(exact);
                        if (taken > 0 || drained) {
                            wake_events |= fs::MINIOS_FS_POLL_IN_MASK;
                        }
                        reply = {true, exact->snd_nxt, exact->rcv_nxt, advertised_window_locked(exact)};
                    } else if (seq_gt(seq, exact->rcv_nxt)) {
                        // Future out-of-order segment -> buffer & send
                        // immediate Dup ACK!
                        insert_ooo_segment_locked(exact, seq, skb->data, payload_len);
                        reply = {true, exact->snd_nxt, exact->rcv_nxt, advertised_window_locked(exact)};
                    } else {
                        // Duplicate already-received segment -> re-ACK so
                        // sender advances snd_una
                        reply = {true, exact->snd_nxt, exact->rcv_nxt, advertised_window_locked(exact)};
                    }
                }

                // --- 3. Deferred FIN handling (respects OOO data gaps!) ---
                if ((flags & MINIOS_NET_TCP_FIN_MASK) && !exact->fin.delivered) {
                    exact->fin.received = true;
                    exact->fin.sequence = seq + payload_len;
                }
                const auto fin_pending = exact->fin.received && !exact->fin.delivered;
                if (fin_pending && exact->rcv_nxt == exact->fin.sequence) {
                    exact->fin.delivered = true;
                    exact->rcv_nxt += 1;
                    exact->peer_closed = true;
                    if (exact->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE) {
                        exact->tcp_state = TcpState::MINIOS_NET_TCP_CLOSE_WAIT_STATE;
                    } else if (exact->tcp_state == TcpState::MINIOS_NET_TCP_FIN_WAIT1_STATE) {
                        exact->tcp_state = TcpState::MINIOS_NET_TCP_CLOSING_STATE;
                    } else {
                        exact->tcp_state = TcpState::MINIOS_NET_TCP_TIME_WAIT_STATE;
                    }
                    reply = {true, exact->snd_nxt, exact->rcv_nxt, advertised_window_locked(exact)};
                    wake_events |= (fs::MINIOS_FS_POLL_IN_MASK | fs::MINIOS_FS_POLL_HUP_MASK);
                }
            }
        }
    }

    if (completed) {
        finish_handshake(*exact);
    }
    if (retry.pending) {
        tcp_send_segment(exact->network, exact->local, exact->peer, retry.sequence, retry.ack, retry.flags,
                         retry.window, retry.payload, retry.length, retry.mark);
    }
    if (reply.pending) {
        tcp_send_segment(exact->network, exact->local, exact->peer, reply.sequence, reply.number,
                         MINIOS_NET_TCP_ACK_MASK, reply.window, nullptr, 0,
                         exact->mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER));
    }
    if (wake_events != 0) {
        exact->poll_wq.wake_all(wake_events);
    }
}
void tcp_input_endpoint(const SockAddr& source, const SockAddr& dest, SkBuff* skb) {
    lib::ScopedOwner<SkBuff, SkBuff::free> packet(skb);
    IncomingSegment segment{};
    if (!decode_segment(source, dest, packet.get(), segment)) {
        return;
    }
    const auto match = match_connection(segment, segment.dest, skb->network);
    lib::ScopedOwner<Socket, sock_put> connection(match.socket);
    if (!connection) {
        // 只回答新建连接的 SYN，避免两个关闭端互相响应复位。
        if (segment.flags == MINIOS_NET_TCP_SYN_MASK) {
            const auto reset = MINIOS_NET_TCP_RST_MASK | MINIOS_NET_TCP_ACK_MASK;
            tcp_send_segment(skb->network, segment.dest, segment.source, 0, segment.seq + 1, reset, 0, nullptr, 0);
        }
        return;
    }
    if (match.passive) {
        accept_syn(connection.get(), segment);
        return;
    }
    handle_segment(connection.get(), segment, packet.get());
}
}  // namespace

void tcp_input(u32 src_ip, u32 dst_ip, SkBuff* skb, u8 family) {
    SockAddr source{};
    source.family = family;
    source.ip = src_ip;
    SockAddr dest{};
    dest.family = family;
    dest.ip = dst_ip;
    if (family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
        source.ipv6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES - 1] = 1;
        dest.ipv6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES - 1] = 1;
    }
    tcp_input_endpoint(source, dest, skb);
}

void tcp_input6(const u8 src[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], const u8 dst[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                SkBuff* skb) {
    SockAddr source{};
    sockaddr_fill_ipv6(source, src);
    SockAddr dest{};
    sockaddr_fill_ipv6(dest, dst);
    tcp_input_endpoint(source, dest, skb);
}
// Periodic TCP Retransmission Timeout (RTO) scanner (invoked by `net-napi`
// every ~50 ms)
void tcp_timer_tick() {
    struct PendingRetrans {
        NetworkRef network;
        SockAddr local;
        SockAddr peer;
        u32 seq;
        u32 ack;
        u32 mark;
        u8 flags;
        u16 win;
        u16 payload_len;
        u8* payload;
    };

    constexpr usize MINIOS_NET_TCP_BATCH_LIMIT = 8;
    PendingRetrans batch[MINIOS_NET_TCP_BATCH_LIMIT]{};
    usize nbatch = 0;
    Socket* to_abort[MINIOS_NET_TCP_BATCH_LIMIT]{};
    usize nabort = 0;

    lib::ListHead retired{};
    retired.init();
    {
        sync::IrqLockGuard tg(g_sock_table_lock);
        for (auto* node = g_sockets.next; node != &g_sockets;) {
            auto* const s = lib::container_of(node, &Socket::table_link);
            node = node->next;
            if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE) {
                continue;
            }

            sync::IrqLockGuard sg(s->lock);
            const auto now = arch::timer::ticks();
            if (s->detached) {
                const auto expired = now - s->close_tick >= MINIOS_NET_TCP_CLOSE_TIMEOUT_TICKS;
                if (expired || s->tcp_state == TcpState::MINIOS_NET_TCP_CLOSED_STATE) {
                    // 退休列表仍持有引用。桶锁在 socket 锁外获取。
                    s->tcp_state = TcpState::MINIOS_NET_TCP_CLOSED_STATE;
                    s->table_link.unlink();
                    retired.push_back(&s->table_link);
                    continue;
                }
            }
            if (s->retrans_queue.empty()) {
                continue;
            }

            auto* head = lib::container_of(s->retrans_queue.next, &TcpRetransSeg::link);
            if (now - head->sent_tick < s->congestion.rto_ticks) {
                continue;
            }

            if (head->retries >= MINIOS_NET_TCP_RETRY_LIMIT) {
                if (nabort == MINIOS_NET_TCP_BATCH_LIMIT) {
                    continue;
                }
                abort_connection_locked(*s, SocketError::MINIOS_NET_SOCKET_ERROR_TIMEOUT);
                sock_get(s);
                to_abort[nabort++] = s;
                continue;
            }

            // 批次满时保留原有期限和重试次数，等下一个 tick 再处理。
            if (nbatch == MINIOS_NET_TCP_BATCH_LIMIT) {
                continue;
            }
            auto& pr = batch[nbatch];
            if (head->payload_len) {
                pr.payload = new u8[head->payload_len];
                if (!pr.payload) {
                    continue;
                }
                memcpy(pr.payload, head->payload, head->payload_len);
            }
            ++nbatch;
            // Exponential RTO backoff + Reno timeout congestion window reset
            // (cwnd = 1 MSS!)
            ++head->retries;
            head->sent_tick = now;
            s->congestion.rto_ticks = (s->congestion.rto_ticks * 2 <= MINIOS_NET_TCP_MAX_RTO_TICKS)
                                          ? (s->congestion.rto_ticks * 2)
                                          : MINIOS_NET_TCP_MAX_RTO_TICKS;
            s->congestion.ssthresh = (s->congestion.cwnd / 2 > 2 * MINIOS_NET_TCP_MSS_BYTES)
                                         ? (s->congestion.cwnd / 2)
                                         : (2 * MINIOS_NET_TCP_MSS_BYTES);
            s->congestion.cwnd = MINIOS_NET_TCP_MSS_BYTES;

            pr.network = s->network;
            pr.local = s->local;
            pr.peer = s->peer;
            pr.seq = head->seq;
            pr.ack = s->rcv_nxt;
            pr.mark = head->mark;
            pr.flags = head->flags;
            pr.win = advertised_window_locked(s);
            pr.payload_len = head->payload_len;
        }
    }
    while (!retired.empty()) {
        auto* const socket = lib::container_of(retired.pop_front(), &Socket::table_link);
        g_routes.erase(*socket);
        sock_put(socket);
    }

    for (usize i = 0; i < nabort; ++i) {
        finish_handshake(*to_abort[i]);
        to_abort[i]->poll_wq.wake_all(fs::MINIOS_FS_POLL_ERR_MASK | fs::MINIOS_FS_POLL_HUP_MASK |
                                      fs::MINIOS_FS_POLL_IN_MASK);
        sock_put(to_abort[i]);
    }
    for (usize i = 0; i < nbatch; ++i) {
        auto* const domain = batch[i].network.get();
        auto& counter = domain ? domain->rto_retrans : g_tcp_rto_retrans;
        counter.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        tcp_send_segment(batch[i].network, batch[i].local, batch[i].peer, batch[i].seq, batch[i].ack, batch[i].flags,
                         batch[i].win, batch[i].payload, batch[i].payload_len, batch[i].mark);
        delete[] batch[i].payload;
    }
}

void get_tcp_stats(u64& rto_retrans, u64& fast_retrans, u64& ooo_reassembled, u64& bad_csum) {
    rto_retrans = g_tcp_rto_retrans.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    fast_retrans = g_tcp_fast_retrans.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    ooo_reassembled = g_tcp_ooo_reassembled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    bad_csum = g_tcp_bad_csum.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void dump_netstat() {
    const NetworkRef network(sched::current()->net_ns);
    sync::IrqLockGuard tg(g_sock_table_lock);
    fs::output::print(
        "Proto  Local Address          Peer Address           State        "
        "RxQ    Cwnd    RTO\n");
    usize cnt = 0;
    for (auto* node = g_sockets.next; node != &g_sockets; node = node->next) {
        auto* const s = lib::container_of(node, &Socket::table_link);
        if (s->network != network) {
            continue;
        }
        sync::IrqLockGuard guard(s->lock);
        char lip[20], pip[20], lbuf[28], pbuf[28];
        format_ipv4(s->local.ip, lip, sizeof(lip));
        format_ipv4(s->peer.ip, pip, sizeof(pip));
        lib::ksnprintf(lbuf, sizeof(lbuf), "%s:%u", lip, s->local.port);
        lib::ksnprintf(pbuf, sizeof(pbuf), "%s:%u", pip, s->peer.port);
        const char* proto = (s->type == MINIOS_NET_SOCKET_STREAM_TYPE) ? "tcp" : "udp";
        const char* state = (s->type == MINIOS_NET_SOCKET_STREAM_TYPE) ? tcp_state_name(s->tcp_state) : "UNCONN";
        fs::output::print("%-5s  %-21s  %-21s  %-11s  %-5lu  %-6u  %lu\n", proto, lbuf, pbuf, state,
                          s->rx ? s->rx->size() : 0, s->congestion.cwnd, s->congestion.rto_ticks);
        ++cnt;
    }
    if (cnt == 0) {
        fs::output::print("(no active sockets)\n");
    }
}

// ---------------------------------------------------------------------------
// Public BSD Socket API
// ---------------------------------------------------------------------------

fs::File* sock_create(i32 sock_type) {
    return sock_create_family(sock_type, MINIOS_NET_SOCKET_FAMILY_IPV4);
}

fs::File* sock_create_family(i32 sock_type, u8 family) {
    auto* const s = allocate_socket(sock_type, family);
    if (!s) {
        return nullptr;
    }
    s->network = NetworkRef(sched::current()->net_ns);
    {
        sync::IrqLockGuard guard(g_sock_table_lock);
        g_sockets.push_back(&s->table_link);
    }
    auto* file = fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE, &MINIOS_NET_SOCKET_FILE_OPS, s);
    if (!file) {
        unregister_socket(s);
        sock_put(s);
    }
    return file;
}

bool sock_bind(fs::File* sock_file, SockAddr addr) {
    if (!sock_file || !sock_file->priv) {
        return false;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    return bind_local(*s, addr, false);
}

bool sock_listen(fs::File* sock_file, i32 backlog) {
    if (!sock_file || !sock_file->priv) {
        return false;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    sync::IrqLockGuard g(s->lock);
    if (s->accepted_child || s->write_shutdown) {
        return false;
    }
    if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE || !s->bound) {
        return false;
    }
    if (s->tcp_state != TcpState::MINIOS_NET_TCP_CLOSED_STATE &&
        s->tcp_state != TcpState::MINIOS_NET_TCP_LISTEN_STATE) {
        return false;
    }
    const auto bounded = backlog > MINIOS_NET_SOCKET_BACKLOG_LIMIT ? MINIOS_NET_SOCKET_BACKLOG_LIMIT : backlog;
    s->accept.backlog = bounded > 0 ? static_cast<usize>(bounded) : 1;
    s->tcp_state = TcpState::MINIOS_NET_TCP_LISTEN_STATE;
    return true;
}

#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
LookupSample take_lookup_sample() {
    const auto stats = g_routes.take_sample();
    return {stats.searches, stats.probes, stats.contended, Routes::MINIOS_SYNC_INDEX_BUCKET_COUNT, sizeof(g_routes)};
}

SocketUsageSample take_socket_usage() {
    const auto active = g_active_sockets.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    const auto rings = g_active_rx_rings.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    const auto peak_active = g_peak_sockets.exchange(active, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    const auto peak_rings = g_peak_rx_rings.exchange(rings, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    const auto baseline_active = g_usage_baseline_active;
    const auto baseline_rings = g_usage_baseline_rx_rings;
    g_usage_baseline_active = active;
    g_usage_baseline_rx_rings = rings;
    return {active,     peak_active,    baseline_active, rings,
            peak_rings, baseline_rings, sizeof(Socket),  sizeof(StreamBuffer)};
}
#endif

SocketInfo socket_info(fs::File& file) {
    auto& s = *static_cast<Socket*>(file.priv);
    sync::IrqLockGuard guard(s.lock);
    const auto listening = s.tcp_state == TcpState::MINIOS_NET_TCP_LISTEN_STATE;
    const auto connecting = s.tcp_state == TcpState::MINIOS_NET_TCP_SYN_SENT_STATE;
    const auto connected =
        s.type == MINIOS_NET_SOCKET_DGRAM_TYPE ? s.udp_connected : (accepts_segment(s.tcp_state) || s.write_shutdown);
    return {s.type, s.local, s.peer, listening, connecting, connected, s.reuse, s.error};
}

SocketError take_socket_error(fs::File& file) {
    auto& s = *static_cast<Socket*>(file.priv);
    sync::IrqLockGuard guard(s.lock);
    const auto error = s.error;
    s.error = SocketError::MINIOS_NET_SOCKET_ERROR_NONE;
    return error;
}

void set_reuse_address(fs::File& file, bool enabled) {
    auto& s = *static_cast<Socket*>(file.priv);
    sync::IrqLockGuard table(g_sock_table_lock);
    sync::IrqLockGuard guard(s.lock);
    s.reuse = enabled;
}

void set_socket_mark(fs::File& file, u32 mark) {
    if (!file.priv) {
        return;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    s.mark.store(mark, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

bool get_socket_mark(fs::File& file, u32& mark) {
    if (!file.priv) {
        return false;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    mark = s.mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    return true;
}

bool set_udp_encap(fs::File& file, u32 type) {
    if (!file.priv) {
        return false;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    if (s.type != MINIOS_NET_SOCKET_DGRAM_TYPE) {
        return false;
    }
    sync::IrqLockGuard guard(s.lock);
    s.udp_encap = type;
    return true;
}

bool get_udp_encap(fs::File& file, u32& type) {
    if (!file.priv) {
        return false;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    if (s.type != MINIOS_NET_SOCKET_DGRAM_TYPE) {
        return false;
    }
    sync::IrqLockGuard guard(s.lock);
    type = s.udp_encap;
    return true;
}

bool udp_encap_destination(const NetworkRef& network, const SockAddr& dest, u32& type) {
    u32 found_type = MINIOS_NET_SOCKET_UDP_ENCAP_NONE;
    {
        sync::IrqLockGuard table(g_sock_table_lock);
        (void)g_routes.find(
            Routes::local(dest.port),
            [&](Socket& s) {
                if (s.network != network || s.type != MINIOS_NET_SOCKET_DGRAM_TYPE) {
                    return false;
                }
                if (!matches_address_sock(s, dest)) {
                    return false;
                }
                sync::IrqLockGuard guard(s.lock);
                if (s.udp_encap == MINIOS_NET_SOCKET_UDP_ENCAP_NONE) {
                    return false;
                }
                found_type = s.udp_encap;
                return true;
            },
            [](Socket&) {});
    }
    if (found_type == MINIOS_NET_SOCKET_UDP_ENCAP_NONE) {
        return false;
    }
    type = found_type;
    return true;
}

MulticastOptionResult join_ipv6_multicast(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                          u32 ifindex) {
    if (!file.priv) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
    }
    if (!ipv6_addr_is_multicast(group)) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    const auto stored_ifindex = effective_multicast_ifindex(ifindex);
    {
        sync::IrqLockGuard guard(s.lock);
        if (s.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
        }
        if (!multicast_interface_allowed(ifindex)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_NO_DEVICE;
        }
        usize index = 0;
        if (socket_multicast_group_index_locked(s, group, index)) {
            if (ifindex == 0 || s.multicast_group_ifindex[index] == stored_ifindex) {
                return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_IN_USE;
            }
        }
        if (s.multicast_group_count == MINIOS_NET_SOCKET_MULTICAST_GROUP_LIMIT) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_RESOURCE;
        }
        const auto slot = s.multicast_group_count++;
        memcpy(s.multicast_groups[slot], group, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        s.multicast_group_ifindex[slot] = static_cast<u8>(stored_ifindex);
        s.multicast_group_include[slot] = false;
        s.multicast_group_source_count[slot] = 0;
    }
    ipv6_multicast_membership_join(group, stored_ifindex);
    return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_OK;
}

MulticastOptionResult leave_ipv6_multicast(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                           u32 ifindex) {
    if (!file.priv) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
    }
    if (!ipv6_addr_is_multicast(group)) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    const auto stored_ifindex = effective_multicast_ifindex(ifindex);
    {
        sync::IrqLockGuard guard(s.lock);
        if (s.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
        }
        usize index = 0;
        if (!socket_multicast_group_index_locked(s, group, index)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        if (ifindex != 0 && s.multicast_group_ifindex[index] != stored_ifindex) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        const auto last = s.multicast_group_count - 1;
        if (index != last) {
            memcpy(s.multicast_groups[index], s.multicast_groups[last], MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
            s.multicast_group_ifindex[index] = s.multicast_group_ifindex[last];
            s.multicast_group_include[index] = s.multicast_group_include[last];
            s.multicast_group_source_count[index] = s.multicast_group_source_count[last];
            memcpy(s.multicast_group_sources[index], s.multicast_group_sources[last],
                   sizeof(s.multicast_group_sources[index]));
        }
        --s.multicast_group_count;
    }
    ipv6_multicast_membership_leave(group, stored_ifindex);
    return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_OK;
}

bool multicast_source_valid(const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]) {
    if (ipv6_addr_is_multicast(source)) {
        return false;
    }
    for (usize i = 0; i < MINIOS_NET_SOCKET_IPV6_ADDR_BYTES; ++i) {
        if (source[i]) {
            return true;
        }
    }
    return false;
}

bool multicast_source_index_locked(const Socket& socket, usize group_index,
                                   const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], usize& source_index) {
    for (usize i = 0; i < socket.multicast_group_source_count[group_index]; ++i) {
        if (memcmp(socket.multicast_group_sources[group_index][i], source, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES) == 0) {
            source_index = i;
            return true;
        }
    }
    return false;
}

MulticastOptionResult join_ipv6_multicast_source(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                                 const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex) {
    if (!file.priv) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
    }
    if (!ipv6_addr_is_multicast(group) || !multicast_source_valid(source)) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    const auto stored_ifindex = effective_multicast_ifindex(ifindex);
    bool new_group = false;
    {
        sync::IrqLockGuard guard(s.lock);
        if (s.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
        }
        if (!multicast_interface_allowed(ifindex)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_NO_DEVICE;
        }
        usize index = 0;
        if (socket_multicast_group_index_locked(s, group, index)) {
            if (s.multicast_group_ifindex[index] != stored_ifindex) {
                return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_IN_USE;
            }
            if (!s.multicast_group_include[index]) {
                return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
            }
            usize source_index = 0;
            if (multicast_source_index_locked(s, index, source, source_index)) {
                return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_IN_USE;
            }
            if (s.multicast_group_source_count[index] == MINIOS_NET_SOCKET_MULTICAST_SOURCE_LIMIT) {
                return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_RESOURCE;
            }
            memcpy(s.multicast_group_sources[index][s.multicast_group_source_count[index]++], source,
                   MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        } else {
            if (s.multicast_group_count == MINIOS_NET_SOCKET_MULTICAST_GROUP_LIMIT) {
                return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_RESOURCE;
            }
            const auto slot = s.multicast_group_count++;
            memcpy(s.multicast_groups[slot], group, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
            s.multicast_group_ifindex[slot] = static_cast<u8>(stored_ifindex);
            s.multicast_group_include[slot] = true;
            s.multicast_group_source_count[slot] = 1;
            memcpy(s.multicast_group_sources[slot][0], source, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
            new_group = true;
        }
    }
    if (new_group) {
        ipv6_multicast_membership_join_sources(group, stored_ifindex, source, 1);
    } else {
        ipv6_multicast_source_filter_report(group, stored_ifindex, 5, source, 1);
    }
    return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_OK;
}

MulticastOptionResult leave_ipv6_multicast_source(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                                  const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex) {
    if (!file.priv) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
    }
    if (!ipv6_addr_is_multicast(group) || !multicast_source_valid(source)) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    const auto stored_ifindex = effective_multicast_ifindex(ifindex);
    bool removed_group = false;
    {
        sync::IrqLockGuard guard(s.lock);
        if (s.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
        }
        if (!multicast_interface_allowed(ifindex)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_NO_DEVICE;
        }
        usize index = 0;
        if (!socket_multicast_group_index_locked(s, group, index)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        if (!s.multicast_group_include[index] || s.multicast_group_ifindex[index] != stored_ifindex) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        usize source_index = 0;
        if (!multicast_source_index_locked(s, index, source, source_index)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        const auto source_last = s.multicast_group_source_count[index] - 1;
        if (source_index != source_last) {
            memcpy(s.multicast_group_sources[index][source_index], s.multicast_group_sources[index][source_last],
                   MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        }
        --s.multicast_group_source_count[index];
        if (s.multicast_group_source_count[index] == 0) {
            const auto last = s.multicast_group_count - 1;
            if (index != last) {
                memcpy(s.multicast_groups[index], s.multicast_groups[last], MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
                s.multicast_group_ifindex[index] = s.multicast_group_ifindex[last];
                s.multicast_group_include[index] = s.multicast_group_include[last];
                s.multicast_group_source_count[index] = s.multicast_group_source_count[last];
                memcpy(s.multicast_group_sources[index], s.multicast_group_sources[last],
                       sizeof(s.multicast_group_sources[index]));
            }
            --s.multicast_group_count;
            removed_group = true;
        }
    }
    if (removed_group) {
        ipv6_multicast_membership_leave(group, stored_ifindex);
    }
    return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_OK;
}

MulticastOptionResult block_ipv6_multicast_source(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                                  const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex) {
    if (!file.priv) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
    }
    if (!ipv6_addr_is_multicast(group) || !multicast_source_valid(source)) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    const auto stored_ifindex = effective_multicast_ifindex(ifindex);
    {
        sync::IrqLockGuard guard(s.lock);
        if (s.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
        }
        if (!multicast_interface_allowed(ifindex)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_NO_DEVICE;
        }
        usize index = 0;
        if (!socket_multicast_group_index_locked(s, group, index)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        if (s.multicast_group_ifindex[index] != stored_ifindex) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        if (s.multicast_group_include[index]) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
        }
        usize source_index = 0;
        if (multicast_source_index_locked(s, index, source, source_index)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_IN_USE;
        }
        if (s.multicast_group_source_count[index] == MINIOS_NET_SOCKET_MULTICAST_SOURCE_LIMIT) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_RESOURCE;
        }
        memcpy(s.multicast_group_sources[index][s.multicast_group_source_count[index]++], source,
               MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
    }
    ipv6_multicast_source_filter_report(group, stored_ifindex, 6, source, 1);
    return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_OK;
}

MulticastOptionResult unblock_ipv6_multicast_source(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                                    const u8 source[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES], u32 ifindex) {
    if (!file.priv) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
    }
    if (!ipv6_addr_is_multicast(group) || !multicast_source_valid(source)) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    const auto stored_ifindex = effective_multicast_ifindex(ifindex);
    {
        sync::IrqLockGuard guard(s.lock);
        if (s.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
        }
        if (!multicast_interface_allowed(ifindex)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_NO_DEVICE;
        }
        usize index = 0;
        if (!socket_multicast_group_index_locked(s, group, index)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        if (s.multicast_group_ifindex[index] != stored_ifindex || s.multicast_group_include[index]) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        usize source_index = 0;
        if (!multicast_source_index_locked(s, index, source, source_index)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        const auto last = s.multicast_group_source_count[index] - 1;
        if (source_index != last) {
            memcpy(s.multicast_group_sources[index][source_index], s.multicast_group_sources[index][last],
                   MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        }
        --s.multicast_group_source_count[index];
    }
    ipv6_multicast_source_filter_report(group, stored_ifindex, 5, source, 1);
    return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_OK;
}

MulticastOptionResult filter_ipv6_multicast_sources(fs::File& file, const u8 group[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES],
                                                    const u8* sources, usize source_count, bool include, u32 ifindex) {
    if (!file.priv) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
    }
    if (!ipv6_addr_is_multicast(group) || source_count > MINIOS_NET_SOCKET_MULTICAST_SOURCE_LIMIT) {
        return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
    }
    for (usize i = 0; i < source_count; ++i) {
        if (!multicast_source_valid(sources + i * MINIOS_NET_SOCKET_IPV6_ADDR_BYTES)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
        }
        for (usize j = 0; j < i; ++j) {
            if (memcmp(sources + i * 16, sources + j * 16, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES) == 0) {
                return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID;
            }
        }
    }
    auto& s = *static_cast<Socket*>(file.priv);
    const auto stored_ifindex = effective_multicast_ifindex(ifindex);
    bool removed = false;
    {
        sync::IrqLockGuard guard(s.lock);
        if (s.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED;
        }
        if (!multicast_interface_allowed(ifindex)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_NO_DEVICE;
        }
        usize index = 0;
        if (!socket_multicast_group_index_locked(s, group, index)) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        if (s.multicast_group_ifindex[index] != stored_ifindex) {
            return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE;
        }
        if (include && !source_count) {
            const auto last = s.multicast_group_count - 1;
            if (index != last) {
                memcpy(s.multicast_groups[index], s.multicast_groups[last], MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
                s.multicast_group_ifindex[index] = s.multicast_group_ifindex[last];
                s.multicast_group_include[index] = s.multicast_group_include[last];
                s.multicast_group_source_count[index] = s.multicast_group_source_count[last];
                memcpy(s.multicast_group_sources[index], s.multicast_group_sources[last],
                       sizeof(s.multicast_group_sources[index]));
            }
            --s.multicast_group_count;
            removed = true;
        } else {
            s.multicast_group_include[index] = include;
            s.multicast_group_source_count[index] = static_cast<u8>(source_count);
            if (source_count) {
                memcpy(s.multicast_group_sources[index], sources, source_count * MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
            }
        }
    }
    if (removed) {
        ipv6_multicast_membership_leave(group, stored_ifindex);
    } else {
        const u8 record_type = include ? 3 : 4;
        ipv6_multicast_source_filter_report(group, stored_ifindex, record_type, sources, source_count);
    }
    return MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_OK;
}

bool set_ipv6_multicast_option(fs::File& file, Ipv6MulticastOption option, u32 value) {
    if (!file.priv) {
        return false;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    sync::IrqLockGuard guard(s.lock);
    if (s.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
        return false;
    }
    switch (option) {
        case Ipv6MulticastOption::MINIOS_NET_IPV6_MULTICAST_OPTION_INTERFACE: {
            if (!multicast_interface_allowed(value)) {
                return false;
            }
            s.multicast_ifindex = value;
            return true;
        }
        case Ipv6MulticastOption::MINIOS_NET_IPV6_MULTICAST_OPTION_HOPS: {
            if (value > 255) {
                return false;
            }
            s.multicast_hops = static_cast<u8>(value);
            return true;
        }
        case Ipv6MulticastOption::MINIOS_NET_IPV6_MULTICAST_OPTION_LOOP: {
            if (value > 1) {
                return false;
            }
            s.multicast_loop = static_cast<u8>(value);
            return true;
        }
    }
    return false;
}

bool get_ipv6_multicast_option(fs::File& file, Ipv6MulticastOption option, u32& value) {
    if (!file.priv) {
        return false;
    }
    auto& s = *static_cast<Socket*>(file.priv);
    sync::IrqLockGuard guard(s.lock);
    if (s.family != MINIOS_NET_SOCKET_FAMILY_IPV6) {
        return false;
    }
    switch (option) {
        case Ipv6MulticastOption::MINIOS_NET_IPV6_MULTICAST_OPTION_INTERFACE: {
            value = s.multicast_ifindex;
            return true;
        }
        case Ipv6MulticastOption::MINIOS_NET_IPV6_MULTICAST_OPTION_HOPS: {
            value = s.multicast_hops;
            return true;
        }
        case Ipv6MulticastOption::MINIOS_NET_IPV6_MULTICAST_OPTION_LOOP: {
            value = s.multicast_loop;
            return true;
        }
    }
    return false;
}

bool wait_writable(fs::File& file) {
    auto& s = *static_cast<Socket*>(file.priv);
    return sched::wait_for_io(s.poll_wq, [&] {
        sync::IrqLockGuard guard(s.lock);
        return !can_send(s) || send_capacity_locked(s);
    });
}

bool shutdown_stream(fs::File& file, bool read_end, bool write_end) {
    auto& s = *static_cast<Socket*>(file.priv);
    if (read_end) {
        {
            sync::IrqLockGuard guard(s.lock);
            s.read_shutdown = true;
        }
        s.poll_wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
    }
    if (write_end) {
        return send_fin(&s);
    }
    return true;
}

AcceptStatus accept_stream(fs::File& file, bool nonblocking, fs::File*& result) {
    auto* const s = static_cast<Socket*>(file.priv);
    if (!socket_info(file).listening) {
        return AcceptStatus::MINIOS_NET_ACCEPT_INVALID_STATUS;
    }
    Socket* child = nullptr;
    for (;;) {
        child = dequeue_child(s);
        if (child) {
            break;
        }
        if (nonblocking) {
            return AcceptStatus::MINIOS_NET_ACCEPT_AGAIN_STATUS;
        }
        const auto ready = sched::wait_for_io(s->poll_wq, [&]() {
            sync::IrqLockGuard guard(s->lock);
            return !s->accept.ready.empty();
        });
        if (!ready) {
            return AcceptStatus::MINIOS_NET_ACCEPT_INTERRUPTED_STATUS;
        }
    }
    bool failed = false;
    {
        sync::IrqLockGuard guard(child->lock);
        failed = child->tcp_state == TcpState::MINIOS_NET_TCP_CLOSED_STATE;
    }
    if (!failed) {
        result = fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE, &MINIOS_NET_SOCKET_FILE_OPS, child);
        if (result) {
            return AcceptStatus::MINIOS_NET_ACCEPT_READY_STATUS;
        }
    }
    unregister_socket(child);
    sock_put(child);
    return failed ? AcceptStatus::MINIOS_NET_ACCEPT_ABORTED_STATUS : AcceptStatus::MINIOS_NET_ACCEPT_NOMEMORY_STATUS;
}

fs::File* sock_accept(fs::File* listener, SockAddr* peer) {
    if (!listener || !listener->priv) {
        return nullptr;
    }
    fs::File* child = nullptr;
    const auto status = accept_stream(*listener, false, child);
    if (status != AcceptStatus::MINIOS_NET_ACCEPT_READY_STATUS) {
        return nullptr;
    }
    if (peer) {
        *peer = socket_info(*child).peer;
    }
    return child;
}

bool sock_connect(fs::File* sock_file, SockAddr peer, u64 timeout_ticks) {
    if (!sock_file || !sock_file->priv) {
        return false;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (peer.family != s->family) {
        return false;
    }
    if (s->type == MINIOS_NET_SOCKET_DGRAM_TYPE) {
        if (!peer.port) {
            return false;
        }
        const auto bound = bind_for_peer(*s, peer);
        if (!bound) {
            return false;
        }
        sync::IrqLockGuard guard(s->lock);
        s->peer = peer;
        s->udp_connected = true;
        s->error = SocketError::MINIOS_NET_SOCKET_ERROR_NONE;
        return true;
    }
    if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE) {
        return false;
    }

    // 被动连接的远端端口属于路由索引键，发布后直到摘除都不能改变。
    if (s->accepted_child) {
        return false;
    }
    const auto bound = bind_for_peer(*s, peer);
    if (!bound) {
        return false;
    }
    u32 syn_seq;
    u32 mark = 0;
    SockAddr local{};
    u16 win;
    {
        sync::IrqLockGuard g(s->lock);
        mark = s->mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        if (s->tcp_state != TcpState::MINIOS_NET_TCP_CLOSED_STATE) {
            return false;
        }
        if (s->write_shutdown) {
            return false;
        }
        s->error = SocketError::MINIOS_NET_SOCKET_ERROR_NONE;
        s->clear_segments();
        s->rx->clear();
        s->congestion = {};
        s->fin = {};
        s->peer_closed = false;
        s->write_shutdown = false;
        s->read_shutdown = false;
        s->peer = peer;
        s->tcp_state = TcpState::MINIOS_NET_TCP_SYN_SENT_STATE;
        u32 isn = static_cast<u32>((arch::timer::ticks() * MINIOS_NET_TCP_ISN_PER_TICK) + s->local.port + 1000U);
        s->snd_una = isn;
        s->snd_nxt = isn + 1;
        syn_seq = isn;
        local = s->local;
        win = advertised_window_locked(s);
        const auto queued = enqueue_retrans_locked(s, syn_seq, MINIOS_NET_TCP_SYN_MASK, nullptr, 0);
        if (!queued) {
            abort_connection_locked(*s, SocketError::MINIOS_NET_SOCKET_ERROR_RESOURCE);
            return false;
        }
    }

    const auto transmitted =
        tcp_send_segment(s->network, local, peer, syn_seq, 0, MINIOS_NET_TCP_SYN_MASK, win, nullptr, 0, mark);
    if (!transmitted) {
        sync::IrqLockGuard guard(s->lock);
        abort_connection_locked(*s, SocketError::MINIOS_NET_SOCKET_ERROR_RESOURCE);
        return false;
    }

    if (!timeout_ticks) {
        sync::IrqLockGuard guard(s->lock);
        return can_send(*s);
    }
    u64 deadline = arch::timer::ticks() + timeout_ticks;
    while (arch::timer::ticks() < deadline) {
        TcpState st;
        {
            sync::IrqLockGuard g(s->lock);
            st = s->tcp_state;
        }
        if (st == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE || st == TcpState::MINIOS_NET_TCP_CLOSE_WAIT_STATE) {
            return true;
        }
        if (st == TcpState::MINIOS_NET_TCP_CLOSED_STATE) {
            return false;
        }
        poll_rx();
        sched::sleep_ticks(1);
    }

    sync::IrqLockGuard guard(s->lock);
    if (s->tcp_state == TcpState::MINIOS_NET_TCP_SYN_SENT_STATE) {
        abort_connection_locked(*s, SocketError::MINIOS_NET_SOCKET_ERROR_TIMEOUT);
    }
    return can_send(*s);
}

isize sock_send(fs::File* sock_file, const void* buf, usize len) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE) {
        return -1;
    }
    if (!buf && len) {
        return -1;
    }

    const auto* src = static_cast<const u8*>(buf);
    usize sent = 0;
    while (sent < len) {
        usize chunk = len - sent;
        if (chunk > MINIOS_NET_TCP_MSS_BYTES) {
            chunk = MINIOS_NET_TCP_MSS_BYTES;
        }

        u32 seq, ack;
        u32 mark = 0;
        SockAddr local{};
        SockAddr peer{};
        u16 win;
        {
            sync::IrqLockGuard g(s->lock);
            mark = s->mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            if (!can_send(*s)) {
                return sent ? static_cast<isize>(sent) : -1;
            }
            const auto available = send_capacity_locked(*s);
            if (!available) {
                break;
            }
            if (chunk > available) {
                chunk = available;
            }
            seq = s->snd_nxt;
            const auto queued =
                enqueue_retrans_locked(s, seq, MINIOS_NET_TCP_PSH_MASK | MINIOS_NET_TCP_ACK_MASK, src + sent, chunk);
            if (!queued) {
                return sent ? static_cast<isize>(sent) : MINIOS_NET_SEND_NOBUFS_RESULT;
            }
            s->snd_nxt += static_cast<u32>(chunk);
            ack = s->rcv_nxt;
            local = s->local;
            peer = s->peer;
            win = advertised_window_locked(s);
        }

        // The retransmission queue owns these bytes, including on first-send failure.
        const auto transmitted =
            tcp_send_segment(s->network, local, peer, seq, ack, MINIOS_NET_TCP_PSH_MASK | MINIOS_NET_TCP_ACK_MASK, win,
                             src + sent, chunk, mark);
        sent += chunk;
        if (!transmitted) {
            break;
        }
    }
    return static_cast<isize>(sent);
}

static bool copy_bytes(vaddr_t dst, const void* data, usize count) {
    memcpy(reinterpret_cast<void*>(dst), data, count);
    return true;
}

static isize read_stream(Socket& s, vaddr_t dst, usize len, ReceiveCopy copy) {
    usize got = 0;
    bool closed = false;
    PendingAck update{};
    SockAddr local{};
    SockAddr peer{};
    {
        sync::IrqLockGuard guard(s.lock);
        const auto was_full = !s.rx->space();
        const auto copied = s.rx->consume(dst, len, copy, got);
        if (!copied) {
            return MINIOS_NET_RECEIVE_FAULT_RESULT;
        }
        closed = s.peer_closed || s.read_shutdown;
        if (was_full && got != 0) {
            update = {true, s.snd_nxt, s.rcv_nxt, advertised_window_locked(&s)};
            local = s.local;
            peer = s.peer;
        }
    }
    if (update.pending) {
        tcp_send_segment(s.network, local, peer, update.sequence, update.number, MINIOS_NET_TCP_ACK_MASK, update.window,
                         nullptr, 0, s.mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER));
    }
    if (!got && !closed) {
        return MINIOS_NET_RECEIVE_RETRY_RESULT;
    }
    return static_cast<isize>(got);
}

isize sock_recv(fs::File* file, void* buf, usize len) {
    if (!file || !file->priv) {
        return -1;
    }
    return receive_into(*file, reinterpret_cast<vaddr_t>(buf), len, copy_bytes, nullptr, false);
}

isize sock_recv_timeout(fs::File* sock_file, void* buf, usize len, u64 timeout_ticks) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type == MINIOS_NET_SOCKET_DGRAM_TYPE) {
        return sock_recvfrom_timeout(sock_file, buf, len, nullptr, timeout_ticks);
    }
    if (!len) {
        return 0;
    }

    const auto start = arch::timer::ticks();
    for (;;) {
        const auto count = read_stream(*s, reinterpret_cast<vaddr_t>(buf), len, copy_bytes);
        if (count != MINIOS_NET_RECEIVE_RETRY_RESULT || arch::timer::ticks() - start >= timeout_ticks) {
            return count;
        }
        poll_rx();
        sched::sleep_ticks(1);
    }
}

isize sock_sendto(fs::File* sock_file, const void* buf, usize len, SockAddr dst) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type != MINIOS_NET_SOCKET_DGRAM_TYPE) {
        return -1;
    }
    if (dst.family != s->family) {
        return -1;
    }
    const auto bound = bind_for_peer(*s, dst);
    if (!bound) {
        return -1;
    }
    if (s->family == MINIOS_NET_SOCKET_FAMILY_IPV6 && sockaddr_is_unspecified(dst)) {
        return -1;
    }

    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return -1;
    }
    skb->network = s->network;
    skb->mark = s->mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (!skb->put_bytes(buf, len)) {
        SkBuff::free(skb);
        return -1;
    }
    auto* uh = reinterpret_cast<UdpHdr*>(skb->push(sizeof(UdpHdr)));
    uh->src_port = htons(s->local.port);
    uh->dst_port = htons(dst.port);
    uh->length = htons(static_cast<u16>(skb->len()));
    uh->checksum = 0;

    if (s->family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
        if (sockaddr_is_ipv6_loopback(dst)) {
            u16 csum = l4_checksum6(MINIOS_NET_SOCKET_UDP_PROTOCOL, uh, skb->len());
            uh->checksum = htons(csum == 0 ? 0xFFFFU : csum);
            return ipv6_send_loopback(MINIOS_NET_SOCKET_UDP_PROTOCOL, skb) ? static_cast<isize>(len) : -1;
        }
        u8 src6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES];
        u8 dst6[MINIOS_NET_SOCKET_IPV6_ADDR_BYTES];
        memcpy(dst6, dst.ipv6, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        if (sockaddr_is_unspecified(s->local) || sockaddr_is_ipv6_loopback(s->local)) {
            ipv6_source_address(dst6, src6);
        } else {
            memcpy(src6, s->local.ipv6, MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        }
        u16 csum = ipv6_transport_checksum(MINIOS_NET_SOCKET_UDP_PROTOCOL, src6, dst6, uh, skb->len());
        uh->checksum = htons(csum == 0 ? 0xFFFFU : csum);
        if (ipv6_addr_is_multicast(dst6)) {
            bool loop = false;
            u8 hops = MINIOS_NET_IPV6_MULTICAST_DEFAULT_HOPS;
            {
                sync::IrqLockGuard guard(s->lock);
                loop = s->multicast_loop != 0;
                hops = s->multicast_hops;
            }
            if (loop) {
                auto* const local_copy = duplicate_skb(*skb);
                if (local_copy) {
                    SockAddr local_address{};
                    sockaddr_fill_ipv6(local_address, src6);
                    local_address.port = s->local.port;
                    SockAddr group_address{};
                    sockaddr_fill_ipv6(group_address, dst6);
                    group_address.port = dst.port;
                    udp_deliver(local_copy, local_address, group_address);
                }
            }
            if (!hops) {
                SkBuff::free(skb);
                return static_cast<isize>(len);
            }
            return ipv6_send(dst6, MINIOS_NET_SOCKET_UDP_PROTOCOL, skb, hops) ? static_cast<isize>(len) : -1;
        }
        return ipv6_send(dst6, MINIOS_NET_SOCKET_UDP_PROTOCOL, skb) ? static_cast<isize>(len) : -1;
    }
    u32 src_ip = ((dst.ip >> 24) == 127 || dst.ip == MINIOS_NET_IPV4_LOCAL_ADDR) ? MINIOS_NET_IPV4_LOOPBACK_ADDR
                                                                                 : MINIOS_NET_IPV4_LOCAL_ADDR;
    u16 csum = l4_checksum(src_ip, dst.ip, MINIOS_NET_SOCKET_UDP_PROTOCOL, uh, skb->len());
    uh->checksum = htons(csum == 0 ? 0xFFFFU : csum);

    return ipv4_send(dst.ip, MINIOS_NET_SOCKET_UDP_PROTOCOL, skb) ? static_cast<isize>(len) : -1;
}

static isize read_datagram(Socket* s, vaddr_t dst, usize len, ReceiveCopy copy, SockAddr* source) {
    SkBuff* skb = nullptr;
    usize count = 0;
    {
        sync::IrqLockGuard guard(s->lock);
        if (s->udp_rx_queue.empty()) {
            return MINIOS_NET_RECEIVE_RETRY_RESULT;
        }
        skb = lib::container_of(s->udp_rx_queue.next, &SkBuff::link);
        count = skb->len() < len ? skb->len() : len;
        if (count) {
            const auto copied = copy(dst, skb->data, count);
            if (!copied) {
                return MINIOS_NET_RECEIVE_FAULT_RESULT;
            }
        }
        skb->link.unlink();
        --s->udp_queued;
    }
    if (source) {
        if (s->family == MINIOS_NET_SOCKET_FAMILY_IPV6) {
            sockaddr_fill_ipv6(*source, skb->src_ip6);
            source->port = skb->src_port;
        } else {
            *source = SockAddr{skb->src_ip, skb->src_port, s->family};
        }
    }
    SkBuff::free(skb);
    return static_cast<isize>(count);
}

isize receive_into(fs::File& file, vaddr_t dst, usize len, ReceiveCopy copy, SockAddr* source, bool nonblocking) {
    auto& s = *static_cast<Socket*>(file.priv);
    const auto udp = s.type == MINIOS_NET_SOCKET_DGRAM_TYPE;
    if (!udp && !len) {
        return 0;
    }
    for (;;) {
        isize count = 0;
        if (udp) {
            count = read_datagram(&s, dst, len, copy, source);
        } else {
            count = read_stream(s, dst, len, copy);
        }
        if (count != MINIOS_NET_RECEIVE_RETRY_RESULT || nonblocking) {
            return count;
        }
        const auto ready = sched::wait_for_io(s.poll_wq, [&] {
            sync::IrqLockGuard guard(s.lock);
            if (udp) {
                return !s.udp_rx_queue.empty();
            }
            if (s.peer_closed || s.read_shutdown) {
                return true;
            }
            return s.rx->size() > 0;
        });
        if (!ready) {
            return sched::MINIOS_SCHED_IO_CANCELED_ERROR;
        }
    }
}

isize sock_recvfrom(fs::File* file, void* buf, usize len, SockAddr* source) {
    if (!file || !file->priv) {
        return -1;
    }
    return receive_into(*file, reinterpret_cast<vaddr_t>(buf), len, copy_bytes, source, false);
}

isize sock_recvfrom_timeout(fs::File* sock_file, void* buf, usize len, SockAddr* out_src, u64 timeout_ticks) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);

    const auto start = arch::timer::ticks();
    for (;;) {
        const auto received = read_datagram(s, reinterpret_cast<vaddr_t>(buf), len, copy_bytes, out_src);
        if (received != MINIOS_NET_RECEIVE_RETRY_RESULT || arch::timer::ticks() - start >= timeout_ticks) {
            return received;
        }
        poll_rx();
        sched::sleep_ticks(1);
    }
}

void sock_close(fs::File* sock_file) {
    fs::close(sock_file);
}

#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
namespace detail {
i32 listen_limit(fs::File& file) {
    auto& listener = *static_cast<Socket*>(file.priv);
    sync::IrqLockGuard guard(listener.lock);
    return listener.accept.backlog;
}

EnqueueResult simulate_connection(fs::File& file) {
    auto* const child = allocate_socket(MINIOS_NET_SOCKET_STREAM_TYPE);
    if (!child) {
        return EnqueueResult::MINIOS_NET_TEST_OUT_OF_MEMORY;
    }
    auto* const listener = static_cast<Socket*>(file.priv);
    child->network = listener->network;
    const auto accepted = enqueue_child(listener, child);
    if (accepted) {
        return EnqueueResult::MINIOS_NET_TEST_CHILD_ACCEPTED;
    }
    sock_put(child);
    return EnqueueResult::MINIOS_NET_TEST_QUEUE_FULL;
}

bool check_control_segments() {
    Socket socket{};
    socket.init_fields(MINIOS_NET_SOCKET_STREAM_TYPE);
    lib::ScopedOwner<SkBuff, SkBuff::free> empty(SkBuff::alloc());
    if (!socket.rx || !empty) {
        return false;
    }
    socket.tcp_state = TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE;
    socket.rcv_nxt = UINT32_MAX - 1;
    const auto original = socket.snd_una;
    const auto window = socket.congestion.peer_win;
    const u8 sample = 1;
    const auto queued = enqueue_retrans_locked(&socket, original, MINIOS_NET_TCP_ACK_MASK, &sample, 1);
    if (!queued) {
        return false;
    }
    ++socket.snd_nxt;
    insert_ooo_segment_locked(&socket, socket.rcv_nxt + 2, &sample, 1);
    if (socket.ooo_count != 1) {
        return false;
    }
    IncomingSegment control{};
    control.flags = MINIOS_NET_TCP_ACK_MASK;
    control.seq = socket.rcv_nxt;
    control.ack = socket.snd_nxt + 1;
    handle_segment(&socket, control, empty.get());
    if (socket.snd_una != original || socket.congestion.peer_win != window) {
        return false;
    }
    control.ack = socket.snd_nxt;
    control.seq += MINIOS_NET_SOCKET_RX_BYTES;
    handle_segment(&socket, control, empty.get());
    if (socket.snd_una != original || socket.retrans_queue.empty()) {
        return false;
    }
    // 同一 ACK 的开窗通知先到，先前发出的零窗口报告迟到，发送方仍须能继续。
    control.seq = socket.rcv_nxt;
    control.ack = original;
    socket.congestion.peer_win = 0;
    control.win = 16;
    handle_segment(&socket, control, empty.get());
    control.win = 0;
    handle_segment(&socket, control, empty.get());
    if (socket.congestion.peer_win != 16) {
        return false;
    }
    control.seq += MINIOS_NET_SOCKET_RX_BYTES;
    control.flags = MINIOS_NET_TCP_RST_MASK;
    handle_segment(&socket, control, empty.get());
    if (socket.peer_closed || socket.ooo_count != 1) {
        return false;
    }
    control.seq = socket.rcv_nxt;
    handle_segment(&socket, control, empty.get());
    if (!socket.peer_closed || !socket.retrans_queue.empty()) {
        return false;
    }
    return socket.ooo_queue.empty() && !socket.ooo_count;
}

u64 final_ack_count() {
    return g_final_acks.load();
}

void drop_next_data_segment() {
    g_drop_next_tx_data.store(true);
}

bool retransmit_pending(fs::File& file) {
    auto& socket = *static_cast<Socket*>(file.priv);
    sync::IrqLockGuard guard(socket.lock);
    return !socket.retrans_queue.empty();
}

bool send_reversed_pair(fs::File& file) {
    constexpr char MINIOS_NET_TEST_FIRST_DATA[] = "HELLO";
    constexpr char MINIOS_NET_TEST_SECOND_DATA[] = "WORLD";
    constexpr u16 MINIOS_NET_TEST_WINDOW_BYTES = 32768;
    constexpr u8 MINIOS_NET_TEST_DATA_FLAGS = MINIOS_NET_TCP_PSH_MASK | MINIOS_NET_TCP_ACK_MASK;
    const auto first = static_cast<u32>(strlen(MINIOS_NET_TEST_FIRST_DATA));
    const auto second = static_cast<u32>(strlen(MINIOS_NET_TEST_SECOND_DATA));
    auto& socket = *static_cast<Socket*>(file.priv);
    u32 seq;
    u32 ack;
    SockAddr local{};
    SockAddr peer{};
    {
        sync::IrqLockGuard guard(socket.lock);
        seq = socket.snd_nxt;
        socket.snd_nxt += first + second;
        ack = socket.rcv_nxt;
        local = socket.local;
        peer = socket.peer;
    }
    const auto mark = socket.mark.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    const auto sent = tcp_send_segment(socket.network, local, peer, seq + first, ack, MINIOS_NET_TEST_DATA_FLAGS,
                                       MINIOS_NET_TEST_WINDOW_BYTES, MINIOS_NET_TEST_SECOND_DATA, second, mark);
    if (!sent) {
        return false;
    }
    return tcp_send_segment(socket.network, local, peer, seq, ack, MINIOS_NET_TEST_DATA_FLAGS,
                            MINIOS_NET_TEST_WINDOW_BYTES, MINIOS_NET_TEST_FIRST_DATA, first, mark);
}
}  // namespace detail
#endif
}  // namespace net
