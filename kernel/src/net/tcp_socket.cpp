#include <arch/timer.hpp>
#include <drivers/virtio_net.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/list.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <net/detail/test_link.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace net {

namespace {

constexpr u8 MINIOS_NET_SOCKET_TCP_PROTOCOL = 6;
constexpr u8 MINIOS_NET_SOCKET_UDP_PROTOCOL = 17;

constexpr u8 MINIOS_NET_TCP_FIN_MASK = 0x01;
constexpr u8 MINIOS_NET_TCP_SYN_MASK = 0x02;
constexpr u8 MINIOS_NET_TCP_RST_MASK = 0x04;
constexpr u8 MINIOS_NET_TCP_PSH_MASK = 0x08;
constexpr u8 MINIOS_NET_TCP_ACK_MASK = 0x10;

constexpr u32 MINIOS_NET_TCP_WINDOW_LIMIT = 65536;
constexpr u32 MINIOS_NET_TCP_DUP_ACK_THRESHOLD = 3;
constexpr u32 MINIOS_NET_TCP_MSS_BYTES = 1460;
constexpr u64 MINIOS_NET_TCP_INITIAL_RTO_TICKS = 20;  // 200 ms initial RTO (fast recovery on LAN/SLIRP)
constexpr u64 MINIOS_NET_TCP_MAX_RTO_TICKS = 300;     // 3 s cap
constexpr u32 MINIOS_NET_TCP_RETRY_LIMIT = 6;

// RFC 793 32-bit modular sequence-number arithmetic (handles ISN wrap-around
// cleanly!)
inline bool seq_lt(u32 a, u32 b) {
    return static_cast<i32>(a - b) < 0;
}
inline bool seq_le(u32 a, u32 b) {
    return static_cast<i32>(a - b) <= 0;
}
inline bool seq_gt(u32 a, u32 b) {
    return static_cast<i32>(a - b) > 0;
}
[[maybe_unused]] inline bool seq_ge(u32 a, u32 b) {
    return static_cast<i32>(a - b) >= 0;
}

struct __attribute__((packed)) UdpHdr {
    u16 src_port;
    u16 dst_port;
    u16 length;
    u16 checksum;
};

struct __attribute__((packed)) TcpHdr {
    u16 src_port;
    u16 dst_port;
    u32 seq;
    u32 ack;
    u8 data_off;
    u8 flags;
    u16 window;
    u16 checksum;
    u16 urgent;
};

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
        case TcpState::MINIOS_NET_TCP_TIME_WAIT_STATE: {
            return "TIME_WAIT";
        }
        default: {
            return "UNKNOWN";
        }
    }
}

constexpr usize MINIOS_NET_SOCKET_RX_BYTES = 32768;  // 32 KiB per-socket RX stream ring buffer
constexpr usize MINIOS_NET_TCP_OOO_LIMIT = 16;

// Unacknowledged outgoing segment tracked for RTO & Fast Retransmit
struct TcpRetransSeg {
    lib::ListHead link{};
    u32 seq = 0;
    u32 seq_len = 0;  // payload_len + (SYN?1:0) + (FIN?1:0)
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

struct Socket {
    i32 type = MINIOS_NET_SOCKET_STREAM_TYPE;
    bool bound = false;
    SockAddr local{};
    SockAddr peer{};

    // TCP state machine, flow control & Reno congestion control
    TcpState tcp_state = TcpState::MINIOS_NET_TCP_CLOSED_STATE;
    u32 snd_nxt = 1000;
    u32 snd_una = 1000;
    u32 rcv_nxt = 0;
    u32 cwnd = MINIOS_NET_TCP_MSS_BYTES * 2;  // Initial congestion window (2 MSS)
    u32 ssthresh = 32768;
    u16 peer_win = 32768;
    u64 rto_ticks = MINIOS_NET_TCP_INITIAL_RTO_TICKS;
    u32 dup_ack_cnt = 0;

    // Deferred FIN tracking (ensures FIN isn't delivered before buffered OOO
    // data!)
    bool fin_rcvd = false;
    bool fin_delivered = false;
    u32 fin_seq = 0;

    // Heap-allocated 32 KiB stream RX ring buffer (TCP)
    sync::IrqSpinLock lock;
    u8* rx_ring = nullptr;
    usize rx_head = 0;
    usize rx_tail = 0;
    usize rx_count = 0;
    bool peer_closed = false;

    // Retransmission queue & Out-of-Order reassembly queue
    lib::ListHead retrans_queue{};
    lib::ListHead ooo_queue{};
    usize ooo_count = 0;

    // UDP datagram RX queue
    lib::ListHead udp_rx_queue{};

    // TCP listen accept backlog
    // 等待 accept 的子连接直接挂在监听者上，无需每个套接字预留 4096 个指针。
    lib::ListHead accept_queue{};
    lib::ListHead accept_link{};
    usize backlog = 0;
    usize accept_count = 0;

    // Unified WaitQueue for blocking recv/accept AND Phase 8 epoll poll_table!
    sched::WaitQueueHead poll_wq;
    lib::Atomic<i32> refcnt{1};  // Linux sock_hold() / sock_put() lifetime guard
    lib::ListHead table_link{};

    void init_fields(i32 t) {
        this->type = t;
        if (t == MINIOS_NET_SOCKET_STREAM_TYPE) {
            this->rx_ring = new u8[MINIOS_NET_SOCKET_RX_BYTES];
        }
        this->retrans_queue.init();
        this->ooo_queue.init();
        this->udp_rx_queue.init();
        this->poll_wq.init();
    }

    ~Socket() {
        delete[] this->rx_ring;
        while (!this->retrans_queue.empty()) {
            auto* seg = lib::container_of(this->retrans_queue.pop_front(), &TcpRetransSeg::link);
            delete seg;
        }
        while (!this->ooo_queue.empty()) {
            auto* seg = lib::container_of(this->ooo_queue.pop_front(), &TcpOooSeg::link);
            delete seg;
        }
        while (!this->udp_rx_queue.empty()) {
            auto* skb = lib::container_of(this->udp_rx_queue.pop_front(), &SkBuff::link);
            SkBuff::free(skb);
        }
    }
};

sync::IrqSpinLock g_sock_table_lock;
lib::ListHead g_sockets{};
lib::Atomic<u16> g_ephemeral_port{40000};

// Global TCP reliability telemetry
lib::Atomic<u64> g_tcp_rto_retrans{0};
lib::Atomic<u64> g_tcp_fast_retrans{0};
lib::Atomic<u64> g_tcp_ooo_reassembled{0};
lib::Atomic<u64> g_tcp_bad_csum{0};

#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
lib::Atomic<bool> g_drop_next_tx_data{false};
#endif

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
    socket.dup_ack_cnt = 0;
    socket.rto_ticks = MINIOS_NET_TCP_INITIAL_RTO_TICKS;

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
    if (socket.cwnd < socket.ssthresh) {
        socket.cwnd += MINIOS_NET_TCP_MSS_BYTES;
    } else {
        u32 inc = (MINIOS_NET_TCP_MSS_BYTES * MINIOS_NET_TCP_MSS_BYTES) /
                  (socket.cwnd ? socket.cwnd : MINIOS_NET_TCP_MSS_BYTES);
        socket.cwnd += (inc > 0 ? inc : 1);
    }
    if (socket.cwnd > MINIOS_NET_TCP_WINDOW_LIMIT) {
        socket.cwnd = MINIOS_NET_TCP_WINDOW_LIMIT;
    }
}

void sock_get(Socket* s) {
    if (s) {
        s->refcnt.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void sock_put(Socket* s) {
    if (s && s->refcnt.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER) == 1) {
        delete s;
    }
}

void unregister_socket(Socket* s) {
    sync::IrqLockGuard guard(g_sock_table_lock);
    s->table_link.unlink();
}

// 同时发布到全局查找表和监听队列。先取表锁，顺序与定时器扫描相同。
bool enqueue_child(Socket* listener, Socket* child) {
    sync::IrqLockGuard table_guard(g_sock_table_lock);
    sync::IrqLockGuard guard(listener->lock);
    if (listener->table_link.empty() || listener->accept_count >= listener->backlog) {
        return false;
    }
    g_sockets.push_back(&child->table_link);
    listener->accept_queue.push_back(&child->accept_link);
    ++listener->accept_count;
    return true;
}

Socket* dequeue_child(Socket* listener) {
    sync::IrqLockGuard guard(listener->lock);
    auto* const node = listener->accept_queue.pop_front();
    if (!node) {
        return nullptr;
    }
    --listener->accept_count;
    return lib::container_of(node, &Socket::accept_link);
}

Socket* allocate_socket(i32 type) {
    auto* s = new Socket();
    if (!s) {
        return nullptr;
    }
    s->init_fields(type);
    if (type == MINIOS_NET_SOCKET_STREAM_TYPE && !s->rx_ring) {
        delete s;
        return nullptr;
    }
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

u16 advertised_window_locked(const Socket* s) {
    usize avail = (MINIOS_NET_SOCKET_RX_BYTES > s->rx_count) ? (MINIOS_NET_SOCKET_RX_BYTES - s->rx_count) : 0;
    if (avail > 65535) {
        avail = 65535;
    }
    return static_cast<u16>(avail);
}

bool tcp_send_segment(u32 dst_ip, u16 src_port, u16 dst_port, u32 seq, u32 ack, u8 flags, u16 win,
                      const void* payload = nullptr, usize payload_len = 0) {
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

    // Include standard 4-byte MSS=1460 TCP option on SYN segments for real
    // Internet servers
    bool add_mss = ((flags & MINIOS_NET_TCP_SYN_MASK) != 0 && payload_len == 0);
    usize hdr_len = sizeof(TcpHdr) + (add_mss ? 4 : 0);

    if (payload && payload_len > 0) {
        if (!skb->put_bytes(payload, payload_len)) {
            SkBuff::free(skb);
            return false;
        }
    }

    u8* hdr_ptr = skb->push(hdr_len);
    auto* th = reinterpret_cast<TcpHdr*>(hdr_ptr);
    th->src_port = htons(src_port);
    th->dst_port = htons(dst_port);
    th->seq = htonl(seq);
    th->ack = htonl(ack);
    th->data_off = static_cast<u8>((hdr_len / 4) << 4);
    th->flags = flags;
    th->window = htons(win);
    th->checksum = 0;
    th->urgent = 0;

    if (add_mss) {
        u8* opt = hdr_ptr + sizeof(TcpHdr);
        opt[0] = 2;  // Kind = MSS
        opt[1] = 4;  // Length = 4
        opt[2] = static_cast<u8>((MINIOS_NET_TCP_MSS_BYTES >> 8) & 0xFF);
        opt[3] = static_cast<u8>(MINIOS_NET_TCP_MSS_BYTES & 0xFF);
    }

    u32 src_ip = ((dst_ip >> 24) == 127 || dst_ip == MINIOS_NET_IPV4_LOCAL_ADDR) ? MINIOS_NET_IPV4_LOOPBACK_ADDR
                                                                                 : MINIOS_NET_IPV4_LOCAL_ADDR;
    th->checksum = htons(l4_checksum(src_ip, dst_ip, MINIOS_NET_SOCKET_TCP_PROTOCOL, th, skb->len()));

    return ipv4_send(dst_ip, MINIOS_NET_SOCKET_TCP_PROTOCOL, skb);
}

void enqueue_retrans_locked(Socket* s, u32 seq, u8 flags, const void* payload, usize payload_len) {
    u32 seq_len = static_cast<u32>(payload_len) + ((flags & MINIOS_NET_TCP_SYN_MASK) ? 1U : 0U) +
                  ((flags & MINIOS_NET_TCP_FIN_MASK) ? 1U : 0U);
    if (seq_len == 0) {
        return;
    }

    auto* seg = new TcpRetransSeg();
    seg->link.init();
    seg->seq = seq;
    seg->seq_len = seq_len;
    seg->flags = flags;
    seg->sent_tick = arch::timer::ticks();
    seg->retries = 0;
    seg->payload_len = static_cast<u16>(payload_len);
    if (payload && payload_len > 0) {
        seg->payload = new u8[payload_len];
        memcpy(seg->payload, payload, payload_len);
    }
    s->retrans_queue.push_back(&seg->link);
}

// Append bytes into socket's 32 KiB RX ring buffer (caller holds s->lock)
usize deliver_rx_bytes_locked(Socket* s, const u8* data, usize len) {
    usize space = MINIOS_NET_SOCKET_RX_BYTES - s->rx_count;
    usize take = (len < space) ? len : space;
    for (usize i = 0; i < take; ++i) {
        s->rx_ring[s->rx_tail] = data[i];
        s->rx_tail = (s->rx_tail + 1) % MINIOS_NET_SOCKET_RX_BYTES;
    }
    s->rx_count += take;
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
                g_tcp_ooo_reassembled.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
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
    seg->link.init();
    seg->seq = seq;
    seg->len = static_cast<u16>(len);
    seg->data = new u8[len];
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

    u32 events = 0;
    sync::IrqLockGuard g(s->lock);
    if (s->type == MINIOS_NET_SOCKET_DGRAM_TYPE) {
        if (!s->udp_rx_queue.empty()) {
            events |= fs::MINIOS_FS_POLL_IN_MASK;
        }
        events |= fs::MINIOS_FS_POLL_OUT_MASK;
    } else {
        if (s->tcp_state == TcpState::MINIOS_NET_TCP_LISTEN_STATE) {
            if (s->accept_count > 0) {
                events |= fs::MINIOS_FS_POLL_IN_MASK;
            }
        } else {
            if (s->rx_count > 0 || s->peer_closed) {
                events |= fs::MINIOS_FS_POLL_IN_MASK;
            }
            if (s->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE) {
                events |= fs::MINIOS_FS_POLL_OUT_MASK;
            }
            if (s->peer_closed || s->tcp_state == TcpState::MINIOS_NET_TCP_CLOSED_STATE) {
                events |= fs::MINIOS_FS_POLL_HUP_MASK;
            }
        }
    }
    return events;
}

void sock_fops_close(fs::File* f) {
    auto* s = static_cast<Socket*>(f->priv);
    if (!s) {
        return;
    }
    f->priv = nullptr;

    const auto connected = s->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE ||
                           s->tcp_state == TcpState::MINIOS_NET_TCP_CLOSE_WAIT_STATE;
    if (s->type == MINIOS_NET_SOCKET_STREAM_TYPE && connected) {
        u32 peer_ip = s->peer.ip;
        u16 lport = s->local.port;
        u16 rport = s->peer.port;
        u32 seq, ack;
        u16 win;
        {
            sync::IrqLockGuard g(s->lock);
            seq = s->snd_nxt++;
            ack = s->rcv_nxt;
            win = advertised_window_locked(s);
            s->tcp_state = (s->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE)
                               ? TcpState::MINIOS_NET_TCP_FIN_WAIT1_STATE
                               : TcpState::MINIOS_NET_TCP_LAST_ACK_STATE;
        }
        tcp_send_segment(peer_ip, lport, rport, seq, ack, MINIOS_NET_TCP_FIN_MASK | MINIOS_NET_TCP_ACK_MASK, win);
    }

    unregister_socket(s);
    // 从表中摘除后不再接收新连接。逐个归还队列持有的引用。
    while (auto* child = dequeue_child(s)) {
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

void udp_input(u32 src_ip, u32 dst_ip, SkBuff* skb) {
    (void)dst_ip;
    if (skb->len() < sizeof(UdpHdr)) {
        SkBuff::free(skb);
        return;
    }
    auto* uh = reinterpret_cast<const UdpHdr*>(skb->data);
    u16 sport = ntohs(uh->src_port);
    u16 dport = ntohs(uh->dst_port);
    u16 ulen = ntohs(uh->length);
    if (ulen < sizeof(UdpHdr) || ulen > skb->len()) {
        SkBuff::free(skb);
        return;
    }
    skb->pull(sizeof(UdpHdr));
    skb->tail = skb->data + (ulen - sizeof(UdpHdr));
    skb->src_ip = src_ip;
    skb->src_port = sport;
    skb->dst_port = dport;

    Socket* target = nullptr;
    {
        sync::IrqLockGuard g(g_sock_table_lock);
        for (auto* node = g_sockets.next; node != &g_sockets; node = node->next) {
            auto* const s = lib::container_of(node, &Socket::table_link);
            if (s->type != MINIOS_NET_SOCKET_DGRAM_TYPE) {
                continue;
            }
            if (s->bound && s->local.port == dport) {
                target = s;
                sock_get(target);
                break;
            }
        }
    }

    if (!target) {
        SkBuff::free(skb);
        return;
    }

    {
        sync::IrqLockGuard g(target->lock);
        target->udp_rx_queue.push_back(&skb->link);
    }
    target->poll_wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
    sock_put(target);
}

void tcp_input(u32 src_ip, u32 dst_ip, SkBuff* skb) {
    if (skb->len() < sizeof(TcpHdr)) {
        SkBuff::free(skb);
        return;
    }

    // Verify TCP pseudo-header checksum (RFC 793)
    if (l4_checksum(src_ip, dst_ip, MINIOS_NET_SOCKET_TCP_PROTOCOL, skb->data, skb->len()) != 0) {
        g_tcp_bad_csum.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        SkBuff::free(skb);
        return;
    }

    auto* th = reinterpret_cast<const TcpHdr*>(skb->data);
    usize hlen = static_cast<usize>((th->data_off >> 4) & 0x0FU) * 4ULL;
    if (hlen < sizeof(TcpHdr) || hlen > skb->len()) {
        SkBuff::free(skb);
        return;
    }

    u16 sport = ntohs(th->src_port);
    u16 dport = ntohs(th->dst_port);
    u32 seq = ntohl(th->seq);
    u32 ack = ntohl(th->ack);
    u8 flags = th->flags;
    u16 win = ntohs(th->window);
    skb->pull(hlen);

    // 1. Exact 4-tuple match first, then fallback to LISTEN socket on dport
    Socket* exact = nullptr;
    Socket* listener = nullptr;
    {
        sync::IrqLockGuard g(g_sock_table_lock);
        for (auto* node = g_sockets.next; node != &g_sockets; node = node->next) {
            auto* const s = lib::container_of(node, &Socket::table_link);
            if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE) {
                continue;
            }
            if (s->local.port != dport) {
                continue;
            }
            const auto matches_peer = s->peer.port == sport && s->peer.ip == src_ip;
            if (matches_peer && s->tcp_state != TcpState::MINIOS_NET_TCP_LISTEN_STATE) {
                exact = s;
                sock_get(exact);
                break;
            }
            if (s->tcp_state == TcpState::MINIOS_NET_TCP_LISTEN_STATE && !listener) {
                listener = s;
            }
        }
        if (!exact && listener) {
            sock_get(listener);
        }
    }

    // 2. Passive open (SYN received on LISTEN socket)
    const auto passive_open = !exact && listener;
    const auto initial_syn = (flags & (MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK)) == MINIOS_NET_TCP_SYN_MASK;
    if (passive_open && initial_syn) {
        auto* const child = allocate_socket(MINIOS_NET_SOCKET_STREAM_TYPE);
        if (!child) {
            sock_put(listener);
            SkBuff::free(skb);
            return;
        }
        child->bound = true;
        child->local = listener->local;
        child->peer = SockAddr{src_ip, sport};
        child->tcp_state = TcpState::MINIOS_NET_TCP_SYN_RCVD_STATE;
        child->rcv_nxt = seq + 1;
        u32 isn = static_cast<u32>((arch::timer::ticks() * 64000ULL) + sport + 5000U);
        child->snd_nxt = isn;
        child->snd_una = isn;
        child->peer_win = win ? win : 32768;

        u32 synack_seq = child->snd_nxt++;
        u32 synack_ack = child->rcv_nxt;
        u16 synack_win = advertised_window_locked(child);
        {
            sync::IrqLockGuard g(child->lock);
            enqueue_retrans_locked(child, synack_seq, MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK, nullptr, 0);
        }
        if (!enqueue_child(listener, child)) {
            sock_put(child);
            sock_put(listener);
            SkBuff::free(skb);
            return;
        }
        tcp_send_segment(src_ip, dport, sport, synack_seq, synack_ack,
                         MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK, synack_win);
        listener->poll_wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
        sock_put(listener);
        SkBuff::free(skb);
        return;
    }

    if (!exact) {
        if (listener) {
            sock_put(listener);
        }
        SkBuff::free(skb);
        return;
    }

    u32 wake_events = 0;
    bool send_ack = false;
    u32 ack_seq = 0, ack_num = 0;
    u16 ack_win = 0;

    // Optional Fast Retransmit payload copied out before unlocking s->lock
    bool do_fast_retrans = false;
    u32 fr_seq = 0, fr_ack = 0;
    u8 fr_flags = 0;
    u16 fr_win = 0, fr_len = 0;
    u8* fr_payload = nullptr;

    {
        sync::IrqLockGuard g(exact->lock);
        exact->peer_win = win;

        // Handle RST immediately in any state
        if (flags & MINIOS_NET_TCP_RST_MASK) {
            exact->peer_closed = true;
            exact->tcp_state = TcpState::MINIOS_NET_TCP_CLOSED_STATE;
            wake_events |= (fs::MINIOS_FS_POLL_IN_MASK | fs::MINIOS_FS_POLL_HUP_MASK | fs::MINIOS_FS_POLL_ERR_MASK);
        } else {
            // Handshake transitions
            if (exact->tcp_state == TcpState::MINIOS_NET_TCP_SYN_SENT_STATE &&
                (flags & (MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK)) ==
                    (MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK)) {
                exact->rcv_nxt = seq + 1;
                exact->snd_una = ack;
                exact->tcp_state = TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE;
                exact->rto_ticks = MINIOS_NET_TCP_INITIAL_RTO_TICKS;
                // Clear SYN from retransmission queue
                while (!exact->retrans_queue.empty()) {
                    auto* seg = lib::container_of(exact->retrans_queue.next, &TcpRetransSeg::link);
                    if (seq_le(seg->seq + seg->seq_len, exact->snd_una)) {
                        seg->link.unlink();
                        delete seg;
                    } else {
                        break;
                    }
                }
                send_ack = true;
                ack_seq = exact->snd_nxt;
                ack_num = exact->rcv_nxt;
                ack_win = advertised_window_locked(exact);
                wake_events |= fs::MINIOS_FS_POLL_OUT_MASK;
            } else if (exact->tcp_state == TcpState::MINIOS_NET_TCP_SYN_RCVD_STATE &&
                       (flags & MINIOS_NET_TCP_ACK_MASK)) {
                if (seq_gt(ack, exact->snd_una)) {
                    exact->snd_una = ack;
                    while (!exact->retrans_queue.empty()) {
                        auto* seg = lib::container_of(exact->retrans_queue.next, &TcpRetransSeg::link);
                        if (seq_le(seg->seq + seg->seq_len, exact->snd_una)) {
                            seg->link.unlink();
                            delete seg;
                        } else {
                            break;
                        }
                    }
                }
                exact->tcp_state = TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE;
                wake_events |= fs::MINIOS_FS_POLL_OUT_MASK;
            }

            if (accepts_segment(exact->tcp_state)) {
                // --- 1. Cumulative ACK processing + Retrans Queue pruning +
                // Reno CC
                // ---
                if (flags & MINIOS_NET_TCP_ACK_MASK) {
                    if (seq_gt(ack, exact->snd_una)) {
                        advance_ack_locked(*exact, ack);
                    } else if (duplicate_ack_locked(*exact, ack, skb->len(), flags)) {
                        // Duplicate ACK -> Fast Retransmit on 3rd dup ACK!
                        ++exact->dup_ack_cnt;
                        if (exact->dup_ack_cnt == MINIOS_NET_TCP_DUP_ACK_THRESHOLD) {
                            exact->ssthresh = (exact->cwnd / 2 > 2 * MINIOS_NET_TCP_MSS_BYTES)
                                                  ? (exact->cwnd / 2)
                                                  : (2 * MINIOS_NET_TCP_MSS_BYTES);
                            exact->cwnd = exact->ssthresh + MINIOS_NET_TCP_DUP_ACK_THRESHOLD * MINIOS_NET_TCP_MSS_BYTES;

                            auto* head = lib::container_of(exact->retrans_queue.next, &TcpRetransSeg::link);
                            head->sent_tick = arch::timer::ticks();
                            do_fast_retrans = true;
                            fr_seq = head->seq;
                            fr_ack = exact->rcv_nxt;
                            fr_flags = head->flags;
                            fr_win = advertised_window_locked(exact);
                            fr_len = head->payload_len;
                            if (fr_len > 0 && head->payload) {
                                fr_payload = new u8[fr_len];
                                memcpy(fr_payload, head->payload, fr_len);
                            }
                            g_tcp_fast_retrans.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
                        }
                    }
                }

                // --- 2. Payload Delivery (In-Order + Out-of-Order Reassembly!)
                // ---
                u32 payload_len = static_cast<u32>(skb->len());
                if (payload_len > 0) {
                    u32 seg_end = seq + payload_len;
                    if (seq_le(seq, exact->rcv_nxt) && seq_gt(seg_end, exact->rcv_nxt)) {
                        // In-order (or partially overlapping retransmission)
                        u32 skip = exact->rcv_nxt - seq;
                        usize taken = deliver_rx_bytes_locked(exact, skb->data + skip, payload_len - skip);
                        bool drained = drain_ooo_queue_locked(exact);
                        if (taken > 0 || drained) {
                            wake_events |= fs::MINIOS_FS_POLL_IN_MASK;
                        }
                        send_ack = true;
                        ack_seq = exact->snd_nxt;
                        ack_num = exact->rcv_nxt;
                        ack_win = advertised_window_locked(exact);
                    } else if (seq_gt(seq, exact->rcv_nxt)) {
                        // Future out-of-order segment -> buffer & send
                        // immediate Dup ACK!
                        insert_ooo_segment_locked(exact, seq, skb->data, payload_len);
                        send_ack = true;
                        ack_seq = exact->snd_nxt;
                        ack_num = exact->rcv_nxt;
                        ack_win = advertised_window_locked(exact);
                    } else {
                        // Duplicate already-received segment -> re-ACK so
                        // sender advances snd_una
                        send_ack = true;
                        ack_seq = exact->snd_nxt;
                        ack_num = exact->rcv_nxt;
                        ack_win = advertised_window_locked(exact);
                    }
                }

                // --- 3. Deferred FIN handling (respects OOO data gaps!) ---
                if (flags & MINIOS_NET_TCP_FIN_MASK) {
                    exact->fin_rcvd = true;
                    exact->fin_seq = seq + payload_len;
                }
                const auto fin_pending = exact->fin_rcvd && !exact->fin_delivered;
                if (fin_pending && exact->rcv_nxt == exact->fin_seq) {
                    exact->fin_delivered = true;
                    exact->rcv_nxt += 1;
                    exact->peer_closed = true;
                    if (exact->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE) {
                        exact->tcp_state = TcpState::MINIOS_NET_TCP_CLOSE_WAIT_STATE;
                    } else {
                        exact->tcp_state = TcpState::MINIOS_NET_TCP_TIME_WAIT_STATE;
                    }
                    send_ack = true;
                    ack_seq = exact->snd_nxt;
                    ack_num = exact->rcv_nxt;
                    ack_win = advertised_window_locked(exact);
                    wake_events |= (fs::MINIOS_FS_POLL_IN_MASK | fs::MINIOS_FS_POLL_HUP_MASK);
                }
            }
        }
    }

    if (do_fast_retrans) {
        tcp_send_segment(src_ip, dport, sport, fr_seq, fr_ack, fr_flags, fr_win, fr_payload, fr_len);
        delete[] fr_payload;
    }
    if (send_ack) {
        tcp_send_segment(src_ip, dport, sport, ack_seq, ack_num, MINIOS_NET_TCP_ACK_MASK, ack_win);
    }
    if (wake_events != 0) {
        exact->poll_wq.wake_all(wake_events);
    }
    sock_put(exact);
    SkBuff::free(skb);
}

// Periodic TCP Retransmission Timeout (RTO) scanner (invoked by `net-napi`
// every ~50 ms)
void tcp_timer_tick() {
    struct PendingRetrans {
        u32 dst_ip;
        u16 sport;
        u16 dport;
        u32 seq;
        u32 ack;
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

    u64 now = arch::timer::ticks();

    {
        sync::IrqLockGuard tg(g_sock_table_lock);
        for (auto* node = g_sockets.next; node != &g_sockets; node = node->next) {
            auto* const s = lib::container_of(node, &Socket::table_link);
            if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE) {
                continue;
            }

            sync::IrqLockGuard sg(s->lock);
            if (s->retrans_queue.empty()) {
                continue;
            }

            auto* head = lib::container_of(s->retrans_queue.next, &TcpRetransSeg::link);
            if (now - head->sent_tick < s->rto_ticks) {
                continue;
            }

            if (head->retries >= MINIOS_NET_TCP_RETRY_LIMIT) {
                if (nabort == MINIOS_NET_TCP_BATCH_LIMIT) {
                    continue;
                }
                s->tcp_state = TcpState::MINIOS_NET_TCP_CLOSED_STATE;
                s->peer_closed = true;
                while (!s->retrans_queue.empty()) {
                    auto* seg = lib::container_of(s->retrans_queue.pop_front(), &TcpRetransSeg::link);
                    delete seg;
                }
                if (nabort < MINIOS_NET_TCP_BATCH_LIMIT) {
                    sock_get(s);
                    to_abort[nabort++] = s;
                }
                continue;
            }

            // 批次满时保留原有期限和重试次数，等下一个 tick 再处理。
            if (nbatch == MINIOS_NET_TCP_BATCH_LIMIT) {
                continue;
            }
            // Exponential RTO backoff + Reno timeout congestion window reset
            // (cwnd = 1 MSS!)
            ++head->retries;
            head->sent_tick = now;
            s->rto_ticks =
                (s->rto_ticks * 2 <= MINIOS_NET_TCP_MAX_RTO_TICKS) ? (s->rto_ticks * 2) : MINIOS_NET_TCP_MAX_RTO_TICKS;
            s->ssthresh = (s->cwnd / 2 > 2 * MINIOS_NET_TCP_MSS_BYTES) ? (s->cwnd / 2) : (2 * MINIOS_NET_TCP_MSS_BYTES);
            s->cwnd = MINIOS_NET_TCP_MSS_BYTES;

            if (nbatch < MINIOS_NET_TCP_BATCH_LIMIT) {
                PendingRetrans& pr = batch[nbatch++];
                pr.dst_ip = s->peer.ip;
                pr.sport = s->local.port;
                pr.dport = s->peer.port;
                pr.seq = head->seq;
                pr.ack = s->rcv_nxt;
                pr.flags = head->flags;
                pr.win = advertised_window_locked(s);
                pr.payload_len = head->payload_len;
                pr.payload = nullptr;
                if (head->payload_len > 0 && head->payload) {
                    pr.payload = new u8[head->payload_len];
                    memcpy(pr.payload, head->payload, head->payload_len);
                }
            }
        }
    }

    for (usize i = 0; i < nabort; ++i) {
        to_abort[i]->poll_wq.wake_all(fs::MINIOS_FS_POLL_ERR_MASK | fs::MINIOS_FS_POLL_HUP_MASK |
                                      fs::MINIOS_FS_POLL_IN_MASK);
        sock_put(to_abort[i]);
    }
    for (usize i = 0; i < nbatch; ++i) {
        g_tcp_rto_retrans.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        tcp_send_segment(batch[i].dst_ip, batch[i].sport, batch[i].dport, batch[i].seq, batch[i].ack, batch[i].flags,
                         batch[i].win, batch[i].payload, batch[i].payload_len);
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
    sync::IrqLockGuard tg(g_sock_table_lock);
    lib::kprintf(
        "Proto  Local Address          Peer Address           State        "
        "RxQ    Cwnd    RTO\n");
    usize cnt = 0;
    for (auto* node = g_sockets.next; node != &g_sockets; node = node->next) {
        auto* const s = lib::container_of(node, &Socket::table_link);
        char lip[20], pip[20], lbuf[28], pbuf[28];
        format_ipv4(s->local.ip, lip, sizeof(lip));
        format_ipv4(s->peer.ip, pip, sizeof(pip));
        lib::ksnprintf(lbuf, sizeof(lbuf), "%s:%u", lip, s->local.port);
        lib::ksnprintf(pbuf, sizeof(pbuf), "%s:%u", pip, s->peer.port);
        const char* proto = (s->type == MINIOS_NET_SOCKET_STREAM_TYPE) ? "tcp" : "udp";
        const char* state = (s->type == MINIOS_NET_SOCKET_STREAM_TYPE) ? tcp_state_name(s->tcp_state) : "UNCONN";
        lib::kprintf("%-5s  %-21s  %-21s  %-11s  %-5lu  %-6u  %lu\n", proto, lbuf, pbuf, state, s->rx_count, s->cwnd,
                     s->rto_ticks);
        ++cnt;
    }
    if (cnt == 0) {
        lib::kprintf("(no active sockets)\n");
    }
}

// ---------------------------------------------------------------------------
// Public BSD Socket API
// ---------------------------------------------------------------------------

fs::File* sock_create(i32 sock_type) {
    auto* const s = allocate_socket(sock_type);
    if (!s) {
        return nullptr;
    }
    {
        sync::IrqLockGuard guard(g_sock_table_lock);
        g_sockets.push_back(&s->table_link);
    }
    return fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE, &MINIOS_NET_SOCKET_FILE_OPS, s);
}

bool sock_bind(fs::File* sock_file, SockAddr addr) {
    if (!sock_file || !sock_file->priv) {
        return false;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    sync::IrqLockGuard g(s->lock);
    s->local = addr;
    s->bound = true;
    return true;
}

bool sock_listen(fs::File* sock_file, i32 backlog) {
    if (!sock_file || !sock_file->priv) {
        return false;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE || !s->bound) {
        return false;
    }
    sync::IrqLockGuard g(s->lock);
    const auto bounded = backlog > MINIOS_NET_SOCKET_BACKLOG_LIMIT ? MINIOS_NET_SOCKET_BACKLOG_LIMIT : backlog;
    s->backlog = bounded > 0 ? static_cast<usize>(bounded) : 1;
    s->tcp_state = TcpState::MINIOS_NET_TCP_LISTEN_STATE;
    return true;
}

fs::File* sock_accept(fs::File* listen_file, SockAddr* out_peer) {
    if (!listen_file || !listen_file->priv) {
        return nullptr;
    }
    auto* s = static_cast<Socket*>(listen_file->priv);
    if (s->tcp_state != TcpState::MINIOS_NET_TCP_LISTEN_STATE) {
        return nullptr;
    }

    sched::sleep_until(s->poll_wq, [&]() {
        sync::IrqLockGuard g(s->lock);
        return s->accept_count > 0;
    });

    auto* const child = dequeue_child(s);
    if (!child) {
        return nullptr;
    }

    sched::sleep_until(child->poll_wq, [&]() {
        sync::IrqLockGuard g(child->lock);
        return child->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE || child->peer_closed;
    });

    if (out_peer) {
        *out_peer = child->peer;
    }
    return fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE, &MINIOS_NET_SOCKET_FILE_OPS, child);
}

bool sock_connect(fs::File* sock_file, SockAddr peer, u64 timeout_ticks) {
    if (!sock_file || !sock_file->priv) {
        return false;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE) {
        return false;
    }

    u32 syn_seq;
    u16 lport, win;
    {
        sync::IrqLockGuard g(s->lock);
        if (!s->bound) {
            s->local.ip = ((peer.ip >> 24) == 127) ? MINIOS_NET_IPV4_LOOPBACK_ADDR : MINIOS_NET_IPV4_LOCAL_ADDR;
            s->local.port = g_ephemeral_port.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            s->bound = true;
        }
        s->peer = peer;
        s->tcp_state = TcpState::MINIOS_NET_TCP_SYN_SENT_STATE;
        u32 isn = static_cast<u32>((arch::timer::ticks() * 64000ULL) + s->local.port + 1000U);
        s->snd_una = isn;
        s->snd_nxt = isn + 1;
        syn_seq = isn;
        lport = s->local.port;
        win = advertised_window_locked(s);
        enqueue_retrans_locked(s, syn_seq, MINIOS_NET_TCP_SYN_MASK, nullptr, 0);
    }

    if (!tcp_send_segment(peer.ip, lport, peer.port, syn_seq, 0, MINIOS_NET_TCP_SYN_MASK, win)) {
        return false;
    }

    u64 deadline = arch::timer::ticks() + timeout_ticks;
    while (arch::timer::ticks() < deadline) {
        TcpState st;
        {
            sync::IrqLockGuard g(s->lock);
            st = s->tcp_state;
        }
        if (st == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE) {
            return true;
        }
        if (st == TcpState::MINIOS_NET_TCP_CLOSED_STATE) {
            return false;
        }
        poll_rx();
        sched::sleep_ticks(1);
    }

    return s->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE;
}

isize sock_send(fs::File* sock_file, const void* buf, usize len) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE || s->tcp_state != TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE) {
        return -1;
    }

    const auto* src = static_cast<const u8*>(buf);
    usize sent = 0;
    while (sent < len) {
        usize chunk = len - sent;
        if (chunk > 1400) {
            chunk = 1400;
        }

        u32 seq, ack;
        u16 lport, rport, win;
        u32 peer_ip;
        {
            sync::IrqLockGuard g(s->lock);
            seq = s->snd_nxt;
            s->snd_nxt += static_cast<u32>(chunk);
            ack = s->rcv_nxt;
            lport = s->local.port;
            rport = s->peer.port;
            peer_ip = s->peer.ip;
            win = advertised_window_locked(s);
            enqueue_retrans_locked(s, seq, MINIOS_NET_TCP_PSH_MASK | MINIOS_NET_TCP_ACK_MASK, src + sent, chunk);
        }

        if (!tcp_send_segment(peer_ip, lport, rport, seq, ack, MINIOS_NET_TCP_PSH_MASK | MINIOS_NET_TCP_ACK_MASK, win,
                              src + sent, chunk)) {
            break;
        }
        sent += chunk;
    }
    return static_cast<isize>(sent);
}

isize sock_recv(fs::File* sock_file, void* buf, usize len) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type == MINIOS_NET_SOCKET_DGRAM_TYPE) {
        return sock_recvfrom(sock_file, buf, len, nullptr);
    }

    sched::sleep_until(s->poll_wq, [&]() {
        sync::IrqLockGuard g(s->lock);
        return s->rx_count > 0 || s->peer_closed;
    });

    auto* dst = static_cast<u8*>(buf);
    usize got = 0;
    {
        sync::IrqLockGuard g(s->lock);
        while (got < len && s->rx_count > 0) {
            dst[got++] = s->rx_ring[s->rx_head];
            s->rx_head = (s->rx_head + 1) % MINIOS_NET_SOCKET_RX_BYTES;
            --s->rx_count;
        }
    }
    return static_cast<isize>(got);
}

isize sock_recv_timeout(fs::File* sock_file, void* buf, usize len, u64 timeout_ticks) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type == MINIOS_NET_SOCKET_DGRAM_TYPE) {
        return sock_recvfrom_timeout(sock_file, buf, len, nullptr, timeout_ticks);
    }

    u64 deadline = arch::timer::ticks() + timeout_ticks;
    while (arch::timer::ticks() < deadline) {
        bool ready = false;
        {
            sync::IrqLockGuard g(s->lock);
            ready = (s->rx_count > 0 || s->peer_closed);
        }
        if (ready) {
            break;
        }
        poll_rx();
        sched::sleep_ticks(1);
    }

    auto* dst = static_cast<u8*>(buf);
    usize got = 0;
    bool closed = false;
    {
        sync::IrqLockGuard g(s->lock);
        while (got < len && s->rx_count > 0) {
            dst[got++] = s->rx_ring[s->rx_head];
            s->rx_head = (s->rx_head + 1) % MINIOS_NET_SOCKET_RX_BYTES;
            --s->rx_count;
        }
        closed = s->peer_closed;
    }
    if (got == 0 && !closed) {
        return -2;  // Timed out
    }
    return static_cast<isize>(got);
}

isize sock_sendto(fs::File* sock_file, const void* buf, usize len, SockAddr dst) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (!s->bound) {
        s->local.ip = ((dst.ip >> 24) == 127) ? MINIOS_NET_IPV4_LOOPBACK_ADDR : MINIOS_NET_IPV4_LOCAL_ADDR;
        s->local.port = g_ephemeral_port.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        s->bound = true;
    }

    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return -1;
    }
    if (!skb->put_bytes(buf, len)) {
        SkBuff::free(skb);
        return -1;
    }
    auto* uh = reinterpret_cast<UdpHdr*>(skb->push(sizeof(UdpHdr)));
    uh->src_port = htons(s->local.port);
    uh->dst_port = htons(dst.port);
    uh->length = htons(static_cast<u16>(skb->len()));
    uh->checksum = 0;

    u32 src_ip = ((dst.ip >> 24) == 127 || dst.ip == MINIOS_NET_IPV4_LOCAL_ADDR) ? MINIOS_NET_IPV4_LOOPBACK_ADDR
                                                                                 : MINIOS_NET_IPV4_LOCAL_ADDR;
    u16 csum = l4_checksum(src_ip, dst.ip, MINIOS_NET_SOCKET_UDP_PROTOCOL, uh, skb->len());
    uh->checksum = htons(csum == 0 ? 0xFFFFU : csum);

    return ipv4_send(dst.ip, MINIOS_NET_SOCKET_UDP_PROTOCOL, skb) ? static_cast<isize>(len) : -1;
}

isize sock_recvfrom(fs::File* sock_file, void* buf, usize len, SockAddr* out_src) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);

    sched::sleep_until(s->poll_wq, [&]() {
        sync::IrqLockGuard g(s->lock);
        return !s->udp_rx_queue.empty();
    });

    SkBuff* skb = nullptr;
    {
        sync::IrqLockGuard g(s->lock);
        if (!s->udp_rx_queue.empty()) {
            skb = lib::container_of(s->udp_rx_queue.pop_front(), &SkBuff::link);
        }
    }
    if (!skb) {
        return 0;
    }

    usize copy_len = skb->len() < len ? skb->len() : len;
    memcpy(buf, skb->data, copy_len);
    if (out_src) {
        out_src->ip = skb->src_ip;
        out_src->port = skb->src_port;
    }
    SkBuff::free(skb);
    return static_cast<isize>(copy_len);
}

isize sock_recvfrom_timeout(fs::File* sock_file, void* buf, usize len, SockAddr* out_src, u64 timeout_ticks) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);

    u64 deadline = arch::timer::ticks() + timeout_ticks;
    while (arch::timer::ticks() < deadline) {
        bool ready = false;
        {
            sync::IrqLockGuard g(s->lock);
            ready = !s->udp_rx_queue.empty();
        }
        if (ready) {
            break;
        }
        poll_rx();
        sched::sleep_ticks(1);
    }

    SkBuff* skb = nullptr;
    {
        sync::IrqLockGuard g(s->lock);
        if (!s->udp_rx_queue.empty()) {
            skb = lib::container_of(s->udp_rx_queue.pop_front(), &SkBuff::link);
        }
    }
    if (!skb) {
        return -2;  // Timed out
    }

    usize copy_len = skb->len() < len ? skb->len() : len;
    memcpy(buf, skb->data, copy_len);
    if (out_src) {
        out_src->ip = skb->src_ip;
        out_src->port = skb->src_port;
    }
    SkBuff::free(skb);
    return static_cast<isize>(copy_len);
}

void sock_close(fs::File* sock_file) {
    fs::close(sock_file);
}

#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
namespace detail {
i32 listen_limit(fs::File& file) {
    auto& listener = *static_cast<Socket*>(file.priv);
    sync::IrqLockGuard guard(listener.lock);
    return listener.backlog;
}

EnqueueResult simulate_connection(fs::File& file) {
    auto* const child = allocate_socket(MINIOS_NET_SOCKET_STREAM_TYPE);
    if (!child) {
        return EnqueueResult::MINIOS_NET_TEST_OUT_OF_MEMORY;
    }
    auto* const listener = static_cast<Socket*>(file.priv);
    const auto accepted = enqueue_child(listener, child);
    if (accepted) {
        return EnqueueResult::MINIOS_NET_TEST_CHILD_ACCEPTED;
    }
    sock_put(child);
    return EnqueueResult::MINIOS_NET_TEST_QUEUE_FULL;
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
    u16 local;
    u16 peer;
    {
        sync::IrqLockGuard guard(socket.lock);
        seq = socket.snd_nxt;
        socket.snd_nxt += first + second;
        ack = socket.rcv_nxt;
        local = socket.local.port;
        peer = socket.peer.port;
    }
    const auto sent =
        tcp_send_segment(MINIOS_NET_IPV4_LOOPBACK_ADDR, local, peer, seq + first, ack, MINIOS_NET_TEST_DATA_FLAGS,
                         MINIOS_NET_TEST_WINDOW_BYTES, MINIOS_NET_TEST_SECOND_DATA, second);
    if (!sent) {
        return false;
    }
    return tcp_send_segment(MINIOS_NET_IPV4_LOOPBACK_ADDR, local, peer, seq, ack, MINIOS_NET_TEST_DATA_FLAGS,
                            MINIOS_NET_TEST_WINDOW_BYTES, MINIOS_NET_TEST_FIRST_DATA, first);
}
}  // namespace detail
#endif
}  // namespace net
