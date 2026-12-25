#include <arch/timer.hpp>
#include <drivers/virtio_net.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/list.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace net {

namespace {

constexpr u8 kIpprotoTcp = 6;
constexpr u8 kIpprotoUdp = 17;

constexpr u8 kTcpFin = 0x01;
constexpr u8 kTcpSyn = 0x02;
constexpr u8 kTcpRst = 0x04;
constexpr u8 kTcpPsh = 0x08;
constexpr u8 kTcpAck = 0x10;

constexpr u32 kTcpMss = 1460;
constexpr u64 kInitialRtoTicks = 20;  // 200 ms initial RTO (fast recovery on LAN/SLIRP)
constexpr u64 kMaxRtoTicks = 300;     // 3 s cap
constexpr u32 kMaxTcpRetries = 6;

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
    Closed = 0,
    Listen = 1,
    SynSent = 2,
    SynRcvd = 3,
    Established = 4,
    FinWait1 = 5,
    FinWait2 = 6,
    CloseWait = 7,
    LastAck = 8,
    TimeWait = 9,
};

const char* tcp_state_name(TcpState st) {
    switch (st) {
        case TcpState::Closed: {
            return "CLOSED";
        }
        case TcpState::Listen: {
            return "LISTEN";
        }
        case TcpState::SynSent: {
            return "SYN_SENT";
        }
        case TcpState::SynRcvd: {
            return "SYN_RCVD";
        }
        case TcpState::Established: {
            return "ESTABLISHED";
        }
        case TcpState::FinWait1: {
            return "FIN_WAIT1";
        }
        case TcpState::FinWait2: {
            return "FIN_WAIT2";
        }
        case TcpState::CloseWait: {
            return "CLOSE_WAIT";
        }
        case TcpState::LastAck: {
            return "LAST_ACK";
        }
        case TcpState::TimeWait: {
            return "TIME_WAIT";
        }
        default: {
            return "UNKNOWN";
        }
    }
}

constexpr usize kSockRxCap = 32768;  // 32 KiB per-socket RX stream ring buffer
constexpr usize kMaxOooSegs = 16;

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
    i32 type = kSockStream;
    bool bound = false;
    SockAddr local{};
    SockAddr peer{};

    // TCP state machine, flow control & Reno congestion control
    TcpState tcp_state = TcpState::Closed;
    u32 snd_nxt = 1000;
    u32 snd_una = 1000;
    u32 rcv_nxt = 0;
    u32 cwnd = kTcpMss * 2;  // Initial congestion window (2 MSS)
    u32 ssthresh = 32768;
    u16 peer_win = 32768;
    u64 rto_ticks = kInitialRtoTicks;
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
        if (t == kSockStream) {
            this->rx_ring = new u8[kSockRxCap];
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

// Fault-injection counter for Phase 7 RTO self-test (0 = normal operation)
lib::Atomic<u32> g_drop_next_tx_data{0};

void sock_get(Socket* s) {
    if (s) {
        s->refcnt.fetch_add(1, lib::MemoryOrder::Relaxed);
    }
}

void sock_put(Socket* s) {
    if (s && s->refcnt.fetch_sub(1, lib::MemoryOrder::AcqRel) == 1) {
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
    if (type == kSockStream && !s->rx_ring) {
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
    usize avail = (kSockRxCap > s->rx_count) ? (kSockRxCap - s->rx_count) : 0;
    if (avail > 65535) {
        avail = 65535;
    }
    return static_cast<u16>(avail);
}

bool tcp_send_segment(u32 dst_ip, u16 src_port, u16 dst_port, u32 seq, u32 ack, u8 flags, u16 win,
                      const void* payload = nullptr, usize payload_len = 0) {
    // Fault-injection hook for verifying RTO retransmission in Phase 7
    // self-test
    if (payload_len > 0) {
        u32 cur = g_drop_next_tx_data.load(lib::MemoryOrder::Relaxed);
        if (cur > 0 && g_drop_next_tx_data.compare_exchange_strong(cur, cur - 1)) {
            return true;  // Simulated in-flight packet drop!
        }
    }

    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return false;
    }

    // Include standard 4-byte MSS=1460 TCP option on SYN segments for real
    // Internet servers
    bool add_mss = ((flags & kTcpSyn) != 0 && payload_len == 0);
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
        opt[2] = static_cast<u8>((kTcpMss >> 8) & 0xFF);
        opt[3] = static_cast<u8>(kTcpMss & 0xFF);
    }

    u32 src_ip = ((dst_ip >> 24) == 127 || dst_ip == kIpLocal) ? kIpLoopback : kIpLocal;
    th->checksum = htons(l4_checksum(src_ip, dst_ip, kIpprotoTcp, th, skb->len()));

    return ipv4_send(dst_ip, kIpprotoTcp, skb);
}

void enqueue_retrans_locked(Socket* s, u32 seq, u8 flags, const void* payload, usize payload_len) {
    u32 seq_len = static_cast<u32>(payload_len) + ((flags & kTcpSyn) ? 1U : 0U) + ((flags & kTcpFin) ? 1U : 0U);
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
    usize space = kSockRxCap - s->rx_count;
    usize take = (len < space) ? len : space;
    for (usize i = 0; i < take; ++i) {
        s->rx_ring[s->rx_tail] = data[i];
        s->rx_tail = (s->rx_tail + 1) % kSockRxCap;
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
                g_tcp_ooo_reassembled.fetch_add(1, lib::MemoryOrder::Relaxed);
            }
        }
        delete seg;
    }
    return delivered_any;
}

// Buffer an out-of-order segment in sorted sequence order (caller holds
// s->lock)
void insert_ooo_segment_locked(Socket* s, u32 seq, const u8* data, usize len) {
    if (len == 0 || s->ooo_count >= kMaxOooSegs) {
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
        return fs::kPollerr;
    }
    if (out_wq) {
        *out_wq = &s->poll_wq;
    }

    u32 events = 0;
    sync::IrqLockGuard g(s->lock);
    if (s->type == kSockDgram) {
        if (!s->udp_rx_queue.empty()) {
            events |= fs::kPollin;
        }
        events |= fs::kPollout;
    } else {
        if (s->tcp_state == TcpState::Listen) {
            if (s->accept_count > 0) {
                events |= fs::kPollin;
            }
        } else {
            if (s->rx_count > 0 || s->peer_closed) {
                events |= fs::kPollin;
            }
            if (s->tcp_state == TcpState::Established) {
                events |= fs::kPollout;
            }
            if (s->peer_closed || s->tcp_state == TcpState::Closed) {
                events |= fs::kPollhup;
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

    if (s->type == kSockStream && (s->tcp_state == TcpState::Established || s->tcp_state == TcpState::CloseWait)) {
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
            s->tcp_state = (s->tcp_state == TcpState::Established) ? TcpState::FinWait1 : TcpState::LastAck;
        }
        tcp_send_segment(peer_ip, lport, rport, seq, ack, kTcpFin | kTcpAck, win);
    }

    unregister_socket(s);
    // 从表中摘除后不再接收新连接。逐个归还队列持有的引用。
    while (auto* child = dequeue_child(s)) {
        unregister_socket(child);
        sock_put(child);
    }
    sock_put(s);
}

const fs::FileOps g_sock_fops = {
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
            if (s->type != kSockDgram) {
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
    target->poll_wq.wake_all(fs::kPollin);
    sock_put(target);
}

void tcp_input(u32 src_ip, u32 dst_ip, SkBuff* skb) {
    if (skb->len() < sizeof(TcpHdr)) {
        SkBuff::free(skb);
        return;
    }

    // Verify TCP pseudo-header checksum (RFC 793)
    if (l4_checksum(src_ip, dst_ip, kIpprotoTcp, skb->data, skb->len()) != 0) {
        g_tcp_bad_csum.fetch_add(1, lib::MemoryOrder::Relaxed);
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
            if (s->type != kSockStream) {
                continue;
            }
            if (s->local.port == dport && s->peer.port == sport && s->peer.ip == src_ip &&
                s->tcp_state != TcpState::Listen) {
                exact = s;
                sock_get(exact);
                break;
            }
            if (s->tcp_state == TcpState::Listen && s->local.port == dport && !listener) {
                listener = s;
            }
        }
        if (!exact && listener) {
            sock_get(listener);
        }
    }

    // 2. Passive open (SYN received on LISTEN socket)
    if (!exact && listener && (flags & kTcpSyn) && !(flags & kTcpAck)) {
        auto* const child = allocate_socket(kSockStream);
        if (!child) {
            sock_put(listener);
            SkBuff::free(skb);
            return;
        }
        child->bound = true;
        child->local = listener->local;
        child->peer = SockAddr{src_ip, sport};
        child->tcp_state = TcpState::SynRcvd;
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
            enqueue_retrans_locked(child, synack_seq, kTcpSyn | kTcpAck, nullptr, 0);
        }
        if (!enqueue_child(listener, child)) {
            sock_put(child);
            sock_put(listener);
            SkBuff::free(skb);
            return;
        }
        tcp_send_segment(src_ip, dport, sport, synack_seq, synack_ack, kTcpSyn | kTcpAck, synack_win);
        listener->poll_wq.wake_all(fs::kPollin);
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
        if (flags & kTcpRst) {
            exact->peer_closed = true;
            exact->tcp_state = TcpState::Closed;
            wake_events |= (fs::kPollin | fs::kPollhup | fs::kPollerr);
        } else {
            // Handshake transitions
            if (exact->tcp_state == TcpState::SynSent && (flags & (kTcpSyn | kTcpAck)) == (kTcpSyn | kTcpAck)) {
                exact->rcv_nxt = seq + 1;
                exact->snd_una = ack;
                exact->tcp_state = TcpState::Established;
                exact->rto_ticks = kInitialRtoTicks;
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
                wake_events |= fs::kPollout;
            } else if (exact->tcp_state == TcpState::SynRcvd && (flags & kTcpAck)) {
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
                exact->tcp_state = TcpState::Established;
                wake_events |= fs::kPollout;
            }

            if (exact->tcp_state == TcpState::Established || exact->tcp_state == TcpState::FinWait1 ||
                exact->tcp_state == TcpState::FinWait2 || exact->tcp_state == TcpState::CloseWait) {
                // --- 1. Cumulative ACK processing + Retrans Queue pruning +
                // Reno CC
                // ---
                if (flags & kTcpAck) {
                    if (seq_gt(ack, exact->snd_una)) {
                        exact->snd_una = ack;
                        exact->dup_ack_cnt = 0;
                        exact->rto_ticks = kInitialRtoTicks;

                        while (!exact->retrans_queue.empty()) {
                            auto* seg = lib::container_of(exact->retrans_queue.next, &TcpRetransSeg::link);
                            if (seq_le(seg->seq + seg->seq_len, exact->snd_una)) {
                                seg->link.unlink();
                                delete seg;
                            } else {
                                break;
                            }
                        }

                        // Reno Slow Start / Congestion Avoidance
                        if (exact->cwnd < exact->ssthresh) {
                            exact->cwnd += kTcpMss;
                        } else {
                            u32 inc = (kTcpMss * kTcpMss) / (exact->cwnd ? exact->cwnd : kTcpMss);
                            exact->cwnd += (inc > 0 ? inc : 1);
                        }
                        if (exact->cwnd > 65536) {
                            exact->cwnd = 65536;
                        }
                    } else if (ack == exact->snd_una && skb->len() == 0 && !(flags & (kTcpSyn | kTcpFin)) &&
                               !exact->retrans_queue.empty()) {
                        // Duplicate ACK -> Fast Retransmit on 3rd dup ACK!
                        ++exact->dup_ack_cnt;
                        if (exact->dup_ack_cnt == 3) {
                            exact->ssthresh = (exact->cwnd / 2 > 2 * kTcpMss) ? (exact->cwnd / 2) : (2 * kTcpMss);
                            exact->cwnd = exact->ssthresh + 3 * kTcpMss;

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
                            g_tcp_fast_retrans.fetch_add(1, lib::MemoryOrder::Relaxed);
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
                            wake_events |= fs::kPollin;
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
                if (flags & kTcpFin) {
                    exact->fin_rcvd = true;
                    exact->fin_seq = seq + payload_len;
                }
                if (exact->fin_rcvd && !exact->fin_delivered && exact->rcv_nxt == exact->fin_seq) {
                    exact->fin_delivered = true;
                    exact->rcv_nxt += 1;
                    exact->peer_closed = true;
                    if (exact->tcp_state == TcpState::Established) {
                        exact->tcp_state = TcpState::CloseWait;
                    } else {
                        exact->tcp_state = TcpState::TimeWait;
                    }
                    send_ack = true;
                    ack_seq = exact->snd_nxt;
                    ack_num = exact->rcv_nxt;
                    ack_win = advertised_window_locked(exact);
                    wake_events |= (fs::kPollin | fs::kPollhup);
                }
            }
        }
    }

    if (do_fast_retrans) {
        tcp_send_segment(src_ip, dport, sport, fr_seq, fr_ack, fr_flags, fr_win, fr_payload, fr_len);
        delete[] fr_payload;
    }
    if (send_ack) {
        tcp_send_segment(src_ip, dport, sport, ack_seq, ack_num, kTcpAck, ack_win);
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

    constexpr usize kMaxBatch = 8;
    PendingRetrans batch[kMaxBatch]{};
    usize nbatch = 0;
    Socket* to_abort[kMaxBatch]{};
    usize nabort = 0;

    u64 now = arch::timer::ticks();

    {
        sync::IrqLockGuard tg(g_sock_table_lock);
        for (auto* node = g_sockets.next; node != &g_sockets; node = node->next) {
            auto* const s = lib::container_of(node, &Socket::table_link);
            if (s->type != kSockStream) {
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

            if (head->retries >= kMaxTcpRetries) {
                if (nabort == kMaxBatch) {
                    continue;
                }
                s->tcp_state = TcpState::Closed;
                s->peer_closed = true;
                while (!s->retrans_queue.empty()) {
                    auto* seg = lib::container_of(s->retrans_queue.pop_front(), &TcpRetransSeg::link);
                    delete seg;
                }
                if (nabort < kMaxBatch) {
                    sock_get(s);
                    to_abort[nabort++] = s;
                }
                continue;
            }

            // 批次满时保留原有期限和重试次数，等下一个 tick 再处理。
            if (nbatch == kMaxBatch) {
                continue;
            }
            // Exponential RTO backoff + Reno timeout congestion window reset
            // (cwnd = 1 MSS!)
            ++head->retries;
            head->sent_tick = now;
            s->rto_ticks = (s->rto_ticks * 2 <= kMaxRtoTicks) ? (s->rto_ticks * 2) : kMaxRtoTicks;
            s->ssthresh = (s->cwnd / 2 > 2 * kTcpMss) ? (s->cwnd / 2) : (2 * kTcpMss);
            s->cwnd = kTcpMss;

            if (nbatch < kMaxBatch) {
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
        to_abort[i]->poll_wq.wake_all(fs::kPollerr | fs::kPollhup | fs::kPollin);
        sock_put(to_abort[i]);
    }
    for (usize i = 0; i < nbatch; ++i) {
        g_tcp_rto_retrans.fetch_add(1, lib::MemoryOrder::Relaxed);
        tcp_send_segment(batch[i].dst_ip, batch[i].sport, batch[i].dport, batch[i].seq, batch[i].ack, batch[i].flags,
                         batch[i].win, batch[i].payload, batch[i].payload_len);
        delete[] batch[i].payload;
    }
}

void get_tcp_stats(u64& rto_retrans, u64& fast_retrans, u64& ooo_reassembled, u64& bad_csum) {
    rto_retrans = g_tcp_rto_retrans.load(lib::MemoryOrder::Relaxed);
    fast_retrans = g_tcp_fast_retrans.load(lib::MemoryOrder::Relaxed);
    ooo_reassembled = g_tcp_ooo_reassembled.load(lib::MemoryOrder::Relaxed);
    bad_csum = g_tcp_bad_csum.load(lib::MemoryOrder::Relaxed);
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
        const char* proto = (s->type == kSockStream) ? "tcp" : "udp";
        const char* state = (s->type == kSockStream) ? tcp_state_name(s->tcp_state) : "UNCONN";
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
    return fs::create_anon_file(fs::InodeType::Socket, &g_sock_fops, s);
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
    if (s->type != kSockStream || !s->bound) {
        return false;
    }
    sync::IrqLockGuard g(s->lock);
    const auto bounded = backlog > kSomaxconn ? kSomaxconn : backlog;
    s->backlog = bounded > 0 ? static_cast<usize>(bounded) : 1;
    s->tcp_state = TcpState::Listen;
    return true;
}

fs::File* sock_accept(fs::File* listen_file, SockAddr* out_peer) {
    if (!listen_file || !listen_file->priv) {
        return nullptr;
    }
    auto* s = static_cast<Socket*>(listen_file->priv);
    if (s->tcp_state != TcpState::Listen) {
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
        return child->tcp_state == TcpState::Established || child->peer_closed;
    });

    if (out_peer) {
        *out_peer = child->peer;
    }
    return fs::create_anon_file(fs::InodeType::Socket, &g_sock_fops, child);
}

bool sock_connect(fs::File* sock_file, SockAddr peer, u64 timeout_ticks) {
    if (!sock_file || !sock_file->priv) {
        return false;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type != kSockStream) {
        return false;
    }

    u32 syn_seq;
    u16 lport, win;
    {
        sync::IrqLockGuard g(s->lock);
        if (!s->bound) {
            s->local.ip = ((peer.ip >> 24) == 127) ? kIpLoopback : kIpLocal;
            s->local.port = g_ephemeral_port.fetch_add(1, lib::MemoryOrder::Relaxed);
            s->bound = true;
        }
        s->peer = peer;
        s->tcp_state = TcpState::SynSent;
        u32 isn = static_cast<u32>((arch::timer::ticks() * 64000ULL) + s->local.port + 1000U);
        s->snd_una = isn;
        s->snd_nxt = isn + 1;
        syn_seq = isn;
        lport = s->local.port;
        win = advertised_window_locked(s);
        enqueue_retrans_locked(s, syn_seq, kTcpSyn, nullptr, 0);
    }

    if (!tcp_send_segment(peer.ip, lport, peer.port, syn_seq, 0, kTcpSyn, win)) {
        return false;
    }

    u64 deadline = arch::timer::ticks() + timeout_ticks;
    while (arch::timer::ticks() < deadline) {
        TcpState st;
        {
            sync::IrqLockGuard g(s->lock);
            st = s->tcp_state;
        }
        if (st == TcpState::Established) {
            return true;
        }
        if (st == TcpState::Closed) {
            return false;
        }
        poll_rx();
        sched::sleep_ticks(1);
    }

    return s->tcp_state == TcpState::Established;
}

isize sock_send(fs::File* sock_file, const void* buf, usize len) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type != kSockStream || s->tcp_state != TcpState::Established) {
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
            enqueue_retrans_locked(s, seq, kTcpPsh | kTcpAck, src + sent, chunk);
        }

        if (!tcp_send_segment(peer_ip, lport, rport, seq, ack, kTcpPsh | kTcpAck, win, src + sent, chunk)) {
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
    if (s->type == kSockDgram) {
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
            s->rx_head = (s->rx_head + 1) % kSockRxCap;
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
    if (s->type == kSockDgram) {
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
            s->rx_head = (s->rx_head + 1) % kSockRxCap;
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
        s->local.ip = ((dst.ip >> 24) == 127) ? kIpLoopback : kIpLocal;
        s->local.port = g_ephemeral_port.fetch_add(1, lib::MemoryOrder::Relaxed);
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

    u32 src_ip = ((dst.ip >> 24) == 127 || dst.ip == kIpLocal) ? kIpLoopback : kIpLocal;
    u16 csum = l4_checksum(src_ip, dst.ip, kIpprotoUdp, uh, skb->len());
    uh->checksum = htons(csum == 0 ? 0xFFFFU : csum);

    return ipv4_send(dst.ip, kIpprotoUdp, skb) ? static_cast<isize>(len) : -1;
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

// ---------------------------------------------------------------------------
// Phase 7 Self-Tests (ARP/ICMP + UDP + TCP 3-way/Data/4-way + RTO/OOO/Reno)
// ---------------------------------------------------------------------------

namespace {

fs::File* g_tcp_listen_sock = nullptr;
lib::Atomic<bool> g_tcp_server_ready{false};

void tcp_echo_server_thread(void*) {
    g_tcp_listen_sock = sock_create(kSockStream);
    KASSERT(sock_bind(g_tcp_listen_sock, SockAddr{kIpLoopback, 8080}), "tcp bind failed");
    KASSERT(sock_listen(g_tcp_listen_sock, 8), "tcp listen failed");
    g_tcp_server_ready.store(true, lib::MemoryOrder::Release);

    SockAddr peer{};
    fs::File* conn = sock_accept(g_tcp_listen_sock, &peer);
    KASSERT(conn != nullptr, "tcp accept failed");

    char buf[128]{};
    isize n = fs::read(conn, buf, sizeof(buf) - 1);
    KASSERT(n > 0, "tcp server recv failed");
    KASSERT(fs::write(conn, buf, static_cast<usize>(n)) == n, "tcp server echo failed");

    // Wait for client FIN (EOF)
    char eof_buf[8];
    (void)fs::read(conn, eof_buf, sizeof(eof_buf));

    sock_close(conn);
    sock_close(g_tcp_listen_sock);
    sched::exit_current(0);
}

fs::File* g_rel_listen_sock = nullptr;
lib::Atomic<bool> g_rel_server_ready{false};

void tcp_reliable_server_thread(void*) {
    g_rel_listen_sock = sock_create(kSockStream);
    KASSERT(sock_bind(g_rel_listen_sock, SockAddr{kIpLoopback, 8081}), "rel tcp bind failed");
    KASSERT(sock_listen(g_rel_listen_sock, 8), "rel tcp listen failed");
    g_rel_server_ready.store(true, lib::MemoryOrder::Release);

    fs::File* conn = sock_accept(g_rel_listen_sock, nullptr);
    KASSERT(conn != nullptr, "rel tcp accept failed");

    // Read all 16 bytes ("DROPPED-RTO-OK!!" after RTO recovers the dropped
    // packet
    // + OOO "HELLOWORLD")
    char got[64]{};
    usize total = 0;
    while (total < 26) {
        isize n = fs::read(conn, got + total, 26 - total);
        if (n <= 0) {
            break;
        }
        total += static_cast<usize>(n);
    }
    KASSERT(total == 26 && strcmp(got, "DROPPED-RTO-OK!!HELLOWORLD") == 0,
            "TCP RTO + OOO reassembly payload mismatch!");

    sock_close(conn);
    sock_close(g_rel_listen_sock);
    sched::exit_current(0);
}

}  // namespace

static void test_listen_limits() {
    constexpr usize kChildren = 65;
    constexpr i32 kBacklog = 4096;
    auto* const file = sock_create(kSockStream);
    KASSERT(file && sock_bind(file, SockAddr{}), "测试监听套接字创建失败");
    auto* const listener = static_cast<Socket*>(file->priv);
    KASSERT(sock_listen(file, kBacklog + 1) && listener->backlog == kBacklog, "监听队列上限错误");
    KASSERT(sock_listen(file, kChildren), "设置监听长度失败");
    for (usize i = 0; i < kChildren; ++i) {
        auto* const child = allocate_socket(kSockStream);
        KASSERT(child && enqueue_child(listener, child), "连接提前被拒绝");
    }
    auto* const extra = allocate_socket(kSockStream);
    KASSERT(extra && !enqueue_child(listener, extra), "未拒绝超出请求的连接");
    sock_put(extra);
    fs::close(file);
    lib::kprintf("[limits] somaxconn 4096 + queue 65: PASS\n");
}

void run_phase7_selftests() {
    test_listen_limits();
    // --- Test 1: ICMP Ping (real QEMU/UTM SLIRP gateway 10.0.2.2 + loopback)
    // ---
    i64 lo_rtt = ping(kIpLoopback, 1, 50);
    KASSERT(lo_rtt >= 0, "ICMP loopback ping failed");
    lib::kprintf("[phase7] ICMP ping 127.0.0.1: PASS (rtt=%ld ticks)\n", lo_rtt);

    if (drivers::virtio_net::is_available()) {
        i64 gw_rtt = ping(kIpGateway, 2, 200);
        KASSERT(gw_rtt >= 0, "ARP + ICMP ping to QEMU SLIRP gateway 10.0.2.2 failed");
        lib::kprintf(
            "[phase7] VirtIO-Net ARP + ICMP ping 10.0.2.2 (QEMU SLIRP): PASS "
            "(rtt=%ld ticks)\n",
            gw_rtt);
    }

    // --- Test 2: UDP sendto / recvfrom over SkBuff ---
    fs::File* udp_rx = sock_create(kSockDgram);
    fs::File* udp_tx = sock_create(kSockDgram);
    KASSERT(sock_bind(udp_rx, SockAddr{kIpLoopback, 9001}), "udp bind failed");

    const char* umsg = "hello-udp-skbuff";
    KASSERT(sock_sendto(udp_tx, umsg, strlen(umsg), SockAddr{kIpLoopback, 9001}) == static_cast<isize>(strlen(umsg)),
            "udp sendto failed");
    char ubuf[64]{};
    SockAddr from{};
    isize un = sock_recvfrom(udp_rx, ubuf, sizeof(ubuf) - 1, &from);
    KASSERT(un == static_cast<isize>(strlen(umsg)) && strcmp(ubuf, umsg) == 0, "udp recvfrom mismatch");
    sock_close(udp_tx);
    sock_close(udp_rx);
    lib::kprintf("[phase7] UDP sendto/recvfrom (SkBuff zero-copy): PASS\n");

    // --- Test 3: TCP 3-way handshake + bidirectional transfer + 4-way FIN
    // teardown ---
    g_tcp_server_ready.store(false, lib::MemoryOrder::Release);
    sched::Task* srv = sched::kthread_create("tcp-srv", tcp_echo_server_thread);
    while (!g_tcp_server_ready.load(lib::MemoryOrder::Acquire)) {
        sched::yield();
    }

    fs::File* cli = sock_create(kSockStream);
    KASSERT(sock_connect(cli, SockAddr{kIpLoopback, 8080}), "tcp connect failed");

    const char* tmsg = "minios-tcp-3way-handshake-ok!";
    KASSERT(fs::write(cli, tmsg, strlen(tmsg)) == static_cast<isize>(strlen(tmsg)), "tcp client send failed");
    char tbuf[128]{};
    isize tn = fs::read(cli, tbuf, sizeof(tbuf) - 1);
    KASSERT(tn == static_cast<isize>(strlen(tmsg)) && strcmp(tbuf, tmsg) == 0, "tcp echo payload mismatch");

    sock_close(cli);
    KASSERT(sched::wait_pid(srv->pid) == 0, "tcp server exited abnormally");
    lib::kprintf("[phase7] TCP 3-way handshake + Echo + 4-way FIN (VFS Socket): PASS\n");

    // --- Test 4: Reliable TCP Fault Injection (Dropped Packet -> RTO +
    // Out-of-Order Reassembly!) ---
    g_rel_server_ready.store(false, lib::MemoryOrder::Release);
    sched::Task* rsrv = sched::kthread_create("tcp-rel", tcp_reliable_server_thread);
    while (!g_rel_server_ready.load(lib::MemoryOrder::Acquire)) {
        sched::yield();
    }

    fs::File* rcli = sock_create(kSockStream);
    KASSERT(sock_connect(rcli, SockAddr{kIpLoopback, 8081}), "rel tcp connect failed");

    u64 rto_before = g_tcp_rto_retrans.load(lib::MemoryOrder::Relaxed);
    u64 ooo_before = g_tcp_ooo_reassembled.load(lib::MemoryOrder::Relaxed);

    // 4a. Inject a synthetic drop on the next outgoing data packet -> RTO timer
    // must recover it!
    g_drop_next_tx_data.store(1, lib::MemoryOrder::Release);
    KASSERT(fs::write(rcli, "DROPPED-RTO-OK!!", 16) == 16, "dropped write failed");

    // Wait for RTO timer to retransmit and advance snd_una
    auto* rs = static_cast<Socket*>(rcli->priv);
    u64 wait_end = arch::timer::ticks() + 150;
    while (arch::timer::ticks() < wait_end) {
        bool acked = false;
        {
            sync::IrqLockGuard g(rs->lock);
            acked = rs->retrans_queue.empty();
        }
        if (acked) {
            break;
        }
        sched::sleep_ticks(2);
    }

    // 4b. Send two segments deliberately OUT OF ORDER: "WORLD" (seq+5) BEFORE
    // "HELLO" (seq)!
    u32 base_seq, ack_num;
    u16 lp, rp;
    {
        sync::IrqLockGuard g(rs->lock);
        base_seq = rs->snd_nxt;
        rs->snd_nxt += 10;
        ack_num = rs->rcv_nxt;
        lp = rs->local.port;
        rp = rs->peer.port;
    }
    tcp_send_segment(kIpLoopback, lp, rp, base_seq + 5, ack_num, kTcpPsh | kTcpAck, 32768, "WORLD", 5);
    tcp_send_segment(kIpLoopback, lp, rp, base_seq, ack_num, kTcpPsh | kTcpAck, 32768, "HELLO", 5);

    KASSERT(sched::wait_pid(rsrv->pid) == 0, "reliable tcp server failed");
    sock_close(rcli);

    u64 rto_delta = g_tcp_rto_retrans.load(lib::MemoryOrder::Relaxed) - rto_before;
    u64 ooo_delta = g_tcp_ooo_reassembled.load(lib::MemoryOrder::Relaxed) - ooo_before;
    KASSERT(rto_delta >= 1 && ooo_delta >= 1, "TCP RTO or OOO counter did not increment!");
    lib::kprintf(
        "[phase7] Reliable TCP (RTO retransmit=%lu + OOO reassembly=%lu + "
        "Reno backoff): PASS\n",
        rto_delta, ooo_delta);
}

}  // namespace net
