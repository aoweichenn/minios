#include <drivers/virtio_net.hpp>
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
};

constexpr usize MINIOS_NET_SOCKET_RX_BYTES = 8192;

using StreamBuffer = detail::ReceiveRing<MINIOS_NET_SOCKET_RX_BYTES>;
struct Congestion {
    u32 cwnd = MINIOS_NET_TCP_MSS_BYTES;  // Slow-start initial congestion window (1 MSS)
    u32 ssthresh = MINIOS_NET_TCP_INITIAL_THRESHOLD;
};
struct AcceptQueue {
    lib::ListHead pending{};
    usize backlog = 0;
    usize count = 0;
};

struct Socket {
    i32 type = MINIOS_NET_SOCKET_STREAM_TYPE;
    bool bound = false;
    SockAddr local{};
    SockAddr peer{};

    // TCP state machine & congestion control fields
    TcpState tcp_state = TcpState::MINIOS_NET_TCP_CLOSED_STATE;
    u32 snd_nxt = MINIOS_NET_TCP_CLIENT_ISN;
    u32 snd_una = MINIOS_NET_TCP_CLIENT_ISN;
    u32 rcv_nxt = 0;
    Congestion congestion{};

    // Ring buffer for stream RX data (TCP)
    sync::IrqSpinLock lock;
    StreamBuffer rx;
    bool peer_closed = false;

    // UDP datagram RX queue
    lib::ListHead udp_rx_queue{};

    // TCP listen accept backlog
    // 等待 accept 的子连接直接挂在监听者上，无需每个套接字预留 4096 个指针。
    AcceptQueue accept{};
    lib::ListHead accept_link{};

    // Unified WaitQueue for blocking recv/accept AND Phase 8 epoll poll_table!
    sched::WaitQueueHead poll_wq;
    lib::Atomic<i32> refcnt{1};
    lib::ListHead table_link{};

    ~Socket() {
        while (!this->udp_rx_queue.empty()) {
            auto* node = this->udp_rx_queue.pop_front();
            SkBuff::free(lib::container_of(node, &SkBuff::link));
        }
    }

    void init_fields(i32 t) {
        this->type = t;
        this->udp_rx_queue.init();
        this->poll_wq.init();
    }
};

sync::IrqSpinLock g_sock_table_lock;
lib::ListHead g_sockets{};
lib::Atomic<u16> g_ephemeral_port{MINIOS_NET_SOCKET_EPHEMERAL_START};

// 在表锁内持有引用，避免收包期间监听者或已连接套接字被关闭。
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
            return true;
        }
        default: {
            return false;
        }
    }
}

void sock_get(Socket* s) {
    s->refcnt.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void sock_put(Socket* s) {
    if (!s) {
        return;
    }
    const auto previous = s->refcnt.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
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
    if (listener->table_link.empty() || listener->accept.count >= listener->accept.backlog) {
        return false;
    }
    g_sockets.push_back(&child->table_link);
    listener->accept.pending.push_back(&child->accept_link);
    ++listener->accept.count;
    return true;
}

Socket* dequeue_child(Socket* listener) {
    sync::IrqLockGuard guard(listener->lock);
    auto* const node = listener->accept.pending.pop_front();
    if (!node) {
        return nullptr;
    }
    --listener->accept.count;
    return lib::container_of(node, &Socket::accept_link);
}

Socket* allocate_socket(i32 type) {
    auto* s = new Socket();
    if (!s) {
        return nullptr;
    }
    s->init_fields(type);
    return s;
}

u16 tcp_checksum(u32 src_ip, u32 dst_ip, const void* seg, usize len) {
    struct __attribute__((packed)) PseudoHdr {
        u32 src;
        u32 dst;
        u8 zero;
        u8 proto;
        u16 tcp_len;
    } ph{htonl(src_ip), htonl(dst_ip), 0, MINIOS_NET_SOCKET_TCP_PROTOCOL, htons(static_cast<u16>(len))};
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

bool tcp_send_segment(u32 dst_ip, u16 src_port, u16 dst_port, u32 seq, u32 ack, u8 flags, u16 win,
                      const void* payload = nullptr, usize payload_len = 0) {
    SkBuff* skb = SkBuff::alloc();
    if (!skb) {
        return false;
    }
    if (payload && payload_len > 0) {
        if (!skb->put_bytes(payload, payload_len)) {
            SkBuff::free(skb);
            return false;
        }
    }

    auto* th = reinterpret_cast<TcpHdr*>(skb->push(sizeof(TcpHdr)));
    th->src_port = htons(src_port);
    th->dst_port = htons(dst_port);
    th->seq = htonl(seq);
    th->ack = htonl(ack);
    th->data_off = data_offset(sizeof(TcpHdr));
    th->flags = flags;
    th->window = htons(win);
    th->checksum = 0;
    th->urgent = 0;

    u32 src_ip = ((dst_ip >> 24) == 127 || dst_ip == MINIOS_NET_IPV4_LOCAL_ADDR) ? MINIOS_NET_IPV4_LOOPBACK_ADDR
                                                                                 : MINIOS_NET_IPV4_LOCAL_ADDR;
    th->checksum = htons(tcp_checksum(src_ip, dst_ip, th, skb->len()));

    return ipv4_send(dst_ip, MINIOS_NET_SOCKET_TCP_PROTOCOL, skb);
}

// ---------------------------------------------------------------------------
// VFS FileOps bridge for BSD Sockets (enables unified read/write/poll/epoll/io_uring!)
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
            if (s->accept.count > 0) {
                events |= fs::MINIOS_FS_POLL_IN_MASK;
            }
        } else {
            if (s->rx.size() > 0 || s->peer_closed) {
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
        {
            sync::IrqLockGuard g(s->lock);
            seq = s->snd_nxt++;
            ack = s->rcv_nxt;
            s->tcp_state = (s->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE)
                               ? TcpState::MINIOS_NET_TCP_FIN_WAIT1_STATE
                               : TcpState::MINIOS_NET_TCP_LAST_ACK_STATE;
        }
        tcp_send_segment(peer_ip, lport, rport, seq, ack, MINIOS_NET_TCP_FIN_MASK | MINIOS_NET_TCP_ACK_MASK, 4096);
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
// L4 Demux Hooks (called by ipv4_input)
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

namespace {
struct IncomingSegment {
    u32 source;
    u16 sport;
    u16 dport;
    u32 seq;
    u32 ack;
    u8 flags;
    u16 win;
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

bool decode_segment(u32 src_ip, u32, SkBuff* skb, IncomingSegment& segment) {
    if (skb->len() < sizeof(TcpHdr)) {
        return false;
    }
    auto* th = reinterpret_cast<const TcpHdr*>(skb->data);
    usize hlen = header_bytes(th->data_off);
    if (hlen < sizeof(TcpHdr) || hlen > skb->len()) {
        return false;
    }

    u16 sport = ntohs(th->src_port);
    u16 dport = ntohs(th->dst_port);
    u32 seq = ntohl(th->seq);
    u32 ack = ntohl(th->ack);
    u8 flags = th->flags;
    skb->pull(hlen);

    segment = {src_ip, sport, dport, seq, ack, flags, 0};
    return true;
}
// 查表时已持有一个引用，离开全局锁后由调用者归还。
ConnectionMatch match_connection(const IncomingSegment& segment) {
    const auto [src_ip, sport, dport, seq, ack, flags, win] = segment;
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
            if (s->tcp_state == TcpState::MINIOS_NET_TCP_LISTEN_STATE) {
                listener = s;
            }
        }
        if (!exact && listener) {
            sock_get(listener);
        }
    }

    return {exact ? exact : listener, !exact};
}
void accept_syn(Socket* listener, const IncomingSegment& segment) {
    const auto [src_ip, sport, dport, seq, ack, flags, win] = segment;
    constexpr u8 MINIOS_NET_TCP_OPEN_FLAGS = MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK;
    if ((flags & MINIOS_NET_TCP_OPEN_FLAGS) != MINIOS_NET_TCP_SYN_MASK) {
        return;
    }
    auto* const child = allocate_socket(MINIOS_NET_SOCKET_STREAM_TYPE);
    if (!child) {
        return;
    }
    child->bound = true;
    child->local = listener->local;
    child->peer = SockAddr{src_ip, sport};
    child->tcp_state = TcpState::MINIOS_NET_TCP_SYN_RCVD_STATE;
    child->rcv_nxt = seq + 1;
    child->snd_nxt = MINIOS_NET_TCP_SERVER_ISN;
    child->snd_una = MINIOS_NET_TCP_SERVER_ISN;

    u32 synack_seq = child->snd_nxt++;
    u32 synack_ack = child->rcv_nxt;
    if (!enqueue_child(listener, child)) {
        sock_put(child);

        return;
    }
    tcp_send_segment(src_ip, dport, sport, synack_seq, synack_ack, MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK,
                     static_cast<u16>(MINIOS_NET_SOCKET_RX_BYTES));
    listener->poll_wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);

    return;
}

void handle_segment(Socket* exact, const IncomingSegment& segment, SkBuff* skb) {
    const auto [src_ip, sport, dport, seq, ack, flags, win] = segment;
    u32 wake_events = 0;
    PendingAck reply{};
    {
        sync::IrqLockGuard g(exact->lock);

        if (exact->tcp_state == TcpState::MINIOS_NET_TCP_SYN_SENT_STATE &&
            (flags & (MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK)) ==
                (MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK)) {
            exact->rcv_nxt = seq + 1;
            exact->snd_una = ack;
            exact->tcp_state = TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE;
            reply = {true, exact->snd_nxt, exact->rcv_nxt, static_cast<u16>(exact->rx.space())};
            wake_events |= fs::MINIOS_FS_POLL_OUT_MASK;
        } else if (exact->tcp_state == TcpState::MINIOS_NET_TCP_SYN_RCVD_STATE && (flags & MINIOS_NET_TCP_ACK_MASK)) {
            exact->snd_una = ack;
            exact->tcp_state = TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE;
            wake_events |= fs::MINIOS_FS_POLL_OUT_MASK;
        }

        if (accepts_segment(exact->tcp_state)) {
            if ((flags & MINIOS_NET_TCP_ACK_MASK) && ack > exact->snd_una) {
                exact->snd_una = ack;
                // Reno slow-start / congestion avoidance cwnd growth
                if (exact->congestion.cwnd < exact->congestion.ssthresh) {
                    exact->congestion.cwnd += MINIOS_NET_TCP_MSS_BYTES;
                } else {
                    exact->congestion.cwnd += MINIOS_NET_TCP_AVOIDANCE_INCREMENT;
                }
            }

            // Deliver payload bytes into stream RX ring buffer
            if (skb->len() > 0 && seq == exact->rcv_nxt) {
                const auto take = exact->rx.write(skb->data, skb->len());
                exact->rcv_nxt += static_cast<u32>(take);
                reply = {true, exact->snd_nxt, exact->rcv_nxt, static_cast<u16>(exact->rx.space())};
                wake_events |= fs::MINIOS_FS_POLL_IN_MASK;
            }

            // Handle RST / FIN
            if (flags & MINIOS_NET_TCP_RST_MASK) {
                exact->peer_closed = true;
                exact->tcp_state = TcpState::MINIOS_NET_TCP_CLOSED_STATE;
                wake_events |= (fs::MINIOS_FS_POLL_IN_MASK | fs::MINIOS_FS_POLL_HUP_MASK | fs::MINIOS_FS_POLL_ERR_MASK);
            } else if (flags & MINIOS_NET_TCP_FIN_MASK) {
                exact->rcv_nxt += 1;
                exact->peer_closed = true;
                if (exact->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE) {
                    exact->tcp_state = TcpState::MINIOS_NET_TCP_CLOSE_WAIT_STATE;
                } else {
                    exact->tcp_state = TcpState::MINIOS_NET_TCP_TIME_WAIT_STATE;
                }
                reply = {true, exact->snd_nxt, exact->rcv_nxt, static_cast<u16>(exact->rx.space())};
                wake_events |= (fs::MINIOS_FS_POLL_IN_MASK | fs::MINIOS_FS_POLL_HUP_MASK);
            }
        }
    }

    if (reply.pending) {
        tcp_send_segment(src_ip, dport, sport, reply.sequence, reply.number, MINIOS_NET_TCP_ACK_MASK, reply.window);
    }
    if (wake_events != 0) {
        exact->poll_wq.wake_all(wake_events);
    }
}
}  // namespace
void tcp_input(u32 src_ip, u32 dst_ip, SkBuff* skb) {
    lib::ScopedOwner<SkBuff, SkBuff::free> packet(skb);
    IncomingSegment segment{};
    if (!decode_segment(src_ip, dst_ip, packet.get(), segment)) {
        return;
    }
    const auto match = match_connection(segment);
    lib::ScopedOwner<Socket, sock_put> connection(match.socket);
    if (!connection) {
        return;
    }
    if (match.passive) {
        accept_syn(connection.get(), segment);
        return;
    }
    handle_segment(connection.get(), segment, packet.get());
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
    s->accept.backlog = bounded > 0 ? static_cast<usize>(bounded) : 1;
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
        return s->accept.count > 0;
    });

    auto* const child = dequeue_child(s);
    if (!child) {
        return nullptr;
    }

    // Wait briefly until child finishes 3-way handshake ACK
    sched::sleep_until(child->poll_wq, [&]() {
        sync::IrqLockGuard g(child->lock);
        return child->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE || child->peer_closed;
    });

    if (out_peer) {
        *out_peer = child->peer;
    }
    auto* file = fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE, &MINIOS_NET_SOCKET_FILE_OPS, child);
    if (!file) {
        unregister_socket(child);
        sock_put(child);
    }
    return file;
}

bool sock_connect(fs::File* sock_file, SockAddr peer) {
    if (!sock_file || !sock_file->priv) {
        return false;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE) {
        return false;
    }

    u32 syn_seq;
    u16 lport;
    {
        sync::IrqLockGuard g(s->lock);
        if (!s->bound) {
            s->local.ip = ((peer.ip >> 24) == 127) ? MINIOS_NET_IPV4_LOOPBACK_ADDR : MINIOS_NET_IPV4_LOCAL_ADDR;
            s->local.port = g_ephemeral_port.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            s->bound = true;
        }
        s->peer = peer;
        s->tcp_state = TcpState::MINIOS_NET_TCP_SYN_SENT_STATE;
        syn_seq = s->snd_nxt++;
        lport = s->local.port;
    }

    if (!tcp_send_segment(peer.ip, lport, peer.port, syn_seq, 0, MINIOS_NET_TCP_SYN_MASK,
                          static_cast<u16>(MINIOS_NET_SOCKET_RX_BYTES))) {
        return false;
    }

    sched::sleep_until(s->poll_wq, [&]() {
        sync::IrqLockGuard g(s->lock);
        return s->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE ||
               s->tcp_state == TcpState::MINIOS_NET_TCP_CLOSED_STATE;
    });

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
            chunk = 1400;  // MSS-sized TCP segments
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
            win = static_cast<u16>(s->rx.space());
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
        return s->rx.size() > 0 || s->peer_closed;
    });

    auto* dst = static_cast<u8*>(buf);
    usize got = 0;
    {
        sync::IrqLockGuard g(s->lock);
        got = s->rx.read(dst, len);
    }
    return static_cast<isize>(got);
}

isize sock_sendto(fs::File* sock_file, const void* buf, usize len, SockAddr dst) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<Socket*>(sock_file->priv);
    if (!s->bound) {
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
    const auto accepted = enqueue_child(listener, child);
    if (accepted) {
        return EnqueueResult::MINIOS_NET_TEST_CHILD_ACCEPTED;
    }
    sock_put(child);
    return EnqueueResult::MINIOS_NET_TEST_QUEUE_FULL;
}
}  // namespace detail
#endif
}  // namespace net
