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

constexpr u8 MINIOS_NET_SOCKET_TCP_PROTOCOL = 6;
constexpr u8 MINIOS_NET_SOCKET_UDP_PROTOCOL = 17;

constexpr u8 MINIOS_NET_TCP_FIN_MASK = 0x01;
constexpr u8 MINIOS_NET_TCP_SYN_MASK = 0x02;
constexpr u8 MINIOS_NET_TCP_RST_MASK = 0x04;
constexpr u8 MINIOS_NET_TCP_PSH_MASK = 0x08;
constexpr u8 MINIOS_NET_TCP_ACK_MASK = 0x10;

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

constexpr usize MINIOS_NET_SOCKET_RX_BYTES = 8192;

struct MINIOS_FS_INODE_SOCKET_TYPE {
    i32 type = MINIOS_NET_SOCKET_STREAM_TYPE;
    bool bound = false;
    SockAddr local{};
    SockAddr peer{};

    // TCP state machine & congestion control fields
    TcpState tcp_state = TcpState::MINIOS_NET_TCP_CLOSED_STATE;
    u32 snd_nxt = 1000;
    u32 snd_una = 1000;
    u32 rcv_nxt = 0;
    u32 cwnd = 1460;  // Slow-start initial congestion window (1 MSS)
    u32 ssthresh = 16384;

    // Ring buffer for stream RX data (TCP)
    sync::IrqSpinLock lock;
    u8 rx_ring[MINIOS_NET_SOCKET_RX_BYTES]{};
    usize rx_head = 0;
    usize rx_tail = 0;
    usize rx_count = 0;
    bool peer_closed = false;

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
    lib::Atomic<i32> refcnt{1};
    lib::ListHead table_link{};

    ~MINIOS_FS_INODE_SOCKET_TYPE() {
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
lib::Atomic<u16> g_ephemeral_port{40000};

// 在表锁内持有引用，避免收包期间监听者或已连接套接字被关闭。
void sock_get(MINIOS_FS_INODE_SOCKET_TYPE* s) {
    s->refcnt.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void sock_put(MINIOS_FS_INODE_SOCKET_TYPE* s) {
    if (s && s->refcnt.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER) == 1) {
        delete s;
    }
}

void unregister_socket(MINIOS_FS_INODE_SOCKET_TYPE* s) {
    sync::IrqLockGuard guard(g_sock_table_lock);
    s->table_link.unlink();
}

// 同时发布到全局查找表和监听队列。先取表锁，顺序与定时器扫描相同。
bool enqueue_child(MINIOS_FS_INODE_SOCKET_TYPE* listener, MINIOS_FS_INODE_SOCKET_TYPE* child) {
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

MINIOS_FS_INODE_SOCKET_TYPE* dequeue_child(MINIOS_FS_INODE_SOCKET_TYPE* listener) {
    sync::IrqLockGuard guard(listener->lock);
    auto* const node = listener->accept_queue.pop_front();
    if (!node) {
        return nullptr;
    }
    --listener->accept_count;
    return lib::container_of(node, &MINIOS_FS_INODE_SOCKET_TYPE::accept_link);
}

MINIOS_FS_INODE_SOCKET_TYPE* allocate_socket(i32 type) {
    auto* s = new MINIOS_FS_INODE_SOCKET_TYPE();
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
    th->data_off = static_cast<u8>((sizeof(TcpHdr) / 4) << 4);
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
    auto* s = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(f->priv);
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
    auto* s = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(f->priv);
    if (!s) {
        return;
    }
    f->priv = nullptr;

    if (s->type == MINIOS_NET_SOCKET_STREAM_TYPE && (s->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE ||
                                                     s->tcp_state == TcpState::MINIOS_NET_TCP_CLOSE_WAIT_STATE)) {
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

    MINIOS_FS_INODE_SOCKET_TYPE* target = nullptr;
    {
        sync::IrqLockGuard g(g_sock_table_lock);
        for (auto* node = g_sockets.next; node != &g_sockets; node = node->next) {
            auto* const s = lib::container_of(node, &MINIOS_FS_INODE_SOCKET_TYPE::table_link);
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
    (void)dst_ip;
    if (skb->len() < sizeof(TcpHdr)) {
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
    skb->pull(hlen);

    // 1. Exact 4-tuple match first, then fallback to LISTEN socket on dport
    MINIOS_FS_INODE_SOCKET_TYPE* exact = nullptr;
    MINIOS_FS_INODE_SOCKET_TYPE* listener = nullptr;
    {
        sync::IrqLockGuard g(g_sock_table_lock);
        for (auto* node = g_sockets.next; node != &g_sockets; node = node->next) {
            auto* const s = lib::container_of(node, &MINIOS_FS_INODE_SOCKET_TYPE::table_link);
            if (s->type != MINIOS_NET_SOCKET_STREAM_TYPE) {
                continue;
            }
            if (s->local.port == dport && s->peer.port == sport && s->peer.ip == src_ip &&
                s->tcp_state != TcpState::MINIOS_NET_TCP_LISTEN_STATE) {
                exact = s;
                sock_get(exact);
                break;
            }
            if (s->tcp_state == TcpState::MINIOS_NET_TCP_LISTEN_STATE && s->local.port == dport) {
                listener = s;
            }
        }
        if (!exact && listener) {
            sock_get(listener);
        }
    }

    // 2. Passive open (SYN received on LISTEN socket)
    if (!exact && listener && (flags & MINIOS_NET_TCP_SYN_MASK) && !(flags & MINIOS_NET_TCP_ACK_MASK)) {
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
        child->snd_nxt = 5000;
        child->snd_una = 5000;

        u32 synack_seq = child->snd_nxt++;
        u32 synack_ack = child->rcv_nxt;
        if (!enqueue_child(listener, child)) {
            sock_put(child);
            sock_put(listener);
            SkBuff::free(skb);
            return;
        }
        tcp_send_segment(src_ip, dport, sport, synack_seq, synack_ack,
                         MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK,
                         static_cast<u16>(MINIOS_NET_SOCKET_RX_BYTES));
        listener->poll_wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
        sock_put(listener);
        SkBuff::free(skb);
        return;
    }

    if (!exact) {
        sock_put(listener);
        SkBuff::free(skb);
        return;
    }

    u32 wake_events = 0;
    bool send_ack = false;
    u32 ack_seq = 0, ack_num = 0;
    u16 ack_win = 0;

    {
        sync::IrqLockGuard g(exact->lock);

        if (exact->tcp_state == TcpState::MINIOS_NET_TCP_SYN_SENT_STATE &&
            (flags & (MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK)) ==
                (MINIOS_NET_TCP_SYN_MASK | MINIOS_NET_TCP_ACK_MASK)) {
            exact->rcv_nxt = seq + 1;
            exact->snd_una = ack;
            exact->tcp_state = TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE;
            send_ack = true;
            ack_seq = exact->snd_nxt;
            ack_num = exact->rcv_nxt;
            ack_win = static_cast<u16>(MINIOS_NET_SOCKET_RX_BYTES - exact->rx_count);
            wake_events |= fs::MINIOS_FS_POLL_OUT_MASK;
        } else if (exact->tcp_state == TcpState::MINIOS_NET_TCP_SYN_RCVD_STATE && (flags & MINIOS_NET_TCP_ACK_MASK)) {
            exact->snd_una = ack;
            exact->tcp_state = TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE;
            wake_events |= fs::MINIOS_FS_POLL_OUT_MASK;
        }

        if (exact->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE ||
            exact->tcp_state == TcpState::MINIOS_NET_TCP_FIN_WAIT1_STATE ||
            exact->tcp_state == TcpState::MINIOS_NET_TCP_FIN_WAIT2_STATE) {
            if ((flags & MINIOS_NET_TCP_ACK_MASK) && ack > exact->snd_una) {
                exact->snd_una = ack;
                // Reno slow-start / congestion avoidance cwnd growth
                if (exact->cwnd < exact->ssthresh) {
                    exact->cwnd += 1460;
                } else {
                    exact->cwnd += 256;
                }
            }

            // Deliver payload bytes into stream RX ring buffer
            if (skb->len() > 0 && seq == exact->rcv_nxt) {
                usize space = MINIOS_NET_SOCKET_RX_BYTES - exact->rx_count;
                usize take = skb->len() < space ? skb->len() : space;
                for (usize i = 0; i < take; ++i) {
                    exact->rx_ring[exact->rx_tail] = skb->data[i];
                    exact->rx_tail = (exact->rx_tail + 1) % MINIOS_NET_SOCKET_RX_BYTES;
                }
                exact->rx_count += take;
                exact->rcv_nxt += static_cast<u32>(take);
                send_ack = true;
                ack_seq = exact->snd_nxt;
                ack_num = exact->rcv_nxt;
                ack_win = static_cast<u16>(MINIOS_NET_SOCKET_RX_BYTES - exact->rx_count);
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
                send_ack = true;
                ack_seq = exact->snd_nxt;
                ack_num = exact->rcv_nxt;
                ack_win = static_cast<u16>(MINIOS_NET_SOCKET_RX_BYTES - exact->rx_count);
                wake_events |= (fs::MINIOS_FS_POLL_IN_MASK | fs::MINIOS_FS_POLL_HUP_MASK);
            }
        }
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
    auto* s = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(sock_file->priv);
    sync::IrqLockGuard g(s->lock);
    s->local = addr;
    s->bound = true;
    return true;
}

bool sock_listen(fs::File* sock_file, i32 backlog) {
    if (!sock_file || !sock_file->priv) {
        return false;
    }
    auto* s = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(sock_file->priv);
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
    auto* s = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(listen_file->priv);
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

    // Wait briefly until child finishes 3-way handshake ACK
    sched::sleep_until(child->poll_wq, [&]() {
        sync::IrqLockGuard g(child->lock);
        return child->tcp_state == TcpState::MINIOS_NET_TCP_ESTABLISHED_STATE || child->peer_closed;
    });

    if (out_peer) {
        *out_peer = child->peer;
    }
    return fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE, &MINIOS_NET_SOCKET_FILE_OPS, child);
}

bool sock_connect(fs::File* sock_file, SockAddr peer) {
    if (!sock_file || !sock_file->priv) {
        return false;
    }
    auto* s = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(sock_file->priv);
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
    auto* s = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(sock_file->priv);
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
            win = static_cast<u16>(MINIOS_NET_SOCKET_RX_BYTES - s->rx_count);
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
    auto* s = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(sock_file->priv);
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

isize sock_sendto(fs::File* sock_file, const void* buf, usize len, SockAddr dst) {
    if (!sock_file || !sock_file->priv) {
        return -1;
    }
    auto* s = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(sock_file->priv);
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
    auto* s = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(sock_file->priv);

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

// ---------------------------------------------------------------------------
// Phase 7 Self-Tests (ARP/ICMP Ping + UDP + TCP 3-way/Data/4-way)
// ---------------------------------------------------------------------------

namespace {

fs::File* g_tcp_listen_sock = nullptr;
lib::Atomic<bool> g_tcp_server_ready{false};

void tcp_echo_server_thread(void*) {
    g_tcp_listen_sock = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(sock_bind(g_tcp_listen_sock, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, 8080}), "tcp bind failed");
    KASSERT(sock_listen(g_tcp_listen_sock, 8), "tcp listen failed");
    g_tcp_server_ready.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    SockAddr peer{};
    fs::File* conn = sock_accept(g_tcp_listen_sock, &peer);
    KASSERT(conn != nullptr, "tcp accept failed");

    char buf[128]{};
    isize n = fs::read(conn, buf, sizeof(buf) - 1);
    KASSERT(n > 0, "tcp server recv failed");
    // Echo back via unified VFS fs::write()!
    KASSERT(fs::write(conn, buf, static_cast<usize>(n)) == n, "tcp server echo failed");

    // Wait for client FIN (EOF)
    char eof_buf[8];
    (void)fs::read(conn, eof_buf, sizeof(eof_buf));

    sock_close(conn);
    sock_close(g_tcp_listen_sock);
    sched::exit_current(0);
}

}  // namespace

static void test_listen_limits() {
    constexpr usize MINIOS_NET_TEST_CHILD_COUNT = 65;
    constexpr i32 MINIOS_NET_TEST_BACKLOG_LIMIT = 4096;
    auto* const file = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(file && sock_bind(file, SockAddr{}), "测试监听套接字创建失败");
    auto* const listener = static_cast<MINIOS_FS_INODE_SOCKET_TYPE*>(file->priv);
    KASSERT(sock_listen(file, MINIOS_NET_TEST_BACKLOG_LIMIT + 1) && listener->backlog == MINIOS_NET_TEST_BACKLOG_LIMIT,
            "监听队列上限错误");
    KASSERT(sock_listen(file, MINIOS_NET_TEST_CHILD_COUNT), "设置监听长度失败");
    for (usize i = 0; i < MINIOS_NET_TEST_CHILD_COUNT; ++i) {
        auto* const child = allocate_socket(MINIOS_NET_SOCKET_STREAM_TYPE);
        KASSERT(child && enqueue_child(listener, child), "连接提前被拒绝");
    }
    auto* const extra = allocate_socket(MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(extra && !enqueue_child(listener, extra), "未拒绝超出请求的连接");
    sock_put(extra);
    fs::close(file);
    lib::kprintf("[limits] somaxconn 4096 + queue 65: PASS\n");
}

void run_phase7_selftests() {
    test_listen_limits();
    // --- Test 1: ICMP Ping (real QEMU SLIRP gateway 10.0.2.2 if VirtIO-Net up, plus loopback) ---
    i64 lo_rtt = ping(MINIOS_NET_IPV4_LOOPBACK_ADDR, 1, 50);
    KASSERT(lo_rtt >= 0, "ICMP loopback ping failed");
    lib::kprintf("[phase7] ICMP ping 127.0.0.1: PASS (rtt=%ld ticks)\n", lo_rtt);

    if (drivers::virtio_net::is_available()) {
        i64 gw_rtt = ping(MINIOS_NET_IPV4_GATEWAY_ADDR, 2, 200);
        KASSERT(gw_rtt >= 0, "ARP + ICMP ping to QEMU SLIRP gateway 10.0.2.2 failed");
        lib::kprintf("[phase7] VirtIO-Net ARP + ICMP ping 10.0.2.2 (QEMU SLIRP): PASS (rtt=%ld ticks)\n", gw_rtt);
    }

    // --- Test 2: UDP sendto / recvfrom over SkBuff ---
    fs::File* udp_rx = sock_create(MINIOS_NET_SOCKET_DGRAM_TYPE);
    fs::File* udp_tx = sock_create(MINIOS_NET_SOCKET_DGRAM_TYPE);
    KASSERT(sock_bind(udp_rx, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, 9001}), "udp bind failed");

    const char* umsg = "hello-udp-skbuff";
    KASSERT(sock_sendto(udp_tx, umsg, strlen(umsg), SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, 9001}) ==
                static_cast<isize>(strlen(umsg)),
            "udp sendto failed");
    char ubuf[64]{};
    SockAddr from{};
    isize un = sock_recvfrom(udp_rx, ubuf, sizeof(ubuf) - 1, &from);
    KASSERT(un == static_cast<isize>(strlen(umsg)) && strcmp(ubuf, umsg) == 0, "udp recvfrom mismatch");
    sock_close(udp_tx);
    sock_close(udp_rx);
    lib::kprintf("[phase7] UDP sendto/recvfrom (SkBuff zero-copy): PASS\n");

    // --- Test 3: TCP 3-way handshake + bidirectional transfer + 4-way FIN teardown ---
    g_tcp_server_ready.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    sched::Task* srv = sched::kthread_create("tcp-srv", tcp_echo_server_thread);
    while (!g_tcp_server_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        sched::yield();
    }

    fs::File* cli = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(sock_connect(cli, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, 8080}), "tcp connect failed");

    const char* tmsg = "minios-tcp-3way-handshake-ok!";
    KASSERT(fs::write(cli, tmsg, strlen(tmsg)) == static_cast<isize>(strlen(tmsg)), "tcp client send failed");
    char tbuf[128]{};
    isize tn = fs::read(cli, tbuf, sizeof(tbuf) - 1);
    KASSERT(tn == static_cast<isize>(strlen(tmsg)) && strcmp(tbuf, tmsg) == 0, "tcp echo payload mismatch");

    sock_close(cli);  // Triggers FIN teardown!
    KASSERT(sched::wait_pid(srv->pid) == 0, "tcp server exited abnormally");
    lib::kprintf("[phase7] TCP 3-way handshake + Echo + 4-way FIN (VFS Socket): PASS\n");
}

}  // namespace net
