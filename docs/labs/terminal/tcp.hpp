namespace net {
namespace study {
struct Pair {
    fs::File *listener, *client, *server;
    Socket *tx, *rx;
    u32 base;
    void open(u16 port) {
        listener = sock_create(SOCK_STREAM);
        client = sock_create(SOCK_STREAM);
        SockAddr addr{IP_LOOPBACK, port};
        KASSERT(sock_bind(listener, addr) && sock_listen(listener, 1), "listen");
        KASSERT(sock_connect(client, addr), "connect");
        server = sock_accept(listener, nullptr);
        KASSERT(server, "accept");
        tx = static_cast<Socket*>(client->priv);
        rx = static_cast<Socket*>(server->priv);
        base = tx->snd_nxt;
        KASSERT(base == tx->snd_una && base == rx->rcv_nxt, "handshake");
        KASSERT(tx->retrans_queue.empty() && rx->retrans_queue.empty(), "handshake queues");
    }
    void close() {
        sock_close(client);
        sock_close(server);
        sock_close(listener);
    }
    void send_at(u32 offset, const char* text, bool fin = false) {
        KASSERT(tcp_send_segment(IP_LOOPBACK, tx->local.port, rx->local.port,
                                 base + offset, tx->rcv_nxt, TCP_ACK | (fin ? TCP_FIN : TCP_PSH),
                                 32768, text, strlen(text)), "test segment");
        kprintf("[seq] off=%u next=%x acked=%u queued=%lu ready=%lu eof=%u\n",
                offset, rx->rcv_nxt, tx->snd_una - base, rx->ooo_count, rx->rx_count,
                unsigned(rx->peer_closed));
    }
    void scan(u64 offset) {
        book_now = arch::timer::ticks() + offset;
        tcp_timer_tick();
    }
};

usize pending(Socket* s) {
    usize count = 0;
    for (auto* p = s->retrans_queue.next; p != &s->retrans_queue; p = p->next) ++count;
    return count;
}

void sequence() {
    Pair p;
    p.open(8801);
    p.base = p.tx->snd_una = p.rx->rcv_nxt = 0xfffffffaU;
    p.tx->snd_nxt = p.base + 13;
    p.send_at(8, "ijkl", true);
    p.send_at(4, "efghij");
    p.send_at(4, "efghij");
    p.send_at(0, "abcdef");
    char text[13]{};
    KASSERT(sock_recv(p.server, text, 5) == 5, "first");
    KASSERT(sock_recv(p.server, text + 5, 7) == 7, "second");
    KASSERT(sock_recv(p.server, text, 1) == 0 && !strcmp(text, "abcdefghijkl"), "EOF");
    kprintf("[seq] body=%s count=%lu fin_seq=%x\n", text, g_tcp_ooo_reassembled.load(), p.rx->fin_seq);
    p.close();
}

void fast() {
    Pair p;
    p.open(8802);
    static u8 data[5600], back[5600];
    for (usize i = 0; i < sizeof(data); ++i) data[i] = u8(i % 239);
    g_drop_next_tx_data.store(1);
    for (unsigned i = 0; i < 4; ++i) {
        KASSERT(sock_send(p.client, data + 1400*i, 1400) == 1400, "send");
        kprintf("[fast] sent=%u una=%u flight=%u dup=%u cwnd=%u thresh=%u retryQ=%lu ooo=%lu\n",
                (i+1)*1400, p.tx->snd_una-p.base, p.tx->snd_nxt-p.tx->snd_una,
                p.tx->dup_ack_cnt, p.tx->cwnd, p.tx->ssthresh, pending(p.tx), p.rx->ooo_count);
    }
    KASSERT(sock_recv(p.server, back, sizeof(back)) == sizeof(back), "reassemble");
    KASSERT(memcmp(data, back, sizeof(back)) == 0, "data");
    KASSERT(g_tcp_fast_retrans.load() == 1 && !g_tcp_rto_retrans.load(), "path");
    p.close();
}

void timer() {
    Pair p;
    p.open(8803);
    char data[] = "first";
    g_drop_next_tx_data.store(2);
    KASSERT(sock_send(p.client, data, 5) == 5, "send");
    memset(data, 'X', 5);
    const u64 times[]{19, 20, 59, 60};
    for (u64 when : times) {
        p.scan(when);
        kprintf("[rto] t=%lu rto=%lu cwnd=%u retry=%lu flight=%u ready=%lu\n",
                when, p.tx->rto_ticks, p.tx->cwnd, g_tcp_rto_retrans.load(),
                p.tx->snd_nxt-p.tx->snd_una, p.rx->rx_count);
    }
    KASSERT(sock_recv(p.server, data, 5) == 5 && !strcmp(data, "first"), "copy");
    p.close();
}

void backoff() {
    Pair p;
    p.open(8804);
    g_drop_next_tx_data.store(7);
    KASSERT(sock_send(p.client, "x", 1) == 1, "send");
    u64 elapsed = 0;
    for (int i = 0; i < 7; ++i) {
        elapsed += p.tx->rto_ticks;
        p.scan(elapsed);
        kprintf("[limit] t=%lu rto=%lu queue=%lu closed=%u sent=%lu\n", elapsed,
                p.tx->rto_ticks, pending(p.tx), unsigned(p.tx->peer_closed),
                g_tcp_rto_retrans.load() - 2);
    }
    KASSERT(!g_drop_next_tx_data.load(), "loss budget");
    p.close();
}

void batch() {
    static Pair pairs[9];
    for (u16 i = 0; i < 9; ++i) pairs[i].open(u16(8900+i));
    g_drop_next_tx_data.store(9);
    for (auto& p : pairs) KASSERT(sock_send(p.client, "Q", 1) == 1, "send");
    auto start = g_tcp_rto_retrans.load();
    auto& tail = pairs[8];
    const u64 rounds[]{20, 21, 59, 60};
    for (auto t : rounds) {
        tail.scan(t);
        auto* s = tail.tx;
        unsigned retries = 0;
        if (!s->retrans_queue.empty()) {
            auto* seg = lib::container_of(s->retrans_queue.next, &TcpRetransSeg::link);
            retries = seg->retries;
        }
        kprintf("[batch] t=%lu sent=%lu tail_ready=%lu retries=%u rto=%lu\n", t,
                g_tcp_rto_retrans.load() - start, tail.rx->rx_count, retries, s->rto_ticks);
    }
    for (auto& p : pairs) {
        char c;
        KASSERT(sock_recv(p.server, &c, 1) == 1 && c == 'Q', "all nine");
        p.close();
    }
}

void lifetime() {
    Pair p;
    p.open(8805);
    Socket* s = p.tx;
    KASSERT(s->in_table && s->refcnt.load() == 1, "initial ownership");
    {
        sync::IrqLockGuard g(g_sock_table_lock);
        sock_get(s);
    }
    kprintf("[life] held=%d table=%u\n", s->refcnt.load(), unsigned(s->in_table));
    sock_close(p.client);
    kprintf("[life] closed=%d table=%u eof=%u\n", s->refcnt.load(), unsigned(s->in_table),
            unsigned(p.rx->peer_closed));
    sock_put(s);
    sock_close(p.server);
    sock_close(p.listener);
}
}  // namespace study

extern "C" void book_probe() {
    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);
    study::sequence();
    study::fast();
    study::timer();
    study::backoff();
    study::batch();
    study::lifetime();
    for (auto* s : g_sockets) KASSERT(!s, "table empty");
}
}  // namespace net
