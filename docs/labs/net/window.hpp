extern "C" void book_net() {
    using namespace net;
    static u8 bytes[8193], out[8192];
    for (usize i = 0; i < sizeof(bytes); ++i) bytes[i] = static_cast<u8>(i*31+17);
    for (u32 round = 0; round < 4; ++round) {
        auto* ls = sock_create(SOCK_STREAM);
        auto* cli = sock_create(SOCK_STREAM);
        const SockAddr addr{IP_LOOPBACK, static_cast<u16>(8080+round)};
        KASSERT(sock_bind(ls, addr) && sock_listen(ls, 1) && sock_connect(cli, addr), "pair");
        auto* srv = sock_accept(ls);
        KASSERT(srv, "accept");
        auto* c = static_cast<Socket*>(cli->priv);
        auto* s = static_cast<Socket*>(srv->priv);
        if (round < 2) {
            isize sent = fs::write(cli, bytes, 8192 + round);
            kprintf("[ring] sent=%ld h=%lu t=%lu count=%lu nxt=%u una=%u rcv=%u cwnd=%u\n",
                    sent, s->rx_head, s->rx_tail, s->rx_count, c->snd_nxt, c->snd_una,
                    s->rcv_nxt, c->cwnd);
            KASSERT(s->rx_count == 8192 && fs::read(srv, out, 8192) == 8192 &&
                    memcmp(bytes, out, sizeof(out)) == 0, "prefix");
            KASSERT(fs::write(cli, "Z", 1) == 1, "next");
            kprintf("[ring] after=%lu nxt=%u una=%u rcv=%u events=%u\n", s->rx_count,
                    c->snd_nxt, c->snd_una, s->rcv_nxt, srv->fops->poll(srv, nullptr));
            if (!round) KASSERT(fs::read(srv, out, 1) == 1 && out[0] == 'Z', "Z");
        } else if (round == 2) {
            for (u32 i = 1; i <= 12; ++i) {
                KASSERT(fs::write(cli, bytes, 1) == 1 && s->rx_count == 1 &&
                        fs::read(srv, out, 1) == 1, "tiny");
                kprintf("[grow] acked=%u cwnd=%u\n", i, c->cwnd);
            }
        } else {
            // Align both endpoints of an otherwise idle connection near wraparound.
            c->snd_nxt = c->snd_una = s->rcv_nxt = 0xfffffffcU;
            KASSERT(fs::write(cli, bytes, 8) == 8 && s->rx_count == 8 &&
                    fs::read(srv, out, 8) == 8 && !memcmp(bytes, out, 8), "wrap");
            kprintf("[wrap] nxt=%08x una=%08x rcv=%08x cwnd=%u\n", c->snd_nxt, c->snd_una,
                    s->rcv_nxt, c->cwnd);
        }
        fs::close(cli);
        fs::close(srv);
        fs::close(ls);
    }
}
