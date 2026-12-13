extern "C" void book_net() {
    using namespace net;
    auto* ls = sock_create(SOCK_STREAM);
    auto* cli = sock_create(SOCK_STREAM);
    SockAddr addr{IP_LOOPBACK, 8080};
    KASSERT(sock_bind(ls, addr) && sock_listen(ls, 1) && sock_connect(cli, addr), "pair");
    auto* srv = sock_accept(ls);
    KASSERT(srv, "accept");
    auto* c = static_cast<Socket*>(cli->priv);
    auto* s = static_cast<Socket*>(srv->priv);
    static u8 bytes[8193], out[8192];
    for (usize i = 0; i < sizeof(bytes); ++i) bytes[i] = static_cast<u8>(31*i+17);
    bytes[8192] = 0xa7;  // distinct from byte 0, even after 32 pattern repetitions
    isize sent = fs::write(cli, bytes, 8193);
    KASSERT(sent == 8192 && s->rx_count == 8192 && c->peer_win == 0, "window");
    isize blocked = fs::write(cli, bytes + sent, 1);
    kprintf("[credit] sent=%ld blocked=%ld peer=%u nxt=%u una=%u\n",
            sent, blocked, c->peer_win, c->snd_nxt, c->snd_una);
    KASSERT(fs::read(srv, out, 1) == 1 && out[0] == bytes[0], "make room");
    u32 open_win = c->peer_win;
    isize last = fs::write(cli, bytes + sent, 1);
    KASSERT(last == 1 && s->rx_count == 8192, "suffix");
    kprintf("[credit] reopened=%u last=%ld count=%lu head=%lu tail=%lu\n",
            open_win, last, s->rx_count, s->rx_head, s->rx_tail);
    KASSERT(fs::read(srv, out, 8192) == 8192 && !memcmp(out, bytes+1, 8192), "full data");
    kprintf("[credit] peer=%u nxt=%u una=%u rcv=%u count=%lu\n", c->peer_win, c->snd_nxt,
            c->snd_una, s->rcv_nxt, s->rx_count);
    c->snd_nxt = c->snd_una = s->rcv_nxt = 0xfffffffcU;
    KASSERT(fs::write(cli, bytes, 8) == 8 && s->rx_count == 8 && fs::read(srv, out, 8) == 8 &&
            memcmp(out, bytes, 8) == 0, "wrap");
    kprintf("[credit] wrap=%08x/%08x/%08x\n", c->snd_nxt, c->snd_una, s->rcv_nxt);
    fs::close(cli);
    fs::close(srv);
    fs::close(ls);
}
