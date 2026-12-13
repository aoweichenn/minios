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
    static u8 bytes[4200], out[4200];
    for (usize i = 0; i < sizeof(bytes); ++i) bytes[i] = static_cast<u8>((i/251) ^ (i%251));
    book_holding = true;
    isize first = fs::write(cli, bytes, sizeof(bytes));
    KASSERT(first > 0 && first <= 4200, "first send");
    kprintf("[flight] first=%ld held=%u flight=%u received=%lu cwnd=%u\n", first, book_n,
            c->snd_nxt-c->snd_una, s->rx_count, c->cwnd);
    book_release();
    kprintf("[flight] released una=%u flight=%u cwnd=%u\n", c->snd_una,
            c->snd_nxt-c->snd_una, c->cwnd);
    isize rest = fs::write(cli, bytes + first, sizeof(bytes) - first);
    KASSERT(first+rest == 4200 && s->rx_count == 4200 && fs::read(srv, out, 4200) == 4200 &&
            !memcmp(bytes, out, 4200), "whole stream");
    kprintf("[flight] rest=%ld received=4200 una=%u\n", rest, c->snd_una);
    fs::close(cli);
    fs::close(srv);
    fs::close(ls);
}
