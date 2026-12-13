extern "C" void book_net() {
    using namespace net;
    auto* listener = sock_create(SOCK_STREAM);
    auto* client = sock_create(SOCK_STREAM);
    const SockAddr addr{IP_LOOPBACK, 8080};
    KASSERT(sock_bind(listener, addr) && sock_listen(listener, 1), "listen");
    auto ready = [](fs::File* f) { return f->fops->poll(f, nullptr); };
    u32 a = ready(listener);
    KASSERT(sock_connect(client, addr), "connect");
    u32 b = ready(listener);
    auto* server = sock_accept(listener);
    KASSERT(server, "accept");
    kprintf("[stream] listen=%u/%u/%u client=%u server=%u\n", a, b, ready(listener),
            ready(client), ready(server));
    KASSERT(fs::write(client, "ABCDE", 5) == 5 && fs::write(client, "XYZ", 3) == 3, "send");
    char first[4]{}, second[8]{}, third[8]{};
    KASSERT(fs::read(server, first, 3) == 3 && fs::read(server, second, 7) == 5, "stream");
    KASSERT(fs::write(client, "END", 3) == 3, "last data");
    fs::close(client);
    u32 c = ready(server);
    KASSERT(fs::read(server, third, 7) == 3, "drain");
    isize eof = fs::read(server, third, 7);
    isize reply = fs::write(server, "Z", 1);
    kprintf("[stream] data=%s/%s/%s events=%u/%u eof=%ld reply=%ld\n",
            first, second, third, c, ready(server), eof, reply);
    fs::close(server);
    fs::close(listener);
}
