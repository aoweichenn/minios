extern "C" void book_net() {
    using namespace net;
    fs::File* tx = sock_create(SOCK_DGRAM);
    fs::File* rx = sock_create(SOCK_DGRAM);
    const SockAddr dst{IP_LOOPBACK, 9001};
    KASSERT(sock_bind(rx, dst), "bind");
    auto poll = [rx]() { return rx->fops->poll(rx, nullptr); };
    u32 empty = poll();
    KASSERT(sock_sendto(tx, "ABCDE", 5, dst) == 5 && sock_sendto(tx, "XYZ", 3, dst) == 3,
            "send");
    u32 ready = poll();
    char a[4]{}, b[8]{};
    SockAddr from;
    KASSERT(sock_recvfrom(rx, a, 3, &from) == 3, "short read");
    u32 more = poll();
    KASSERT(fs::read(rx, b, 7) == 3, "next message");
    kprintf("[udp] first=%s second=%s from=%08x/%u events=%u/%u/%u/%u\n", a, b,
            from.ip, static_cast<u32>(from.port), empty, ready, more, poll());
    KASSERT(sock_sendto(tx, "", 0, dst) == 0 && poll() == 5, "empty message");
    isize zero = fs::read(rx, b, 7);
    u32 after = poll();
    KASSERT(sock_sendto(tx, "Z", 1, dst) == 1 && fs::read(rx, b, 1) == 1 && b[0] == 'Z',
            "still open");
    static u8 full[1673], out[1672];
    memset(full, 0x5a, sizeof(full));
    isize fits = sock_sendto(tx, full, 1672, dst);
    KASSERT(fits == 1672 && fs::read(rx, out, sizeof(out)) == fits &&
            memcmp(full, out, sizeof(out)) == 0, "largest local datagram");
    isize too_big = sock_sendto(tx, full, 1673, dst);
    isize absent = sock_sendto(tx, "X", 1, {IP_LOOPBACK, 9002});
    kprintf("[udp] empty=%ld after=%u fits=%ld larger=%ld absent=%ld ready=%u\n",
            zero, after, fits, too_big, absent, poll());
    sock_close(tx);
    sock_close(rx);
}
