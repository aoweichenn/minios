namespace fs::book {
struct Peer {
    File *client, *server;
    u8 wire[9];
    u8 record[5];
    u32 have, total, replies, reads;
    void input() {
        u8 buf[3];
        KASSERT(mask(server) & POLLIN, "read without data");
        isize n = read(server, buf, sizeof(buf));
        KASSERT(n > 0, "unexpected EOF");
        ++reads;
        for (isize i = 0; i < n; ++i) {
            KASSERT(have < sizeof(record), "record size");
            record[have++] = buf[i];
            if (have == 2) {
                total = 2 + (static_cast<u32>(record[0]) << 8) + record[1];
                KASSERT(total <= sizeof(record), "length");
            }
            if (have >= 2 && have == total) {
                KASSERT(write(server, record, total) == static_cast<isize>(total), "reply");
                ++replies;
                have = total = 0;
            }
        }
    }
};
static Peer peers[6];
void test() {
    File* ep = epoll_create();
    File* listener = net::sock_create(net::SOCK_STREAM);
    net::SockAddr dst{net::IP_LOOPBACK, 9300};
    KASSERT(net::sock_bind(listener, dst) && net::sock_listen(listener, 8), "listen");
    add(ep, listener, EPOLLIN | EPOLLET, 100);
    u32 id = 0;
    for (auto& p : peers) {
        p.client = net::sock_create(net::SOCK_STREAM);
        KASSERT(net::sock_connect(p.client, dst), "connect");
        const u8 bytes[9] = {0, 3, 'a', static_cast<u8>('0'+id++), 'c', 0, 2, 'd', 'e'};
        memcpy(p.wire, bytes, 9);
        KASSERT(write(p.client, p.wire, 1) == 1, "header fragment");
    }
    EpollEvent ev[2];
    KASSERT(epoll_wait(ep, ev, 2, 0) == 1 && ev[0].data == 100, "one listener");
    u32 count = 0;
    while (mask(listener) & POLLIN) {
        KASSERT(count < 6, "accept count");
        Peer& p = peers[count];
        p.server = net::sock_accept(listener);
        KASSERT(p.server, "established");
        add(ep, p.server, EPOLLIN | EPOLLET, count++);
    }
    kprintf("[book] [loop] listener=1 accepted=%u ready=%u\n", count, ready(ep));
    u32 pending = 0;
    for (u32 pass = 0; pass < 2; ++pass) {
        u32 seen = 0;
        for (u32 round = 0; round < 3; ++round) {
            KASSERT(epoll_wait(ep, ev, 2, 0) == 2, "two clients");
            for (auto& e : ev) {
                KASSERT(e.data < 6 && !(seen & (1U << e.data)), "identity");
                seen |= 1U << e.data;
                peers[e.data].input();
                if (mask(peers[e.data].server) & POLLIN) pending |= 1U << e.data;
            }
        }
        KASSERT(seen == 63, "all clients");
        u32 live = 0;
        for (auto& p : peers) live += (mask(p.server) & POLLIN) != 0;
        isize extra = epoll_wait(ep, ev, 2, 0);
        kprintf("[book] [loop] pass=%u have=%u total=%u readable=%u extra=%ld\n",
                pass, peers[0].have, peers[0].total, live, extra);
        if (pass == 0) {
            for (auto& p : peers)
                KASSERT(write(p.client, p.wire+1, 8) == 8, "remaining bytes");
        }
    }
    // A private ready set for six known peers. One read per peer per turn.
    KASSERT(pending == 63, "private ready set");
    for (u32 turn = 1; pending; ++turn) {
        KASSERT(turn <= 2, "bounded work");
        u32 again = 0;
        for (u32 i = 0; i < 6; ++i) {
            if (!(pending & (1U << i))) continue;
            peers[i].input();
            if (mask(peers[i].server) & POLLIN) again |= 1U << i;
        }
        pending = again;
        kprintf("[book] [loop] turn=%u have=%u total=%u again=%u\n",
                turn, peers[0].have, peers[0].total, again);
    }
    u32 reads = 0, records = 0;
    for (auto& p : peers) {
        u8 recv[9]{};
        KASSERT(p.replies == 2 && read(p.client, recv, 9) == 9 && !memcmp(recv, p.wire, 9), "echo");
        reads += p.reads;
        records += p.replies;
        del(ep, p.server);
        close(p.client);
        close(p.server);
    }
    kprintf("[book] [loop] reads=%u records=%u bytes=54\n", reads, records);
    close(ep);
    close(listener);
}
}
