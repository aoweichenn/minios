namespace fs::book {
static u8 bytes[20003], received[20003];
void test() {
    for (usize i = 0; i < sizeof(bytes); ++i) bytes[i] = (i*59 + (i>>8)*23 + 1) % 251;
    File* src = open("/tmp/resume", O_CREAT | O_RDWR | O_TRUNC);
    KASSERT(src && write(src, bytes, sizeof(bytes)) == sizeof(bytes), "input");
    File* ls = net::sock_create(net::SOCK_STREAM);
    File* c = net::sock_create(net::SOCK_STREAM);
    net::SockAddr dst{net::IP_LOOPBACK, 9400};
    KASSERT(net::sock_bind(ls, dst) && net::sock_listen(ls, 4) && net::sock_connect(c, dst), "pair");
    File* s = net::sock_accept(ls);
    KASSERT(s, "peer");
    File* ep = epoll_create();
    add(ep, c, EPOLLOUT | EPOLLET, 91);
    EpollEvent ev;
    u64 pos = 0;
    usize consumed = 0;
    for (u32 step = 0; step < 5; ++step) {
        isize n = epoll_wait(ep, &ev, 1, 0);
        if (!n) {
            kprintf("[book] [resume] stalled pos=%lu mask=%u ready=%u\n", pos, mask(c), ready(ep));
            break;
        }
        KASSERT(n == 1 && ev.data == 91 && ev.events == EPOLLOUT, "event");
        isize sent = sendfile(c, src, &pos, sizeof(bytes) - pos);
        KASSERT(sent > 0 && pos <= sizeof(bytes) && pos - consumed <= 8192, "progress");
        kprintf("[book] [resume] sent=%ld pos=%lu buffered=%lu mask=%u\n",
                sent, pos, pos-consumed, mask(c));
        if (pos == sizeof(bytes)) break;
        const u64 saved = pos;
        KASSERT(sendfile(c, src, &pos, 1) == 0 && pos == saved, "full");
        KASSERT(read(s, received+consumed, 3000) == 3000, "make room");
        consumed += 3000;
    }
    del(ep, c);
    close(ep);
    isize tail = read(s, received+consumed, sizeof(received)-consumed);
    KASSERT(tail > 0 && consumed+tail == pos && !memcmp(received, bytes, pos), "ordered data");
    kprintf("[book] [resume] read=%lu pending=%lu file=%lu\n", pos, sizeof(bytes)-pos, src->offset);
    close(c);
    close(s);
    close(ls);
    close(src);
}
}
