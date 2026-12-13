namespace fs::book {
static u8 pattern[8193], out[8193], bounce[8193];
void trial(File* src, u32 method, usize len) {
    File* listener = net::sock_create(net::SOCK_STREAM);
    File* client = net::sock_create(net::SOCK_STREAM);
    net::SockAddr dst{net::IP_LOOPBACK, 9200};
    KASSERT(net::sock_bind(listener, dst) && net::sock_listen(listener, 4) &&
            net::sock_connect(client, dst), "connect");
    File* server = net::sock_accept(listener);
    KASSERT(server, "accept");
    src->offset = 0;
    measured = {};
    isize sent = 0;
    if (method == 0) {
        KASSERT(read(src, bounce, len) == static_cast<isize>(len), "copy out");
        sent = write(client, bounce, len);
    } else {
        sent = sendfile(client, src, nullptr, len);
    }
    usize got = 0;
    u32 reads = 0;
    while (mask(server) & POLLIN) {
        isize r = read(server, out+got, 512);
        KASSERT(r > 0, "progress");
        got += static_cast<usize>(r);
        ++reads;
    }
    KASSERT(sent == static_cast<isize>(len) && src->offset == len &&
            got == (len < 8192 ? len : 8192) && !memcmp(pattern, out, got), "prefix");
    kprintf("[book] [copy] method=%u pos=%lu staged=%lu skb=%lu ring=%lu reader=%lu reads=%u\n",
            method, src->offset, measured.staged, measured.skb, measured.ring, measured.input, reads);
    close(client);
    close(server);
    close(listener);
}
void test() {
    for (usize i = 0; i < sizeof(pattern); ++i) pattern[i] = (i*29 + (i>>7)*13) % 251;
    File* src = open("/tmp/copy", O_CREAT | O_RDWR | O_TRUNC);
    KASSERT(src && write(src, pattern, sizeof(pattern)) == 8193, "prepare");
    trial(src, 0, 6144);
    trial(src, 1, 6144);
    trial(src, 1, 8193);
    close(src);
}
}
