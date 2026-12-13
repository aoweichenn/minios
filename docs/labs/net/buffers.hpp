extern "C" void book_net() {
    using namespace net;
    SkBuff* s = SkBuff::alloc();
    KASSERT(s, "alloc");
    auto dump = [s]() {
        kprintf("[buf] data=%lu tail=%lu size=%lu room=%lu\n", s->headroom(),
                static_cast<u64>(s->tail - s->storage), s->len(), s->tailroom());
    };
    dump();
    KASSERT(s->put_bytes("HELLO", 5), "put");
    u8* payload = s->data;
    dump();
    const usize headers[] = {20, 20, 14};
    for (usize n : headers) {
        KASSERT(s->push(n), "push");
        dump();
    }
    KASSERT(!s->push(75) && !s->pull(60) && !s->put(1668), "overflow");
    dump();
    KASSERT(s->pull(14) && s->pull(20) && s->pull(20), "pull");
    KASSERT(s->data == payload && memcmp(payload, "HELLO", 5) == 0, "payload");
    dump();
    SkBuff::free(s);

    // Check a deterministic byte pattern including odd lengths and carries.
    static u8 data[1672];
    for (usize i = 0; i < sizeof(data); ++i) data[i] = static_cast<u8>(17 + i * 31);
    u32 fingerprint = 0;
    for (usize n = 0; n <= sizeof(data); ++n) {
        u16 sum = inet_checksum(data, n);
        fingerprint = (fingerprint * 65599U) ^ sum;
    }
    const u8 fold[] = {0xff, 0xff, 0xff, 0xff, 0, 1};
    kprintf("[sum] lengths=1673 fingerprint=%08x odd=%04x twice=%04x\n", fingerprint,
            static_cast<u32>(inet_checksum("HELLO", 5)),
            static_cast<u32>(inet_checksum(fold, sizeof(fold))));
}
