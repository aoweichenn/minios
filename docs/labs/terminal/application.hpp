#include "lib/panic.hpp"

namespace net {
namespace fixture {
void check_chunks() {
    constexpr char wire[] = "3;x=1\r\nabc\r\nA\r\n0123456789\r\n0\r\n\r\n";
    constexpr usize n = sizeof(wire) - 1;
    unsigned cases = 0;
    for (usize i = 0; i <= n; ++i) {
        for (usize j = i; j <= n; ++j) {
            BookDecoder d;
            char result[14]{};
            usize len = 0;
            auto emit = [&](char c) {
                KASSERT(len < 13, "length");
                result[len++] = c;
            };
            d.feed(wire, i, emit);
            d.feed(wire + i, j - i, emit);
            d.feed(wire + j, n - j, emit);
            KASSERT(d.state == BookDecoder::Done && len == 13 &&
                    !strcmp(result, "abc0123456789"), "decode");
            ++cases;
        }
    }
    kprintf("[app] wire=%lu cuts=%u decoded=13\n", n, cases);
}

fs::File *udp, *listener;
void server(void*) {
    SockAddr peer{};
    u8 message[64]{};
    constexpr u8 question[]{0x12,0,1,0,0,1,0,0,0,0,0,0,
                            2,'o','s',4,'t','e','s','t',0,0,1,0,1};
    auto n = sock_recvfrom(udp, message, sizeof(message), &peer);
    KASSERT(n == sizeof(question) && !memcmp(message, question, sizeof(question)), "dns");
    message[2] = 0x81;
    message[3] = 0x80;
    message[7] = 1;
    constexpr u8 answer[]{0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,127,0,0,1};
    memcpy(message + n, answer, sizeof(answer));
    KASSERT(sock_sendto(udp, message, 41, peer) == 41, "answer");
    sock_close(udp);
    kprintf("[app] dns=25/41 id=1200 peer=%u\n", unsigned(peer.port));

    const char* parts[]{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r",
                        "\n3;x=1\r", "\nabc\r\nA\r\n01234", "56789\r\n0\r\n\r\n"};
    for (unsigned trial = 0; trial < 2; ++trial) {
        auto* conn = sock_accept(listener, nullptr);
        char request[256]{};
        auto size = sock_recv(conn, request, sizeof(request) - 1);
        KASSERT(size > 0 && !strcmp(request, "GET /read HTTP/1.1\r\nHost: os.test\r\n"
                        "User-Agent: minios-curl/0.9.3\r\nAccept: */*\r\nConnection: close\r\n\r\n"), "GET");
        for (unsigned i = 0; i < (trial ? 3U : 4U); ++i) {
            usize len = strlen(parts[i]);
            KASSERT(sock_send(conn, parts[i], len) == static_cast<isize>(len), "send");
            sched::sleep_ticks(2);
        }
        sock_close(conn);
    }
    sock_close(listener);
}
}  // namespace fixture

extern "C" void book_probe() {
    fixture::check_chunks();
    fixture::udp = sock_create(SOCK_DGRAM);
    fixture::listener = sock_create(SOCK_STREAM);
    KASSERT(sock_bind(fixture::udp, {IP_LOOPBACK, 53}), "DNS");
    KASSERT(sock_bind(fixture::listener, {IP_LOOPBACK, 80}) && sock_listen(fixture::listener, 1), "listen");
    auto* task = sched::kthread_create("lab-http", fixture::server);
    auto pid = task->pid;
    for (unsigned i = 0; i < 2; ++i) {
        bool ok = http_get("http://os.test/read", false, false, "/tmp/body");
        auto* f = fs::open("/tmp/body", fs::O_RDONLY);
        char out[32]{};
        isize n = fs::read(f, out, sizeof(out) - 1);
        fs::close(f);
        kprintf("[app] run=%u ok=%u n=%ld data=%s queries=%u\n", i, unsigned(ok), n, out,
                unsigned(g_dns_txid.load() - 0x1200));
    }
    KASSERT(sched::wait_pid(pid) == 0, "server");
}
}  // namespace net
