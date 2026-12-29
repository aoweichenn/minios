#include <drivers/virtio_net.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/list.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <net/detail/test_link.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::net;

// Phase 7 Self-Tests (ARP/ICMP Ping + UDP + TCP 3-way/Data/4-way)
// ---------------------------------------------------------------------------

namespace {

fs::File* g_tcp_listen_sock = nullptr;
lib::Atomic<bool> g_tcp_server_ready{false};

void tcp_echo_server_thread(void*) {
    g_tcp_listen_sock = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(sock_bind(g_tcp_listen_sock, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, 8080}), "tcp bind failed");
    KASSERT(sock_listen(g_tcp_listen_sock, 8), "tcp listen failed");
    g_tcp_server_ready.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    SockAddr peer{};
    fs::File* conn = sock_accept(g_tcp_listen_sock, &peer);
    KASSERT(conn != nullptr, "tcp accept failed");

    char buf[128]{};
    isize n = fs::read(conn, buf, sizeof(buf) - 1);
    KASSERT(n > 0, "tcp server recv failed");
    // Echo back via unified VFS fs::write()!
    KASSERT(fs::write(conn, buf, static_cast<usize>(n)) == n, "tcp server echo failed");

    // Wait for client FIN (EOF)
    char eof_buf[8];
    (void)fs::read(conn, eof_buf, sizeof(eof_buf));

    sock_close(conn);
    sock_close(g_tcp_listen_sock);
    sched::exit_current(0);
}

}  // namespace

static void test_listen_limits() {
    constexpr usize MINIOS_NET_TEST_CHILD_COUNT = 65;
    constexpr i32 MINIOS_NET_TEST_BACKLOG_LIMIT = 4096;
    auto* const file = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    using net::detail::EnqueueResult;
    KASSERT(file, "测试监听套接字创建失败");
    const auto bound = sock_bind(file, SockAddr{});
    KASSERT(bound, "绑定测试地址失败");
    const auto listening = sock_listen(file, MINIOS_NET_TEST_BACKLOG_LIMIT + 1);
    KASSERT(listening, "监听失败");
    KASSERT(net::detail::listen_limit(*file) == MINIOS_NET_TEST_BACKLOG_LIMIT, "监听队列上限错误");
    const auto resized = sock_listen(file, MINIOS_NET_TEST_CHILD_COUNT);
    KASSERT(resized, "设置监听长度失败");
    for (usize i = 0; i < MINIOS_NET_TEST_CHILD_COUNT; ++i) {
        const auto result = net::detail::simulate_connection(*file);
        KASSERT(result == EnqueueResult::MINIOS_NET_TEST_CHILD_ACCEPTED, "连接提前被拒绝");
    }
    const auto extra = net::detail::simulate_connection(*file);
    KASSERT(extra == EnqueueResult::MINIOS_NET_TEST_QUEUE_FULL, "未拒绝超出请求的连接");
    fs::close(file);
    lib::kprintf("[limits] somaxconn 4096 + queue 65: PASS\n");
}

void check_network() {
    test_listen_limits();
    // --- Test 1: ICMP Ping (real QEMU SLIRP gateway 10.0.2.2 if VirtIO-Net up, plus loopback) ---
    i64 lo_rtt = ping(MINIOS_NET_IPV4_LOOPBACK_ADDR, 1, 50);
    KASSERT(lo_rtt >= 0, "ICMP loopback ping failed");
    lib::kprintf("[phase7] ICMP ping 127.0.0.1: PASS (rtt=%ld ticks)\n", lo_rtt);

    if (drivers::virtio_net::is_available()) {
        i64 gw_rtt = ping(MINIOS_NET_IPV4_GATEWAY_ADDR, 2, 200);
        KASSERT(gw_rtt >= 0, "ARP + ICMP ping to QEMU SLIRP gateway 10.0.2.2 failed");
        lib::kprintf("[phase7] VirtIO-Net ARP + ICMP ping 10.0.2.2 (QEMU SLIRP): PASS (rtt=%ld ticks)\n", gw_rtt);
    }

    // --- Test 2: UDP sendto / recvfrom over SkBuff ---
    fs::File* udp_rx = sock_create(MINIOS_NET_SOCKET_DGRAM_TYPE);
    fs::File* udp_tx = sock_create(MINIOS_NET_SOCKET_DGRAM_TYPE);
    KASSERT(sock_bind(udp_rx, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, 9001}), "udp bind failed");

    const char* umsg = "hello-udp-skbuff";
    KASSERT(sock_sendto(udp_tx, umsg, strlen(umsg), SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, 9001}) ==
                static_cast<isize>(strlen(umsg)),
            "udp sendto failed");
    char ubuf[64]{};
    SockAddr from{};
    isize un = sock_recvfrom(udp_rx, ubuf, sizeof(ubuf) - 1, &from);
    KASSERT(un == static_cast<isize>(strlen(umsg)) && strcmp(ubuf, umsg) == 0, "udp recvfrom mismatch");
    sock_close(udp_tx);
    sock_close(udp_rx);
    lib::kprintf("[phase7] UDP sendto/recvfrom (SkBuff zero-copy): PASS\n");

    // --- Test 3: TCP 3-way handshake + bidirectional transfer + 4-way FIN teardown ---
    g_tcp_server_ready.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    sched::Task* srv = sched::kthread_create("tcp-srv", tcp_echo_server_thread);
    while (!g_tcp_server_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        sched::yield();
    }

    fs::File* cli = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(sock_connect(cli, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, 8080}), "tcp connect failed");

    const char* tmsg = "minios-tcp-3way-handshake-ok!";
    KASSERT(fs::write(cli, tmsg, strlen(tmsg)) == static_cast<isize>(strlen(tmsg)), "tcp client send failed");
    char tbuf[128]{};
    isize tn = fs::read(cli, tbuf, sizeof(tbuf) - 1);
    KASSERT(tn == static_cast<isize>(strlen(tmsg)) && strcmp(tbuf, tmsg) == 0, "tcp echo payload mismatch");

    sock_close(cli);  // Triggers FIN teardown!
    KASSERT(sched::wait_pid(srv->pid) == 0, "tcp server exited abnormally");
    lib::kprintf("[phase7] TCP 3-way handshake + Echo + 4-way FIN (VFS Socket): PASS\n");
}
}  // namespace tests
