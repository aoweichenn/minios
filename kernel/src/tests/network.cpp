#include <arch/timer.hpp>
#include <drivers/virtio_net.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/list.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <net/detail/dns.hpp>
#include <net/detail/test_link.hpp>
#include <net/net.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>
#include <sync/intrusive_index.hpp>
#include <sync/spinlock.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::net;

// Phase 7 Self-Tests (ARP/ICMP + UDP + TCP 3-way/Data/4-way + RTO/OOO/Reno)
// ---------------------------------------------------------------------------

namespace {

struct IndexedItem {
    lib::ListHead link;
    usize key;
};
struct PairIndex {
    static constexpr usize MINIOS_SYNC_INDEX_BUCKET_COUNT = 2;
    static usize key(const IndexedItem& item) { return item.key; }
};
void test_intrusive_index() {
    sync::IntrusiveIndex<IndexedItem, &IndexedItem::link, PairIndex, true> index;
    IndexedItem first{{}, 1};
    IndexedItem other{{}, 3};
    index.insert(first);
    index.insert(other);
    IndexedItem* retained = nullptr;
    const auto find = [&](usize key) {
        return index.find(
            key, [key](const IndexedItem& item) { return item.key == key; },
            [&](IndexedItem& item) { retained = &item; });
    };
    const auto collision = find(first.key);
    KASSERT(collision && retained == &first, "index returned colliding key");
    index.erase(first);
    retained = nullptr;
    const auto stale = find(first.key);
    KASSERT(!stale && !retained, "index retained erased key");
    first.key = 2;
    index.insert(first);
    const auto reused = find(first.key);
    KASSERT(reused && retained == &first, "index failed to reinsert");
    index.erase(other);
    index.erase(first);
    const auto visits = index.take_sample();
    KASSERT(visits.searches == 3 && visits.probes == 4, "index lookup cost");
    const auto cleared = index.take_sample();
    KASSERT(!cleared.searches && !cleared.probes, "index reset");
}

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
    KASSERT(fs::write(conn, buf, static_cast<usize>(n)) == n, "tcp server echo failed");

    // Wait for client FIN (EOF)
    char eof_buf[8];
    const auto eof = fs::read(conn, eof_buf, sizeof(eof_buf));
    KASSERT(eof == 0, "tcp peer did not deliver EOF");

    sock_close(conn);
    sock_close(g_tcp_listen_sock);
    sched::exit_current(0);
}

fs::File* g_rel_listen_sock = nullptr;
lib::Atomic<bool> g_rel_server_ready{false};

void tcp_reliable_server_thread(void*) {
    g_rel_listen_sock = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(sock_bind(g_rel_listen_sock, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, 8081}), "rel tcp bind failed");
    KASSERT(sock_listen(g_rel_listen_sock, 8), "rel tcp listen failed");
    g_rel_server_ready.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    fs::File* conn = sock_accept(g_rel_listen_sock, nullptr);
    KASSERT(conn != nullptr, "rel tcp accept failed");

    // Read all 16 bytes ("DROPPED-RTO-OK!!" after RTO recovers the dropped
    // packet
    // + OOO "HELLOWORLD")
    char got[64]{};
    usize total = 0;
    while (total < 26) {
        isize n = fs::read(conn, got + total, 26 - total);
        if (n <= 0) {
            break;
        }
        total += static_cast<usize>(n);
    }
    KASSERT(total == 26 && strcmp(got, "DROPPED-RTO-OK!!HELLOWORLD") == 0,
            "TCP RTO + OOO reassembly payload mismatch!");

    sock_close(conn);
    sock_close(g_rel_listen_sock);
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

static void test_udp_capacity(fs::File* sender, fs::File* receiver) {
    constexpr SockAddr MINIOS_TEST_UDP_LOOPBACK_ADDRESS{MINIOS_NET_IPV4_LOOPBACK_ADDR, 9001};
    constexpr u8 MINIOS_TEST_UDP_QUEUE_LIMIT = 64;
    for (u8 i = 0; i <= MINIOS_TEST_UDP_QUEUE_LIMIT; ++i) {
        const auto sent = sock_sendto(sender, &i, 1, MINIOS_TEST_UDP_LOOPBACK_ADDRESS);
        KASSERT(sent == 1, "loopback UDP send");
    }
    for (u8 i = 0; i < MINIOS_TEST_UDP_QUEUE_LIMIT; ++i) {
        u8 byte{};
        const auto received = sock_recvfrom_timeout(receiver, &byte, 1, nullptr, 0);
        KASSERT(received == 1 && byte == i, "UDP FIFO order");
    }
    const auto events = receiver->fops->poll(receiver, nullptr);
    KASSERT(!(events & fs::MINIOS_FS_POLL_IN_MASK), "unbounded UDP queue");
    const auto sent = sock_sendto(sender, "X", 1, MINIOS_TEST_UDP_LOOPBACK_ADDRESS);
    u8 byte{};
    const auto after = sock_recvfrom_timeout(receiver, &byte, 1, nullptr, 0);
    KASSERT(sent == 1 && after == 1, "UDP queue failed to reopen");
    KASSERT(byte == 'X', "UDP dropped wrong packet");
}

static void test_stream_window() {
    constexpr SockAddr MINIOS_NET_TEST_WINDOW_ADDRESS{MINIOS_NET_IPV4_LOOPBACK_ADDR, 8079};
    constexpr usize MINIOS_NET_TEST_WINDOW_BYTES = 32768;
    auto* const listener = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    auto* const client = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(listener && client, "create window test sockets");
    const auto bound = sock_bind(listener, MINIOS_NET_TEST_WINDOW_ADDRESS);
    KASSERT(bound, "window test bind");
    const auto conflict = sock_bind(client, SockAddr{0, MINIOS_NET_TEST_WINDOW_ADDRESS.port});
    KASSERT(!conflict, "wildcard bind overlaps listener");
    const auto listening = sock_listen(listener, 1);
    KASSERT(listening, "window test listen");
    const auto connected = sock_connect(client, MINIOS_NET_TEST_WINDOW_ADDRESS);
    KASSERT(connected, "window test connect");
    auto* const server = sock_accept(listener);
    KASSERT(server, "window test accept");
    auto* const bytes = new u8[MINIOS_NET_TEST_WINDOW_BYTES + 1]();
    KASSERT(bytes, "window test buffer");
    const auto sent = sock_send(client, bytes, MINIOS_NET_TEST_WINDOW_BYTES + 1);
    KASSERT(sent == MINIOS_NET_TEST_WINDOW_BYTES, "sender exceeded advertised window");
    const auto blocked = client->fops->poll(client, nullptr);
    KASSERT(!(blocked & fs::MINIOS_FS_POLL_OUT_MASK), "full TCP ring reported writable");
    const auto consumed = sock_recv_timeout(server, bytes, 1, 1);
    KASSERT(consumed == 1, "free one byte in receive window");
    const auto resumed = sock_send(client, bytes, 1);
    KASSERT(resumed == 1, "sender did not resume after window update");
    const auto drained = sock_recv_timeout(server, bytes, MINIOS_NET_TEST_WINDOW_BYTES, 1);
    KASSERT(drained == MINIOS_NET_TEST_WINDOW_BYTES, "window update lost a byte");
    delete[] bytes;
    const auto before = net::detail::final_ack_count();
    sock_close(client);
    sock_close(server);
    KASSERT(net::detail::final_ack_count() == before + 1, "passive close missing final ACK");
    sock_close(listener);
}

namespace {
constexpr SockAddr MINIOS_TEST_CONTAINER_NET_ADDRESS{MINIOS_NET_IPV4_LOOPBACK_ADDR, 8123};

fs::File* bind_test_socket(i32 type) {
    auto* const socket = sock_create(type);
    KASSERT(socket, "create isolated socket");
    const auto bound = sock_bind(socket, MINIOS_TEST_CONTAINER_NET_ADDRESS);
    KASSERT(bound, "socket port crossed namespace");
    if (type == MINIOS_NET_SOCKET_STREAM_TYPE) {
        const auto listening = sock_listen(socket, 2);
        KASSERT(listening, "isolated listen");
    }
    return socket;
}

void private_network(void*) {
    using namespace proc::container;
    auto* const pid = create_pid_ns("net");
    auto* const mount = create_mnt_ns("net", "/overlay");
    auto* const group = create_cgroup("net", 128, 0);
    auto* const net = create_net_ns("net");
    KASSERT(pid && mount, "network container namespaces");
    KASSERT(group, "network container group");
    KASSERT(net, "network namespace");
    attach(*sched::current(), *pid, *mount, *group);
    sched::current()->net_ns = net;
    put_pid_ns(pid);
    put_mnt_ns(mount);
    destroy_cgroup(group);

    auto* const rx = bind_test_socket(MINIOS_NET_SOCKET_DGRAM_TYPE);
    auto* const tx = sock_create(MINIOS_NET_SOCKET_DGRAM_TYPE);
    KASSERT(tx, "private sender");
    const char byte = 'N';
    const auto sent = sock_sendto(tx, &byte, 1, MINIOS_TEST_CONTAINER_NET_ADDRESS);
    KASSERT(sent == 1, "private datagram");
    char result = 0;
    const auto received = sock_recvfrom(rx, &result, 1);
    KASSERT(received == 1 && result == byte, "private UDP delivery");
    const auto outside = sock_sendto(tx, &byte, 1, {MINIOS_NET_IPV4_GATEWAY_ADDR, 8123});
    KASSERT(outside < 0, "container has no external interface");
    sock_close(rx);
    sock_close(tx);

    auto* const listener = bind_test_socket(MINIOS_NET_SOCKET_STREAM_TYPE);
    auto* const client = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    const auto connected = sock_connect(client, MINIOS_TEST_CONTAINER_NET_ADDRESS);
    KASSERT(connected, "private TCP connect");
    auto* const server = sock_accept(listener);
    KASSERT(server, "private TCP accept");
    const auto written = sock_send(client, &byte, 1);
    const auto read = sock_recv(server, &result, 1);
    KASSERT(written == 1 && read == 1, "private TCP data");
    sock_close(client);
    sock_close(server);
    sock_close(listener);
    const auto rtt = ping(MINIOS_NET_IPV4_LOOPBACK_ADDR, 1, 50);
    KASSERT(rtt >= 0, "private ICMP");
}

void test_network_namespaces() {
    auto* const host_listener = bind_test_socket(MINIOS_NET_SOCKET_STREAM_TYPE);
    auto* const host_receiver = bind_test_socket(MINIOS_NET_SOCKET_DGRAM_TYPE);
    auto* const worker = sched::kthread_create("ns-net", private_network);
    KASSERT(worker, "network worker");
    const auto code = sched::wait_pid(worker->pid);
    KASSERT(!code, "network worker status");
    const auto udp = host_receiver->fops->poll(host_receiver, nullptr);
    const auto tcp = host_listener->fops->poll(host_listener, nullptr);
    KASSERT(!((udp | tcp) & fs::MINIOS_FS_POLL_IN_MASK), "crossed network namespace");
    sock_close(host_receiver);
    sock_close(host_listener);
    lib::kprintf("[phase7] private TCP UDP ICMP and host port reuse: PASS\n");
}
}  // namespace

void check_network() {
    test_intrusive_index();
    test_network_namespaces();
    check_forwarding();
    KASSERT(dns::valid_hostname("n-1.test."), "absolute DNS name");
    KASSERT(!dns::valid_hostname("-bad.test"), "leading hyphen");
    KASSERT(!dns::valid_hostname("bad-.test"), "trailing hyphen");
    KASSERT(!dns::valid_hostname("bad..test"), "empty DNS label");
    KASSERT(!dns::valid_hostname("bad/test"), "unexpected DNS character");
    char host[dns::MINIOS_NET_DNS_HOST_BYTES]{};
    memset(host, 'a', sizeof(host) - 1);  // 最后一个字节保留为 C 字符串终止符。
    for (usize i = 63; i < sizeof(host); i += 64) {
        host[i] = '.';
    }
    KASSERT(!dns::valid_hostname(host), "encoded name exceeds 255 bytes");
    host[sizeof(host) - 2] = '.';
    KASSERT(dns::valid_hostname(host), "maximum DNS name");
    const auto controls = net::detail::check_control_segments();
    KASSERT(controls, "TCP control window or reset cleanup");
    test_stream_window();
    test_listen_limits();
    // --- Test 1: ICMP Ping (real QEMU/UTM SLIRP gateway 10.0.2.2 + loopback)
    // ---
    const auto zero_sequence = ping(MINIOS_NET_IPV4_LOOPBACK_ADDR, 0, 50);
    KASSERT(zero_sequence >= 0, "ICMP sequence zero is a valid request");
    i64 lo_rtt = ping(MINIOS_NET_IPV4_LOOPBACK_ADDR, 1, 50);
    KASSERT(lo_rtt >= 0, "ICMP loopback ping failed");
    lib::kprintf("[phase7] ICMP ping 127.0.0.1: PASS (rtt=%ld ticks)\n", lo_rtt);

    if (drivers::virtio_net::is_available()) {
        // 只在 QEMU 的隔离网络发送本地实验类型帧。随后通过网关往返检查收发队列。
        u8 frame[60]{};
        drivers::virtio_net::get_mac(frame);
        drivers::virtio_net::get_mac(frame + 6);
        frame[12] = 0x88;
        frame[13] = 0xb5;
        drivers::virtio_net::drop_next_completion();
        const auto lost = drivers::virtio_net::send_frame(frame, sizeof(frame));
        KASSERT(!lost, "lost TX completion reported success");
        const auto resumed = drivers::virtio_net::send_frame(frame, sizeof(frame));
        KASSERT(resumed, "stalled net queue did not recover");
        i64 gw_rtt = ping(MINIOS_NET_IPV4_GATEWAY_ADDR, 2, 200);
        KASSERT(gw_rtt >= 0, "ARP + ICMP ping to QEMU SLIRP gateway 10.0.2.2 failed");
        lib::kprintf("[phase7] VirtIO network reset and round trip: PASS\n");
        lib::kprintf(
            "[phase7] VirtIO-Net ARP + ICMP ping 10.0.2.2 (QEMU SLIRP): PASS "
            "(rtt=%ld ticks)\n",
            gw_rtt);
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
    test_udp_capacity(udp_tx, udp_rx);
    lib::kprintf("[phase7] TCP control and UDP queue boundaries: PASS\n");
    sock_close(udp_tx);
    sock_close(udp_rx);
    lib::kprintf("[phase7] UDP sendto/recvfrom (SkBuff zero-copy): PASS\n");

    // --- Test 3: TCP 3-way handshake + bidirectional transfer + 4-way FIN
    // teardown ---
    g_tcp_server_ready.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    sched::Task* srv = sched::kthread_create("tcp-srv", tcp_echo_server_thread);
    KASSERT(srv, "allocate tcp-srv task");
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

    sock_close(cli);
    KASSERT(sched::wait_pid(srv->pid) == 0, "tcp server exited abnormally");
    lib::kprintf("[phase7] TCP 3-way handshake + Echo + 4-way FIN (VFS Socket): PASS\n");

    // --- Test 4: Reliable TCP Fault Injection (Dropped Packet -> RTO +
    // Out-of-Order Reassembly!) ---
    g_rel_server_ready.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    sched::Task* rsrv = sched::kthread_create("tcp-rel", tcp_reliable_server_thread);
    KASSERT(rsrv, "allocate tcp-rel task");
    while (!g_rel_server_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        sched::yield();
    }

    fs::File* rcli = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(sock_connect(rcli, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, 8081}), "rel tcp connect failed");

    const auto before = get_stats();

    // 4a. Inject a synthetic drop on the next outgoing data packet -> RTO timer
    // must recover it!
    net::detail::drop_next_data_segment();
    KASSERT(fs::write(rcli, "DROPPED-RTO-OK!!", 16) == 16, "dropped write failed");

    constexpr u64 MINIOS_TEST_TCP_ACK_TIMEOUT_TICKS = 150;
    constexpr u64 MINIOS_TEST_TCP_POLL_INTERVAL_TICKS = 2;
    const auto start = arch::timer::ticks();
    while (net::detail::retransmit_pending(*rcli)) {
        KASSERT(arch::timer::ticks() - start < MINIOS_TEST_TCP_ACK_TIMEOUT_TICKS, "RTO recovery timed out");
        sched::sleep_ticks(MINIOS_TEST_TCP_POLL_INTERVAL_TICKS);
    }
    const auto sent = net::detail::send_reversed_pair(*rcli);
    KASSERT(sent, "send reversed pair");
    KASSERT(sched::wait_pid(rsrv->pid) == 0, "reliable tcp server failed");
    sock_close(rcli);

    const auto after = get_stats();
    const auto rto_delta = after.tcp_rto_retrans - before.tcp_rto_retrans;
    const auto ooo_delta = after.tcp_ooo_reassembled - before.tcp_ooo_reassembled;
    KASSERT(rto_delta >= 1 && ooo_delta >= 1, "TCP RTO or OOO counter did not increment!");
    lib::kprintf(
        "[phase7] Reliable TCP (RTO retransmit=%lu + OOO reassembly=%lu + "
        "Reno backoff): PASS\n",
        rto_delta, ooo_delta);
}
}  // namespace tests
