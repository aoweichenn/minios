#include <arch/timer.hpp>
#include <fs/epoll.hpp>
#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::fs;

// Phase 8 Self-Tests: Pipe LT vs ET + epoll Multi-Client TCP + sendfile()
// ---------------------------------------------------------------------------

namespace {

constexpr usize MINIOS_FS_EPOLL_TEST_CLIENTS = 6;
lib::Atomic<bool> g_ep_srv_ready{false};
lib::Atomic<u32> g_ep_echoed_clients{0};

void epoll_tcp_server(void*) {
    File* lfd = net::sock_create(net::MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(net::sock_bind(lfd, net::SockAddr{net::MINIOS_NET_IPV4_LOOPBACK_ADDR, 9080}), "epoll srv bind failed");
    KASSERT(net::sock_listen(lfd, 16), "epoll srv listen failed");

    File* ep = epoll_create();
    EpollEvent lev{MINIOS_FS_EPOLL_IN_MASK, reinterpret_cast<u64>(lfd)};
    KASSERT(epoll_ctl(ep, MINIOS_FS_EPOLL_ADD_OP, lfd, &lev), "epoll add listen failed");

    g_ep_srv_ready.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    usize completed = 0;
    EpollEvent evs[16];
    while (completed < MINIOS_FS_EPOLL_TEST_CLIENTS) {
        isize n = epoll_wait(ep, evs, 16, 200);
        KASSERT(n > 0, "epoll_wait timed out waiting for TCP clients");

        for (isize i = 0; i < n; ++i) {
            auto* f = reinterpret_cast<File*>(evs[i].data);
            if (f == lfd) {
                File* conn = net::sock_accept(lfd);
                if (conn) {
                    EpollEvent cev{MINIOS_FS_EPOLL_IN_MASK, reinterpret_cast<u64>(conn)};
                    epoll_ctl(ep, MINIOS_FS_EPOLL_ADD_OP, conn, &cev);
                }
            } else {
                char buf[128]{};
                isize r = read(f, buf, sizeof(buf) - 1);
                if (r > 0) {
                    write(f, buf, static_cast<usize>(r));
                } else {
                    epoll_ctl(ep, MINIOS_FS_EPOLL_DEL_OP, f, nullptr);
                    close(f);
                    ++completed;
                }
            }
        }
    }

    close(ep);
    close(lfd);
    sched::exit_current(0);
}

void epoll_tcp_client(void* arg) {
    u64 id = reinterpret_cast<u64>(arg);
    File* c = net::sock_create(net::MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(net::sock_connect(c, net::SockAddr{net::MINIOS_NET_IPV4_LOOPBACK_ADDR, 9080}), "client connect failed");

    char msg[32];
    usize mlen = lib::ksnprintf(msg, sizeof(msg), "client-%lu-hello", id);
    KASSERT(write(c, msg, mlen) == static_cast<isize>(mlen), "client send failed");

    char rbuf[32]{};
    isize rn = read(c, rbuf, sizeof(rbuf) - 1);
    KASSERT(rn == static_cast<isize>(mlen) && strcmp(rbuf, msg) == 0, "client echo mismatch");

    g_ep_echoed_clients.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    close(c);
    sched::exit_current(0);
}

lib::Atomic<bool> g_sf_ready{false};
constexpr usize MINIOS_FS_EPOLL_SENDFILE_BYTES = 6144;  // Spans 2 Page Cache pages (4096 + 2048)

void sendfile_receiver(void*) {
    File* lfd = net::sock_create(net::MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(net::sock_bind(lfd, net::SockAddr{net::MINIOS_NET_IPV4_LOOPBACK_ADDR, 9081}), "sf bind failed");
    KASSERT(net::sock_listen(lfd, 4), "sf listen failed");
    g_sf_ready.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    File* conn = net::sock_accept(lfd);
    KASSERT(conn != nullptr, "sf accept failed");

    usize total = 0;
    u8 chunk[512];
    while (total < MINIOS_FS_EPOLL_SENDFILE_BYTES) {
        isize r = read(conn, chunk, sizeof(chunk));
        if (r <= 0) {
            break;
        }
        for (isize i = 0; i < r; ++i) {
            u8 expected = static_cast<u8>((total + static_cast<usize>(i)) & 0xFF);
            KASSERT(chunk[i] == expected, "sendfile received byte mismatch!");
        }
        total += static_cast<usize>(r);
    }
    KASSERT(total == MINIOS_FS_EPOLL_SENDFILE_BYTES, "sendfile total bytes mismatch");
    close(conn);
    close(lfd);
    sched::exit_current(0);
}

}  // namespace

static void test_pipe_capacity() {
    constexpr usize MINIOS_FS_EPOLL_TEST_PAGES = 16;
    File* reader = nullptr;
    File* writer = nullptr;
    KASSERT(create_pipe(reader, writer), "分配管道失败");
    auto* buffer = new u8[mm::MINIOS_MM_PAGE_SIZE_BYTES];
    KASSERT(buffer, "分配管道测试页失败");
    for (usize i = 0; i < MINIOS_FS_EPOLL_TEST_PAGES; ++i) {
        memset(buffer, static_cast<u8>(i), mm::MINIOS_MM_PAGE_SIZE_BYTES);
        KASSERT(writer->fops->poll(writer, nullptr) & MINIOS_FS_POLL_OUT_MASK, "管道提前满");
        KASSERT(write(writer, buffer, mm::MINIOS_MM_PAGE_SIZE_BYTES) == mm::MINIOS_MM_PAGE_SIZE_BYTES,
                "管道整页写入失败");
    }
    KASSERT(!(writer->fops->poll(writer, nullptr) & MINIOS_FS_POLL_OUT_MASK), "管道满时仍可写");
    for (usize i = 0; i <= MINIOS_FS_EPOLL_TEST_PAGES; ++i) {
        KASSERT(read(reader, buffer, mm::MINIOS_MM_PAGE_SIZE_BYTES) == mm::MINIOS_MM_PAGE_SIZE_BYTES,
                "管道整页读取失败");
        const auto expected = i % MINIOS_FS_EPOLL_TEST_PAGES;
        KASSERT(buffer[0] == expected && buffer[mm::MINIOS_MM_PAGE_SIZE_BYTES - 1] == expected, "回绕破坏了管道数据");
        if (!i) {
            KASSERT(write(writer, buffer, mm::MINIOS_MM_PAGE_SIZE_BYTES) == mm::MINIOS_MM_PAGE_SIZE_BYTES,
                    "管道无法复用已读空间");
        }
    }
    delete[] buffer;
    close(writer);
    close(reader);
    lib::kprintf("[limits] pipe 64 KiB + wrap: PASS\n");
}

// 第二次探测中同步触发回调，固定复现注册期间已就绪的交错顺序。
static void test_registration_race() {
    sched::WaitQueueHead queue;
    queue.init();
    FileOps ops{};
    ops.poll = [](File* file, sched::WaitQueueHead** out) -> u32 {
        auto* source = static_cast<sched::WaitQueueHead*>(file->priv);
        if (out) {
            *out = source;
        } else if (file->offset++ == 0) {
            source->wake_all(MINIOS_FS_POLL_IN_MASK);
        }
        return MINIOS_FS_POLL_IN_MASK;
    };
    File target{};
    target.priv = &queue;
    target.fops = &ops;
    auto* ep = epoll_create();
    EpollEvent ev{MINIOS_FS_EPOLL_IN_MASK | MINIOS_FS_EPOLL_ET_MASK, 7};
    KASSERT(epoll_ctl(ep, MINIOS_FS_EPOLL_ADD_OP, &target, &ev), "registration failed");
    EpollEvent events[2]{};
    KASSERT(target.offset == 1, "duplicate ready node");
    KASSERT(epoll_wait(ep, events, 2, 0) == 1, "duplicate ready node");
    KASSERT(epoll_wait(ep, events, 2, 0) == 0, "duplicate ready node");
    KASSERT(epoll_ctl(ep, MINIOS_FS_EPOLL_DEL_OP, &target, nullptr), "registration removal");
    queue.wake_all(MINIOS_FS_POLL_IN_MASK);
    KASSERT(target.refcount.load() == 1, "stale event");
    KASSERT(epoll_wait(ep, events, 2, 0) == 0, "stale event");
    close(ep);
    lib::kprintf("[epoll] registration race: PASS\n");
    auto* const separate = epoll_create();
    KASSERT(separate, "epoll fixture");
    const auto first = epoll_ctl(separate, MINIOS_FS_EPOLL_ADD_OP, &target, &ev);
    const auto second = epoll_ctl(separate, MINIOS_FS_EPOLL_ADD_OP, &target, &ev);
    KASSERT(first && !second, "duplicate epoll registration");
    const auto removed = epoll_ctl(separate, MINIOS_FS_EPOLL_DEL_OP, &target, nullptr);
    const auto again = epoll_ctl(separate, MINIOS_FS_EPOLL_DEL_OP, &target, nullptr);
    KASSERT(removed && !again, "duplicate epoll removal");
    close(separate);
    KASSERT(target.refcount.load() == 1, "epoll leaked reference");
}

static void test_stale_candidate() {
    File* reader = nullptr;
    File* writer = nullptr;
    const auto made = create_pipe(reader, writer);
    KASSERT(made, "stale candidate pipe");
    auto* const ep = epoll_create();
    KASSERT(ep, "stale candidate epoll");
    EpollEvent event{MINIOS_FS_EPOLL_IN_MASK, 3};
    const auto first = epoll_control(*ep, MINIOS_FS_EPOLL_ADD_OP, *reader, 3, &event);
    KASSERT(!first, "watch reader");
    const auto sent = write(writer, "x", 1);
    KASSERT(sent == 1, "feed reader");
    char byte;
    const auto consumed = read(reader, &byte, 1);
    KASSERT(consumed == 1, "make event stale");
    event = {MINIOS_FS_EPOLL_OUT_MASK, 4};
    const auto next = epoll_control(*ep, MINIOS_FS_EPOLL_ADD_OP, *writer, 4, &event);
    KASSERT(!next, "watch writer");
    event.data = 5;
    const auto alias = epoll_control(*ep, MINIOS_FS_EPOLL_ADD_OP, *writer, 5, &event);
    KASSERT(!alias, "duplicate fd must have a separate watch");
    // 一次只取一个事件。队首已失效，零超时仍应返回后面的可写事件。
    for (u64 tag = 4; tag <= 5; ++tag) {
        EpollEvent ready{};
        const auto count = epoll_wait(ep, &ready, 1, 0);
        KASSERT(count == 1 && ready.data == tag, "stale candidate masked ready writer");
    }
    close(writer);
    close(reader);
    close(ep);
}

static void test_last_close() {
    File* reader = nullptr;
    File* writer = nullptr;
    const auto made = create_pipe(reader, writer);
    KASSERT(made, "watch close pipe");
    auto* const first = epoll_create();
    auto* const second = epoll_create();
    EpollEvent event{MINIOS_FS_EPOLL_OUT_MASK, 71};
    const auto watched = epoll_ctl(first, MINIOS_FS_EPOLL_ADD_OP, writer, &event);
    const auto shared = epoll_ctl(second, MINIOS_FS_EPOLL_ADD_OP, writer, &event);
    KASSERT(watched && shared, "watch close subscribers");
    file_get(writer);
    close(writer);
    EpollEvent result{};
    const auto ready = epoll_wait(first, &result, 1, 0);
    KASSERT(ready == 1 && result.data == event.data, "premature watch release");
    close(writer);
    const auto stale = epoll_wait(first, &result, 1, 0);
    const auto queued = epoll_wait(second, &result, 1, 0);
    KASSERT(!stale && !queued, "watch kept writer alive");
    char byte;
    const auto eof = read(reader, &byte, 1);
    KASSERT(!eof, "lost EOF");
    close(reader);
    close(second);
    close(first);
}

void check_events() {
    test_last_close();
    test_stale_candidate();
    test_registration_race();
    test_pipe_capacity();
    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf("[phase8] Running Pipe + epoll (LT & ET) + sendfile() Tests\n");
    lib::kprintf("------------------------------------------------------------\n");

    // --- Test 1: Pipe Level-Triggered vs Edge-Triggered epoll semantics ---
    {
        File* pr = nullptr;
        File* pw = nullptr;
        KASSERT(create_pipe(pr, pw), "create_pipe failed");

        File* ep = epoll_create();
        EpollEvent ev{MINIOS_FS_EPOLL_IN_MASK, 1001};  // Level-Triggered (LT)
        KASSERT(epoll_ctl(ep, MINIOS_FS_EPOLL_ADD_OP, pr, &ev), "epoll add pipe LT failed");

        // Initially empty -> 0 ready events
        EpollEvent out[4];
        KASSERT(epoll_wait(ep, out, 4, 0) == 0, "empty pipe should not be readable");
        const auto expired = epoll_wait(ep, out, 4, 1);
        KASSERT(expired == 0, "finite epoll wait must expire on an empty pipe");
        KASSERT(sched::current()->sleep_link.empty(), "timed wait left a timer attached");

        // Write 10 bytes -> LT fires EPOLLIN
        KASSERT(write(pw, "0123456789", 10) == 10, "pipe write failed");
        KASSERT(epoll_wait(ep, out, 4, 0) == 1, "LT should fire");
        KASSERT((out[0].events & MINIOS_FS_EPOLL_IN_MASK), "LT should fire");

        // Read only 4 bytes (6 left) -> LT MUST fire AGAIN!
        char tmp[16]{};
        KASSERT(read(pr, tmp, 4) == 4, "pipe partial read failed");
        KASSERT(epoll_wait(ep, out, 4, 0) == 1, "LT must re-notify while bytes remain!");

        // Switch to Edge-Triggered (EPOLLET)
        EpollEvent et_ev{MINIOS_FS_EPOLL_IN_MASK | MINIOS_FS_EPOLL_ET_MASK, 1002};
        KASSERT(epoll_ctl(ep, MINIOS_FS_EPOLL_MOD_OP, pr, &et_ev), "epoll mod ET failed");
        KASSERT(epoll_wait(ep, out, 4, 0) == 1, "ET initial edge should fire");

        // Read 2 bytes (4 still remain) -> ET MUST NOT fire again without a new
        // write edge!
        KASSERT(read(pr, tmp, 2) == 2, "pipe second partial read failed");
        KASSERT(epoll_wait(ep, out, 4, 0) == 0, "ET must NOT re-notify without new edge!");

        // Write 2 new bytes -> new edge arrives -> ET MUST fire immediately!
        KASSERT(write(pw, "AB", 2) == 2, "pipe new edge write failed");
        KASSERT(epoll_wait(ep, out, 4, 0) == 1, "ET must fire on new write edge!");
        KASSERT(out[0].data == 1002, "ET must fire on new write edge!");

        close(ep);
        close(pr);
        close(pw);
        lib::kprintf(
            "[phase8] Pipe + epoll Level-Triggered & Edge-Triggered (EPOLLET): "
            "PASS\n");
    }

    // --- Test 2: Single epoll thread serving 6 concurrent TCP clients across 4
    // SMP cores ---
    {
        g_ep_srv_ready.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        g_ep_echoed_clients.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        sched::Task* srv = sched::kthread_create("epoll-srv", epoll_tcp_server);
        KASSERT(srv, "allocate epoll-srv task");
        while (!g_ep_srv_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            sched::yield();
        }

        u32 cpids[MINIOS_FS_EPOLL_TEST_CLIENTS]{};
        for (usize i = 0; i < MINIOS_FS_EPOLL_TEST_CLIENTS; ++i) {
            auto* const client = sched::kthread_create("ep-cli", epoll_tcp_client, reinterpret_cast<void*>(i));
            KASSERT(client, "allocate epoll client task");
            cpids[i] = client->pid;
        }
        for (usize i = 0; i < MINIOS_FS_EPOLL_TEST_CLIENTS; ++i) {
            KASSERT(sched::wait_pid(cpids[i]) == 0, "epoll tcp client failed");
        }
        KASSERT(sched::wait_pid(srv->pid) == 0, "epoll tcp server failed");
        KASSERT(g_ep_echoed_clients.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) ==
                    MINIOS_FS_EPOLL_TEST_CLIENTS,
                "epoll client echo count mismatch");
        lib::kprintf(
            "[phase8] epoll multi-client TCP Echo Server (%lu concurrent "
            "clients): PASS\n",
            static_cast<u64>(MINIOS_FS_EPOLL_TEST_CLIENTS));
    }

    // --- Test 3: Zero-copy sendfile() from Page Cache to TCP Socket ---
    {
        File* src = open("/tmp/sf_src.bin",
                         MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(src != nullptr, "open sf_src.bin failed");
        auto* pattern = new u8[MINIOS_FS_EPOLL_SENDFILE_BYTES];
        for (usize i = 0; i < MINIOS_FS_EPOLL_SENDFILE_BYTES; ++i) {
            pattern[i] = static_cast<u8>(i & 0xFF);
        }
        KASSERT(write(src, pattern, MINIOS_FS_EPOLL_SENDFILE_BYTES) ==
                    static_cast<isize>(MINIOS_FS_EPOLL_SENDFILE_BYTES),
                "write sf_src failed");
        delete[] pattern;
        close(src);

        g_sf_ready.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        sched::Task* rx = sched::kthread_create("sf-rx", sendfile_receiver);
        KASSERT(rx, "allocate sf-rx task");
        while (!g_sf_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            sched::yield();
        }

        File* sock = net::sock_create(net::MINIOS_NET_SOCKET_STREAM_TYPE);
        KASSERT(net::sock_connect(sock, net::SockAddr{net::MINIOS_NET_IPV4_LOOPBACK_ADDR, 9081}),
                "sendfile connect failed");
        File* in = open("/tmp/sf_src.bin", MINIOS_FS_OPEN_RDONLY_MODE);
        u64 off = 0;
        isize sent = sendfile(sock, in, &off, MINIOS_FS_EPOLL_SENDFILE_BYTES);
        KASSERT(sent == static_cast<isize>(MINIOS_FS_EPOLL_SENDFILE_BYTES) && off == MINIOS_FS_EPOLL_SENDFILE_BYTES,
                "sendfile size mismatch");

        close(in);
        close(sock);
        KASSERT(sched::wait_pid(rx->pid) == 0, "sendfile receiver failed");
        lib::kprintf(
            "[phase8] Zero-copy sendfile() (Page Cache -> TCP Socket, %lu B): "
            "PASS\n",
            static_cast<u64>(MINIOS_FS_EPOLL_SENDFILE_BYTES));
    }
}
}  // namespace tests
