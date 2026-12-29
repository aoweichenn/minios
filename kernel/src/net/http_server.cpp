#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/output.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <lib/units.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>

namespace net {
namespace {
constexpr i32 MINIOS_NET_HTTP_LISTEN_BACKLOG = 8;
constexpr usize MINIOS_NET_HTTP_REQUEST_BYTES = 512;
constexpr usize MINIOS_NET_HTTP_BODY_BYTES = 1024;
constexpr usize MINIOS_NET_HTTP_REPLY_HEAD_BYTES = 256;
constexpr u64 MINIOS_NET_HTTP_REQUEST_TIMEOUT_TICKS = 150;
constexpr u32 MINIOS_NET_HTTP_IDLE_PORT = 0;
constexpr u32 MINIOS_NET_HTTP_STARTING_PORT = UINT32_MAX;
constexpr char MINIOS_NET_HTTP_GET_PREFIX[] = "GET ";
constexpr char MINIOS_NET_HTTP_HEAD_PREFIX[] = "HEAD ";

using Socket = lib::ScopedOwner<fs::File, sock_close>;
struct Request {
    const char* path = nullptr;
    bool head_only = false;
};
struct Workspace {
    char request[MINIOS_NET_HTTP_REQUEST_BYTES];
    char body[MINIOS_NET_HTTP_BODY_BYTES];
    char header[MINIOS_NET_HTTP_REPLY_HEAD_BYTES];
};

struct Server {
    Socket listener{sock_create(MINIOS_NET_SOCKET_STREAM_TYPE)};
    Workspace buffers;
};

// 端口只在监听和工作线程都就绪后发布。启动中的占位值超出 u16 端口范围。
constinit lib::Atomic<u32> g_httpd_port{MINIOS_NET_HTTP_IDLE_PORT};

bool parse_request(char* line, Request& request) {
    const auto head = strlen(MINIOS_NET_HTTP_HEAD_PREFIX);
    const auto get = strlen(MINIOS_NET_HTTP_GET_PREFIX);
    request.head_only = strncmp(line, MINIOS_NET_HTTP_HEAD_PREFIX, head) == 0;
    if (!request.head_only && strncmp(line, MINIOS_NET_HTTP_GET_PREFIX, get) != 0) {
        return false;
    }
    auto* path = line + (request.head_only ? head : get);
    if (*path != '/') {
        return false;
    }
    for (auto* cursor = path; *cursor; ++cursor) {
        if (*cursor != ' ') {
            continue;
        }
        *cursor = '\0';
        request.path = path;
        return strcmp(cursor + 1, "HTTP/1.1") == 0 || strcmp(cursor + 1, "HTTP/1.0") == 0;
    }
    return false;
}

bool read_request(fs::File* conn, Workspace& buffers, Request& request) {
    usize used = 0;
    usize line_start = 0;
    const auto start = arch::timer::ticks();
    while (used < sizeof(buffers.request)) {
        const auto elapsed = arch::timer::ticks() - start;
        if (elapsed >= MINIOS_NET_HTTP_REQUEST_TIMEOUT_TICKS) {
            return false;
        }
        const auto received = sock_recv_timeout(conn, buffers.request + used, sizeof(buffers.request) - used,
                                                MINIOS_NET_HTTP_REQUEST_TIMEOUT_TICKS - elapsed);
        if (received <= 0) {
            return false;
        }
        const auto end = used + static_cast<usize>(received);
        for (; used < end; ++used) {
            if (!buffers.request[used]) {
                return false;
            }
            if (buffers.request[used] != '\n') {
                continue;
            }
            if (!used || buffers.request[used - 1] != '\r') {
                return false;
            }
            if (!line_start) {
                buffers.request[used - 1] = '\0';
                const auto valid = parse_request(buffers.request, request);
                if (!valid) {
                    return false;
                }
            } else if (used == line_start + 1) {
                return true;  // Empty CRLF line ends the header, even across receives.
            }
            line_start = used + 1;
        }
    }
    return false;
}

usize disk_info(Workspace& buffers) {
    fs::MiniFsStats st{};
    if (!fs::get_minifs_stats(st)) {
        return 0;
    }
    constexpr auto MINIOS_NET_HTTP_BLOCKS_PER_MIB =
        lib::MINIOS_LIB_SIZE_MIB_BYTES / drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES;
    // MiniFS 的 total_blocks 不包含为 WAL 实验保留的最后一块。
    return lib::ksnprintf(buffers.body, sizeof(buffers.body),
                          "minifs v%u (ext4-style)\nGroups: %u\nSize: %lu MiB (Free: %lu MiB)\n"
                          "Inodes: %lu (Free: %lu)\nExtMerge: %lu  ExtSplit: %lu\n",
                          st.version, st.num_groups, (st.total_blocks + 1) / MINIOS_NET_HTTP_BLOCKS_PER_MIB,
                          st.free_blocks / MINIOS_NET_HTTP_BLOCKS_PER_MIB, st.total_inodes, st.free_inodes,
                          st.ext_coalesces, st.ext_tree_splits);
}

usize render_body(const char* path, Workspace& buffers, const char*& mime) {
    if (strcmp(path, "/meminfo") == 0) {
        lib::ScopedOwner<fs::File, fs::close> file(fs::open("/proc/meminfo", fs::MINIOS_FS_OPEN_RDONLY_MODE));
        if (!file) {
            return 0;
        }
        const auto count = fs::read(file.get(), buffers.body, sizeof(buffers.body));
        return count > 0 ? static_cast<usize>(count) : 0;
    }
    if (strcmp(path, "/df") == 0) {
        return disk_info(buffers);
    }
    mime = "text/html";
    const auto stats = get_stats();
    return lib::ksnprintf(buffers.body, sizeof(buffers.body),
                          "<html><body><h1>Hello from minios 0.9.3-ext4 httpd!</h1>\n"
                          "<p>Arch: riscv64 rv64gc Sv39 | CPUs: %u | Uptime: %lu s</p>\n"
                          "<p>Net RX: %lu pkts (%lu B), TX: %lu pkts (%lu B), NAPI polls: %lu</p>\n"
                          "<p>Endpoints: / , /meminfo , /df</p></body></html>\n",
                          arch::smp::online_cpus(), arch::timer::ticks() / arch::timer::MINIOS_ARCH_TIMER_TICK_HZ,
                          stats.rx_packets, stats.rx_bytes, stats.tx_packets, stats.tx_bytes, stats.napi_polls);
}

bool send_all(fs::File* conn, const char* data, usize length) {
    usize sent = 0;
    while (sent < length) {
        const auto count = sock_send(conn, data + sent, length - sent);
        if (count <= 0) {
            return false;
        }
        sent += static_cast<usize>(count);
    }
    return true;
}

bool serve_one(fs::File* conn, Workspace& buffers) {
    Request request{};
    if (!read_request(conn, buffers, request)) {
        return false;
    }
    const char* mime = "text/plain";
    const auto size = render_body(request.path, buffers, mime);
    const auto length = lib::ksnprintf(buffers.header, sizeof(buffers.header),
                                       "HTTP/1.1 200 OK\r\nServer: minios-httpd/0.9.3\r\nContent-Type: %s\r\n"
                                       "Content-Length: %lu\r\nConnection: close\r\n\r\n",
                                       mime, size);
    if (!send_all(conn, buffers.header, length)) {
        return false;
    }
    if (request.head_only) {
        return true;
    }
    return send_all(conn, buffers.body, size);
}

void httpd_server_thread(void* raw) {
    lib::ScopedOwner<Server> server(static_cast<Server*>(raw));
    for (;;) {
        Socket conn(sock_accept(server->listener.get(), nullptr));
        if (!conn) {
            continue;
        }
        if (!serve_one(conn.get(), server->buffers)) {
            lib::kprintf("[httpd] request or send failed\n");
        }
    }
}

bool launch_server(u16 port) {
    lib::ScopedOwner<Server> server(new Server);
    if (!server || !server->listener) {
        return false;
    }
    auto* listener = server->listener.get();
    if (!sock_bind(listener, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, port})) {
        return false;
    }
    if (!sock_listen(listener, MINIOS_NET_HTTP_LISTEN_BACKLOG)) {
        return false;
    }
    // kthread_create 会在返回前发布任务，其他 CPU 此时就可能进入工作线程。
    auto* ready = server.release();
    auto* worker = sched::kthread_create("httpd", httpd_server_thread, ready, sched::MINIOS_SCHED_TASK_NICE0_WEIGHT);
    if (!worker) {
        delete ready;
        return false;
    }
    return true;
}
}  // namespace

bool start_httpd(u16 port) {
    if (port == MINIOS_NET_HTTP_IDLE_PORT) {
        return false;
    }
    auto expected = MINIOS_NET_HTTP_IDLE_PORT;
    if (!g_httpd_port.compare_exchange_strong(expected, MINIOS_NET_HTTP_STARTING_PORT)) {
        if (expected == MINIOS_NET_HTTP_STARTING_PORT) {
            fs::output::print("[httpd] startup in progress\n");
            return false;
        }
        fs::output::print("[httpd] Already running on http://127.0.0.1:%u/\n", expected);
        return expected == port;
    }
    if (!launch_server(port)) {
        g_httpd_port.store(MINIOS_NET_HTTP_IDLE_PORT);
        fs::output::print("[httpd] cannot serve on port %u\n", port);
        return false;
    }
    g_httpd_port.store(port);
    fs::output::print("[httpd] Listening on http://127.0.0.1:%u/ (try: curl http://127.0.0.1:%u/)\n", port, port);
    return true;
}
}  // namespace net
