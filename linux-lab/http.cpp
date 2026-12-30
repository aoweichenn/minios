#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <linux-lab/http.hpp>

namespace http_tests {
namespace {
constexpr size_t MINIOS_LAB_HTTP_CLIENT_COUNT = 4;
constexpr size_t MINIOS_LAB_HTTP_BODY_BYTES = 65536;
constexpr char MINIOS_LAB_HTTP_REQUEST_TEXT[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
constexpr char MINIOS_LAB_HTTP_RESPONSE_HEADER[] =
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";

bool transmit(int32_t fd, const char* data, size_t n) {
    while (n) {
        const auto done = send(fd, data, n, MSG_NOSIGNAL);
        if (done <= 0) {
            return false;
        }
        data += done;
        n -= done;
    }
    return true;
}

bool match(int32_t fd, const char* text) {
    char bytes[128];
    auto left = strlen(text);
    while (left) {
        const auto n = read(fd, bytes, left < sizeof(bytes) ? left : sizeof(bytes));
        if (n <= 0) {
            return false;
        }
        if (memcmp(bytes, text, n)) {
            return false;
        }
        left -= n;
        text += n;
    }
    return true;
}

char payload(size_t offset) {
    return static_cast<char>('A' + offset % 26);
}

int32_t client(sockaddr_in address, int32_t pause_fd) {
    const auto fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 10;
    }
    const auto rc = connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    if (rc < 0) {
        return 11;
    }
    const auto sent = transmit(fd, MINIOS_LAB_HTTP_REQUEST_TEXT, strlen(MINIOS_LAB_HTTP_REQUEST_TEXT));
    if (!sent) {
        return 12;
    }
    const auto end = shutdown(fd, SHUT_WR);
    if (end < 0) {
        return 13;
    }
    if (pause_fd >= 0) {
        char token = 0;
        const auto bytes = read(pause_fd, &token, 1);
        if (bytes != 1) {
            return 25;
        }
    }
    const auto fault = recv(fd, reinterpret_cast<void*>(1), 1, 0);
    if (fault != -1 || errno != EFAULT) {
        return 21;
    }
    const auto ok = match(fd, MINIOS_LAB_HTTP_RESPONSE_HEADER);
    if (!ok) {
        return 14;
    }
    char bytes[1301];
    size_t offset = 0;
    while (true) {
        const auto n = recv(fd, bytes, sizeof(bytes), 0);
        if (n < 0) {
            return 15;
        }
        if (!n) {
            break;
        }
        for (ssize_t i = 0; i < n; ++i) {
            if (bytes[i] != payload(offset)) {
                return 16;
            }
            ++offset;
        }
    }
    close(fd);
    return offset == MINIOS_LAB_HTTP_BODY_BYTES ? 0 : 17;
}

bool respond(int32_t fd, const sockaddr_in& peer) {
    sockaddr_in addr{};
    socklen_t len = sizeof(addr);
    const auto status = getpeername(fd, reinterpret_cast<sockaddr*>(&addr), &len);
    if (status || len != sizeof(addr)) {
        return false;
    }
    if (!addr.sin_port || addr.sin_port != peer.sin_port) {
        return false;
    }
    if (addr.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
        return false;
    }
    const auto flags = fcntl(fd, F_GETFD);
    if (flags != FD_CLOEXEC) {
        return false;
    }
    const auto valid = match(fd, MINIOS_LAB_HTTP_REQUEST_TEXT);
    if (!valid) {
        return false;
    }
    char bytes[1024];
    const auto eof = read(fd, bytes, 1);
    if (eof != 0) {
        return false;
    }
    const auto header = transmit(fd, MINIOS_LAB_HTTP_RESPONSE_HEADER, strlen(MINIOS_LAB_HTTP_RESPONSE_HEADER));
    if (!header) {
        return false;
    }
    static_assert(MINIOS_LAB_HTTP_BODY_BYTES % sizeof(bytes) == 0);
    for (size_t off = 0; off < MINIOS_LAB_HTTP_BODY_BYTES; off += sizeof(bytes)) {
        for (size_t j = 0; j < sizeof(bytes); ++j) {
            bytes[j] = payload(off + j);
        }
        const auto sent = transmit(fd, bytes, sizeof(bytes));
        if (!sent) {
            return false;
        }
    }
    return true;
}

bool bind_local(int32_t fd, sockaddr_in& addr) {
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    auto* const name = reinterpret_cast<sockaddr*>(&addr);
    const auto bound = bind(fd, name, sizeof(addr));
    if (bound < 0) {
        return false;
    }
    socklen_t size = sizeof(addr);
    const auto status = getsockname(fd, name, &size);
    if (status < 0 || size != sizeof(addr)) {
        return false;
    }
    return addr.sin_port != 0 && addr.sin_addr.s_addr == htonl(INADDR_LOOPBACK);
}

bool enable_reuse(int32_t fd) {
    int32_t enabled = 1;
    const auto rc = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled));
    if (rc) {
        return false;
    }
    enabled = 0;
    socklen_t size = sizeof(enabled);
    const auto loaded = getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enabled, &size);
    return !loaded && enabled != 0;
}

// 占用一个未 listen 的端口，避免依赖系统已有服务或选用固定端口。
bool refused(sockaddr_in address) {
    const auto fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    const auto attempt = connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    if (attempt != -1 || errno != EINPROGRESS) {
        return false;
    }
    const auto ep = epoll_create1(EPOLL_CLOEXEC);
    epoll_event watch{};
    watch.events = EPOLLOUT;
    watch.data.fd = fd;
    const auto added = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &watch);
    if (added) {
        return false;
    }
    epoll_event result{};
    const auto ready = epoll_wait(ep, &result, 1, -1);
    if (ready != 1 || !(result.events & EPOLLERR)) {
        return false;
    }
    close(ep);
    int32_t error = 0;
    socklen_t len = sizeof(error);
    const auto loaded = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len);
    if (loaded || error != ECONNREFUSED) {
        return false;
    }
    const auto second = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len);
    close(fd);
    return !second && !error;
}

bool check_events(int32_t fd) {
    const auto ep = epoll_create1(EPOLL_CLOEXEC);
    epoll_event watch{};
    watch.events = EPOLLIN;
    watch.data.u64 = 35;
    const auto added = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &watch);
    if (added) {
        return false;
    }
    const auto duplicate = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &watch);
    if (duplicate != -1 || errno != EEXIST) {
        return false;
    }
    epoll_event event{};
    const auto empty = epoll_wait(ep, &event, 1, 0);
    if (empty) {
        return false;
    }
    watch.events = EPOLLOUT;
    watch.data.u64 = 0x1234567887654321ULL;
    const auto modified = epoll_ctl(ep, EPOLL_CTL_MOD, fd, &watch);
    if (modified) {
        return false;
    }
    const auto ready = epoll_wait(ep, &event, 1, 0);
    if (ready != 1 || event.data.u64 != watch.data.u64) {
        return false;
    }
    const auto removed = epoll_ctl(ep, EPOLL_CTL_DEL, fd, nullptr);
    if (removed) {
        return false;
    }
    const auto again = epoll_ctl(ep, EPOLL_CTL_DEL, fd, nullptr);
    close(ep);
    return again == -1 && errno == ENOENT;
}

bool datagram() {
    const auto fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_UDP);
    sockaddr_in address{};
    const auto ok = bind_local(fd, address);
    if (!ok) {
        return false;
    }
    const auto events = check_events(fd);
    if (!events) {
        return false;
    }
    char bytes[8];
    const auto empty = recv(fd, bytes, sizeof(bytes), 0);
    if (empty != -1 || errno != EAGAIN) {
        return false;
    }
    auto* const name = reinterpret_cast<sockaddr*>(&address);
    const auto sent = sendto(fd, "data", 4, 0, name, sizeof(address));
    if (sent != 4) {
        return false;
    }
    const auto port = address.sin_port;
    socklen_t len = sizeof(address);
    address = {};
    const auto received = recvfrom(fd, bytes, 3, 0, name, &len);
    if (received != 3 || memcmp(bytes, "dat", 3)) {
        close(fd);
        return false;
    }
    if (len != sizeof(address) || address.sin_port != port) {
        close(fd);
        return false;
    }
    const auto peer = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (peer < 0) {
        close(fd);
        return false;
    }
    sockaddr_in peer_address{};
    if (!bind_local(peer, peer_address)) {
        close(fd);
        close(peer);
        return false;
    }
    auto* const peer_name = reinterpret_cast<sockaddr*>(&peer_address);
    if (connect(fd, peer_name, sizeof(peer_address)) != 0) {
        close(fd);
        close(peer);
        return false;
    }
    sockaddr_in connected{};
    socklen_t connected_len = sizeof(connected);
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&connected), &connected_len) != 0) {
        close(fd);
        close(peer);
        return false;
    }
    if (connected_len != sizeof(connected) || connected.sin_port != peer_address.sin_port) {
        close(fd);
        close(peer);
        return false;
    }
    if (send(fd, "peer", 4, 0) != 4) {
        close(fd);
        close(peer);
        return false;
    }
    char peer_bytes[8]{};
    sockaddr_in source{};
    len = sizeof(source);
    if (recvfrom(peer, peer_bytes, sizeof(peer_bytes), 0, reinterpret_cast<sockaddr*>(&source), &len) != 4) {
        close(fd);
        close(peer);
        return false;
    }
    if (memcmp(peer_bytes, "peer", 4) || source.sin_port != address.sin_port) {
        close(fd);
        close(peer);
        return false;
    }
    if (sendto(peer, "back", 4, 0, reinterpret_cast<sockaddr*>(&source), sizeof(source)) != 4) {
        close(fd);
        close(peer);
        return false;
    }
    if (recv(fd, bytes, sizeof(bytes), 0) != 4 || memcmp(bytes, "back", 4)) {
        close(fd);
        close(peer);
        return false;
    }
    close(fd);
    close(peer);
    return true;
}
constexpr size_t MINIOS_LAB_ROUTES_WORKER_COUNT = 8;
constexpr uint32_t MINIOS_LAB_ROUTES_PACKET_COUNT = 1024;
constexpr size_t MINIOS_LAB_ROUTES_SOCKET_COUNT = 256;
struct Route {
    int32_t fd;
    sockaddr_in address;
};

int32_t exercise(Route route, int32_t gate) {
    char start = 0;
    const auto opened = read(gate, &start, 1);
    if (opened != 1) {
        return 1;
    }
    auto* const target = reinterpret_cast<sockaddr*>(&route.address);
    for (uint32_t seq = 0; seq < MINIOS_LAB_ROUTES_PACKET_COUNT; ++seq) {
        const auto sent = sendto(route.fd, &seq, sizeof(seq), 0, target, sizeof(route.address));
        if (sent != sizeof(seq)) {
            return 2;
        }
        uint32_t value = 0;
        const auto bytes = recv(route.fd, &value, sizeof(value), MSG_DONTWAIT);
        if (bytes != sizeof(value) || value != seq) {
            return 3;
        }
    }
    return 0;
}
}  // namespace

int32_t routes() {
    static Route receivers[MINIOS_LAB_ROUTES_SOCKET_COUNT]{};
    for (auto& receiver : receivers) {
        receiver.fd = socket(AF_INET, SOCK_DGRAM, 0);
        const auto bound = bind_local(receiver.fd, receiver.address);
        if (!bound) {
            return 1;
        }
    }
    int32_t gate[2]{};
    const auto created = pipe(gate);
    if (created) {
        return 2;
    }
    pid_t workers[MINIOS_LAB_ROUTES_WORKER_COUNT];
    size_t i = 0;
    for (auto& worker : workers) {
        worker = fork();
        if (worker < 0) {
            return 3;
        }
        if (!worker) {
            close(gate[1]);
            _exit(exercise(receivers[i], gate[0]));
        }
        ++i;
    }
    close(gate[0]);
    char bytes[MINIOS_LAB_ROUTES_WORKER_COUNT]{};
    const auto released = write(gate[1], bytes, sizeof(bytes));
    close(gate[1]);
    if (released != sizeof(bytes)) {
        return 4;
    }
    for (const auto pid : workers) {
        int32_t status = 0;
        const auto reaped = waitpid(pid, &status, 0);
        if (reaped != pid || status) {
            return 5;
        }
    }
    for (const auto& receiver : receivers) {
        close(receiver.fd);
    }
    constexpr char MINIOS_LAB_ROUTES_SUCCESS_LINE[] = "routes-ok\n";
    const auto written = write(STDOUT_FILENO, MINIOS_LAB_ROUTES_SUCCESS_LINE, strlen(MINIOS_LAB_ROUTES_SUCCESS_LINE));
    return written == static_cast<ssize_t>(strlen(MINIOS_LAB_ROUTES_SUCCESS_LINE)) ? 0 : 6;
}

int32_t join_child(pid_t pid) {
    int32_t status = 0;
    const auto reaped = waitpid(pid, &status, 0);
    if (reaped != pid || !WIFEXITED(status)) {
        return 8;
    }
    return WEXITSTATUS(status);
}

int32_t serve(int32_t listener, sockaddr_in address) {
    int32_t gate[2];
    const auto made = pipe(gate);
    if (made) {
        return 26;
    }
    const auto ep = epoll_create1(EPOLL_CLOEXEC);
    epoll_event watch{};
    watch.events = EPOLLIN;
    watch.data.fd = listener;
    const auto added = epoll_ctl(ep, EPOLL_CTL_ADD, listener, &watch);
    if (added) {
        return 27;
    }
    // 第一位客户端先连入，等其他客户端全部读完才读取。响应长度超过一个接收窗口。
    pid_t children[MINIOS_LAB_HTTP_CLIENT_COUNT]{};
    pid_t handlers[MINIOS_LAB_HTTP_CLIENT_COUNT]{};
    for (size_t i = 0; i < MINIOS_LAB_HTTP_CLIENT_COUNT; ++i) {
        children[i] = fork();
        if (children[i] < 0) {
            return 5;
        }
        if (!children[i]) {
            close(ep);
            close(listener);
            close(gate[1]);
            _exit(client(address, i ? -1 : gate[0]));
        }
        epoll_event event{};
        const auto ready = epoll_wait(ep, &event, 1, -1);
        if (ready != 1 || event.data.fd != listener) {
            return 28;
        }
        sockaddr_in peer{};
        socklen_t len = sizeof(peer);
        const auto stream = accept4(listener, reinterpret_cast<sockaddr*>(&peer), &len, SOCK_CLOEXEC);
        if (stream < 0) {
            return 6;
        }
        handlers[i] = fork();
        if (handlers[i] < 0) {
            return 29;
        }
        if (!handlers[i]) {
            close(ep);
            close(listener);
            close(gate[1]);
            const auto ok = respond(stream, peer);
            close(stream);
            _exit(ok ? 0 : 7);
        }
        close(stream);
    }
    close(ep);
    close(listener);
    close(gate[0]);
    for (size_t i = MINIOS_LAB_HTTP_CLIENT_COUNT; i > 0; --i) {
        if (i == 1) {
            const auto sent = write(gate[1], "x", 1);
            close(gate[1]);
            if (sent != 1) {
                return 30;
            }
        }
        const auto result = join_child(children[i - 1]);
        if (result) {
            return result;
        }
        const auto handler = join_child(handlers[i - 1]);
        if (handler) {
            return handler;
        }
    }
    return 0;
}

int32_t run() {
    constexpr size_t MINIOS_LAB_HTTP_BACKGROUND_SOCKETS = 128;
    int32_t idle[MINIOS_LAB_HTTP_BACKGROUND_SOCKETS];
    for (auto& fd : idle) {
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in local{};
        const auto ok = bind_local(fd, local);
        if (!ok) {
            return 18;
        }
    }
    const auto udp = datagram();
    if (!udp) {
        return 1;
    }
    const auto fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    sockaddr_in address{};
    const auto bound = bind_local(fd, address);
    if (!bound) {
        return 2;
    }
    const auto enabled = enable_reuse(fd);
    if (!enabled) {
        return 22;
    }
    const auto rejected = refused(address);
    if (!rejected) {
        return 23;
    }
    const auto active = listen(fd, MINIOS_LAB_HTTP_CLIENT_COUNT);
    if (active) {
        return 3;
    }
    const auto duplicate = socket(AF_INET, SOCK_STREAM, 0);
    const auto reusable = enable_reuse(duplicate);
    if (!reusable) {
        return 24;
    }
    const auto collision = bind(duplicate, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    if (collision != -1 || errno != EADDRINUSE) {
        return 4;
    }
    close(duplicate);
    int32_t value = 0;
    socklen_t size = sizeof(value);
    const auto fetched = getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &value, &size);
    if (fetched || value != 1) {
        return 19;
    }
    const auto bad = sendto(fd, "x", 1, 0, reinterpret_cast<sockaddr*>(1), sizeof(address));
    if (bad != -1 || errno != EFAULT) {
        return 20;
    }
    const auto served = serve(fd, address);
    if (served) {
        return served;
    }
    for (const auto socket : idle) {
        close(socket);
    }
    constexpr char MINIOS_LAB_HTTP_SUCCESS_LINE[] = "http-ok\n";
    const auto count = write(STDOUT_FILENO, MINIOS_LAB_HTTP_SUCCESS_LINE, strlen(MINIOS_LAB_HTTP_SUCCESS_LINE));
    return count == static_cast<ssize_t>(strlen(MINIOS_LAB_HTTP_SUCCESS_LINE)) ? 0 : 9;
}
}  // namespace http_tests
