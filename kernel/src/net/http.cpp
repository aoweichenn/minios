#include <fs/output.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <net/detail/dns.hpp>
#include <net/detail/http_wire.hpp>
#include <net/net.hpp>

namespace net {
namespace {
constexpr u16 MINIOS_NET_HTTP_DEFAULT_PORT = 80;
constexpr usize MINIOS_NET_HTTP_PATH_BYTES = 192;
constexpr usize MINIOS_NET_HTTP_IO_BYTES = 1024;
constexpr u64 MINIOS_NET_HTTP_RECEIVE_TIMEOUT_TICKS = 300;
constexpr u64 MINIOS_NET_HTTP_CONNECT_TIMEOUT_TICKS = 500;
constexpr u32 MINIOS_NET_HTTP_DECIMAL_BASE = 10;
constexpr char MINIOS_NET_HTTP_URL_SCHEME[] = "http://";
constexpr char MINIOS_NET_HTTP_TLS_SCHEME[] = "https://";
constexpr u32 MINIOS_NET_HTTP_SAVE_FLAGS =
    fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_TRUNCATE_MASK;
using enum http::Progress;

struct Endpoint {
    char host[dns::MINIOS_NET_DNS_HOST_BYTES]{};
    const char* path = "/";
    SockAddr address{0, MINIOS_NET_HTTP_DEFAULT_PORT};
};

struct Input {
    http::ResponseHead head;
    char bytes[MINIOS_NET_HTTP_IO_BYTES];
    usize first_body = 0;
    usize received = 0;
    u64 total = 0;

    isize receive(fs::File* sock) {
        const auto count =
            sock_recv_timeout(sock, this->bytes, sizeof(this->bytes), MINIOS_NET_HTTP_RECEIVE_TIMEOUT_TICKS);
        if (count > 0) {
            this->received = static_cast<usize>(count);
            this->total += this->received;
        }
        return count;
    }

    bool read_head(fs::File* sock, http::BodyPlan& plan) {
        for (;;) {
            if (this->receive(sock) <= 0) {
                return false;
            }
            const auto status = this->head.consume(this->bytes, this->received, this->first_body);
            if (status == MINIOS_NET_HTTP_INPUT_INVALID) {
                return false;
            }
            if (status == MINIOS_NET_HTTP_INPUT_DONE) {
                return this->head.body_plan(plan);
            }
        }
    }
};

bool parse_port(const char*& cursor, u16& port) {
    u32 number = 0;
    for (; *cursor >= '0' && *cursor <= '9'; ++cursor) {
        number = number * MINIOS_NET_HTTP_DECIMAL_BASE + static_cast<u32>(*cursor - '0');
        if (number > UINT16_MAX) {
            return false;
        }
    }
    if (!number) {
        return false;
    }
    port = static_cast<u16>(number);
    return true;
}

bool parse_url(const char* url, Endpoint& target) {
    const auto scheme_length = strlen(MINIOS_NET_HTTP_URL_SCHEME);
    if (strncmp(url, MINIOS_NET_HTTP_URL_SCHEME, scheme_length) == 0) {
        url += scheme_length;
    }
    usize used = 0;
    for (; *url; ++url) {
        if (*url == ':' || *url == '/') {
            break;
        }
        if (*url <= ' ' || used + 1 >= sizeof(target.host)) {
            return false;
        }
        target.host[used++] = *url;
    }
    if (!dns::valid_hostname(target.host)) {
        return false;
    }
    if (*url == ':') {
        ++url;
        if (!parse_port(url, target.address.port)) {
            return false;
        }
    }
    if (!*url) {
        return true;
    }
    if (*url != '/' || strlen(url) >= MINIOS_NET_HTTP_PATH_BYTES) {
        return false;
    }
    for (const auto* ch = url; *ch; ++ch) {
        if (*ch <= ' ') {
            return false;
        }
    }
    target.path = url;
    return true;
}

bool send_request(fs::File* sock, Input& input, const Endpoint& target, bool head_only) {
    if (!sock_connect(sock, target.address, MINIOS_NET_HTTP_CONNECT_TIMEOUT_TICKS)) {
        return false;
    }
    const auto size = lib::ksnprintf(
        input.bytes, sizeof(input.bytes),
        "%s %s HTTP/1.1\r\nHost: %s:%u\r\nUser-Agent: minios-curl\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        head_only ? "HEAD" : "GET", target.path, target.host, static_cast<u32>(target.address.port));
    if (size + 1 >= sizeof(input.bytes)) {
        return false;
    }
    const auto sent = sock_send(sock, input.bytes, size);
    return sent == static_cast<isize>(size);
}

void display(const char* data, usize length) {
    for (usize i = 0; i < length; ++i) {
        if (data[i] != '\r') {
            fs::output::print("%c", data[i]);
        }
    }
}

bool deliver(fs::File* file, const char* data, usize length) {
    if (!file) {
        display(data, length);
        return true;
    }
    usize done = 0;
    while (done < length) {
        const auto count = fs::write(file, data + done, length - done);
        if (count <= 0) {
            return false;
        }
        done += static_cast<usize>(count);
    }
    return true;
}

bool stream_body(fs::File* socket, fs::File* file, Input& input, http::BodyPlan plan, u64& saved) {
    http::BodyReader body(plan);
    // 首次接收可能同时返回头部末尾和正文开头。消费这段正文之后才能复用接收区。
    auto start = input.first_body;
    for (;;) {
        usize written = 0;
        auto* data = input.bytes + start;
        const auto status = body.decode(data, input.received - start, written);
        if (status == MINIOS_NET_HTTP_INPUT_INVALID) {
            return false;
        }
        if (!deliver(file, data, written)) {
            return false;
        }
        saved += written;
        if (status == MINIOS_NET_HTTP_INPUT_DONE) {
            return true;
        }
        const auto next = input.receive(socket);
        if (next < 0) {
            return false;
        }
        if (!next) {
            return body.finish();
        }
        start = 0;
    }
}

bool receive_response(fs::File* sock, Input& input, bool show_headers, bool head_only, const char* path) {
    http::BodyPlan plan{};
    if (!input.read_head(sock, plan)) {
        fs::output::print("curl: incomplete or oversized HTTP header, or invalid framing\n");
        return false;
    }
    if (show_headers || head_only) {
        display(input.head.data(), input.head.size());
    }
    if (head_only) {
        return true;
    }
    // 至此头部有效，才允许截断目标。正文传输中途失败时保留已写入的部分并报告错误。
    fs::File* destination = nullptr;
    if (path) {
        destination = fs::open(path, MINIOS_NET_HTTP_SAVE_FLAGS);
        if (!destination) {
            fs::output::print("curl: cannot open '%s' for writing\n", path);
            return false;
        }
    }
    lib::ScopedOwner<fs::File, fs::close> output(destination);
    u64 saved = 0;
    if (!stream_body(sock, output.get(), input, plan, saved)) {
        fs::output::print("curl: incomplete body or write failed\n");
        return false;
    }
    if (output) {
        if (!fs::fsync(output.get())) {
            fs::output::print("curl: sync failed\n");
            return false;
        }
        fs::output::print("Saved %lu body bytes (%lu total) to %s\n", saved, input.total, path);
    } else if (saved) {
        fs::output::print("\n");
    }
    return true;
}
}  // namespace

bool http_get(const char* url, bool show_headers, bool head_only, const char* save_path) {
    if (!url) {
        return false;
    }
    if (strncmp(url, MINIOS_NET_HTTP_TLS_SCHEME, strlen(MINIOS_NET_HTTP_TLS_SCHEME)) == 0) {
        fs::output::print("curl: HTTPS/TLS is not supported\n");
        return false;
    }
    Endpoint target{};
    if (!parse_url(url, target)) {
        fs::output::print("curl: invalid URL\n");
        return false;
    }
    if (!dns_resolve(target.host, target.address.ip, MINIOS_NET_HTTP_RECEIVE_TIMEOUT_TICKS)) {
        fs::output::print("curl: could not resolve host '%s'\n", target.host);
        return false;
    }
    lib::ScopedOwner<fs::File, sock_close> socket(sock_create(MINIOS_NET_SOCKET_STREAM_TYPE));
    if (!socket) {
        return false;
    }
    lib::ScopedOwner<Input> input(new Input);
    if (!input) {
        return false;
    }
    if (!send_request(socket.get(), *input, target, head_only)) {
        fs::output::print("curl: request failed\n");
        return false;
    }
    return receive_response(socket.get(), *input, show_headers, head_only, save_path);
}
}  // namespace net
