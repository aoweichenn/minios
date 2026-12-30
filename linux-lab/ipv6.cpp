#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <linux-lab/ipv6.hpp>

namespace ipv6_tests {
namespace {
int32_t report(const char* line) {
    const auto size = strlen(line);
    const auto n = write(STDOUT_FILENO, line, size);
    return n == static_cast<ssize_t>(size) ? 0 : 99;
}

bool send_text(int32_t fd, const char* text) {
    const auto size = strlen(text);
    return send(fd, text, size, 0) == static_cast<ssize_t>(size);
}

bool bind_loopback(int32_t fd, sockaddr_in6& address) {
    address = {};
    address.sin6_family = AF_INET6;
    address.sin6_addr = in6addr_loopback;
    if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        return false;
    }
    socklen_t length = sizeof(address);
    return getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0 && length == sizeof(address) &&
           address.sin6_family == AF_INET6 && address.sin6_port != 0 &&
           memcmp(&address.sin6_addr, &in6addr_loopback, sizeof(address.sin6_addr)) == 0;
}

int32_t udp() {
    const auto server = socket(AF_INET6, SOCK_DGRAM, 0);
    if (server < 0) {
        return 1;
    }
    sockaddr_in6 address{};
    if (!bind_loopback(server, address)) {
        close(server);
        return 2;
    }
    const auto client = socket(AF_INET6, SOCK_DGRAM, 0);
    if (client < 0) {
        close(server);
        return 3;
    }
    if (connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        close(server);
        close(client);
        return 4;
    }
    sockaddr_in6 peer{};
    socklen_t peer_length = sizeof(peer);
    if (getpeername(client, reinterpret_cast<sockaddr*>(&peer), &peer_length) != 0) {
        close(server);
        close(client);
        return 5;
    }
    if (peer_length != sizeof(peer) || peer.sin6_family != AF_INET6) {
        close(server);
        close(client);
        return 6;
    }
    if (peer.sin6_port != address.sin6_port) {
        close(server);
        close(client);
        return 6;
    }
    if (!send_text(client, "dgram6")) {
        close(server);
        close(client);
        return 7;
    }
    char buffer[32]{};
    sockaddr_in6 source{};
    socklen_t source_length = sizeof(source);
    if (recvfrom(server, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&source), &source_length) != 6) {
        close(server);
        close(client);
        return 8;
    }
    if (memcmp(buffer, "dgram6", 6) || source_length != sizeof(source)) {
        close(server);
        close(client);
        return 9;
    }
    if (source.sin6_family != AF_INET6) {
        close(server);
        close(client);
        return 9;
    }
    if (sendto(server, "return", 6, 0, reinterpret_cast<sockaddr*>(&source), sizeof(source)) != 6) {
        close(server);
        close(client);
        return 10;
    }
    if (recv(client, buffer, sizeof(buffer), 0) != 6 || memcmp(buffer, "return", 6)) {
        close(server);
        close(client);
        return 11;
    }
    close(client);
    close(server);
    return 0;
}

int32_t stream() {
    const auto listener = socket(AF_INET6, SOCK_STREAM, 0);
    if (listener < 0) {
        return 1;
    }
    sockaddr_in6 address{};
    if (!bind_loopback(listener, address)) {
        close(listener);
        return 2;
    }
    if (listen(listener, 4) != 0) {
        close(listener);
        return 3;
    }
    const auto child = fork();
    if (child < 0) {
        close(listener);
        return 4;
    }
    if (!child) {
        const auto client = socket(AF_INET6, SOCK_STREAM, 0);
        if (client < 0) {
            _exit(1);
        }
        if (connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            _exit(2);
        }
        if (!send_text(client, "hello6")) {
            _exit(3);
        }
        char buffer[16]{};
        if (recv(client, buffer, 6, 0) != 6 || memcmp(buffer, "world6", 6)) {
            _exit(4);
        }
        close(client);
        _exit(0);
    }
    sockaddr_in6 peer{};
    socklen_t peer_length = sizeof(peer);
    const auto connection = accept(listener, reinterpret_cast<sockaddr*>(&peer), &peer_length);
    if (connection < 0 || peer_length != sizeof(peer)) {
        close(listener);
        return 5;
    }
    if (peer.sin6_family != AF_INET6) {
        close(listener);
        return 5;
    }
    char buffer[16]{};
    if (recv(connection, buffer, 6, 0) != 6 || memcmp(buffer, "hello6", 6)) {
        close(connection);
        close(listener);
        return 6;
    }
    if (!send_text(connection, "world6")) {
        close(connection);
        close(listener);
        return 7;
    }
    close(connection);
    close(listener);
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 8;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 9;
    }
    return 0;
}
}  // namespace

int32_t run(int32_t argc, char** argv) {
    if (argc != 2 || strcmp(argv[1], "ipv6") != 0) {
        return -1;
    }
    const auto udp_result = udp();
    if (udp_result) {
        return udp_result;
    }
    const auto stream_result = stream();
    if (stream_result) {
        return 20 + stream_result;
    }
    return report("ipv6-ok\n");
}
}  // namespace ipv6_tests
