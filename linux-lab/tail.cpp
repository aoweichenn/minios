#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <linux-lab/tail.hpp>

namespace tail_tests {
namespace {
constexpr int32_t MINIOS_LAB_TAIL_FAST_CONNECTIONS = 32;
constexpr int32_t MINIOS_LAB_TAIL_REQUESTS_PER_CONNECTION = 16;
constexpr int32_t MINIOS_LAB_TAIL_TOTAL_REQUESTS =
    MINIOS_LAB_TAIL_FAST_CONNECTIONS * MINIOS_LAB_TAIL_REQUESTS_PER_CONNECTION;
constexpr uint64_t MINIOS_LAB_TAIL_REQUEST_INTERVAL_NS = 2000000ULL;
constexpr uint64_t MINIOS_LAB_TAIL_NS_PER_SECOND = 1000000000ULL;
constexpr size_t MINIOS_LAB_TAIL_RESPONSE_BYTES = 4096;
constexpr size_t MINIOS_LAB_TAIL_SLOW_BYTES = 262144;
constexpr int32_t MINIOS_LAB_TAIL_ACCEPT_BACKLOG = 32;
constexpr char MINIOS_LAB_TAIL_RESPONSE_BYTE = 'R';
constexpr char MINIOS_LAB_TAIL_REPORT_PATH[] = "/tmp/abi/tail-report";
constexpr char MINIOS_LAB_TAIL_OK_LINE[] = "tail-ok\n";

uint64_t now_ns() {
    timespec value{};
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) {
        return 0;
    }
    return static_cast<uint64_t>(value.tv_sec) * MINIOS_LAB_TAIL_NS_PER_SECOND + static_cast<uint64_t>(value.tv_nsec);
}

bool send_all(int32_t fd, const char* data, size_t length) {
    while (length) {
        const auto sent = send(fd, data, length, MSG_NOSIGNAL);
        if (sent <= 0) {
            return false;
        }
        data += sent;
        length -= static_cast<size_t>(sent);
    }
    return true;
}

bool receive_exact(int32_t fd, char* data, size_t length) {
    while (length) {
        const auto received = recv(fd, data, length, 0);
        if (received <= 0) {
            return false;
        }
        data += received;
        length -= static_cast<size_t>(received);
    }
    return true;
}

bool receive_filled(int32_t fd, size_t length, char expected) {
    char buffer[MINIOS_LAB_TAIL_RESPONSE_BYTES];
    while (length) {
        const auto part = length < sizeof(buffer) ? length : sizeof(buffer);
        if (!receive_exact(fd, buffer, part)) {
            return false;
        }
        for (size_t i = 0; i < part; ++i) {
            if (buffer[i] != expected) {
                return false;
            }
        }
        length -= part;
    }
    return true;
}

bool bind_loopback(int32_t fd, sockaddr_in& address) {
    address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        return false;
    }
    socklen_t length = sizeof(address);
    return getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0 && length == sizeof(address);
}

int32_t fast_client(sockaddr_in address, int32_t result_fd) {
    const auto fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 1;
    }
    if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        return 2;
    }
    const char kind = 'F';
    if (!send_all(fd, &kind, 1)) {
        return 3;
    }
    uint64_t samples[MINIOS_LAB_TAIL_REQUESTS_PER_CONNECTION]{};
    const auto start = now_ns();
    if (!start) {
        return 4;
    }
    for (int32_t i = 0; i < MINIOS_LAB_TAIL_REQUESTS_PER_CONNECTION; ++i) {
        const auto deadline = start + static_cast<uint64_t>(i) * MINIOS_LAB_TAIL_REQUEST_INTERVAL_NS;
        while (now_ns() < deadline) {
            sched_yield();
        }
        const auto begin = now_ns();
        const char request = 'F';
        if (!send_all(fd, &request, 1)) {
            return 5;
        }
        if (!receive_filled(fd, MINIOS_LAB_TAIL_RESPONSE_BYTES, MINIOS_LAB_TAIL_RESPONSE_BYTE)) {
            return 6;
        }
        const auto end = now_ns();
        samples[i] = end > begin ? end - begin : 0;
    }
    const auto stored = write(result_fd, samples, sizeof(samples));
    close(fd);
    return stored == static_cast<ssize_t>(sizeof(samples)) ? 0 : 7;
}

int32_t slow_client(sockaddr_in address, int32_t gate_fd) {
    const auto fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 1;
    }
    if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        return 2;
    }
    const char request = 'S';
    if (!send_all(fd, &request, 1)) {
        return 3;
    }
    char token = 0;
    if (read(gate_fd, &token, 1) != 1 || token != 'g') {
        return 4;
    }
    if (!receive_filled(fd, MINIOS_LAB_TAIL_SLOW_BYTES, MINIOS_LAB_TAIL_RESPONSE_BYTE)) {
        return 5;
    }
    close(fd);
    return 0;
}

int32_t handler(int32_t connection) {
    char kind = 0;
    if (receive_exact(connection, &kind, 1) == false) {
        return 1;
    }
    static char response[MINIOS_LAB_TAIL_RESPONSE_BYTES];
    memset(response, MINIOS_LAB_TAIL_RESPONSE_BYTE, sizeof(response));
    if (kind == 'F') {
        for (int32_t i = 0; i < MINIOS_LAB_TAIL_REQUESTS_PER_CONNECTION; ++i) {
            char request = 0;
            if (!receive_exact(connection, &request, 1)) {
                return 2;
            }
            if (!send_all(connection, response, sizeof(response))) {
                return 3;
            }
        }
        return 0;
    }
    if (kind == 'S') {
        size_t remaining = MINIOS_LAB_TAIL_SLOW_BYTES;
        while (remaining) {
            const auto part = remaining < sizeof(response) ? remaining : sizeof(response);
            if (!send_all(connection, response, part)) {
                return 4;
            }
            remaining -= part;
        }
        return 0;
    }
    return 5;
}

void append_text(char* out, size_t capacity, size_t& used, const char* text) {
    while (*text && used + 1 < capacity) {
        out[used++] = *text++;
    }
    out[used] = '\0';
}

void append_u64(char* out, size_t capacity, size_t& used, uint64_t value) {
    char digits[24]{};
    size_t count = 0;
    do {
        digits[count++] = static_cast<char>('0' + value % 10ULL);
        value /= 10ULL;
    } while (value);
    while (count && used + 1 < capacity) {
        out[used++] = digits[--count];
    }
    out[used] = '\0';
}

bool write_report(const uint64_t* sorted) {
    const auto p50 = sorted[MINIOS_LAB_TAIL_TOTAL_REQUESTS / 2] / 1000ULL;
    const auto p99 = sorted[(MINIOS_LAB_TAIL_TOTAL_REQUESTS * 99) / 100] / 1000ULL;
    const auto maximum = sorted[MINIOS_LAB_TAIL_TOTAL_REQUESTS - 1] / 1000ULL;
    char line[384]{};
    size_t used = 0;
    append_text(line, sizeof(line), used, "[tail-perf] fast_connections=");
    append_u64(line, sizeof(line), used, MINIOS_LAB_TAIL_FAST_CONNECTIONS);
    append_text(line, sizeof(line), used, " requests=");
    append_u64(line, sizeof(line), used, MINIOS_LAB_TAIL_TOTAL_REQUESTS);
    append_text(line, sizeof(line), used, " slow_bytes=");
    append_u64(line, sizeof(line), used, MINIOS_LAB_TAIL_SLOW_BYTES);
    append_text(line, sizeof(line), used, " p50_us=");
    append_u64(line, sizeof(line), used, p50);
    append_text(line, sizeof(line), used, " p99_us=");
    append_u64(line, sizeof(line), used, p99);
    append_text(line, sizeof(line), used, " max_us=");
    append_u64(line, sizeof(line), used, maximum);
    append_text(line, sizeof(line), used, " timeouts=0\n");
    const auto fd = open(MINIOS_LAB_TAIL_REPORT_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        return false;
    }
    const auto stored = write(fd, line, used);
    close(fd);
    return stored == static_cast<ssize_t>(used);
}

bool wait_ok(int32_t child) {
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return false;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int32_t report_ok() {
    const auto length = strlen(MINIOS_LAB_TAIL_OK_LINE);
    const auto sent = write(STDOUT_FILENO, MINIOS_LAB_TAIL_OK_LINE, length);
    return sent == static_cast<ssize_t>(length) ? 0 : 99;
}
}  // namespace

int32_t run(int32_t argc, char** argv) {
    if (argc != 2 || strcmp(argv[1], "tail") != 0) {
        return -1;
    }
    const auto listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) {
        return 1;
    }
    sockaddr_in address{};
    if (!bind_loopback(listener, address) || listen(listener, MINIOS_LAB_TAIL_ACCEPT_BACKLOG) != 0) {
        close(listener);
        return 2;
    }
    int32_t gate[2];
    int32_t results[2];
    if (pipe(gate) != 0 || pipe(results) != 0) {
        close(listener);
        return 3;
    }
    const auto slow = fork();
    if (slow < 0) {
        return 4;
    }
    if (!slow) {
        close(listener);
        close(gate[1]);
        close(results[0]);
        close(results[1]);
        _exit(slow_client(address, gate[0]));
    }
    close(gate[0]);
    int32_t clients[MINIOS_LAB_TAIL_FAST_CONNECTIONS]{};
    for (int32_t i = 0; i < MINIOS_LAB_TAIL_FAST_CONNECTIONS; ++i) {
        clients[i] = fork();
        if (clients[i] < 0) {
            return 5;
        }
        if (!clients[i]) {
            close(listener);
            close(gate[1]);
            close(results[0]);
            _exit(fast_client(address, results[1]));
        }
    }
    close(results[1]);
    int32_t handlers[MINIOS_LAB_TAIL_FAST_CONNECTIONS + 1]{};
    constexpr int32_t MINIOS_LAB_TAIL_HANDLER_COUNT = MINIOS_LAB_TAIL_FAST_CONNECTIONS + 1;
    for (int32_t i = 0; i < MINIOS_LAB_TAIL_HANDLER_COUNT; ++i) {
        sockaddr_in peer{};
        socklen_t peer_length = sizeof(peer);
        const auto connection = accept(listener, reinterpret_cast<sockaddr*>(&peer), &peer_length);
        if (connection < 0) {
            return 6;
        }
        handlers[i] = fork();
        if (handlers[i] < 0) {
            close(connection);
            return 7;
        }
        if (!handlers[i]) {
            close(listener);
            close(gate[1]);
            close(results[0]);
            const auto status = handler(connection);
            close(connection);
            _exit(status);
        }
        close(connection);
    }
    close(listener);
    for (const auto client : clients) {
        if (!wait_ok(client)) {
            return 8;
        }
    }
    uint64_t samples[MINIOS_LAB_TAIL_TOTAL_REQUESTS]{};
    size_t got = 0;
    while (got < sizeof(samples)) {
        const auto count = read(results[0], reinterpret_cast<char*>(samples) + got, sizeof(samples) - got);
        if (count <= 0) {
            return 9;
        }
        got += static_cast<size_t>(count);
    }
    close(results[0]);
    const char release = 'g';
    if (write(gate[1], &release, 1) != 1) {
        return 10;
    }
    close(gate[1]);
    if (!wait_ok(slow)) {
        return 11;
    }
    for (const auto child : handlers) {
        if (!wait_ok(child)) {
            return 12;
        }
    }
    for (size_t i = 1; i < sizeof(samples) / sizeof(samples[0]); ++i) {
        const auto value = samples[i];
        size_t j = i;
        while (j > 0 && samples[j - 1] > value) {
            samples[j] = samples[j - 1];
            --j;
        }
        samples[j] = value;
    }
    if (!write_report(samples)) {
        return 13;
    }
    return report_ok();
}
}  // namespace tail_tests
