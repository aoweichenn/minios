#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <linux-lab/ipv6.hpp>

namespace ipv6_tests {
namespace {
constexpr char MINIOS_LAB_IPV6_IPSEC_STATE_PATH[] = "/proc/net/xfrm_state";
constexpr char MINIOS_LAB_IPV6_IPSEC_AH_CONFIG[] =
    "flush\nadd ah fd000000000000000000000000001234 11223344 "
    "3031323334353637383961626364656630313233343536373839616263646566 - 128\n"
    "add ah fd000000000000000000000000000001 11223344 "
    "3031323334353637383961626364656630313233343536373839616263646566 - 128\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_ESP_CONFIG[] =
    "flush\nadd esp fd000000000000000000000000001234 22334455 "
    "6162636465666768696a6b6c6d6e6f707172737475767778797a303132333435 "
    "6d696e696f732d69707365632d6b6579 128\n"
    "add esp fd000000000000000000000000000001 22334455 "
    "6162636465666768696a6b6c6d6e6f707172737475767778797a303132333435 "
    "6d696e696f732d69707365632d6b6579 128\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_AH_PAYLOAD[] = "ipsec-ah-echo";
constexpr char MINIOS_LAB_IPV6_IPSEC_BAD_AH_PAYLOAD[] = "ipsec-bad-ah";
constexpr char MINIOS_LAB_IPV6_IPSEC_ESP_PAYLOAD[] = "ipsec-esp-echo";
constexpr char MINIOS_LAB_IPV6_IPSEC_BAD_ESP_PAYLOAD[] = "ipsec-bad-esp";
constexpr char MINIOS_LAB_IPV6_IPSEC_REPLAY_AH_PAYLOAD[] = "ipsec-replay-ah";
constexpr char MINIOS_LAB_IPV6_IPSEC_REPLAY_ESP_PAYLOAD[] = "ipsec-replay-esp";
constexpr char MINIOS_LAB_IPV6_IPSEC_POLICY_BLOCK_CONFIG[] =
    "policy add out fd000000000000000000000000000001/128 fd000000000000000000000000001234/128 17 any 5353 block\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_POLICY_ALLOW_CONFIG[] =
    "policy add out fd000000000000000000000000000001/128 fd000000000000000000000000001234/128 17 any 5353 allow\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_POLICY_DEL_ALLOW_CONFIG[] =
    "policy del out fd000000000000000000000000000001/128 fd000000000000000000000000001234/128 17 any 5353 allow\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_POLICY_FWD_BLOCK_CONFIG[] =
    "policy add fwd fd000000000000000000000000000001/128 fd000000000000000000000000001234/128 17 any 5353 block\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_POLICY_FWD_DEL_CONFIG[] =
    "policy del fwd fd000000000000000000000000000001/128 fd000000000000000000000000001234/128 17 any 5353 block\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_POLICY_OUT_AH_CONFIG[] =
    "policy add out fd000000000000000000000000000001/128 fd000000000000000000000000001234/128 17 any 5353 ipsec ah\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_POLICY_IN_AH_CONFIG[] =
    "policy add in fd000000000000000000000000001234/128 fd000000000000000000000000000001/128 17 any any ipsec ah\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_TUNNEL_AH_CONFIG[] =
    "flush\n"
    "add ah fd000000000000000000000000001234 11223344 "
    "3031323334353637383961626364656630313233343536373839616263646566 - "
    "tunnel fd000000000000000000000000000001 fd000000000000000000000000001234\n"
    "add ah fd000000000000000000000000000001 11223344 "
    "3031323334353637383961626364656630313233343536373839616263646566 - "
    "tunnel fd000000000000000000000000001234 fd000000000000000000000000000001\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_TUNNEL_ESP_CONFIG[] =
    "flush\n"
    "add esp fd000000000000000000000000001234 22334455 "
    "6162636465666768696a6b6c6d6e6f707172737475767778797a303132333435 "
    "6d696e696f732d69707365632d6b6579 128 "
    "tunnel fd000000000000000000000000000001 fd000000000000000000000000001234\n"
    "add esp fd000000000000000000000000000001 22334455 "
    "6162636465666768696a6b6c6d6e6f707172737475767778797a303132333435 "
    "6d696e696f732d69707365632d6b6579 128 "
    "tunnel fd000000000000000000000000001234 fd000000000000000000000000000001\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_TUNNEL_AH_PAYLOAD[] = "ipsec-tunnel-ah-echo";
constexpr char MINIOS_LAB_IPV6_IPSEC_TUNNEL_ESP_PAYLOAD[] = "ipsec-tunnel-esp-echo";
constexpr char MINIOS_LAB_IPV6_IPSEC_ESN_AH_CONFIG[] =
    "flush\n"
    "add ah fd000000000000000000000000001234 11223344 "
    "3031323334353637383961626364656630313233343536373839616263646566 - 128 esn\n"
    "add ah fd000000000000000000000000000001 11223344 "
    "3031323334353637383961626364656630313233343536373839616263646566 - 128 esn\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_ESN_ESP_CONFIG[] =
    "flush\n"
    "add esp fd000000000000000000000000001234 22334455 "
    "6162636465666768696a6b6c6d6e6f707172737475767778797a303132333435 "
    "6d696e696f732d69707365632d6b6579 128 esn\n"
    "add esp fd000000000000000000000000000001 22334455 "
    "6162636465666768696a6b6c6d6e6f707172737475767778797a303132333435 "
    "6d696e696f732d69707365632d6b6579 128 esn\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_ESN_AH_PAYLOAD[] = "ipsec-esn-ah";
constexpr char MINIOS_LAB_IPV6_IPSEC_ESN_ESP_PAYLOAD[] = "ipsec-esn-esp";
constexpr char MINIOS_LAB_IPV6_IPSEC_ESN_REPLAY_AH_PAYLOAD[] = "ipsec-esn-replay-ah";
constexpr char MINIOS_LAB_IPV6_IPSEC_ESN_REPLAY_ESP_PAYLOAD[] = "ipsec-esn-replay-esp";
constexpr char MINIOS_LAB_IPV6_IPSEC_ALG_PAYLOAD[] = "ipsec-strong-esp";
constexpr char MINIOS_LAB_IPV6_IPSEC_ALG_OUT_CONFIG[] =
    "add esp fd000000000000000000000000001234 22334456 "
    "303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566303132333435363738"
    "39616263646566 6d696e696f732d69707365632d6165733235362d6b65792d3031323334353637 256 sha512\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_ALG_IN_CONFIG[] =
    "add esp fd000000000000000000000000000001 22334456 "
    "303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566303132333435363738"
    "39616263646566 6d696e696f732d69707365632d6165733235362d6b65792d3031323334353637 256 sha512\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_ALG_MEDIUM_PAYLOAD[] = "ipsec-medium-esp";
constexpr char MINIOS_LAB_IPV6_IPSEC_ALG_MEDIUM_OUT_CONFIG[] =
    "add esp fd000000000000000000000000001234 22334457 "
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f "
    "202122232425262728292a2b2c2d2e2f3031323334353637 192 sha384\n";
constexpr char MINIOS_LAB_IPV6_IPSEC_ALG_MEDIUM_IN_CONFIG[] =
    "add esp fd000000000000000000000000000001 22334457 "
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f "
    "202122232425262728292a2b2c2d2e2f3031323334353637 192 sha384\n";
constexpr int MINIOS_LAB_IPV6_IPSEC_ESN_STEPS = 4;
constexpr char MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD[] = "policy-probe";
constexpr char MINIOS_LAB_IPV6_IPSEC_POLICY_PLAIN_RESPONSE[] = "policy-plain";
constexpr char MINIOS_LAB_IPV6_IPSEC_POLICY_IPSEC_RESPONSE[] = "policy-ipsec";
constexpr size_t MINIOS_LAB_IPV6_IPSEC_STATE_BYTES = 1024;
constexpr int32_t MINIOS_LAB_IPV6_REPLAY_DROP_MS = 200;
constexpr uint32_t MINIOS_LAB_IPV6_UDP_SOCKET_MARK = 0x12345678U;
constexpr uint32_t MINIOS_LAB_IPV6_NAT_T_SPI = 0x77889944U;
constexpr uint32_t MINIOS_LAB_IPV6_NAT_KEEPALIVE_SPI = 0x77889956U;
constexpr uint16_t MINIOS_LAB_IPV6_NAT_KEEPALIVE_PORT = 4599;
constexpr uint32_t MINIOS_LAB_IPV6_NAT_KEEPALIVE_INTERVAL_SECONDS = 1U;
constexpr int32_t MINIOS_LAB_IPV6_NAT_KEEPALIVE_WAIT_MS = 2500;
constexpr uint8_t MINIOS_LAB_IPV6_NAT_KEEPALIVE_BYTE = 0xFF;
constexpr uint32_t MINIOS_LAB_IPV6_NAT_T_TUNNEL_SPI = 0x77889945U;
constexpr uint16_t MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT = 4500;
constexpr uint16_t MINIOS_LAB_IPV6_NAT_T_MAPPING_PORT = 4501;
constexpr uint16_t MINIOS_LAB_IPV6_NAT_T_ECHO_PORT = 5353;
constexpr uint32_t MINIOS_LAB_IPV6_NL_GROUP_MAPPING = 1U << 7;
constexpr uint32_t MINIOS_LAB_IPV6_NAT_T_MAPPING_MAXAGE_SECONDS = 60;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_NAT_T_NEW_MAPPING = 23;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_TYPE = 20;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_SPORT = 21;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_DPORT = 22;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_OA = 23;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_NAT_T_TYPE_EXT_BYTES = 8;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_NAT_T_PORT_EXT_BYTES = 8;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_NAT_T_TYPE_ESPINUDP = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_NAT_T_TYPE_INVALID = 3;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_NAT_T_SPI = 0x77889978U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_NAT_T_SECOND_SPI = 0x77889979U;
constexpr char MINIOS_LAB_IPV6_PFKEY_NAT_T_PAYLOAD[] = "pfkey-nat-t";
constexpr uint8_t MINIOS_LAB_IPV6_NAT_T_OUTER_SOURCE[4] = {127, 0, 0, 4};
constexpr uint8_t MINIOS_LAB_IPV6_NAT_T_OUTER_DESTINATION[4] = {127, 0, 0, 3};
constexpr uint8_t MINIOS_LAB_IPV6_NAT_T_INNER_DESTINATION[4] = {127, 0, 0, 5};
constexpr uint16_t MINIOS_LAB_IPV6_NL_PORT_MASK = 0xffff;
constexpr int32_t MINIOS_LAB_IPV6_UDP_OPTION_LEVEL = 17;
constexpr int32_t MINIOS_LAB_IPV6_UDP_ENCAP_OPTION = 100;
constexpr int32_t MINIOS_LAB_IPV6_UDP_ENCAP_ESPINUDP = 2;
constexpr int32_t MINIOS_LAB_IPV6_UDP_ENCAP_UNSUPPORTED = 3;
constexpr char MINIOS_LAB_IPV6_NAT_T_PAYLOAD[] = "nat-t-esp";
constexpr char MINIOS_LAB_IPV6_NAT_T_IPV6_PAYLOAD[] = "nat-t-ipv6";
constexpr char MINIOS_LAB_IPV6_NAT_T_MAPPING_PAYLOAD[] = "nat-t-mapping";
constexpr uint8_t MINIOS_LAB_IPV6_NAT_T_AUTH_KEY[32] = {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k',
                                                        'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
                                                        'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5'};

bool running_minios() {
    const auto fd = open("/proc/version", O_RDONLY);
    if (fd < 0) {
        return false;
    }
    char buffer[128]{};
    const auto length = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);
    if (length <= 0) {
        return false;
    }
    return strstr(buffer, "-minios") != nullptr;
}

bool write_ipsec_state(const char* text) {
    const auto fd = open(MINIOS_LAB_IPV6_IPSEC_STATE_PATH, O_WRONLY);
    if (fd < 0) {
        return false;
    }
    const auto expected = static_cast<ssize_t>(strlen(text));
    const auto written = write(fd, text, static_cast<size_t>(expected));
    close(fd);
    return written == expected;
}

bool ipsec_state_contains(const char* needle) {
    const auto fd = open(MINIOS_LAB_IPV6_IPSEC_STATE_PATH, O_RDONLY);
    if (fd < 0) {
        return false;
    }
    char buffer[MINIOS_LAB_IPV6_IPSEC_STATE_BYTES]{};
    const auto length = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);
    if (length <= 0) {
        return false;
    }
    return strstr(buffer, needle) != nullptr;
}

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

bool udp_vectors(decltype(STDIN_FILENO) client, decltype(STDIN_FILENO) server) {
    constexpr auto MINIOS_LAB_IPV6_VECTOR_PAIR_COUNT = 2;
    constexpr char MINIOS_LAB_IPV6_VECTOR_NEXT_TEXT[] = "next";
    constexpr char MINIOS_LAB_IPV6_VECTOR_FULL_TEXT[] = "scatter";
    constexpr auto MINIOS_LAB_IPV6_VECTOR_FULL_BYTES = sizeof(MINIOS_LAB_IPV6_VECTOR_FULL_TEXT) - 1;
    constexpr auto MINIOS_LAB_IPV6_VECTOR_HEAD_BYTES = 4;
    char payload[sizeof(MINIOS_LAB_IPV6_VECTOR_FULL_TEXT)]{};
    memcpy(payload, MINIOS_LAB_IPV6_VECTOR_FULL_TEXT, sizeof(payload));
    const iovec parts[] = {{payload, MINIOS_LAB_IPV6_VECTOR_HEAD_BYTES},
                           {payload + MINIOS_LAB_IPV6_VECTOR_HEAD_BYTES,
                            MINIOS_LAB_IPV6_VECTOR_FULL_BYTES - MINIOS_LAB_IPV6_VECTOR_HEAD_BYTES}};
    if (writev(client, parts, MINIOS_LAB_IPV6_VECTOR_PAIR_COUNT) != MINIOS_LAB_IPV6_VECTOR_FULL_BYTES) {
        return false;
    }
    constexpr auto MINIOS_LAB_IPV6_VECTOR_NOWAIT_FLAG = 0x08;
    constexpr auto MINIOS_LAB_IPV6_VECTOR_NEXT_BYTES = sizeof(MINIOS_LAB_IPV6_VECTOR_NEXT_TEXT) - 1;
    char next[sizeof(MINIOS_LAB_IPV6_VECTOR_NEXT_TEXT)]{};
    memcpy(next, MINIOS_LAB_IPV6_VECTOR_NEXT_TEXT, sizeof(next));
    const iovec message{next, MINIOS_LAB_IPV6_VECTOR_NEXT_BYTES};
    if (syscall(SYS_pwritev2, client, &message, 1, -1, 0, MINIOS_LAB_IPV6_VECTOR_NOWAIT_FLAG) !=
        MINIOS_LAB_IPV6_VECTOR_NEXT_BYTES) {
        return false;
    }
    char text[sizeof(MINIOS_LAB_IPV6_VECTOR_FULL_TEXT)]{};
    const iovec target[] = {{text, 1}, {text + 1, sizeof(text) - 1}};
    if (readv(server, target, MINIOS_LAB_IPV6_VECTOR_PAIR_COUNT) != MINIOS_LAB_IPV6_VECTOR_FULL_BYTES) {
        return false;
    }
    if (memcmp(text, MINIOS_LAB_IPV6_VECTOR_FULL_TEXT, sizeof(text))) {
        return false;
    }
    const auto remaining = recv(server, text, sizeof(text), MSG_DONTWAIT);
    if (remaining != MINIOS_LAB_IPV6_VECTOR_NEXT_BYTES || memcmp(text, next, MINIOS_LAB_IPV6_VECTOR_NEXT_BYTES)) {
        return false;
    }
    const auto empty = syscall(SYS_preadv2, server, target, MINIOS_LAB_IPV6_VECTOR_PAIR_COUNT, -1, 0,
                               MINIOS_LAB_IPV6_VECTOR_NOWAIT_FLAG);
    if (empty != -1 || errno != EAGAIN) {
        return false;
    }
    return !(fcntl(server, F_GETFL) & O_NONBLOCK);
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
    if (!udp_vectors(client, server)) {
        close(server);
        close(client);
        constexpr auto MINIOS_LAB_IPV6_UDP_VECTOR_FAILURE = 16;
        return MINIOS_LAB_IPV6_UDP_VECTOR_FAILURE;
    }
    const uint32_t socket_mark = MINIOS_LAB_IPV6_UDP_SOCKET_MARK;
    if (setsockopt(client, SOL_SOCKET, SO_MARK, &socket_mark, sizeof(socket_mark)) != 0) {
        close(server);
        close(client);
        return 12;
    }
    uint32_t observed_mark = 0;
    socklen_t observed_mark_length = sizeof(observed_mark);
    if (getsockopt(client, SOL_SOCKET, SO_MARK, &observed_mark, &observed_mark_length) != 0) {
        close(server);
        close(client);
        return 13;
    }
    if (observed_mark != socket_mark || observed_mark_length != sizeof(observed_mark)) {
        close(server);
        close(client);
        return 13;
    }
    const uint8_t short_mark = 0;
    if (setsockopt(client, SOL_SOCKET, SO_MARK, &short_mark, sizeof(short_mark)) != -1 || errno != EINVAL) {
        close(server);
        close(client);
        return 14;
    }
    close(client);
    close(server);
    return 0;
}

bool wait_receive(int32_t fd, void* buffer, size_t size, int32_t timeout_ms, ssize_t& received) {
    timespec start{};
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        return false;
    }
    constexpr int32_t MINIOS_LAB_IPV6_NS_PER_MS = 1000000LL;
    while (true) {
        received = recvfrom(fd, buffer, size, MSG_DONTWAIT, nullptr, nullptr);
        if (received >= 0) {
            return true;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return false;
        }
        timespec now{};
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            return false;
        }
        const auto elapsed_ms =
            (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / MINIOS_LAB_IPV6_NS_PER_MS;
        if (elapsed_ms >= timeout_ms) {
            return false;
        }
        sched_yield();
    }
}

bool wait_receive_from(int32_t fd, void* buffer, size_t size, int32_t timeout_ms, ssize_t& received,
                       sockaddr_in6& source) {
    timespec start{};
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        return false;
    }
    constexpr int32_t MINIOS_LAB_IPV6_NS_PER_MS = 1000000LL;
    while (true) {
        socklen_t source_length = sizeof(source);
        received = recvfrom(fd, buffer, size, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&source), &source_length);
        if (received >= 0) {
            return source_length == sizeof(source);
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return false;
        }
        timespec now{};
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            return false;
        }
        const auto elapsed_ms =
            (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / MINIOS_LAB_IPV6_NS_PER_MS;
        if (elapsed_ms >= timeout_ms) {
            return false;
        }
        sched_yield();
    }
}

bool wait_receive_ipv4_from(int32_t fd, void* buffer, size_t size, int32_t timeout_ms, ssize_t& received,
                            sockaddr_in& source) {
    timespec start{};
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        return false;
    }
    constexpr int32_t MINIOS_LAB_IPV6_NS_PER_MS = 1000000LL;
    while (true) {
        socklen_t source_length = sizeof(source);
        received = recvfrom(fd, buffer, size, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&source), &source_length);
        if (received >= 0) {
            return source_length == sizeof(source);
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return false;
        }
        timespec now{};
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            return false;
        }
        const auto elapsed_ms =
            (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / MINIOS_LAB_IPV6_NS_PER_MS;
        if (elapsed_ms >= timeout_ms) {
            return false;
        }
        sched_yield();
    }
}

bool send_ipsec_payload(int32_t fd, const sockaddr_in6& echo, const char* payload, void* reply, size_t reply_size,
                        int32_t timeout_ms, ssize_t& received) {
    const auto payload_length = strlen(payload);
    if (sendto(fd, payload, payload_length, 0, reinterpret_cast<const sockaddr*>(&echo), sizeof(echo)) !=
        static_cast<ssize_t>(payload_length)) {
        return false;
    }
    received = 0;
    return wait_receive(fd, reply, reply_size, timeout_ms, received);
}

bool dns_answer_is_echo_address(const uint8_t* data, size_t size, const uint8_t expected[16]) {
    if (size < 12) {
        return false;
    }
    const auto id = (static_cast<uint16_t>(data[0]) << 8) | data[1];
    if (id != 0x1234) {
        return false;
    }
    const auto flags = (static_cast<uint16_t>(data[2]) << 8) | data[3];
    if ((flags & 0x800FU) != 0x8000U) {
        return false;
    }
    const auto qdcount = (static_cast<uint16_t>(data[4]) << 8) | data[5];
    const auto ancount = (static_cast<uint16_t>(data[6]) << 8) | data[7];
    if (qdcount != 1 || ancount == 0) {
        return false;
    }
    size_t offset = 12;
    while (offset < size && data[offset] != 0) {
        const auto label = data[offset];
        if (label == 0 || offset + 1 + label > size) {
            return false;
        }
        offset += 1 + label;
    }
    if (offset + 5 > size) {
        return false;
    }
    offset += 5;
    for (uint16_t answer = 0; answer < ancount; ++answer) {
        if (offset >= size) {
            return false;
        }
        if ((data[offset] & 0xC0) == 0xC0) {
            offset += 2;
        } else {
            while (offset < size && data[offset] != 0) {
                offset += 1 + data[offset];
            }
            ++offset;
        }
        if (offset + 10 > size) {
            return false;
        }
        const auto type = (static_cast<uint16_t>(data[offset]) << 8) | data[offset + 1];
        const auto rdlength = (static_cast<uint16_t>(data[offset + 8]) << 8) | data[offset + 9];
        offset += 10;
        if (offset + rdlength > size) {
            return false;
        }
        if (type == 28 && rdlength == 16) {
            return memcmp(data + offset, expected, 16) == 0;
        }
        offset += rdlength;
    }
    return false;
}

int32_t external() {
    constexpr uint8_t MINIOS_LAB_IPV6_DNS_ADDR_BYTES[] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53};
    constexpr uint8_t MINIOS_LAB_IPV6_ECHO_ADDR_BYTES[] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
    constexpr uint16_t MINIOS_LAB_IPV6_DNS_PORT = 53;
    constexpr uint16_t MINIOS_LAB_IPV6_ECHO_PORT = 5353;
    constexpr int32_t MINIOS_LAB_IPV6_WAIT_MS = 500;
    sockaddr_in6 dns{};
    dns.sin6_family = AF_INET6;
    dns.sin6_port = htons(MINIOS_LAB_IPV6_DNS_PORT);
    memcpy(&dns.sin6_addr, MINIOS_LAB_IPV6_DNS_ADDR_BYTES, 16);
    sockaddr_in6 echo{};
    echo.sin6_family = AF_INET6;
    echo.sin6_port = htons(MINIOS_LAB_IPV6_ECHO_PORT);
    memcpy(&echo.sin6_addr, MINIOS_LAB_IPV6_ECHO_ADDR_BYTES, 16);
    const auto fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        return 1;
    }
    uint8_t query[64]{};
    query[0] = 0x12;
    query[1] = 0x34;
    query[2] = 0x01;
    query[3] = 0x00;
    query[5] = 1;
    size_t offset = 12;
    const char* const labels[] = {"ipv6", "test"};
    for (const auto* label : labels) {
        const auto length = strlen(label);
        query[offset++] = static_cast<uint8_t>(length);
        memcpy(query + offset, label, length);
        offset += length;
    }
    query[offset++] = 0;
    query[offset++] = 0;
    query[offset++] = 28;
    query[offset++] = 0;
    query[offset++] = 1;
    if (sendto(fd, query, offset, 0, reinterpret_cast<sockaddr*>(&dns), sizeof(dns)) != static_cast<ssize_t>(offset)) {
        close(fd);
        return 2;
    }
    uint8_t reply[512]{};
    ssize_t received = 0;
    if (!wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_WAIT_MS, received) ||
        !dns_answer_is_echo_address(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_ECHO_ADDR_BYTES)) {
        close(fd);
        return 3;
    }
    const char payload[] = "ipv6-external";
    if (sendto(fd, payload, sizeof(payload) - 1, 0, reinterpret_cast<sockaddr*>(&echo), sizeof(echo)) !=
        static_cast<ssize_t>(sizeof(payload) - 1)) {
        close(fd);
        return 4;
    }
    sockaddr_in6 source{};
    timespec start{};
    clock_gettime(CLOCK_MONOTONIC, &start);
    bool echoed = false;
    while (true) {
        socklen_t source_length = sizeof(source);
        received =
            recvfrom(fd, reply, sizeof(reply), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&source), &source_length);
        if (received == static_cast<ssize_t>(sizeof(payload) - 1) && memcmp(reply, payload, received) == 0) {
            if (source.sin6_family != AF_INET6 || source.sin6_port != htons(MINIOS_LAB_IPV6_ECHO_PORT)) {
                close(fd);
                return 5;
            }
            if (memcmp(&source.sin6_addr, MINIOS_LAB_IPV6_ECHO_ADDR_BYTES, 16) != 0) {
                close(fd);
                return 5;
            }
            echoed = true;
            break;
        }
        if (received >= 0) {
            break;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            break;
        }
        timespec now{};
        clock_gettime(CLOCK_MONOTONIC, &now);
        const auto elapsed_ms = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000LL;
        if (elapsed_ms >= MINIOS_LAB_IPV6_WAIT_MS) {
            break;
        }
        sched_yield();
    }
    close(fd);
    if (!echoed) {
        return 5;
    }
    constexpr uint8_t MINIOS_LAB_IPV6_TCP_ADDR_BYTES[] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
    constexpr uint16_t MINIOS_LAB_IPV6_TCP_PORT = 5354;
    const auto stream_fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (stream_fd < 0) {
        return 6;
    }
    sockaddr_in6 tcp_peer{};
    tcp_peer.sin6_family = AF_INET6;
    tcp_peer.sin6_port = htons(MINIOS_LAB_IPV6_TCP_PORT);
    memcpy(&tcp_peer.sin6_addr, MINIOS_LAB_IPV6_TCP_ADDR_BYTES, 16);
    if (connect(stream_fd, reinterpret_cast<sockaddr*>(&tcp_peer), sizeof(tcp_peer)) != 0) {
        close(stream_fd);
        return 7;
    }
    const char tcp_payload[] = "tcp6";
    if (send(stream_fd, tcp_payload, sizeof(tcp_payload) - 1, 0) != static_cast<ssize_t>(sizeof(tcp_payload) - 1)) {
        close(stream_fd);
        return 8;
    }
    uint8_t tcp_reply[16]{};
    ssize_t tcp_received = 0;
    if (!wait_receive(stream_fd, tcp_reply, sizeof(tcp_reply), MINIOS_LAB_IPV6_WAIT_MS, tcp_received)) {
        close(stream_fd);
        return 9;
    }
    if (tcp_received != static_cast<ssize_t>(sizeof(tcp_payload) - 1) ||
        memcmp(tcp_reply, tcp_payload, static_cast<size_t>(tcp_received)) != 0) {
        close(stream_fd);
        return 9;
    }
    close(stream_fd);
    return 0;
}

bool ipsec_runtime_stat(const char* name, decltype(UINT64_C(0))& value);

int32_t extensions() {
    // Boot-time forwarding self-tests also use the global SAD. Compare
    // increments from this case's starting point on each MiniOS boot.
    constexpr char MINIOS_LAB_IPV6_STATS_ESP_BAD[] = "esp_bad";
    constexpr char MINIOS_LAB_IPV6_STATS_ESP_REPLAY[] = "esp_replay";
    constexpr char MINIOS_LAB_IPV6_STATS_DROPS[] = "policy_drop";
    constexpr auto MINIOS_LAB_IPV6_STATS_SECOND_EVENT = 2;
    constexpr auto MINIOS_LAB_IPV6_STATS_THIRD_EVENT = 3;
    auto esp_bad = UINT64_C(0);
    auto esp_replay = UINT64_C(0);
    auto drops = UINT64_C(0);
    if (running_minios()) {
        if (!ipsec_runtime_stat(MINIOS_LAB_IPV6_STATS_ESP_BAD, esp_bad) ||
            !ipsec_runtime_stat(MINIOS_LAB_IPV6_STATS_ESP_REPLAY, esp_replay)) {
            return 1;
        }
        if (!ipsec_runtime_stat(MINIOS_LAB_IPV6_STATS_DROPS, drops)) {
            return 1;
        }
    }
    const auto counter_is = [](const char* name, decltype(UINT64_C(0)) expected) {
        auto value = UINT64_C(0);
        return ipsec_runtime_stat(name, value) && value == expected;
    };
    constexpr uint8_t MINIOS_LAB_IPV6_EXT_ECHO_ADDR[] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
    constexpr uint16_t MINIOS_LAB_IPV6_EXT_ECHO_PORT = 5353;
    constexpr int32_t MINIOS_LAB_IPV6_EXT_WAIT_MS = 500;
    const auto fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        return 1;
    }
    sockaddr_in6 echo{};
    echo.sin6_family = AF_INET6;
    echo.sin6_port = htons(MINIOS_LAB_IPV6_EXT_ECHO_PORT);
    memcpy(&echo.sin6_addr, MINIOS_LAB_IPV6_EXT_ECHO_ADDR, 16);
    constexpr char MINIOS_LAB_IPV6_EXT_PAYLOAD[] = "ext-echo";
    if (sendto(fd, MINIOS_LAB_IPV6_EXT_PAYLOAD, sizeof(MINIOS_LAB_IPV6_EXT_PAYLOAD) - 1, 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_EXT_PAYLOAD) - 1)) {
        close(fd);
        return 2;
    }
    uint8_t reply[64]{};
    ssize_t received = 0;
    if (!wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 3;
    }
    if (received != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_EXT_PAYLOAD) - 1)) {
        close(fd);
        return 4;
    }
    if (memcmp(reply, MINIOS_LAB_IPV6_EXT_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 4;
    }
    constexpr char MINIOS_LAB_IPV6_AH_ECHO_PAYLOAD[] = "ah-echo";
    if (sendto(fd, MINIOS_LAB_IPV6_AH_ECHO_PAYLOAD, sizeof(MINIOS_LAB_IPV6_AH_ECHO_PAYLOAD) - 1, 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_AH_ECHO_PAYLOAD) - 1)) {
        close(fd);
        return 5;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 6;
    }
    constexpr char MINIOS_LAB_IPV6_ESP_ECHO_PAYLOAD[] = "esp-echo";
    if (sendto(fd, MINIOS_LAB_IPV6_ESP_ECHO_PAYLOAD, sizeof(MINIOS_LAB_IPV6_ESP_ECHO_PAYLOAD) - 1, 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_ESP_ECHO_PAYLOAD) - 1)) {
        close(fd);
        return 7;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 8;
    }
    if (!running_minios()) {
        close(fd);
        return 0;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_AH_CONFIG)) {
        close(fd);
        return 9;
    }
    if (!ipsec_state_contains("sa ah fd000000000000000000000000001234 11223344")) {
        close(fd);
        return 9;
    }
    if (sendto(fd, MINIOS_LAB_IPV6_IPSEC_AH_PAYLOAD, strlen(MINIOS_LAB_IPV6_IPSEC_AH_PAYLOAD), 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_AH_PAYLOAD))) {
        close(fd);
        return 10;
    }
    received = 0;
    if (!wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 10;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_AH_PAYLOAD))) {
        close(fd);
        return 10;
    }
    if (memcmp(reply, MINIOS_LAB_IPV6_IPSEC_AH_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 10;
    }
    if (sendto(fd, MINIOS_LAB_IPV6_IPSEC_BAD_AH_PAYLOAD, strlen(MINIOS_LAB_IPV6_IPSEC_BAD_AH_PAYLOAD), 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_BAD_AH_PAYLOAD))) {
        close(fd);
        return 11;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 11;
    }
    if (!ipsec_state_contains("ah_bad 2")) {
        close(fd);
        return 11;
    }
    if (sendto(fd, MINIOS_LAB_IPV6_IPSEC_REPLAY_AH_PAYLOAD, strlen(MINIOS_LAB_IPV6_IPSEC_REPLAY_AH_PAYLOAD), 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_REPLAY_AH_PAYLOAD))) {
        close(fd);
        return 11;
    }
    received = 0;
    if (!wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 11;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_REPLAY_AH_PAYLOAD)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_REPLAY_AH_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 11;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_REPLAY_DROP_MS, received)) {
        close(fd);
        return 11;
    }
    if (!ipsec_state_contains("ah_replay 1")) {
        close(fd);
        return 11;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_ESP_CONFIG)) {
        close(fd);
        return 12;
    }
    if (!ipsec_state_contains("sa esp fd000000000000000000000000001234 22334455")) {
        close(fd);
        return 12;
    }
    if (sendto(fd, MINIOS_LAB_IPV6_IPSEC_ESP_PAYLOAD, strlen(MINIOS_LAB_IPV6_IPSEC_ESP_PAYLOAD), 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_ESP_PAYLOAD))) {
        close(fd);
        return 13;
    }
    received = 0;
    if (!wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 13;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_ESP_PAYLOAD))) {
        close(fd);
        return 13;
    }
    if (memcmp(reply, MINIOS_LAB_IPV6_IPSEC_ESP_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 13;
    }
    if (sendto(fd, MINIOS_LAB_IPV6_IPSEC_BAD_ESP_PAYLOAD, strlen(MINIOS_LAB_IPV6_IPSEC_BAD_ESP_PAYLOAD), 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_BAD_ESP_PAYLOAD))) {
        close(fd);
        return 14;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 14;
    }
    if (!counter_is(MINIOS_LAB_IPV6_STATS_ESP_BAD, esp_bad + MINIOS_LAB_IPV6_STATS_SECOND_EVENT)) {
        close(fd);
        return 14;
    }
    if (sendto(fd, MINIOS_LAB_IPV6_IPSEC_REPLAY_ESP_PAYLOAD, strlen(MINIOS_LAB_IPV6_IPSEC_REPLAY_ESP_PAYLOAD), 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_REPLAY_ESP_PAYLOAD))) {
        close(fd);
        return 14;
    }
    received = 0;
    if (!wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 14;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_REPLAY_ESP_PAYLOAD)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_REPLAY_ESP_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 14;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_REPLAY_DROP_MS, received)) {
        close(fd);
        return 14;
    }
    if (!counter_is(MINIOS_LAB_IPV6_STATS_ESP_REPLAY, esp_replay + 1)) {
        close(fd);
        return 14;
    }
    if (!write_ipsec_state("flush\n")) {
        close(fd);
        return 15;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_POLICY_BLOCK_CONFIG)) {
        close(fd);
        return 16;
    }
    if (!ipsec_state_contains("policy out fd000000000000000000000000000001/128 "
                              "fd000000000000000000000000001234/128 17 any 5353 block")) {
        close(fd);
        return 16;
    }
    if (sendto(fd, MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD, strlen(MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD), 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD))) {
        close(fd);
        return 16;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_REPLAY_DROP_MS, received)) {
        close(fd);
        return 17;
    }
    if (!counter_is(MINIOS_LAB_IPV6_STATS_DROPS, drops + 1)) {
        close(fd);
        return 17;
    }
    if (!write_ipsec_state("flush\n")) {
        close(fd);
        return 18;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_AH_CONFIG)) {
        close(fd);
        return 18;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_POLICY_ALLOW_CONFIG)) {
        close(fd);
        return 18;
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 19;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_POLICY_PLAIN_RESPONSE)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_POLICY_PLAIN_RESPONSE, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 19;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_POLICY_DEL_ALLOW_CONFIG)) {
        close(fd);
        return 20;
    }
    if (ipsec_state_contains("policy out fd000000000000000000000000000001/128 "
                             "fd000000000000000000000000001234/128 17 any 5353 allow")) {
        close(fd);
        return 20;
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 20;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_POLICY_IPSEC_RESPONSE)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_POLICY_IPSEC_RESPONSE, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 20;
    }
    if (!write_ipsec_state("flush\n")) {
        close(fd);
        return 21;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_AH_CONFIG)) {
        close(fd);
        return 21;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_POLICY_OUT_AH_CONFIG)) {
        close(fd);
        return 21;
    }
    if (!ipsec_state_contains("policy out fd000000000000000000000000000001/128 "
                              "fd000000000000000000000000001234/128 17 any 5353 ipsec ah")) {
        close(fd);
        return 21;
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 22;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_POLICY_IPSEC_RESPONSE)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_POLICY_IPSEC_RESPONSE, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 22;
    }
    if (!write_ipsec_state("flush\n")) {
        close(fd);
        return 23;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_POLICY_OUT_AH_CONFIG)) {
        close(fd);
        return 23;
    }
    if (sendto(fd, MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD, strlen(MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD), 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD))) {
        close(fd);
        return 23;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_REPLAY_DROP_MS, received)) {
        close(fd);
        return 24;
    }
    if (!counter_is(MINIOS_LAB_IPV6_STATS_DROPS, drops + MINIOS_LAB_IPV6_STATS_SECOND_EVENT)) {
        close(fd);
        return 24;
    }
    if (!write_ipsec_state("flush\n")) {
        close(fd);
        return 25;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_AH_CONFIG)) {
        close(fd);
        return 25;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_POLICY_ALLOW_CONFIG)) {
        close(fd);
        return 25;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_POLICY_IN_AH_CONFIG)) {
        close(fd);
        return 25;
    }
    if (sendto(fd, MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD, strlen(MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD), 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD))) {
        close(fd);
        return 25;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_REPLAY_DROP_MS, received)) {
        close(fd);
        return 26;
    }
    if (!counter_is(MINIOS_LAB_IPV6_STATS_DROPS, drops + MINIOS_LAB_IPV6_STATS_THIRD_EVENT)) {
        close(fd);
        return 26;
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_AH_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 27;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_AH_PAYLOAD)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_AH_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 27;
    }
    if (!counter_is(MINIOS_LAB_IPV6_STATS_DROPS, drops + MINIOS_LAB_IPV6_STATS_THIRD_EVENT)) {
        close(fd);
        return 27;
    }
    if (!write_ipsec_state("flush\n")) {
        close(fd);
        return 28;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_TUNNEL_AH_CONFIG)) {
        close(fd);
        return 29;
    }
    if (!ipsec_state_contains("tunnel fd000000000000000000000000000001 fd000000000000000000000000001234")) {
        close(fd);
        return 29;
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_TUNNEL_AH_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 30;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_TUNNEL_AH_PAYLOAD)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_TUNNEL_AH_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 30;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_TUNNEL_ESP_CONFIG)) {
        close(fd);
        return 31;
    }
    if (!ipsec_state_contains("sa esp fd000000000000000000000000001234 22334455")) {
        close(fd);
        return 31;
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_TUNNEL_ESP_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 32;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_TUNNEL_ESP_PAYLOAD)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_TUNNEL_ESP_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 32;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_ESN_AH_CONFIG)) {
        close(fd);
        return 34;
    }
    if (!ipsec_state_contains("sa ah fd000000000000000000000000001234 11223344 auth_bits 128 crypt_bits 0 esn")) {
        close(fd);
        return 34;
    }
    for (int32_t step = 0; step < MINIOS_LAB_IPV6_IPSEC_ESN_STEPS; ++step) {
        if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_ESN_AH_PAYLOAD, reply, sizeof(reply),
                                MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
            close(fd);
            return 35;
        }
        if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_ESN_AH_PAYLOAD)) ||
            memcmp(reply, MINIOS_LAB_IPV6_IPSEC_ESN_AH_PAYLOAD, static_cast<size_t>(received)) != 0) {
            close(fd);
            return 35;
        }
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_ESN_REPLAY_AH_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 36;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_ESN_REPLAY_AH_PAYLOAD)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_ESN_REPLAY_AH_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 36;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_REPLAY_DROP_MS, received)) {
        close(fd);
        return 36;
    }
    if (!ipsec_state_contains("ah_replay 2")) {
        close(fd);
        return 36;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_ESN_ESP_CONFIG)) {
        close(fd);
        return 37;
    }
    if (!ipsec_state_contains("sa esp fd000000000000000000000000001234 22334455 auth_bits 128 crypt_bits 128 esn")) {
        close(fd);
        return 37;
    }
    for (int32_t step = 0; step < MINIOS_LAB_IPV6_IPSEC_ESN_STEPS; ++step) {
        if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_ESN_ESP_PAYLOAD, reply, sizeof(reply),
                                MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
            close(fd);
            return 38;
        }
        if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_ESN_ESP_PAYLOAD)) ||
            memcmp(reply, MINIOS_LAB_IPV6_IPSEC_ESN_ESP_PAYLOAD, static_cast<size_t>(received)) != 0) {
            close(fd);
            return 38;
        }
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_ESN_REPLAY_ESP_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 39;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_ESN_REPLAY_ESP_PAYLOAD)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_ESN_REPLAY_ESP_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 39;
    }
    received = 0;
    if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_REPLAY_DROP_MS, received)) {
        close(fd);
        return 39;
    }
    if (!counter_is(MINIOS_LAB_IPV6_STATS_ESP_REPLAY, esp_replay + MINIOS_LAB_IPV6_STATS_SECOND_EVENT)) {
        close(fd);
        return 39;
    }
    if (!write_ipsec_state("flush\n")) {
        close(fd);
        return 40;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_ALG_OUT_CONFIG)) {
        close(fd);
        return 41;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_ALG_IN_CONFIG)) {
        close(fd);
        return 41;
    }
    if (!ipsec_state_contains("sa esp fd000000000000000000000000001234 22334456 auth_bits 256 crypt_bits 256")) {
        close(fd);
        return 41;
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_ALG_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 42;
    }
    const auto strong_length = strlen(MINIOS_LAB_IPV6_IPSEC_ALG_PAYLOAD);
    if (received != static_cast<ssize_t>(strong_length) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_ALG_PAYLOAD, strong_length) != 0) {
        close(fd);
        return 43;
    }
    if (!write_ipsec_state("flush\n")) {
        close(fd);
        return 44;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_ALG_MEDIUM_OUT_CONFIG)) {
        close(fd);
        return 45;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_ALG_MEDIUM_IN_CONFIG)) {
        close(fd);
        return 45;
    }
    if (!ipsec_state_contains("sa esp fd000000000000000000000000001234 22334457 auth_bits 192 crypt_bits 192")) {
        close(fd);
        return 45;
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_ALG_MEDIUM_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 46;
    }
    const auto medium_length = strlen(MINIOS_LAB_IPV6_IPSEC_ALG_MEDIUM_PAYLOAD);
    if (received != static_cast<ssize_t>(medium_length) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_ALG_MEDIUM_PAYLOAD, medium_length) != 0) {
        close(fd);
        return 47;
    }
    if (!write_ipsec_state("flush\n")) {
        close(fd);
        return 48;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_AH_CONFIG)) {
        close(fd);
        return 49;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_POLICY_FWD_BLOCK_CONFIG)) {
        close(fd);
        return 49;
    }
    if (!ipsec_state_contains("policy fwd fd000000000000000000000000000001/128 "
                              "fd000000000000000000000000001234/128 17 any 5353 block")) {
        close(fd);
        return 49;
    }
    if (!send_ipsec_payload(fd, echo, MINIOS_LAB_IPV6_IPSEC_POLICY_PROBE_PAYLOAD, reply, sizeof(reply),
                            MINIOS_LAB_IPV6_EXT_WAIT_MS, received)) {
        close(fd);
        return 50;
    }
    if (received != static_cast<ssize_t>(strlen(MINIOS_LAB_IPV6_IPSEC_POLICY_IPSEC_RESPONSE)) ||
        memcmp(reply, MINIOS_LAB_IPV6_IPSEC_POLICY_IPSEC_RESPONSE, static_cast<size_t>(received)) != 0) {
        close(fd);
        return 50;
    }
    if (!write_ipsec_state(MINIOS_LAB_IPV6_IPSEC_POLICY_FWD_DEL_CONFIG)) {
        close(fd);
        return 51;
    }
    if (ipsec_state_contains("policy fwd ")) {
        close(fd);
        return 51;
    }
    if (!write_ipsec_state("policy add out fd000000000000000000000000000001/128 "
                           "fd000000000000000000000000001234/128 17 any 5357 ipsec esp,ah:tunnel\n")) {
        close(fd);
        return 52;
    }
    if (!ipsec_state_contains("policy out fd000000000000000000000000000001/128 "
                              "fd000000000000000000000000001234/128 17 any 5357 ipsec esp,ah:tunnel")) {
        close(fd);
        return 52;
    }
    if (!write_ipsec_state("policy add in fd000000000000000000000000001234/128 "
                           "fd000000000000000000000000000001/128 17 any 5358 ipsec ah tunnel\n")) {
        close(fd);
        return 53;
    }
    if (!ipsec_state_contains("policy in fd000000000000000000000000001234/128 "
                              "fd000000000000000000000000000001/128 17 any 5358 ipsec ah tunnel")) {
        close(fd);
        return 53;
    }
    if (!write_ipsec_state("policy del out fd000000000000000000000000000001/128 "
                           "fd000000000000000000000000001234/128 17 any 5357 ipsec esp,ah:tunnel\n") ||
        !write_ipsec_state("policy del in fd000000000000000000000000001234/128 "
                           "fd000000000000000000000000000001/128 17 any 5358 ipsec ah tunnel\n")) {
        close(fd);
        return 54;
    }
    if (ipsec_state_contains("policy out fd000000000000000000000000000001/128 "
                             "fd000000000000000000000000001234/128 17 any 5357 ") ||
        ipsec_state_contains("policy in fd000000000000000000000000001234/128 "
                             "fd000000000000000000000000000001/128 17 any 5358 ")) {
        close(fd);
        return 55;
    }
    if (!write_ipsec_state("flush\n")) {
        close(fd);
        return 56;
    }
    close(fd);
    return 0;
}

int32_t fragments() {
    constexpr uint8_t MINIOS_LAB_IPV6_FRAG_ECHO_ADDR[] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
    constexpr uint16_t MINIOS_LAB_IPV6_FRAG_ECHO_PORT = 5353;
    constexpr int32_t MINIOS_LAB_IPV6_FRAG_WAIT_MS = 500;
    constexpr char MINIOS_LAB_IPV6_FRAG_PAYLOAD[] = "fragmented-echo";
    const auto fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        return 1;
    }
    sockaddr_in6 echo{};
    echo.sin6_family = AF_INET6;
    echo.sin6_port = htons(MINIOS_LAB_IPV6_FRAG_ECHO_PORT);
    memcpy(&echo.sin6_addr, MINIOS_LAB_IPV6_FRAG_ECHO_ADDR, 16);
    if (sendto(fd, MINIOS_LAB_IPV6_FRAG_PAYLOAD, sizeof(MINIOS_LAB_IPV6_FRAG_PAYLOAD) - 1, 0,
               reinterpret_cast<sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_FRAG_PAYLOAD) - 1)) {
        close(fd);
        return 2;
    }
    uint8_t reply[64]{};
    ssize_t received = 0;
    if (!wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_FRAG_WAIT_MS, received)) {
        close(fd);
        return 3;
    }
    close(fd);
    if (received != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_FRAG_PAYLOAD) - 1)) {
        return 4;
    }
    if (memcmp(reply, MINIOS_LAB_IPV6_FRAG_PAYLOAD, static_cast<size_t>(received)) != 0) {
        return 4;
    }
    return 0;
}

bool ipv6_control_reply(const uint8_t address[16], uint16_t port, const char* request, const char* expected,
                        int32_t timeout_ms);
bool ipv6_mld_wait_state(const uint8_t address[16], uint16_t port, const char* request, const char* expected,
                         int32_t attempts);
bool ipv6_mld_query_absent(const uint8_t address[16], uint16_t port, int32_t duration_ms);

int32_t multicast() {
    constexpr uint8_t MINIOS_LAB_IPV6_MCAST_GROUP[] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
    constexpr uint8_t MINIOS_LAB_IPV6_MCAST_UNICAST[] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    constexpr uint8_t MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR[] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0xde};
    constexpr uint16_t MINIOS_LAB_IPV6_MCAST_LOCAL_PORT = 54546;
    constexpr uint16_t MINIOS_LAB_IPV6_MCAST_ECHO_PORT = 54545;
    constexpr uint16_t MINIOS_LAB_IPV6_MCAST_CONTROL_PORT = 5355;
    constexpr int32_t MINIOS_LAB_IPV6_MCAST_WAIT_MS = 500;
    constexpr int32_t MINIOS_LAB_IPV6_MCAST_DROP_MS = 200;
    constexpr uint32_t MINIOS_LAB_IPV6_MCAST_DEFAULT_IFINDEX = 2;
    constexpr uint32_t MINIOS_LAB_IPV6_MCAST_BAD_IFINDEX = 99;
    auto ifindex = if_nametoindex("eth0");
    if (!ifindex) {
        ifindex = MINIOS_LAB_IPV6_MCAST_DEFAULT_IFINDEX;
    }
    const auto rx = socket(AF_INET6, SOCK_DGRAM, 0);
    if (rx < 0) {
        return 1;
    }
    int32_t loop = -1;
    socklen_t optlen = sizeof(loop);
    if (getsockopt(rx, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, &optlen) != 0 || loop != 1) {
        close(rx);
        return 2;
    }
    loop = 0;
    if (setsockopt(rx, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof(loop)) != 0) {
        close(rx);
        return 3;
    }
    optlen = sizeof(loop);
    if (getsockopt(rx, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, &optlen) != 0 || loop != 0) {
        close(rx);
        return 4;
    }
    loop = 1;
    if (setsockopt(rx, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof(loop)) != 0) {
        close(rx);
        return 5;
    }
    int32_t hops = -1;
    optlen = sizeof(hops);
    if (getsockopt(rx, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, &optlen) != 0 || hops != 1) {
        close(rx);
        return 6;
    }
    hops = 2;
    if (setsockopt(rx, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)) != 0) {
        close(rx);
        return 7;
    }
    optlen = sizeof(hops);
    if (getsockopt(rx, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, &optlen) != 0 || hops != 2) {
        close(rx);
        return 8;
    }
    ipv6_mreq join{};
    memcpy(&join.ipv6mr_multiaddr, MINIOS_LAB_IPV6_MCAST_GROUP, 16);
    join.ipv6mr_interface = ifindex;
    if (setsockopt(rx, IPPROTO_IPV6, IPV6_JOIN_GROUP, &join, sizeof(join)) != 0) {
        close(rx);
        return 9;
    }
    if (setsockopt(rx, IPPROTO_IPV6, IPV6_JOIN_GROUP, &join, sizeof(join)) != -1 || errno != EADDRINUSE) {
        close(rx);
        return 10;
    }
    auto invalid = join;
    memcpy(&invalid.ipv6mr_multiaddr, MINIOS_LAB_IPV6_MCAST_UNICAST, 16);
    if (setsockopt(rx, IPPROTO_IPV6, IPV6_JOIN_GROUP, &invalid, sizeof(invalid)) != -1 || errno != EINVAL) {
        close(rx);
        return 11;
    }
    invalid = join;
    invalid.ipv6mr_interface = MINIOS_LAB_IPV6_MCAST_BAD_IFINDEX;
    if (setsockopt(rx, IPPROTO_IPV6, IPV6_JOIN_GROUP, &invalid, sizeof(invalid)) != -1 || errno != ENODEV) {
        close(rx);
        return 12;
    }
    sockaddr_in6 rx_addr{};
    rx_addr.sin6_family = AF_INET6;
    rx_addr.sin6_port = htons(MINIOS_LAB_IPV6_MCAST_LOCAL_PORT);
    rx_addr.sin6_addr = in6addr_any;
    if (bind(rx, reinterpret_cast<sockaddr*>(&rx_addr), sizeof(rx_addr)) != 0) {
        close(rx);
        return 13;
    }
    const auto tx = socket(AF_INET6, SOCK_DGRAM, 0);
    if (tx < 0) {
        close(rx);
        return 14;
    }
    const auto interface_index = static_cast<uint32_t>(ifindex);
    if (setsockopt(tx, IPPROTO_IPV6, IPV6_MULTICAST_IF, &interface_index, sizeof(interface_index)) != 0) {
        close(tx);
        close(rx);
        return 15;
    }
    sockaddr_in6 group{};
    group.sin6_family = AF_INET6;
    group.sin6_port = htons(MINIOS_LAB_IPV6_MCAST_LOCAL_PORT);
    memcpy(&group.sin6_addr, MINIOS_LAB_IPV6_MCAST_GROUP, 16);
    constexpr char MINIOS_LAB_IPV6_MCAST_LOCAL_PAYLOAD[] = "local-mcast";
    constexpr auto MINIOS_LAB_IPV6_MCAST_ZERO_HOPS_ERROR = 116;
    hops = 0;
    if (setsockopt(tx, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)) != 0) {
        close(tx);
        close(rx);
        return MINIOS_LAB_IPV6_MCAST_ZERO_HOPS_ERROR;
    }
    if (sendto(tx, MINIOS_LAB_IPV6_MCAST_LOCAL_PAYLOAD, sizeof(MINIOS_LAB_IPV6_MCAST_LOCAL_PAYLOAD) - 1, 0,
               reinterpret_cast<sockaddr*>(&group),
               sizeof(group)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_MCAST_LOCAL_PAYLOAD) - 1)) {
        close(tx);
        close(rx);
        return 16;
    }
    uint8_t reply[64]{};
    ssize_t received = 0;
    if (!wait_receive(rx, reply, sizeof(reply), MINIOS_LAB_IPV6_MCAST_WAIT_MS, received)) {
        close(tx);
        close(rx);
        return 17;
    }
    if (received != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_MCAST_LOCAL_PAYLOAD) - 1)) {
        close(tx);
        close(rx);
        return 18;
    }
    if (memcmp(reply, MINIOS_LAB_IPV6_MCAST_LOCAL_PAYLOAD, static_cast<size_t>(received)) != 0) {
        close(tx);
        close(rx);
        return 18;
    }
    if (setsockopt(rx, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &join, sizeof(join)) != 0) {
        close(tx);
        close(rx);
        return 31;
    }
    hops = 1;
    if (setsockopt(tx, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)) != 0) {
        close(tx);
        close(rx);
        return MINIOS_LAB_IPV6_MCAST_ZERO_HOPS_ERROR;
    }
    const auto echo_rx = socket(AF_INET6, SOCK_DGRAM, 0);
    if (echo_rx < 0) {
        close(tx);
        close(rx);
        return 19;
    }
    if (setsockopt(echo_rx, IPPROTO_IPV6, IPV6_JOIN_GROUP, &join, sizeof(join)) != 0) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 20;
    }
    sockaddr_in6 echo_addr{};
    echo_addr.sin6_family = AF_INET6;
    echo_addr.sin6_port = htons(MINIOS_LAB_IPV6_MCAST_ECHO_PORT);
    echo_addr.sin6_addr = in6addr_any;
    if (bind(echo_rx, reinterpret_cast<sockaddr*>(&echo_addr), sizeof(echo_addr)) != 0) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 21;
    }
    loop = 0;
    if (setsockopt(tx, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof(loop)) != 0) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 22;
    }
    group.sin6_port = htons(MINIOS_LAB_IPV6_MCAST_ECHO_PORT);
    constexpr char MINIOS_LAB_IPV6_MCAST_REQUEST[] = "mcast-req";
    if (sendto(tx, MINIOS_LAB_IPV6_MCAST_REQUEST, sizeof(MINIOS_LAB_IPV6_MCAST_REQUEST) - 1, 0,
               reinterpret_cast<sockaddr*>(&group),
               sizeof(group)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_MCAST_REQUEST) - 1)) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 23;
    }
    sockaddr_in6 source{};
    if (!wait_receive_from(echo_rx, reply, sizeof(reply), MINIOS_LAB_IPV6_MCAST_WAIT_MS, received, source)) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 24;
    }
    constexpr char MINIOS_LAB_IPV6_MCAST_RESPONSE[] = "mcast-echo";
    if (received != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_MCAST_RESPONSE) - 1)) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 25;
    }
    if (memcmp(reply, MINIOS_LAB_IPV6_MCAST_RESPONSE, static_cast<size_t>(received)) != 0) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 25;
    }
    if (source.sin6_family != AF_INET6 || source.sin6_port != htons(MINIOS_LAB_IPV6_MCAST_ECHO_PORT)) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 26;
    }
    if (setsockopt(echo_rx, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &join, sizeof(join)) != 0) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 27;
    }
    if (setsockopt(echo_rx, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &join, sizeof(join)) != -1 || errno != EADDRNOTAVAIL) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 28;
    }
    if (sendto(tx, MINIOS_LAB_IPV6_MCAST_REQUEST, sizeof(MINIOS_LAB_IPV6_MCAST_REQUEST) - 1, 0,
               reinterpret_cast<sockaddr*>(&group),
               sizeof(group)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_MCAST_REQUEST) - 1)) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 29;
    }
    if (wait_receive(echo_rx, reply, sizeof(reply), MINIOS_LAB_IPV6_MCAST_DROP_MS, received)) {
        close(echo_rx);
        close(tx);
        close(rx);
        return 30;
    }
    close(echo_rx);
    close(tx);
    close(rx);
    constexpr uint8_t MINIOS_LAB_IPV6_MCAST_MLD_GROUP[] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x56, 0x78};
    constexpr int32_t MINIOS_LAB_IPV6_MCAST_MLD_JOIN_ATTEMPTS = 30;
    const auto mld_rx = socket(AF_INET6, SOCK_DGRAM, 0);
    if (mld_rx < 0) {
        return 36;
    }
    ipv6_mreq mld_join{};
    memcpy(&mld_join.ipv6mr_multiaddr, MINIOS_LAB_IPV6_MCAST_MLD_GROUP, 16);
    mld_join.ipv6mr_interface = ifindex;
    if (setsockopt(mld_rx, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mld_join, sizeof(mld_join)) != 0) {
        close(mld_rx);
        return 37;
    }
    if (!ipv6_mld_wait_state(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT, "mld-active",
                             "mld-yes", MINIOS_LAB_IPV6_MCAST_MLD_JOIN_ATTEMPTS)) {
        close(mld_rx);
        return 38;
    }
    if (!ipv6_control_reply(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT, "mld-query",
                            "mld-sent", 500)) {
        close(mld_rx);
        return 39;
    }
    if (!ipv6_mld_wait_state(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT, "mld-query-status",
                             "mld-query-yes", MINIOS_LAB_IPV6_MCAST_MLD_JOIN_ATTEMPTS)) {
        close(mld_rx);
        return 40;
    }
    if (setsockopt(mld_rx, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &mld_join, sizeof(mld_join)) != 0) {
        close(mld_rx);
        return 41;
    }
    if (!ipv6_mld_wait_state(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT, "mld-active",
                             "mld-no", MINIOS_LAB_IPV6_MCAST_MLD_JOIN_ATTEMPTS)) {
        close(mld_rx);
        return 42;
    }
    if (!ipv6_control_reply(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT, "mld-query",
                            "mld-sent", 500)) {
        close(mld_rx);
        return 43;
    }
    if (!ipv6_mld_query_absent(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT, 1000)) {
        close(mld_rx);
        return 44;
    }
    constexpr uint8_t MINIOS_LAB_IPV6_MCAST_REPORT_GROUP[] = {0xff, 0x02, 0, 0, 0, 0, 0,    0,
                                                              0,    0,    0, 0, 0, 0, 0x89, 0xab};
    struct LabSourceReportRequest {
        uint32_t interface_index;
        uint32_t reserved;
        uint8_t group[128];
        uint8_t source[128];
    };
    static_assert(sizeof(LabSourceReportRequest) == 264);
    const auto report_socket = socket(AF_INET6, SOCK_DGRAM, 0);
    if (report_socket < 0) {
        close(mld_rx);
        return 45;
    }
    if (!ipv6_control_reply(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT, "mld-source-reset",
                            "mld-source-reset-ok", 500)) {
        close(report_socket);
        close(mld_rx);
        return 45;
    }
    LabSourceReportRequest report_request{};
    report_request.interface_index = static_cast<uint32_t>(ifindex);
    const uint16_t report_family = AF_INET6;
    memcpy(report_request.group, &report_family, sizeof(report_family));
    memcpy(report_request.group + 8, MINIOS_LAB_IPV6_MCAST_REPORT_GROUP, 16);
    memcpy(report_request.source, &report_family, sizeof(report_family));
    memcpy(report_request.source + 8, MINIOS_LAB_IPV6_MCAST_UNICAST, 16);
    if (setsockopt(report_socket, IPPROTO_IPV6, 46, &report_request, sizeof(report_request)) != 0) {
        close(report_socket);
        close(mld_rx);
        return 45;
    }
    if (!ipv6_mld_wait_state(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT,
                             "mld-source-join-status", "mld-source-join-yes",
                             MINIOS_LAB_IPV6_MCAST_MLD_JOIN_ATTEMPTS)) {
        close(report_socket);
        close(mld_rx);
        return 45;
    }
    close(report_socket);
    constexpr uint8_t MINIOS_LAB_IPV6_MCAST_MLD_V1_GROUP[] = {0xff, 0x02, 0, 0, 0, 0, 0,    0,
                                                              0,    0,    0, 0, 0, 0, 0x9a, 0xbc};
    if (setsockopt(mld_rx, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mld_join, sizeof(mld_join)) != 0) {
        close(mld_rx);
        return 45;
    }
    if (!ipv6_mld_wait_state(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT, "mld-active",
                             "mld-yes", MINIOS_LAB_IPV6_MCAST_MLD_JOIN_ATTEMPTS)) {
        close(mld_rx);
        return 45;
    }
    bool v1_query_answered = false;
    for (int32_t attempt = 0; attempt < 3; ++attempt) {
        if (!ipv6_control_reply(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT, "mld-v1-query",
                                "mld-v1-sent", 500)) {
            close(mld_rx);
            return 46;
        }
        if (ipv6_mld_wait_state(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT,
                                "mld-v1-query-status", "mld-v1-query-yes", MINIOS_LAB_IPV6_MCAST_MLD_JOIN_ATTEMPTS)) {
            v1_query_answered = true;
            break;
        }
    }
    if (!v1_query_answered) {
        close(mld_rx);
        return 46;
    }
    ipv6_mreq v1_join{};
    memcpy(&v1_join.ipv6mr_multiaddr, MINIOS_LAB_IPV6_MCAST_MLD_V1_GROUP, 16);
    v1_join.ipv6mr_interface = ifindex;
    if (setsockopt(mld_rx, IPPROTO_IPV6, IPV6_JOIN_GROUP, &v1_join, sizeof(v1_join)) != 0) {
        close(mld_rx);
        return 47;
    }
    if (!ipv6_mld_wait_state(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT,
                             "mld-v1-join-status", "mld-v1-join-yes", MINIOS_LAB_IPV6_MCAST_MLD_JOIN_ATTEMPTS)) {
        close(mld_rx);
        return 47;
    }
    if (setsockopt(mld_rx, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &v1_join, sizeof(v1_join)) != 0) {
        close(mld_rx);
        return 48;
    }
    if (setsockopt(mld_rx, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &mld_join, sizeof(mld_join)) != 0) {
        close(mld_rx);
        return 49;
    }
    if (!ipv6_mld_wait_state(MINIOS_LAB_IPV6_MCAST_CONTROL_ADDR, MINIOS_LAB_IPV6_MCAST_CONTROL_PORT, "mld-active",
                             "mld-no", MINIOS_LAB_IPV6_MCAST_MLD_JOIN_ATTEMPTS)) {
        close(mld_rx);
        return 49;
    }
    constexpr uint8_t MINIOS_LAB_IPV6_MCAST_SSM_GROUP[] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x89, 0xab};
    constexpr uint8_t MINIOS_LAB_IPV6_MCAST_SSM_OTHER_SOURCE[] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    constexpr uint16_t MINIOS_LAB_IPV6_MCAST_SSM_PORT = 54547;
    constexpr uint32_t MINIOS_LAB_IPV6_MCAST_JOIN_SOURCE_GROUP = 46;
    constexpr uint32_t MINIOS_LAB_IPV6_MCAST_LEAVE_SOURCE_GROUP = 47;
    struct LabGroupSourceRequest {
        uint32_t interface_index;
        uint32_t reserved;
        uint8_t group[128];
        uint8_t source[128];
    };
    static_assert(sizeof(LabGroupSourceRequest) == 264);
    auto fill_source_request = [&](LabGroupSourceRequest& request, const uint8_t group[16], const uint8_t source[16]) {
        request = {};
        request.interface_index = static_cast<uint32_t>(ifindex);
        const uint16_t family = AF_INET6;
        memcpy(request.group, &family, sizeof(family));
        memcpy(request.group + 8, group, 16);
        memcpy(request.source, &family, sizeof(family));
        memcpy(request.source + 8, source, 16);
    };
    const auto ssm_rx = socket(AF_INET6, SOCK_DGRAM, 0);
    const auto ssm_bad = socket(AF_INET6, SOCK_DGRAM, 0);
    const auto ssm_tx = socket(AF_INET6, SOCK_DGRAM, 0);
    if (ssm_rx < 0) {
        close(mld_rx);
        return 51;
    }
    if (ssm_bad < 0) {
        close(ssm_rx);
        close(mld_rx);
        return 51;
    }
    if (ssm_tx < 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(mld_rx);
        return 51;
    }
    int32_t reuse = 1;
    if (setsockopt(ssm_rx, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0 ||
        setsockopt(ssm_bad, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 52;
    }
    sockaddr_in6 ssm_addr{};
    ssm_addr.sin6_family = AF_INET6;
    ssm_addr.sin6_port = htons(MINIOS_LAB_IPV6_MCAST_SSM_PORT);
    ssm_addr.sin6_addr = in6addr_any;
    if (bind(ssm_rx, reinterpret_cast<sockaddr*>(&ssm_addr), sizeof(ssm_addr)) != 0 ||
        bind(ssm_bad, reinterpret_cast<sockaddr*>(&ssm_addr), sizeof(ssm_addr)) != 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 53;
    }
    LabGroupSourceRequest source_request{};
    fill_source_request(source_request, MINIOS_LAB_IPV6_MCAST_SSM_GROUP, MINIOS_LAB_IPV6_MCAST_UNICAST);
    if (setsockopt(ssm_rx, IPPROTO_IPV6, MINIOS_LAB_IPV6_MCAST_JOIN_SOURCE_GROUP, &source_request,
                   sizeof(source_request)) != 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 54;
    }
    fill_source_request(source_request, MINIOS_LAB_IPV6_MCAST_SSM_GROUP, MINIOS_LAB_IPV6_MCAST_SSM_OTHER_SOURCE);
    if (setsockopt(ssm_bad, IPPROTO_IPV6, MINIOS_LAB_IPV6_MCAST_JOIN_SOURCE_GROUP, &source_request,
                   sizeof(source_request)) != 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 55;
    }
    sockaddr_in6 local_source{};
    local_source.sin6_family = AF_INET6;
    memcpy(&local_source.sin6_addr, MINIOS_LAB_IPV6_MCAST_UNICAST, 16);
    if (bind(ssm_tx, reinterpret_cast<sockaddr*>(&local_source), sizeof(local_source)) != 0 ||
        setsockopt(ssm_tx, IPPROTO_IPV6, IPV6_MULTICAST_IF, &interface_index, sizeof(interface_index)) != 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 56;
    }
    sockaddr_in6 ssm_destination{};
    ssm_destination.sin6_family = AF_INET6;
    ssm_destination.sin6_port = htons(MINIOS_LAB_IPV6_MCAST_SSM_PORT);
    memcpy(&ssm_destination.sin6_addr, MINIOS_LAB_IPV6_MCAST_SSM_GROUP, 16);
    constexpr char MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD[] = "ssm-filter";
    if (sendto(ssm_tx, MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD, sizeof(MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD) - 1, 0,
               reinterpret_cast<sockaddr*>(&ssm_destination),
               sizeof(ssm_destination)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD) - 1)) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 57;
    }
    uint8_t ssm_reply[64]{};
    ssize_t ssm_received = 0;
    if (!wait_receive(ssm_rx, ssm_reply, sizeof(ssm_reply), MINIOS_LAB_IPV6_MCAST_WAIT_MS, ssm_received)) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 58;
    }
    if (ssm_received != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD) - 1)) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 58;
    }
    if (memcmp(ssm_reply, MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD, static_cast<size_t>(ssm_received)) != 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 58;
    }
    if (wait_receive(ssm_bad, ssm_reply, sizeof(ssm_reply), MINIOS_LAB_IPV6_MCAST_DROP_MS, ssm_received)) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 59;
    }
    fill_source_request(source_request, MINIOS_LAB_IPV6_MCAST_SSM_GROUP, MINIOS_LAB_IPV6_MCAST_UNICAST);
    if (setsockopt(ssm_rx, IPPROTO_IPV6, MINIOS_LAB_IPV6_MCAST_LEAVE_SOURCE_GROUP, &source_request,
                   sizeof(source_request)) != 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 60;
    }
    if (sendto(ssm_tx, MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD, sizeof(MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD) - 1, 0,
               reinterpret_cast<sockaddr*>(&ssm_destination),
               sizeof(ssm_destination)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD) - 1)) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 61;
    }
    if (wait_receive(ssm_rx, ssm_reply, sizeof(ssm_reply), MINIOS_LAB_IPV6_MCAST_DROP_MS, ssm_received)) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 62;
    }
    constexpr uint8_t MINIOS_LAB_IPV6_MCAST_BLOCK_GROUP[] = {0xff, 0x02, 0, 0, 0, 0, 0,    0,
                                                             0,    0,    0, 0, 0, 0, 0x89, 0xac};
    ipv6_mreq block_join{};
    memcpy(&block_join.ipv6mr_multiaddr, MINIOS_LAB_IPV6_MCAST_BLOCK_GROUP, 16);
    block_join.ipv6mr_interface = ifindex;
    if (setsockopt(ssm_rx, IPPROTO_IPV6, IPV6_JOIN_GROUP, &block_join, sizeof(block_join)) != 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 63;
    }
    constexpr uint32_t MINIOS_LAB_IPV6_MCAST_BLOCK_SOURCE = 43;
    constexpr uint32_t MINIOS_LAB_IPV6_MCAST_UNBLOCK_SOURCE = 44;
    constexpr uint64_t MINIOS_LAB_IPV6_MCAST_MSFILTER = 48;
    fill_source_request(source_request, MINIOS_LAB_IPV6_MCAST_BLOCK_GROUP, MINIOS_LAB_IPV6_MCAST_UNICAST);
    if (setsockopt(ssm_rx, IPPROTO_IPV6, MINIOS_LAB_IPV6_MCAST_BLOCK_SOURCE, &source_request, sizeof(source_request)) !=
        0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 64;
    }
    memcpy(&ssm_destination.sin6_addr, MINIOS_LAB_IPV6_MCAST_BLOCK_GROUP, 16);
    if (sendto(ssm_tx, MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD, sizeof(MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD) - 1, 0,
               reinterpret_cast<sockaddr*>(&ssm_destination),
               sizeof(ssm_destination)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD) - 1)) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 65;
    }
    if (wait_receive(ssm_rx, ssm_reply, sizeof(ssm_reply), MINIOS_LAB_IPV6_MCAST_DROP_MS, ssm_received)) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 65;
    }
    if (setsockopt(ssm_rx, IPPROTO_IPV6, MINIOS_LAB_IPV6_MCAST_UNBLOCK_SOURCE, &source_request,
                   sizeof(source_request)) != 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 66;
    }
    if (sendto(ssm_tx, MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD, sizeof(MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD) - 1, 0,
               reinterpret_cast<sockaddr*>(&ssm_destination),
               sizeof(ssm_destination)) != static_cast<ssize_t>(sizeof(MINIOS_LAB_IPV6_MCAST_SSM_PAYLOAD) - 1)) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 67;
    }
    if (!wait_receive(ssm_rx, ssm_reply, sizeof(ssm_reply), MINIOS_LAB_IPV6_MCAST_WAIT_MS, ssm_received)) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 67;
    }
    uint8_t group_filter[272]{};
    const uint32_t filter_interface = static_cast<uint32_t>(ifindex);
    const uint16_t filter_family = AF_INET6;
    const uint32_t filter_exclude = 0;
    const uint32_t filter_sources = 1;
    memcpy(group_filter, &filter_interface, 4);
    memcpy(group_filter + 8, &filter_family, 2);
    memcpy(group_filter + 16, MINIOS_LAB_IPV6_MCAST_BLOCK_GROUP, 16);
    memcpy(group_filter + 136, &filter_exclude, 4);
    memcpy(group_filter + 140, &filter_sources, 4);
    memcpy(group_filter + 144, &filter_family, 2);
    memcpy(group_filter + 152, MINIOS_LAB_IPV6_MCAST_UNICAST, 16);
    if (setsockopt(ssm_rx, IPPROTO_IPV6, MINIOS_LAB_IPV6_MCAST_MSFILTER, group_filter, sizeof(group_filter)) != 0) {
        close(ssm_rx);
        close(ssm_bad);
        close(ssm_tx);
        close(mld_rx);
        return 68;
    }
    close(ssm_rx);
    close(ssm_bad);
    close(ssm_tx);
    close(mld_rx);
    return 0;
}

int32_t slaac() {
    constexpr uint8_t MINIOS_LAB_IPV6_SLAAC_DNS_ADDR[] = {0xfd, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53};
    constexpr uint8_t MINIOS_LAB_IPV6_SLAAC_ECHO_ADDR[] = {0xfd, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
    constexpr uint8_t MINIOS_LAB_IPV6_ROUTED_ECHO_ADDR[] = {0xfd, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
    constexpr uint16_t MINIOS_LAB_IPV6_SLAAC_DNS_PORT = 53;
    constexpr uint16_t MINIOS_LAB_IPV6_SLAAC_ECHO_PORT = 5353;
    constexpr uint16_t MINIOS_LAB_IPV6_SLAAC_TCP_PORT = 5354;
    constexpr int32_t MINIOS_LAB_IPV6_SLAAC_TOTAL_MS = 3000;
    constexpr int32_t MINIOS_LAB_IPV6_SLAAC_ATTEMPT_MS = 200;
    constexpr int32_t MINIOS_LAB_IPV6_SLAAC_EXCHANGE_MS = 500;
    timespec start{};
    clock_gettime(CLOCK_MONOTONIC, &start);
    bool configured = false;
    while (!configured) {
        const auto fd = socket(AF_INET6, SOCK_DGRAM, 0);
        if (fd < 0) {
            return 1;
        }
        sockaddr_in6 dns{};
        dns.sin6_family = AF_INET6;
        dns.sin6_port = htons(MINIOS_LAB_IPV6_SLAAC_DNS_PORT);
        memcpy(&dns.sin6_addr, MINIOS_LAB_IPV6_SLAAC_DNS_ADDR, 16);
        uint8_t query[64]{};
        query[0] = 0x12;
        query[1] = 0x34;
        query[2] = 0x01;
        query[3] = 0x00;
        query[5] = 1;
        size_t offset = 12;
        const char* const labels[] = {"slaac", "test"};
        for (const auto* label : labels) {
            const auto length = strlen(label);
            query[offset++] = static_cast<uint8_t>(length);
            memcpy(query + offset, label, length);
            offset += length;
        }
        query[offset++] = 0;
        query[offset++] = 0;
        query[offset++] = 28;
        query[offset++] = 0;
        query[offset++] = 1;
        const auto sent = sendto(fd, query, offset, 0, reinterpret_cast<sockaddr*>(&dns), sizeof(dns));
        uint8_t reply[512]{};
        ssize_t received = 0;
        if (sent == static_cast<ssize_t>(offset)) {
            if (wait_receive(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_SLAAC_ATTEMPT_MS, received)) {
                if (dns_answer_is_echo_address(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_SLAAC_ECHO_ADDR)) {
                    configured = true;
                }
            }
        }
        close(fd);
        if (configured) {
            break;
        }
        timespec now{};
        clock_gettime(CLOCK_MONOTONIC, &now);
        const auto elapsed_ms = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000LL;
        if (elapsed_ms >= MINIOS_LAB_IPV6_SLAAC_TOTAL_MS) {
            return 2;
        }
        sched_yield();
    }
    sockaddr_in6 echo{};
    echo.sin6_family = AF_INET6;
    echo.sin6_port = htons(MINIOS_LAB_IPV6_SLAAC_ECHO_PORT);
    memcpy(&echo.sin6_addr, MINIOS_LAB_IPV6_SLAAC_ECHO_ADDR, 16);
    const auto dgram = socket(AF_INET6, SOCK_DGRAM, 0);
    if (dgram < 0) {
        return 3;
    }
    const char dgram_payload[] = "slaac-udp";
    if (sendto(dgram, dgram_payload, sizeof(dgram_payload) - 1, 0, reinterpret_cast<sockaddr*>(&echo), sizeof(echo)) !=
        static_cast<ssize_t>(sizeof(dgram_payload) - 1)) {
        close(dgram);
        return 4;
    }
    uint8_t dgram_reply[64]{};
    sockaddr_in6 dgram_source{};
    ssize_t dgram_received = 0;
    const auto dgram_ok = wait_receive_from(dgram, dgram_reply, sizeof(dgram_reply), MINIOS_LAB_IPV6_SLAAC_EXCHANGE_MS,
                                            dgram_received, dgram_source);
    close(dgram);
    if (!dgram_ok) {
        return 5;
    }
    if (dgram_received != static_cast<ssize_t>(sizeof(dgram_payload) - 1)) {
        return 5;
    }
    if (memcmp(dgram_reply, dgram_payload, static_cast<size_t>(dgram_received)) != 0) {
        return 5;
    }
    if (dgram_source.sin6_family != AF_INET6 || dgram_source.sin6_port != htons(MINIOS_LAB_IPV6_SLAAC_ECHO_PORT)) {
        return 5;
    }
    if (memcmp(&dgram_source.sin6_addr, MINIOS_LAB_IPV6_SLAAC_ECHO_ADDR, 16) != 0) {
        return 5;
    }
    sockaddr_in6 tcp_peer{};
    tcp_peer.sin6_family = AF_INET6;
    tcp_peer.sin6_port = htons(MINIOS_LAB_IPV6_SLAAC_TCP_PORT);
    memcpy(&tcp_peer.sin6_addr, MINIOS_LAB_IPV6_SLAAC_ECHO_ADDR, 16);
    const auto stream_fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (stream_fd < 0) {
        return 6;
    }
    if (connect(stream_fd, reinterpret_cast<sockaddr*>(&tcp_peer), sizeof(tcp_peer)) != 0) {
        close(stream_fd);
        return 7;
    }
    const char tcp_payload[] = "tcp6-slaac";
    if (send(stream_fd, tcp_payload, sizeof(tcp_payload) - 1, 0) != static_cast<ssize_t>(sizeof(tcp_payload) - 1)) {
        close(stream_fd);
        return 8;
    }
    uint8_t tcp_reply[32]{};
    ssize_t tcp_received = 0;
    const auto tcp_ok =
        wait_receive(stream_fd, tcp_reply, sizeof(tcp_reply), MINIOS_LAB_IPV6_SLAAC_EXCHANGE_MS, tcp_received);
    close(stream_fd);
    if (!tcp_ok) {
        return 9;
    }
    if (tcp_received != static_cast<ssize_t>(sizeof(tcp_payload) - 1)) {
        return 9;
    }
    if (memcmp(tcp_reply, tcp_payload, static_cast<size_t>(tcp_received)) != 0) {
        return 9;
    }
    sockaddr_in6 routed{};
    routed.sin6_family = AF_INET6;
    routed.sin6_port = htons(MINIOS_LAB_IPV6_SLAAC_ECHO_PORT);
    memcpy(&routed.sin6_addr, MINIOS_LAB_IPV6_ROUTED_ECHO_ADDR, 16);
    const auto routed_fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (routed_fd < 0) {
        return 10;
    }
    const char routed_payload[] = "slaac-route";
    if (sendto(routed_fd, routed_payload, sizeof(routed_payload) - 1, 0, reinterpret_cast<sockaddr*>(&routed),
               sizeof(routed)) != static_cast<ssize_t>(sizeof(routed_payload) - 1)) {
        close(routed_fd);
        return 11;
    }
    uint8_t routed_reply[64]{};
    sockaddr_in6 routed_source{};
    ssize_t routed_received = 0;
    const auto routed_ok = wait_receive_from(routed_fd, routed_reply, sizeof(routed_reply),
                                             MINIOS_LAB_IPV6_SLAAC_EXCHANGE_MS, routed_received, routed_source);
    close(routed_fd);
    if (!routed_ok) {
        return 12;
    }
    if (routed_received != static_cast<ssize_t>(sizeof(routed_payload) - 1)) {
        return 12;
    }
    if (memcmp(routed_reply, routed_payload, static_cast<size_t>(routed_received)) != 0) {
        return 12;
    }
    if (routed_source.sin6_family != AF_INET6 || routed_source.sin6_port != htons(MINIOS_LAB_IPV6_SLAAC_ECHO_PORT)) {
        return 12;
    }
    if (memcmp(&routed_source.sin6_addr, MINIOS_LAB_IPV6_ROUTED_ECHO_ADDR, 16) != 0) {
        return 12;
    }
    return 0;
}
bool elapsed_since_ms(const timespec& start, int32_t& elapsed_ms) {
    timespec now{};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return false;
    }
    elapsed_ms = static_cast<int32_t>((now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000LL);
    return true;
}

bool send_ipv6_datagram(const uint8_t address[16], uint16_t port, const void* payload, size_t size) {
    const auto fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    sockaddr_in6 destination{};
    destination.sin6_family = AF_INET6;
    destination.sin6_port = htons(port);
    memcpy(&destination.sin6_addr, address, 16);
    const auto sent = sendto(fd, payload, size, 0, reinterpret_cast<sockaddr*>(&destination), sizeof(destination));
    close(fd);
    return sent == static_cast<ssize_t>(size);
}

bool ipv6_control_reply(const uint8_t address[16], uint16_t port, const char* request, const char* expected,
                        int32_t timeout_ms) {
    const auto fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    sockaddr_in6 destination{};
    destination.sin6_family = AF_INET6;
    destination.sin6_port = htons(port);
    memcpy(&destination.sin6_addr, address, 16);
    bool matched = false;
    const auto request_size = strlen(request);
    if (sendto(fd, request, request_size, 0, reinterpret_cast<sockaddr*>(&destination), sizeof(destination)) ==
        static_cast<ssize_t>(request_size)) {
        char reply[64]{};
        ssize_t received = 0;
        if (wait_receive(fd, reply, sizeof(reply), timeout_ms, received)) {
            matched = received == static_cast<ssize_t>(strlen(expected)) &&
                      memcmp(reply, expected, static_cast<size_t>(received)) == 0;
        }
    }
    close(fd);
    return matched;
}

bool ipv6_mld_wait_state(const uint8_t address[16], uint16_t port, const char* request, const char* expected,
                         int32_t attempts) {
    for (int32_t attempt = 0; attempt < attempts; ++attempt) {
        if (ipv6_control_reply(address, port, request, expected, 100)) {
            return true;
        }
    }
    return false;
}

bool ipv6_mld_query_absent(const uint8_t address[16], uint16_t port, int32_t duration_ms) {
    timespec start{};
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        return false;
    }
    while (true) {
        timespec now{};
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            return false;
        }
        const auto elapsed =
            static_cast<int32_t>((now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000LL);
        if (elapsed >= duration_ms) {
            return true;
        }
        if (ipv6_control_reply(address, port, "mld-query-status", "mld-query-yes", 50)) {
            return false;
        }
        timespec pause_start{};
        if (clock_gettime(CLOCK_MONOTONIC, &pause_start) != 0) {
            return false;
        }
        int32_t paused = 0;
        while (paused < 100) {
            timespec pause_now{};
            if (clock_gettime(CLOCK_MONOTONIC, &pause_now) != 0) {
                return false;
            }
            paused = static_cast<int32_t>((pause_now.tv_sec - pause_start.tv_sec) * 1000 +
                                          (pause_now.tv_nsec - pause_start.tv_nsec) / 1000000LL);
            sched_yield();
        }
    }
}

bool ipv6_datagram_echoed(const uint8_t address[16], uint16_t port, const void* payload, size_t size,
                          int32_t timeout_ms) {
    const auto fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    sockaddr_in6 destination{};
    destination.sin6_family = AF_INET6;
    destination.sin6_port = htons(port);
    memcpy(&destination.sin6_addr, address, 16);
    bool echoed = false;
    if (sendto(fd, payload, size, 0, reinterpret_cast<sockaddr*>(&destination), sizeof(destination)) ==
        static_cast<ssize_t>(size)) {
        uint8_t reply[64]{};
        ssize_t received = 0;
        if (wait_receive(fd, reply, sizeof(reply), timeout_ms, received)) {
            echoed =
                received == static_cast<ssize_t>(size) && memcmp(reply, payload, static_cast<size_t>(received)) == 0;
        }
    }
    close(fd);
    return echoed;
}

int32_t aging() {
    constexpr uint8_t MINIOS_LAB_IPV6_AGING_CONTROL_ADDR[] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0xde};
    constexpr uint8_t MINIOS_LAB_IPV6_AGING_ECHO_ADDR[] = {0xfd, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
    constexpr uint8_t MINIOS_LAB_IPV6_AGING_ROUTED_ADDR[] = {0xfd, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
    constexpr uint16_t MINIOS_LAB_IPV6_AGING_CONTROL_PORT = 5355;
    constexpr uint16_t MINIOS_LAB_IPV6_AGING_ECHO_PORT = 5353;
    constexpr int32_t MINIOS_LAB_IPV6_AGING_CONFIGURE_MS = 1500;
    constexpr int32_t MINIOS_LAB_IPV6_AGING_EXPIRE_MS = 3000;
    constexpr int32_t MINIOS_LAB_IPV6_AGING_ATTEMPT_MS = 100;
    constexpr int32_t MINIOS_LAB_IPV6_AGING_POST_EXPIRY_MS = 500;
    timespec start{};
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        return 1;
    }
    constexpr char MINIOS_LAB_IPV6_AGING_REQUEST[] = "ra-short";
    if (!send_ipv6_datagram(MINIOS_LAB_IPV6_AGING_CONTROL_ADDR, MINIOS_LAB_IPV6_AGING_CONTROL_PORT,
                            MINIOS_LAB_IPV6_AGING_REQUEST, sizeof(MINIOS_LAB_IPV6_AGING_REQUEST) - 1)) {
        return 2;
    }
    bool configured = false;
    constexpr char MINIOS_LAB_IPV6_AGING_PAYLOAD[] = "aging-echo";
    while (true) {
        int32_t elapsed = 0;
        if (!elapsed_since_ms(start, elapsed)) {
            return 3;
        }
        if (elapsed >= MINIOS_LAB_IPV6_AGING_CONFIGURE_MS) {
            break;
        }
        if (ipv6_datagram_echoed(MINIOS_LAB_IPV6_AGING_ECHO_ADDR, MINIOS_LAB_IPV6_AGING_ECHO_PORT,
                                 MINIOS_LAB_IPV6_AGING_PAYLOAD, sizeof(MINIOS_LAB_IPV6_AGING_PAYLOAD) - 1,
                                 MINIOS_LAB_IPV6_AGING_ATTEMPT_MS)) {
            configured = true;
            break;
        }
    }
    if (!configured) {
        return 4;
    }
    // 从新前缀首次可用开始等待完整 lifetime 加一秒余量，避免控制报文/NA 解析较慢时提前检查。
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        return 5;
    }
    while (true) {
        int32_t elapsed = 0;
        if (!elapsed_since_ms(start, elapsed)) {
            return 5;
        }
        if (elapsed >= MINIOS_LAB_IPV6_AGING_EXPIRE_MS) {
            break;
        }
        sched_yield();
    }
    if (ipv6_datagram_echoed(MINIOS_LAB_IPV6_AGING_ECHO_ADDR, MINIOS_LAB_IPV6_AGING_ECHO_PORT,
                             MINIOS_LAB_IPV6_AGING_PAYLOAD, sizeof(MINIOS_LAB_IPV6_AGING_PAYLOAD) - 1,
                             MINIOS_LAB_IPV6_AGING_POST_EXPIRY_MS)) {
        return 6;
    }
    if (ipv6_datagram_echoed(MINIOS_LAB_IPV6_AGING_ROUTED_ADDR, MINIOS_LAB_IPV6_AGING_ECHO_PORT,
                             MINIOS_LAB_IPV6_AGING_PAYLOAD, sizeof(MINIOS_LAB_IPV6_AGING_PAYLOAD) - 1,
                             MINIOS_LAB_IPV6_AGING_POST_EXPIRY_MS)) {
        return 7;
    }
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

constexpr int32_t MINIOS_LAB_IPV6_NL_FAMILY = 16;
constexpr int32_t MINIOS_LAB_IPV6_NL_PROTOCOL = 6;
constexpr int32_t MINIOS_LAB_IPV6_NL_SOCK_RAW = 3;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_ERROR = 2;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_DONE = 3;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_NEWSA = 0x10;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_DELSA = 0x11;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_GETSA = 0x12;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY = 0x13;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_DELPOLICY = 0x14;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_GETPOLICY = 0x15;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_ALLOCSPI = 0x16;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_ACQUIRE = 0x17;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_EXPIRE = 0x18;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_UPDPOLICY = 0x19;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_UPDSA = 0x1a;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_POLEXPIRE = 0x1b;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_FLUSHSA = 0x1c;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY = 0x1d;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_NEWAE = 0x1e;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_GETAE = 0x1f;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_REPORT = 0x20;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_MIGRATE = 0x21;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_NEWSADINFO = 0x22;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_GETSADINFO = 0x23;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_NEWSPDINFO = 0x24;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_GETSPDINFO = 0x25;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_MAPPING = 0x26;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_SETDEFAULT = 0x27;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_GETDEFAULT = 0x28;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE = 0x29;
constexpr uint16_t MINIOS_LAB_IPV6_NL_FLAG_REQUEST = 0x01;
constexpr uint16_t MINIOS_LAB_IPV6_NL_FLAG_MULTI = 0x02;
constexpr uint16_t MINIOS_LAB_IPV6_NL_FLAG_ACK = 0x04;
constexpr uint16_t MINIOS_LAB_IPV6_NL_FLAG_ROOT = 0x100;
constexpr uint16_t MINIOS_LAB_IPV6_NL_FLAG_MATCH = 0x200;
constexpr uint16_t MINIOS_LAB_IPV6_NL_FLAG_EXCL = 0x200;
constexpr uint16_t MINIOS_LAB_IPV6_NL_FLAG_CREATE = 0x400;
constexpr uint16_t MINIOS_LAB_IPV6_NL_FLAG_DUMP = MINIOS_LAB_IPV6_NL_FLAG_ROOT | MINIOS_LAB_IPV6_NL_FLAG_MATCH;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_CRYPT = 2;
constexpr auto MINIOS_LAB_IPV6_NL_ATTR_AEAD = 18;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_ENCAP = 4;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_TMPL = 5;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX = 8;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_POLICY_TYPE = 16;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_MIGRATE = 17;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_KMADDRESS = 19;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_MARK = 21;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_ADDRESS_FILTER = 26;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SET_MARK = 29;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SET_MARK_MASK = 30;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_MTIMER_THRESH = 32;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SA_DIR = 33;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_NAT_KEEPALIVE_INTERVAL = 34;
constexpr size_t MINIOS_LAB_IPV6_NL_ENCAP_BYTES = 24;
constexpr size_t MINIOS_LAB_IPV6_NL_SEC_CTX_HEADER_BYTES = 8;
constexpr size_t MINIOS_LAB_IPV6_NL_SEC_CTX_MAX_BYTES = 64;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_LTIME_VAL = 9;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_REPLAY_VAL = 10;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_REPLAY_THRESH = 11;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_ETIMER_THRESH = 12;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_AUTH_TRUNC = 20;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SA_EXTRA_FLAGS = 24;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_REPLAY_ESN = 23;
constexpr uint16_t MINIOS_LAB_IPV6_NL_AF_INET = 2;
constexpr uint16_t MINIOS_LAB_IPV6_NL_AF_INET6 = 10;
constexpr uint8_t MINIOS_LAB_IPV6_NL_PROTO_AH = 51;
constexpr uint8_t MINIOS_LAB_IPV6_NL_MODE_TRANSPORT = 0;
constexpr uint8_t MINIOS_LAB_IPV6_NL_MODE_TUNNEL = 1;
constexpr uint8_t MINIOS_LAB_IPV6_NL_PROTO_ESP = 50;
constexpr uint8_t MINIOS_LAB_IPV6_NL_PROTO_UDP = 17;
constexpr uint8_t MINIOS_LAB_IPV6_NL_STATE_ESN = 128;
constexpr uint16_t MINIOS_LAB_IPV6_NL_POLICY_IN = 0;
constexpr uint16_t MINIOS_LAB_IPV6_NL_POLICY_OUT = 1;
constexpr uint16_t MINIOS_LAB_IPV6_NL_POLICY_FWD = 2;
constexpr uint16_t MINIOS_LAB_IPV6_NL_POLICY_ALLOW = 0;
constexpr uint16_t MINIOS_LAB_IPV6_NL_POLICY_BLOCK = 1;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AUTH_SPI = 0x11223344U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ESP_SPI = 0x22334455U;
constexpr size_t MINIOS_LAB_IPV6_NL_MESSAGE_BYTES = 1024;
constexpr size_t MINIOS_LAB_IPV6_NL_USER_MIGRATE_BYTES = 76;
constexpr size_t MINIOS_LAB_IPV6_NL_USER_KMADDRESS_BYTES = 40;
constexpr size_t MINIOS_LAB_IPV6_NL_ADDRESS_FILTER_BYTES = 36;
constexpr size_t MINIOS_LAB_IPV6_NL_USER_MIGRATE_STATE_BYTES = 132;
constexpr size_t MINIOS_LAB_IPV6_NL_USERPOLICY_EXPIRE_BYTES = 176;
constexpr uint32_t MINIOS_LAB_IPV6_NL_MIGRATE_STATE_CLEAR_OFFLOAD = 1U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_MIGRATE_STATE_UPDATE_H2H_SEL = 1U << 1;
constexpr uint32_t MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPI = 0x77889966U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_MIGRATE_STATE_TEMP_SPI = 0x77889967U;
constexpr uint8_t MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SRC2[4] = {127, 0, 0, 8};
constexpr uint8_t MINIOS_LAB_IPV6_NL_MIGRATE_STATE_DST2[4] = {127, 0, 0, 7};
constexpr uint8_t MINIOS_LAB_IPV6_NL_MIGRATE_STATE_TEMP_DST[4] = {127, 0, 0, 10};
constexpr uint8_t MINIOS_LAB_IPV6_NL_MIGRATE_STATE_COLLISION_DST[4] = {127, 0, 0, 9};
constexpr uint8_t MINIOS_LAB_IPV6_NL_SA_DIR_OUT = 2;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPORT1 = 4100;
constexpr uint16_t MINIOS_LAB_IPV6_NL_MIGRATE_STATE_DPORT1 = 5100;
constexpr int32_t MINIOS_LAB_IPV6_NL_ERRNO_ESRCH = -3;
constexpr uint8_t MINIOS_LAB_IPV6_NL_USERPOLICY_BLOCK = 1;
constexpr uint8_t MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT = 2;
constexpr int32_t MINIOS_LAB_IPV6_NL_WAIT_MS = 500;
constexpr int32_t MINIOS_LAB_IPV6_NL_DEFAULT_WAIT_MS = 100;
constexpr int32_t MINIOS_LAB_IPV6_NL_NS_PER_MS = 1000000;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL = 0xffffffffU;

struct LabNetlinkAddr {
    uint16_t family;
    uint16_t pad;
    uint32_t pid;
    uint32_t groups;
};
static_assert(sizeof(LabNetlinkAddr) == 12);

struct LabNetlinkHeader {
    uint32_t length;
    uint16_t type;
    uint16_t flags;
    uint32_t sequence;
    uint32_t pid;
};
static_assert(sizeof(LabNetlinkHeader) == 16);

struct LabNetlinkAttr {
    uint16_t length;
    uint16_t type;
};
static_assert(sizeof(LabNetlinkAttr) == 4);

struct LabNetlinkError {
    int32_t error;
    LabNetlinkHeader message;
};
static_assert(sizeof(LabNetlinkError) == 20);

struct LabXfrmSelector {
    uint8_t daddr[16];
    uint8_t saddr[16];
    uint16_t dport;
    uint16_t dport_mask;
    uint16_t sport;
    uint16_t sport_mask;
    uint16_t family;
    uint8_t prefixlen_d;
    uint8_t prefixlen_s;
    uint8_t proto;
    uint8_t pad[3];
    int32_t ifindex;
    uint32_t user;
};
static_assert(sizeof(LabXfrmSelector) == 56);

struct LabXfrmId {
    uint8_t daddr[16];
    uint32_t spi;
    uint8_t proto;
    uint8_t pad[3];
};
static_assert(sizeof(LabXfrmId) == 24);

struct LabXfrmLifetimeCfg {
    uint64_t fields[8];
};
static_assert(sizeof(LabXfrmLifetimeCfg) == 64);

struct LabXfrmLifetimeCur {
    uint64_t fields[4];
};
static_assert(sizeof(LabXfrmLifetimeCur) == 32);

struct LabXfrmStats {
    uint32_t replay_window;
    uint32_t replay;
    uint32_t integrity_failed;
};
static_assert(sizeof(LabXfrmStats) == 12);

struct LabXfrmUsersaInfo {
    LabXfrmSelector sel;
    LabXfrmId id;
    uint8_t saddr[16];
    LabXfrmLifetimeCfg lft;
    LabXfrmLifetimeCur curlft;
    LabXfrmStats stats;
    uint32_t seq;
    uint32_t reqid;
    uint16_t family;
    uint8_t mode;
    uint8_t replay_window;
    uint8_t flags;
    uint8_t pad[7];
};
static_assert(sizeof(LabXfrmUsersaInfo) == 224);

struct LabXfrmUsersaId {
    uint8_t daddr[16];
    uint32_t spi;
    uint16_t family;
    uint8_t proto;
    uint8_t pad;
};
static_assert(sizeof(LabXfrmUsersaId) == 24);

struct LabXfrmUserpolicyInfo {
    LabXfrmSelector sel;
    LabXfrmLifetimeCfg lft;
    LabXfrmLifetimeCur curlft;
    uint32_t priority;
    uint32_t index;
    uint8_t dir;
    uint8_t action;
    uint8_t flags;
    uint8_t share;
    uint8_t pad[4];
};
static_assert(sizeof(LabXfrmUserpolicyInfo) == 168);

struct LabXfrmUserpolicyId {
    LabXfrmSelector sel;
    uint32_t index;
    uint8_t dir;
    uint8_t pad[3];
};
static_assert(sizeof(LabXfrmUserpolicyId) == 64);

struct LabXfrmUserpolicyExpire {
    LabXfrmUserpolicyInfo pol;
    uint8_t hard;
    uint8_t pad[7];
};
static_assert(sizeof(LabXfrmUserpolicyExpire) == MINIOS_LAB_IPV6_NL_USERPOLICY_EXPIRE_BYTES);

struct LabXfrmUserspiInfo {
    LabXfrmUsersaInfo info;
    uint32_t min_spi;
    uint32_t max_spi;
};
static_assert(sizeof(LabXfrmUserspiInfo) == 232);

struct LabXfrmUserExpire {
    LabXfrmUsersaInfo state;
    uint8_t hard;
    uint8_t pad[7];
};
static_assert(sizeof(LabXfrmUserExpire) == 232);

struct LabXfrmAeventId {
    LabXfrmUsersaId sa_id;
    uint8_t saddr[16];
    uint32_t flags;
    uint32_t reqid;
};
static_assert(sizeof(LabXfrmAeventId) == 48);

struct LabXfrmUserMigrate {
    uint8_t old_daddr[16];
    uint8_t old_saddr[16];
    uint8_t new_daddr[16];
    uint8_t new_saddr[16];
    uint8_t proto;
    uint8_t mode;
    uint16_t reserved;
    uint32_t reqid;
    uint16_t old_family;
    uint16_t new_family;
};
static_assert(sizeof(LabXfrmUserMigrate) == MINIOS_LAB_IPV6_NL_USER_MIGRATE_BYTES);

struct LabXfrmMark {
    uint32_t value;
    uint32_t mask;
};
static_assert(sizeof(LabXfrmMark) == 8);

struct LabXfrmEncapTmpl {
    uint16_t encap_type;
    uint16_t encap_sport;
    uint16_t encap_dport;
    uint16_t reserved;
    uint8_t encap_oa[16];
};
static_assert(sizeof(LabXfrmEncapTmpl) == MINIOS_LAB_IPV6_NL_ENCAP_BYTES);

struct LabXfrmUserMapping {
    LabXfrmUsersaId id;
    uint32_t reqid;
    uint8_t old_saddr[16];
    uint8_t new_saddr[16];
    uint16_t old_sport;
    uint16_t new_sport;
};
static_assert(sizeof(LabXfrmUserMapping) == 64);

struct LabXfrmUserSecCtx {
    uint16_t len;
    uint16_t exttype;
    uint8_t ctx_alg;
    uint8_t ctx_doi;
    uint16_t ctx_len;
};
static_assert(sizeof(LabXfrmUserSecCtx) == MINIOS_LAB_IPV6_NL_SEC_CTX_HEADER_BYTES);

struct LabXfrmUserMigrateState {
    LabXfrmUsersaId id;
    uint8_t new_daddr[16];
    uint8_t new_saddr[16];
    LabXfrmMark old_mark;
    LabXfrmSelector new_sel;
    uint32_t new_reqid;
    uint32_t flags;
    uint16_t new_family;
    uint16_t reserved;
};
static_assert(sizeof(LabXfrmUserMigrateState) == MINIOS_LAB_IPV6_NL_USER_MIGRATE_STATE_BYTES);

struct LabXfrmUserKmaddress {
    uint8_t local[16];
    uint8_t remote[16];
    uint32_t reserved;
    uint16_t family;
    uint16_t pad;
};
static_assert(sizeof(LabXfrmUserKmaddress) == MINIOS_LAB_IPV6_NL_USER_KMADDRESS_BYTES);

struct LabXfrmuSadhinfo {
    uint32_t fields[2];
};
static_assert(sizeof(LabXfrmuSadhinfo) == 8);

struct LabXfrmuSpdinfo {
    uint32_t fields[6];
};
static_assert(sizeof(LabXfrmuSpdinfo) == 24);

struct LabXfrmuSpdhinfo {
    uint32_t fields[2];
};
static_assert(sizeof(LabXfrmuSpdhinfo) == 8);

struct LabXfrmuSpdhthresh {
    uint8_t lbits;
    uint8_t rbits;
};
static_assert(sizeof(LabXfrmuSpdhthresh) == 2);

struct LabXfrmAddressFilter {
    uint8_t saddr[16];
    uint8_t daddr[16];
    uint16_t family;
    uint8_t splen;
    uint8_t dplen;
};
static_assert(sizeof(LabXfrmAddressFilter) == MINIOS_LAB_IPV6_NL_ADDRESS_FILTER_BYTES);

struct LabXfrmUserpolicyDefault {
    uint8_t in;
    uint8_t fwd;
    uint8_t out;
};
static_assert(sizeof(LabXfrmUserpolicyDefault) == 3);

struct LabXfrmReplayState {
    uint32_t oseq;
    uint32_t seq;
    uint32_t bitmap;
};
static_assert(sizeof(LabXfrmReplayState) == 12);

struct LabXfrmUserTmpl {
    LabXfrmId id;
    uint16_t family;
    uint16_t pad;
    uint8_t saddr[16];
    uint32_t reqid;
    uint8_t mode;
    uint8_t share;
    uint8_t optional;
    uint8_t pad2;
    uint32_t aalgos;
    uint32_t ealgos;
    uint32_t calgos;
};
static_assert(sizeof(LabXfrmUserTmpl) == 64);

struct LabXfrmAlgoHeader {
    char name[64];
    uint32_t key_length_bits;
};
static_assert(sizeof(LabXfrmAlgoHeader) == 68);

struct LabXfrmAlgoAuthHeader {
    char name[64];
    uint32_t key_length_bits;
    uint32_t trunc_length_bits;
};
static_assert(sizeof(LabXfrmAlgoAuthHeader) == 72);

struct LabXfrmReplayEsn {
    uint32_t bmp_len;
    uint32_t oseq;
    uint32_t seq;
    uint32_t oseq_hi;
    uint32_t seq_hi;
    uint32_t replay_window;
    uint32_t bmp[2];
};
static_assert(sizeof(LabXfrmReplayEsn) == 32);

struct LabNetlinkMessage {
    uint8_t bytes[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    size_t length = 0;
};

constexpr uint8_t MINIOS_LAB_IPV6_NL_LOCAL_ADDR[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
constexpr uint8_t MINIOS_LAB_IPV6_NL_PEER_ADDR[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};

constexpr uint8_t MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4[4] = {127, 0, 0, 1};
constexpr uint8_t MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4[4] = {127, 0, 0, 2};
constexpr uint32_t MINIOS_LAB_IPV6_NL_IPV4_SPI = 0x77889911U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_SPI_RANGE_MIN = 0x12340000U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_SPI_RANGE_MAX = 0x123400FFU;
constexpr uint32_t MINIOS_LAB_IPV6_NL_EXPIRE_SPI = 0x77889922U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI = 0x77889933U;
constexpr size_t MINIOS_LAB_IPV6_NL_USER_EXPIRE_BYTES = 232;
constexpr uint32_t MINIOS_LAB_IPV6_NL_GROUP_ACQUIRE = 1;
constexpr uint32_t MINIOS_LAB_IPV6_NL_GROUP_EXPIRE = 2;
constexpr uint32_t MINIOS_LAB_IPV6_NL_GROUP_UNSUPPORTED = 4;
constexpr uint32_t MINIOS_LAB_IPV6_NL_GROUP_AEVENTS = 1U << 4;
constexpr uint32_t MINIOS_LAB_IPV6_NL_GROUP_MIGRATE = 1U << 6;
constexpr uint32_t MINIOS_LAB_IPV6_NL_MIGRATE_SPI = 0x77889955U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_MIGRATE_MULTI_SPI_A = 0x77889971U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_MIGRATE_MULTI_SPI_B = 0x77889972U;
constexpr uint8_t MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC[4] = {127, 0, 0, 4};
constexpr uint8_t MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST[4] = {127, 0, 0, 3};
constexpr uint8_t MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC[4] = {127, 0, 0, 6};
constexpr uint8_t MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST[4] = {127, 0, 0, 5};
constexpr uint8_t MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_OLD_SRC_B[4] = {127, 0, 0, 8};
constexpr uint8_t MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_OLD_DST_B[4] = {127, 0, 0, 7};
constexpr uint8_t MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_NEW_SRC_B[4] = {127, 0, 0, 10};
constexpr uint8_t MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_NEW_DST_B[4] = {127, 0, 0, 9};
constexpr uint8_t MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_COLLISION_SRC[4] = {127, 0, 0, 12};
constexpr uint8_t MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_COLLISION_DST[4] = {127, 0, 0, 11};
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI = 0x77889981U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_MARK_VALUE = 0x1234U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK = 0xFFFFU;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE = 0x5678U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_SET_MARK_VALUE = 0x0003U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_SET_MARK_MASK_VALUE = 0x000FU;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_UPDATED_SET_MARK_VALUE = 0x0009U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_UPDATED_SET_MARK_MASK_VALUE = 0x001FU;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_MTIMER_SECONDS = 60U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MTIMER_SECONDS = 90U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_NAT_KEEPALIVE_SECONDS = 20U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_NAT_KEEPALIVE_SECONDS = 30U;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_ENCAP_SPORT = 4500;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_ENCAP_DPORT = 4501;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_ENCAP_SPORT = 4502;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_ENCAP_DPORT = 4503;
constexpr uint8_t MINIOS_LAB_IPV6_NL_ATTR_ENCAP_OA[4] = {198, 51, 100, 1};
constexpr uint32_t MINIOS_LAB_IPV6_NL_ALG_SPI = 0x778899A1U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ALG_INVALID_SPI = 0x778899A2U;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ALG_TRUNC_BITS = 256;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ALG_INVALID_TRUNC_BITS = 288;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ALG_INVALID_CRYPT_BITS = 160;
constexpr uint8_t MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY[64] = {
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66};
constexpr uint8_t MINIOS_LAB_IPV6_NL_ALG_CRYPT_KEY[32] = {0x6D, 0x69, 0x6E, 0x69, 0x6F, 0x73, 0x2D, 0x69,
                                                          0x70, 0x73, 0x65, 0x63, 0x2D, 0x61, 0x65, 0x73,
                                                          0x32, 0x35, 0x36, 0x2D, 0x6B, 0x65, 0x79, 0x2D,
                                                          0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37};
constexpr uint8_t MINIOS_LAB_IPV6_NL_ALG_INVALID_CRYPT_KEY[20] = {0x6D, 0x69, 0x6E, 0x69, 0x6F, 0x73, 0x2D,
                                                                  0x69, 0x70, 0x73, 0x65, 0x63, 0x2D, 0x61,
                                                                  0x65, 0x73, 0x32, 0x35, 0x36, 0x2D};
constexpr uint8_t MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_ENCAP_OA[4] = {198, 51, 100, 2};
constexpr uint8_t MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG = 1;
constexpr uint8_t MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI = 2;
constexpr char MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA[] = "system_u:object_r:xfrm_t:s0";
constexpr uint8_t MINIOS_LAB_IPV6_NL_ATTR_SA_DIR_IN = 1;
constexpr uint8_t MINIOS_LAB_IPV6_NL_ATTR_SA_DIR_OUT = 2;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_EXPIRE_SPI = 0x77889982U;
constexpr uint32_t MINIOS_LAB_IPV6_NL_ATTR_EXPIRE_MARK_VALUE = 0x1357U;
constexpr char MINIOS_LAB_IPV6_NL_ATTR_POLICY_PAYLOAD[] = "xfrm-mark-filter";
constexpr uint8_t MINIOS_LAB_IPV6_NL_MIGRATE_MULTI_DUMMY_OLD_SOURCE_OCTET = 20;
constexpr uint8_t MINIOS_LAB_IPV6_NL_MIGRATE_MULTI_DUMMY_STEP = 4;
constexpr size_t MINIOS_LAB_IPV6_NL_MIGRATE_MAX_BUNDLES = 6;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SAD_CNT = 1;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SAD_HINFO = 2;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SPD_INFO = 1;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SPD_HINFO = 2;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV4_HTHRESH = 3;
constexpr uint16_t MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV6_HTHRESH = 4;
constexpr uint8_t MINIOS_LAB_IPV6_NL_SPD_V4_LBITS = 20;
constexpr uint8_t MINIOS_LAB_IPV6_NL_SPD_V4_RBITS = 24;
constexpr uint8_t MINIOS_LAB_IPV6_NL_SPD_V6_LBITS = 64;
constexpr uint8_t MINIOS_LAB_IPV6_NL_SPD_V6_RBITS = 96;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_RTHR = 1U << 0;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_RVAL = 1U << 1;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_ETHR = 1U << 3;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_CU = 1U << 6;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_BYTES = 1234;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_PACKETS = 7;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_REPLAY_THRESHOLD = 12;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_EVENT_TIMER_THRESHOLD = 7;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_REPLAY_THRESHOLD_LOW = 2;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_EVENT_TIMER_THRESHOLD_LOW = 1;
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_CAUSE_REPLAY = MINIOS_LAB_IPV6_NL_AE_RVAL | (1U << 4);
constexpr uint32_t MINIOS_LAB_IPV6_NL_AE_CAUSE_TIMER = (1U << 2) | (1U << 5);
constexpr uint16_t MINIOS_LAB_IPV6_NL_ACQUIRE_PORT = 54321;
constexpr size_t MINIOS_LAB_IPV6_NL_USER_ACQUIRE_BYTES = 280;
constexpr int32_t MINIOS_LAB_IPV6_NL_ERRNO_EOPNOTSUPP = 95;
constexpr uint8_t MINIOS_LAB_IPV6_NL_AUTH_KEY[32] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a',
                                                     'b', 'c', 'd', 'e', 'f', '0', '1', '2', '3', '4', '5',
                                                     '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
constexpr uint8_t MINIOS_LAB_IPV6_NL_CRYPT_KEY[16] = {'m', 'i', 'n', 'i', 'o', 's', '-', 'i',
                                                      'p', 's', 'e', 'c', '-', 'k', 'e', 'y'};

bool nl_send(int32_t fd, const void* data, size_t length) {
    LabNetlinkAddr kernel{};
    kernel.family = MINIOS_LAB_IPV6_NL_FAMILY;
    return sendto(fd, data, length, 0, reinterpret_cast<const sockaddr*>(&kernel), sizeof(kernel)) ==
           static_cast<ssize_t>(length);
}

bool nl_wait(int32_t fd, uint8_t* buffer, size_t capacity, int32_t timeout_ms, ssize_t& received) {
    timespec start{};
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        return false;
    }
    while (true) {
        LabNetlinkAddr source{};
        socklen_t source_length = sizeof(source);
        received = recvfrom(fd, buffer, capacity, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&source), &source_length);
        if (received >= 0) {
            return source_length == sizeof(source) && source.family == MINIOS_LAB_IPV6_NL_FAMILY && source.pid == 0 &&
                   source.groups == 0;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return false;
        }
        timespec now{};
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            return false;
        }
        const auto elapsed_ms =
            (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / MINIOS_LAB_IPV6_NL_NS_PER_MS;
        if (elapsed_ms >= timeout_ms) {
            return false;
        }
        sched_yield();
    }
}

bool nl_reset(LabNetlinkMessage& message, uint16_t type, uint16_t flags, uint32_t sequence) {
    memset(message.bytes, 0, sizeof(message.bytes));
    message.length = sizeof(LabNetlinkHeader);
    LabNetlinkHeader header{};
    header.type = type;
    header.flags = flags;
    header.sequence = sequence;
    memcpy(message.bytes, &header, sizeof(header));
    return true;
}

bool nl_append(LabNetlinkMessage& message, const void* data, size_t length) {
    if (message.length + length > sizeof(message.bytes)) {
        return false;
    }
    memcpy(message.bytes + message.length, data, length);
    message.length += length;
    return true;
}

bool nl_append_attr(LabNetlinkMessage& message, uint16_t type, const void* data, size_t length) {
    const auto padded = (length + 3U) & ~3U;
    if (message.length + sizeof(LabNetlinkAttr) + padded > sizeof(message.bytes)) {
        return false;
    }
    LabNetlinkAttr attr{};
    attr.length = static_cast<uint16_t>(sizeof(LabNetlinkAttr) + length);
    attr.type = type;
    if (!nl_append(message, &attr, sizeof(attr))) {
        return false;
    }
    if (length && !nl_append(message, data, length)) {
        return false;
    }
    for (size_t i = length; i < padded; ++i) {
        const uint8_t zero = 0;
        if (!nl_append(message, &zero, 1)) {
            return false;
        }
    }
    return true;
}

bool nl_append_mark(LabNetlinkMessage& message, uint32_t value, uint32_t mask) {
    LabXfrmMark mark{value, mask};
    return nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_MARK, &mark, sizeof(mark));
}

bool nl_append_encap(LabNetlinkMessage& message, uint16_t source_port, uint16_t destination_port,
                     const uint8_t original_address[4]) {
    LabXfrmEncapTmpl encap{};
    encap.encap_type = 2;
    encap.encap_sport = htons(source_port);
    encap.encap_dport = htons(destination_port);
    memcpy(encap.encap_oa, original_address, 4);
    return nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_ENCAP, &encap, sizeof(encap));
}

bool nl_append_sec_ctx(LabNetlinkMessage& message, uint8_t algorithm, uint8_t doi, const char* data) {
    const auto length = strlen(data);
    if (length > MINIOS_LAB_IPV6_NL_SEC_CTX_MAX_BYTES) {
        return false;
    }
    uint8_t payload[MINIOS_LAB_IPV6_NL_SEC_CTX_HEADER_BYTES + MINIOS_LAB_IPV6_NL_SEC_CTX_MAX_BYTES]{};
    LabXfrmUserSecCtx header{};
    header.len = static_cast<uint16_t>(MINIOS_LAB_IPV6_NL_SEC_CTX_HEADER_BYTES + length);
    header.exttype = MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX;
    header.ctx_alg = algorithm;
    header.ctx_doi = doi;
    header.ctx_len = static_cast<uint16_t>(length);
    memcpy(payload, &header, sizeof(header));
    memcpy(payload + sizeof(header), data, length);
    return nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX, payload, header.len);
}

void nl_finish(LabNetlinkMessage& message) {
    LabNetlinkHeader header{};
    memcpy(&header, message.bytes, sizeof(header));
    header.length = static_cast<uint32_t>(message.length);
    memcpy(message.bytes, &header, sizeof(header));
}

bool nl_send_message(int32_t fd, LabNetlinkMessage& message) {
    nl_finish(message);
    return nl_send(fd, message.bytes, message.length);
}

bool nl_expect_ack(int32_t fd, uint32_t sequence, int32_t expected_error) {
    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return false;
    }
    if (received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabNetlinkError))) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_ERROR || header.sequence != sequence) {
        return false;
    }
    if (header.length != static_cast<uint32_t>(received)) {
        return false;
    }
    LabNetlinkError error{};
    memcpy(&error, reply + sizeof(LabNetlinkHeader), sizeof(error));
    return error.error == expected_error && error.message.sequence == sequence;
}

bool nl_append_auth_trunc(LabNetlinkMessage& message) {
    LabXfrmAlgoAuthHeader header{};
    strcpy(header.name, "hmac(sha256)");
    header.key_length_bits = 256;
    header.trunc_length_bits = 128;
    uint8_t payload[sizeof(LabXfrmAlgoAuthHeader) + sizeof(MINIOS_LAB_IPV6_NL_AUTH_KEY)]{};
    memcpy(payload, &header, sizeof(header));
    memcpy(payload + sizeof(header), MINIOS_LAB_IPV6_NL_AUTH_KEY, sizeof(MINIOS_LAB_IPV6_NL_AUTH_KEY));
    return nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_AUTH_TRUNC, payload, sizeof(payload));
}

bool nl_append_nat_t_auth_trunc(LabNetlinkMessage& message) {
    LabXfrmAlgoAuthHeader header{};
    strcpy(header.name, "hmac(sha256)");
    header.key_length_bits = 256;
    header.trunc_length_bits = 128;
    uint8_t payload[sizeof(LabXfrmAlgoAuthHeader) + sizeof(MINIOS_LAB_IPV6_NAT_T_AUTH_KEY)]{};
    memcpy(payload, &header, sizeof(header));
    memcpy(payload + sizeof(header), MINIOS_LAB_IPV6_NAT_T_AUTH_KEY, sizeof(MINIOS_LAB_IPV6_NAT_T_AUTH_KEY));
    return nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_AUTH_TRUNC, payload, sizeof(payload));
}

bool nl_append_crypt(LabNetlinkMessage& message) {
    LabXfrmAlgoHeader header{};
    strcpy(header.name, "cbc(aes)");
    header.key_length_bits = 128;
    uint8_t payload[sizeof(LabXfrmAlgoHeader) + sizeof(MINIOS_LAB_IPV6_NL_CRYPT_KEY)]{};
    memcpy(payload, &header, sizeof(header));
    memcpy(payload + sizeof(header), MINIOS_LAB_IPV6_NL_CRYPT_KEY, sizeof(MINIOS_LAB_IPV6_NL_CRYPT_KEY));
    return nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_CRYPT, payload, sizeof(payload));
}

bool nl_build_state_add(LabNetlinkMessage& message, uint16_t type, uint16_t flags, uint32_t sequence, uint8_t proto,
                        uint32_t spi, bool esn) {
    if (!nl_reset(message, type, flags, sequence)) {
        return false;
    }
    LabXfrmUsersaInfo info{};
    memcpy(info.id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(info.id.daddr));
    memcpy(info.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(info.saddr));
    info.id.spi = htonl(spi);
    info.id.proto = proto;
    info.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    info.mode = 0;
    info.replay_window = 64;
    info.flags = esn ? MINIOS_LAB_IPV6_NL_STATE_ESN : 0;
    for (auto& field : info.lft.fields) {
        field = UINT64_MAX;
    }
    if (!nl_append(message, &info, sizeof(info))) {
        return false;
    }
    if (!nl_append_auth_trunc(message)) {
        return false;
    }
    if (proto == MINIOS_LAB_IPV6_NL_PROTO_ESP) {
        if (!nl_append_crypt(message)) {
            return false;
        }
    }
    if (esn) {
        LabXfrmReplayEsn replay{};
        replay.bmp_len = 2;
        replay.replay_window = 64;
        if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_REPLAY_ESN, &replay, sizeof(replay))) {
            return false;
        }
    }
    nl_finish(message);
    return true;
}

bool nl_build_state_id(LabNetlinkMessage& message, uint16_t type, uint16_t flags, uint32_t sequence, uint8_t proto,
                       uint32_t spi, size_t payload_length) {
    if (!nl_reset(message, type, flags, sequence)) {
        return false;
    }
    LabXfrmUsersaId id{};
    memcpy(id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(id.daddr));
    id.spi = htonl(spi);
    id.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    id.proto = proto;
    if (!nl_append(message, &id, payload_length)) {
        return false;
    }
    nl_finish(message);
    return true;
}

bool nl_find_attr(const uint8_t* payload, size_t payload_length, uint16_t type, const uint8_t*& data, size_t& length) {
    size_t offset = 0;
    while (offset + sizeof(LabNetlinkAttr) <= payload_length) {
        LabNetlinkAttr attr{};
        memcpy(&attr, payload + offset, sizeof(attr));
        if (attr.length < sizeof(LabNetlinkAttr) || attr.length > payload_length - offset) {
            return false;
        }
        if ((attr.type & 0x3fffU) == type) {
            data = payload + offset + sizeof(LabNetlinkAttr);
            length = attr.length - sizeof(LabNetlinkAttr);
            return true;
        }
        offset += (attr.length + 3U) & ~3U;
    }
    return false;
}

bool nl_check_state_message(const uint8_t* reply, size_t received, uint16_t expected_type, uint32_t sequence,
                            uint8_t expected_proto, uint32_t expected_spi, bool expected_esn) {
    if (received < sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo)) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != expected_type || header.sequence != sequence) {
        return false;
    }
    if (header.length != received) {
        return false;
    }
    LabXfrmUsersaInfo info{};
    memcpy(&info, reply + sizeof(LabNetlinkHeader), sizeof(info));
    if (info.family != MINIOS_LAB_IPV6_NL_AF_INET6 || info.mode != 0) {
        return false;
    }
    if (info.id.proto != expected_proto) {
        return false;
    }
    if (ntohl(info.id.spi) != expected_spi) {
        return false;
    }
    if (expected_esn != (info.flags == MINIOS_LAB_IPV6_NL_STATE_ESN)) {
        return false;
    }
    const auto* const attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo);
    const auto attrs_length = received - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUsersaInfo);
    const uint8_t* attr_data = nullptr;
    size_t attr_length = 0;
    if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_AUTH_TRUNC, attr_data, attr_length)) {
        return false;
    }
    LabXfrmAlgoAuthHeader auth{};
    memcpy(&auth, attr_data, sizeof(auth));
    if (strcmp(auth.name, "hmac(sha256)") != 0 || auth.key_length_bits != 256) {
        return false;
    }
    if (auth.trunc_length_bits != 128) {
        return false;
    }
    if (attr_length != sizeof(auth) + sizeof(MINIOS_LAB_IPV6_NL_AUTH_KEY)) {
        return false;
    }
    if (memcmp(attr_data + sizeof(auth), MINIOS_LAB_IPV6_NL_AUTH_KEY, sizeof(MINIOS_LAB_IPV6_NL_AUTH_KEY)) != 0) {
        return false;
    }
    if (expected_proto == MINIOS_LAB_IPV6_NL_PROTO_ESP) {
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_CRYPT, attr_data, attr_length)) {
            return false;
        }
        LabXfrmAlgoHeader crypt{};
        memcpy(&crypt, attr_data, sizeof(crypt));
        if (strcmp(crypt.name, "cbc(aes)") != 0 || crypt.key_length_bits != 128) {
            return false;
        }
        if (attr_length != sizeof(crypt) + sizeof(MINIOS_LAB_IPV6_NL_CRYPT_KEY)) {
            return false;
        }
        if (memcmp(attr_data + sizeof(crypt), MINIOS_LAB_IPV6_NL_CRYPT_KEY, sizeof(MINIOS_LAB_IPV6_NL_CRYPT_KEY)) !=
            0) {
            return false;
        }
    }
    if (expected_esn) {
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_REPLAY_ESN, attr_data, attr_length)) {
            return false;
        }
        if (attr_length < sizeof(LabXfrmReplayEsn)) {
            return false;
        }
        LabXfrmReplayEsn replay{};
        memcpy(&replay, attr_data, sizeof(replay));
        if (replay.bmp_len != 2 || replay.replay_window != 64) {
            return false;
        }
    }
    return true;
}

bool nl_build_policy_add(LabNetlinkMessage& message, uint16_t flags, uint32_t sequence, bool outbound, bool block,
                         bool with_tmpl, bool tunnel = false) {
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY, flags, sequence)) {
        return false;
    }
    LabXfrmUserpolicyInfo policy{};
    memcpy(policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(policy.sel.saddr));
    memcpy(policy.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(policy.sel.daddr));
    policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    policy.sel.prefixlen_s = 128;
    policy.sel.prefixlen_d = 128;
    policy.sel.proto = 17;
    if (outbound && !block) {
        policy.sel.dport = htons(5353);
        policy.sel.dport_mask = 0xffff;
    }
    for (auto& field : policy.lft.fields) {
        field = UINT64_MAX;
    }
    policy.dir = outbound ? MINIOS_LAB_IPV6_NL_POLICY_OUT : MINIOS_LAB_IPV6_NL_POLICY_IN;
    policy.action = block ? MINIOS_LAB_IPV6_NL_POLICY_BLOCK : MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    if (!nl_append(message, &policy, sizeof(policy))) {
        return false;
    }
    if (with_tmpl) {
        LabXfrmUserTmpl tmpl{};
        memcpy(tmpl.id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(tmpl.id.daddr));
        memcpy(tmpl.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(tmpl.saddr));
        tmpl.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
        tmpl.family = MINIOS_LAB_IPV6_NL_AF_INET6;
        tmpl.mode = tunnel ? MINIOS_LAB_IPV6_NL_MODE_TUNNEL : MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
        tmpl.aalgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
        tmpl.ealgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
        tmpl.calgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
        if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_TMPL, &tmpl, sizeof(tmpl))) {
            return false;
        }
    }
    nl_finish(message);
    return true;
}

bool nl_build_policy_id(LabNetlinkMessage& message, uint16_t type, uint16_t flags, uint32_t sequence, bool outbound,
                        bool block) {
    if (!nl_reset(message, type, flags, sequence)) {
        return false;
    }
    LabXfrmUserpolicyId id{};
    memcpy(id.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(id.sel.saddr));
    memcpy(id.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(id.sel.daddr));
    id.sel.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    id.sel.prefixlen_s = 128;
    id.sel.prefixlen_d = 128;
    id.sel.proto = 17;
    if (outbound && !block) {
        id.sel.dport = htons(5353);
        id.sel.dport_mask = 0xffff;
    }
    id.dir = outbound ? MINIOS_LAB_IPV6_NL_POLICY_OUT : MINIOS_LAB_IPV6_NL_POLICY_IN;
    if (!nl_append(message, &id, sizeof(id))) {
        return false;
    }
    nl_finish(message);
    return true;
}

bool nl_build_fwd_policy_add(LabNetlinkMessage& message, uint16_t flags, uint32_t sequence, bool block) {
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY, flags, sequence)) {
        return false;
    }
    LabXfrmUserpolicyInfo policy{};
    memcpy(policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(policy.sel.saddr));
    memcpy(policy.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(policy.sel.daddr));
    policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    policy.sel.prefixlen_s = 128;
    policy.sel.prefixlen_d = 128;
    policy.sel.proto = 17;
    policy.sel.dport = htons(5356);
    policy.sel.dport_mask = 0xffff;
    for (auto& field : policy.lft.fields) {
        field = UINT64_MAX;
    }
    policy.dir = MINIOS_LAB_IPV6_NL_POLICY_FWD;
    policy.action = block ? MINIOS_LAB_IPV6_NL_POLICY_BLOCK : MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    if (!nl_append(message, &policy, sizeof(policy))) {
        return false;
    }
    nl_finish(message);
    return true;
}

bool nl_build_fwd_policy_id(LabNetlinkMessage& message, uint16_t type, uint16_t flags, uint32_t sequence) {
    if (!nl_reset(message, type, flags, sequence)) {
        return false;
    }
    LabXfrmUserpolicyId id{};
    memcpy(id.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(id.sel.saddr));
    memcpy(id.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(id.sel.daddr));
    id.sel.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    id.sel.prefixlen_s = 128;
    id.sel.prefixlen_d = 128;
    id.sel.proto = 17;
    id.sel.dport = htons(5356);
    id.sel.dport_mask = 0xffff;
    id.dir = MINIOS_LAB_IPV6_NL_POLICY_FWD;
    if (!nl_append(message, &id, sizeof(id))) {
        return false;
    }
    nl_finish(message);
    return true;
}

bool nl_check_fwd_policy_message(const uint8_t* reply, size_t received, uint32_t sequence, bool block,
                                 uint32_t& out_index, LabXfrmUserpolicyInfo* out_policy = nullptr) {
    if (received < sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo)) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY || header.sequence != sequence) {
        return false;
    }
    if (header.length != received) {
        return false;
    }
    LabXfrmUserpolicyInfo policy{};
    memcpy(&policy, reply + sizeof(LabNetlinkHeader), sizeof(policy));
    if (policy.sel.family != MINIOS_LAB_IPV6_NL_AF_INET6 || policy.sel.prefixlen_s != 128) {
        return false;
    }
    if (policy.sel.prefixlen_d != 128) {
        return false;
    }
    if (policy.sel.proto != 17 || policy.sel.dport != htons(5356)) {
        return false;
    }
    if (policy.sel.dport_mask != 0xffff) {
        return false;
    }
    if (memcmp(policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(policy.sel.saddr)) != 0) {
        return false;
    }
    if (memcmp(policy.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(policy.sel.daddr)) != 0) {
        return false;
    }
    const uint8_t expected_action = block ? MINIOS_LAB_IPV6_NL_POLICY_BLOCK : MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    if (policy.dir != MINIOS_LAB_IPV6_NL_POLICY_FWD || policy.action != expected_action) {
        return false;
    }
    if (policy.index == 0) {
        return false;
    }
    const auto* const attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo);
    const auto attrs_length = received - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyInfo);
    const uint8_t* attr_data = nullptr;
    size_t attr_length = 0;
    if (nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_TMPL, attr_data, attr_length)) {
        return false;
    }
    out_index = policy.index;
    if (out_policy) {
        *out_policy = policy;
    }
    return true;
}

bool nl_check_fwd_policy_expire(const uint8_t* reply, size_t received, bool expected_hard, uint32_t expected_index,
                                uint8_t expected_action) {
    if (received < sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyExpire)) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_POLEXPIRE || header.sequence != 0) {
        return false;
    }
    if (header.pid != 0 || header.length != received) {
        return false;
    }
    LabXfrmUserpolicyExpire expire{};
    memcpy(&expire, reply + sizeof(LabNetlinkHeader), sizeof(expire));
    if (expire.hard != (expected_hard ? 1U : 0U) || expire.pol.index != expected_index) {
        return false;
    }
    if (expire.pol.dir != MINIOS_LAB_IPV6_NL_POLICY_FWD || expire.pol.action != expected_action) {
        return false;
    }
    const auto* const attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyExpire);
    const auto attrs_length = received - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyExpire);
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_POLICY_TYPE, data, length) || length != 6) {
        return false;
    }
    for (size_t i = 0; i < length; ++i) {
        if (data[i] != 0) {
            return false;
        }
    }
    return true;
}

bool nl_check_policy_message(const uint8_t* reply, size_t received, uint32_t sequence, bool outbound, bool block,
                             bool tunnel = false) {
    if (received < sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo)) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY || header.sequence != sequence) {
        return false;
    }
    if (header.length != received) {
        return false;
    }
    LabXfrmUserpolicyInfo policy{};
    memcpy(&policy, reply + sizeof(LabNetlinkHeader), sizeof(policy));
    if (policy.sel.family != MINIOS_LAB_IPV6_NL_AF_INET6 || policy.sel.prefixlen_s != 128) {
        return false;
    }
    if (policy.sel.prefixlen_d != 128 || policy.sel.proto != 17) {
        return false;
    }
    if (memcmp(policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(policy.sel.saddr)) != 0) {
        return false;
    }
    if (memcmp(policy.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(policy.sel.daddr)) != 0) {
        return false;
    }
    const uint8_t expected_dir = outbound ? MINIOS_LAB_IPV6_NL_POLICY_OUT : MINIOS_LAB_IPV6_NL_POLICY_IN;
    const uint8_t expected_action = block ? MINIOS_LAB_IPV6_NL_POLICY_BLOCK : MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    if (policy.dir != expected_dir || policy.action != expected_action) {
        return false;
    }
    if (policy.index == 0) {
        return false;
    }
    const auto* const attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo);
    const auto attrs_length = received - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyInfo);
    const uint8_t* attr_data = nullptr;
    size_t attr_length = 0;
    const auto has_tmpl = nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_TMPL, attr_data, attr_length);
    if (block) {
        return !has_tmpl;
    }
    if (!has_tmpl || attr_length != sizeof(LabXfrmUserTmpl)) {
        return false;
    }
    LabXfrmUserTmpl tmpl{};
    memcpy(&tmpl, attr_data, sizeof(tmpl));
    if (tmpl.id.proto != MINIOS_LAB_IPV6_NL_PROTO_AH || tmpl.family != MINIOS_LAB_IPV6_NL_AF_INET6) {
        return false;
    }
    const auto expected_mode = tunnel ? MINIOS_LAB_IPV6_NL_MODE_TUNNEL : MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
    return tmpl.mode == expected_mode;
}

bool nl_build_policy_with_templates(LabNetlinkMessage& message, uint16_t type, uint16_t flags, uint32_t sequence,
                                    uint8_t direction, bool destination_port_present, uint16_t destination_port,
                                    uint8_t action, const LabXfrmUserTmpl* templates, size_t template_count) {
    if (!nl_reset(message, type, flags, sequence)) {
        return false;
    }
    LabXfrmUserpolicyInfo policy{};
    memcpy(policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(policy.sel.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    policy.sel.prefixlen_s = 32;
    policy.sel.prefixlen_d = 32;
    policy.sel.proto = MINIOS_LAB_IPV6_NL_PROTO_UDP;
    if (destination_port_present) {
        policy.sel.dport = htons(destination_port);
        policy.sel.dport_mask = 0xffff;
    }
    for (auto& field : policy.lft.fields) {
        field = UINT64_MAX;
    }
    policy.dir = direction;
    policy.action = action;
    if (!nl_append(message, &policy, sizeof(policy))) {
        return false;
    }
    if (templates && template_count != 0) {
        if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_TMPL, templates,
                            template_count * sizeof(LabXfrmUserTmpl))) {
            return false;
        }
    }
    nl_finish(message);
    return true;
}

bool nl_build_policy_selector_id(LabNetlinkMessage& message, uint16_t type, uint16_t flags, uint32_t sequence,
                                 uint8_t direction, uint16_t destination_port) {
    if (!nl_reset(message, type, flags, sequence)) {
        return false;
    }
    LabXfrmUserpolicyId id{};
    memcpy(id.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(id.sel.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    id.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    id.sel.prefixlen_s = 32;
    id.sel.prefixlen_d = 32;
    id.sel.proto = MINIOS_LAB_IPV6_NL_PROTO_UDP;
    id.sel.dport = htons(destination_port);
    id.sel.dport_mask = 0xffff;
    id.dir = direction;
    if (!nl_append(message, &id, sizeof(id))) {
        return false;
    }
    nl_finish(message);
    return true;
}

bool nl_check_policy_templates(const uint8_t* reply, size_t received, uint32_t sequence, uint8_t direction,
                               const LabXfrmUserTmpl* expected, size_t template_count) {
    if (received < sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo)) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY || header.sequence != sequence) {
        return false;
    }
    if (header.length != static_cast<uint32_t>(received)) {
        return false;
    }
    LabXfrmUserpolicyInfo policy{};
    memcpy(&policy, reply + sizeof(LabNetlinkHeader), sizeof(policy));
    if (policy.dir != direction || policy.action != MINIOS_LAB_IPV6_NL_POLICY_ALLOW) {
        return false;
    }
    const auto* const attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo);
    const auto attrs_length = received - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyInfo);
    const uint8_t* attr_data = nullptr;
    size_t attr_length = 0;
    if (template_count == 0) {
        return !nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_TMPL, attr_data, attr_length);
    }
    if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_TMPL, attr_data, attr_length) ||
        attr_length != template_count * sizeof(LabXfrmUserTmpl)) {
        return false;
    }
    for (size_t i = 0; i < template_count; ++i) {
        LabXfrmUserTmpl actual{};
        memcpy(&actual, attr_data + i * sizeof(LabXfrmUserTmpl), sizeof(actual));
        if (actual.id.proto != expected[i].id.proto || actual.family != expected[i].family) {
            return false;
        }
        if (actual.mode != expected[i].mode || actual.reqid != expected[i].reqid) {
            return false;
        }
        if (actual.id.spi != expected[i].id.spi) {
            return false;
        }
        if (memcmp(actual.saddr, expected[i].saddr, sizeof(actual.saddr)) != 0) {
            return false;
        }
        if (memcmp(actual.id.daddr, expected[i].id.daddr, sizeof(actual.id.daddr)) != 0) {
            return false;
        }
    }
    return true;
}

bool nl_check_expire_message(const uint8_t* reply, size_t received, uint32_t expected_spi, uint8_t expected_proto,
                             bool expected_hard, uint64_t expected_soft_packets, uint64_t expected_hard_packets,
                             uint64_t expected_current_packets) {
    if (received != sizeof(LabNetlinkHeader) + MINIOS_LAB_IPV6_NL_USER_EXPIRE_BYTES) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_EXPIRE || header.sequence != 0) {
        return false;
    }
    if (header.pid != 0) {
        return false;
    }
    if (header.length != static_cast<uint32_t>(received)) {
        return false;
    }
    LabXfrmUserExpire expire{};
    memcpy(&expire, reply + sizeof(LabNetlinkHeader), sizeof(expire));
    if (expire.hard != (expected_hard ? 1 : 0)) {
        return false;
    }
    if (expire.state.id.proto != expected_proto || ntohl(expire.state.id.spi) != expected_spi) {
        return false;
    }
    if (expire.state.family != MINIOS_LAB_IPV6_NL_AF_INET || expire.state.mode != MINIOS_LAB_IPV6_NL_MODE_TRANSPORT) {
        return false;
    }
    if (memcmp(expire.state.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4) != 0) {
        return false;
    }
    if (memcmp(expire.state.id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4) != 0) {
        return false;
    }
    if (expire.state.lft.fields[2] != expected_soft_packets || expire.state.lft.fields[3] != expected_hard_packets) {
        return false;
    }
    if (expire.state.curlft.fields[1] != expected_current_packets) {
        return false;
    }
    return expire.state.curlft.fields[0] > 0;
}

bool nl_check_state_lifetime(const uint8_t* reply, size_t received, uint32_t expected_sequence, uint32_t expected_spi,
                             uint64_t expected_soft_packets, uint64_t expected_hard_packets,
                             uint64_t expected_current_packets) {
    if (received < sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo)) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSA || header.sequence != expected_sequence) {
        return false;
    }
    if (header.length != static_cast<uint32_t>(received)) {
        return false;
    }
    LabXfrmUsersaInfo info{};
    memcpy(&info, reply + sizeof(LabNetlinkHeader), sizeof(info));
    if (info.id.proto != MINIOS_LAB_IPV6_NL_PROTO_AH || ntohl(info.id.spi) != expected_spi) {
        return false;
    }
    if (info.lft.fields[2] != expected_soft_packets || info.lft.fields[3] != expected_hard_packets) {
        return false;
    }
    if (info.curlft.fields[1] != expected_current_packets) {
        return false;
    }
    return info.curlft.fields[0] > 0;
}

bool nl_check_aevent_message(const uint8_t* reply, size_t received, uint32_t expected_flags, uint32_t expected_spi,
                             uint32_t expected_replay_seq, uint32_t expected_replay_bitmap, uint64_t expected_packets) {
    if (received < sizeof(LabNetlinkHeader) + sizeof(LabXfrmAeventId)) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWAE || header.sequence != 0) {
        return false;
    }
    if (header.pid != 0) {
        return false;
    }
    if (header.length != static_cast<uint32_t>(received)) {
        return false;
    }
    LabXfrmAeventId aevent{};
    memcpy(&aevent, reply + sizeof(LabNetlinkHeader), sizeof(aevent));
    if (aevent.flags != expected_flags) {
        return false;
    }
    if (aevent.sa_id.proto != MINIOS_LAB_IPV6_NL_PROTO_AH || ntohl(aevent.sa_id.spi) != expected_spi) {
        return false;
    }
    const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmAeventId);
    const auto attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmAeventId);
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_LTIME_VAL, data, length) ||
        length != sizeof(LabXfrmLifetimeCur)) {
        return false;
    }
    LabXfrmLifetimeCur ltime{};
    memcpy(&ltime, data, sizeof(ltime));
    if (ltime.fields[1] != expected_packets) {
        return false;
    }
    if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_REPLAY_VAL, data, length) ||
        length != sizeof(LabXfrmReplayState)) {
        return false;
    }
    LabXfrmReplayState replay{};
    memcpy(&replay, data, sizeof(replay));
    return replay.seq == expected_replay_seq && replay.bitmap == expected_replay_bitmap;
}

bool nl_build_ipv4_ah_tunnel_state(LabNetlinkMessage& message, uint16_t type, uint16_t flags, uint32_t sequence,
                                   uint32_t spi, const uint8_t* source, const uint8_t* destination, uint32_t reqid,
                                   bool full_selector, uint16_t sport, uint16_t dport, uint8_t sa_dir) {
    if (!nl_reset(message, type, flags, sequence)) {
        return false;
    }
    LabXfrmUsersaInfo info{};
    memcpy(info.saddr, source, 4);
    memcpy(info.id.daddr, destination, 4);
    info.id.spi = htonl(spi);
    info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    info.family = MINIOS_LAB_IPV6_NL_AF_INET;
    info.mode = MINIOS_LAB_IPV6_NL_MODE_TUNNEL;
    info.replay_window = 64;
    info.reqid = reqid;
    if (full_selector) {
        memcpy(info.sel.saddr, source, 4);
        memcpy(info.sel.daddr, destination, 4);
        info.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
        info.sel.prefixlen_s = 32;
        info.sel.prefixlen_d = 32;
        info.sel.proto = 17;
        info.sel.sport = htons(sport);
        info.sel.sport_mask = 0xffff;
        info.sel.dport = htons(dport);
        info.sel.dport_mask = 0xffff;
    }
    for (auto& field : info.lft.fields) {
        field = UINT64_MAX;
    }
    if (!nl_append(message, &info, sizeof(info))) {
        return false;
    }
    if (!nl_append_auth_trunc(message)) {
        return false;
    }
    if (sa_dir != 0) {
        if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR, &sa_dir, sizeof(sa_dir))) {
            return false;
        }
    }
    nl_finish(message);
    return true;
}

bool nl_build_ipv4_ah_tunnel_policy(LabNetlinkMessage& message, uint16_t type, uint16_t flags, uint32_t sequence,
                                    const uint8_t* outer_source, const uint8_t* outer_destination,
                                    uint8_t direction = MINIOS_LAB_IPV6_NL_POLICY_OUT) {
    if (!nl_reset(message, type, flags, sequence)) {
        return false;
    }
    LabXfrmUserpolicyInfo policy{};
    memcpy(policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(policy.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    policy.sel.prefixlen_s = 32;
    policy.sel.prefixlen_d = 32;
    policy.sel.proto = 17;
    policy.sel.dport = htons(MINIOS_LAB_IPV6_NL_ACQUIRE_PORT);
    policy.sel.dport_mask = 0xffff;
    for (auto& field : policy.lft.fields) {
        field = UINT64_MAX;
    }
    policy.dir = direction;
    policy.action = MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    if (!nl_append(message, &policy, sizeof(policy))) {
        return false;
    }
    LabXfrmUserTmpl tmpl{};
    memcpy(tmpl.id.daddr, outer_destination, 4);
    memcpy(tmpl.saddr, outer_source, 4);
    tmpl.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    tmpl.family = MINIOS_LAB_IPV6_NL_AF_INET;
    tmpl.mode = MINIOS_LAB_IPV6_NL_MODE_TUNNEL;
    tmpl.aalgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    tmpl.ealgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    tmpl.calgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_TMPL, &tmpl, sizeof(tmpl))) {
        return false;
    }
    nl_finish(message);
    return true;
}

bool nl_check_migrate_state_event(const uint8_t* reply, size_t received, uint32_t sequence,
                                  const LabXfrmUserMigrateState& expected, uint8_t expected_dir) {
    if (received < sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserMigrateState)) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE || header.sequence != sequence) {
        return false;
    }
    if (header.pid != 0) {
        return false;
    }
    if (header.length != received) {
        return false;
    }
    LabXfrmUserMigrateState actual{};
    memcpy(&actual, reply + sizeof(LabNetlinkHeader), sizeof(actual));
    if (memcmp(&actual, &expected, sizeof(actual)) != 0) {
        return false;
    }
    const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserMigrateState);
    const auto attrs_length = received - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserMigrateState);
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR, data, length)) {
        return false;
    }
    if (length != 1 || data[0] != expected_dir) {
        return false;
    }
    return received == sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserMigrateState) + 8;
}

void nl_fill_ipv4_migrate_entry(LabXfrmUserMigrate& entry, uint8_t proto, uint8_t mode, uint32_t reqid,
                                const uint8_t old_source[4], const uint8_t old_destination[4],
                                const uint8_t new_source[4], const uint8_t new_destination[4]) {
    entry = {};
    memcpy(entry.old_daddr, old_destination, 4);
    memcpy(entry.old_saddr, old_source, 4);
    memcpy(entry.new_daddr, new_destination, 4);
    memcpy(entry.new_saddr, new_source, 4);
    entry.proto = proto;
    entry.mode = mode;
    entry.reqid = reqid;
    entry.old_family = MINIOS_LAB_IPV6_NL_AF_INET;
    entry.new_family = MINIOS_LAB_IPV6_NL_AF_INET;
}

bool nl_build_ipv4_migrate_request(LabNetlinkMessage& message, uint16_t flags, uint32_t sequence,
                                   const LabXfrmUserpolicyId& policy_id, const LabXfrmUserMigrate* entries,
                                   size_t count, const LabXfrmUserKmaddress* kmaddress) {
    if (!entries || count == 0) {
        return false;
    }
    if (count > MINIOS_LAB_IPV6_NL_MIGRATE_MAX_BUNDLES) {
        return false;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE, flags, sequence)) {
        return false;
    }
    if (!nl_append(message, &policy_id, sizeof(policy_id))) {
        return false;
    }
    uint8_t payload[MINIOS_LAB_IPV6_NL_MIGRATE_MAX_BUNDLES * sizeof(LabXfrmUserMigrate)]{};
    for (size_t i = 0; i < count; ++i) {
        memcpy(payload + i * sizeof(LabXfrmUserMigrate), &entries[i], sizeof(LabXfrmUserMigrate));
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_MIGRATE, payload, count * sizeof(LabXfrmUserMigrate))) {
        return false;
    }
    if (kmaddress && !nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_KMADDRESS, kmaddress, sizeof(*kmaddress))) {
        return false;
    }
    const uint8_t policy_type[6]{};
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_POLICY_TYPE, policy_type, sizeof(policy_type))) {
        return false;
    }
    nl_finish(message);
    return true;
}

bool nl_check_migrate_event(const uint8_t* reply, size_t received, const LabXfrmUserpolicyId& expected_id,
                            const LabXfrmUserMigrate* expected, size_t count, const LabXfrmUserKmaddress* expected_km) {
    if (!expected || count == 0) {
        return false;
    }
    if (count > MINIOS_LAB_IPV6_NL_MIGRATE_MAX_BUNDLES) {
        return false;
    }
    if (received < sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyId)) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_MIGRATE || header.sequence != 0) {
        return false;
    }
    if (header.pid != 0 || header.length != received) {
        return false;
    }
    LabXfrmUserpolicyId actual_id{};
    memcpy(&actual_id, reply + sizeof(LabNetlinkHeader), sizeof(actual_id));
    if (actual_id.index != 0 || actual_id.dir != expected_id.dir) {
        return false;
    }
    if (memcmp(&actual_id.sel, &expected_id.sel, sizeof(actual_id.sel)) != 0) {
        return false;
    }
    const auto* const attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyId);
    const auto attrs_length = received - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyId);
    size_t offset = 0;
    size_t migrate_count = 0;
    bool km_found = false;
    bool policy_type_found = false;
    while (offset < attrs_length) {
        if (attrs_length - offset < sizeof(LabNetlinkAttr)) {
            return false;
        }
        LabNetlinkAttr attr{};
        memcpy(&attr, attrs + offset, sizeof(attr));
        if (attr.length < sizeof(LabNetlinkAttr) || attr.length > attrs_length - offset) {
            return false;
        }
        const auto type = static_cast<uint16_t>(attr.type & 0x3fffU);
        const auto* const data = attrs + offset + sizeof(LabNetlinkAttr);
        const auto data_length = static_cast<size_t>(attr.length - sizeof(LabNetlinkAttr));
        if (type == MINIOS_LAB_IPV6_NL_ATTR_MIGRATE) {
            if (data_length != sizeof(LabXfrmUserMigrate) || migrate_count >= count) {
                return false;
            }
            LabXfrmUserMigrate actual{};
            memcpy(&actual, data, sizeof(actual));
            if (memcmp(&actual, &expected[migrate_count], sizeof(actual)) != 0) {
                return false;
            }
            ++migrate_count;
        } else if (type == MINIOS_LAB_IPV6_NL_ATTR_KMADDRESS) {
            if (!expected_km || data_length != sizeof(LabXfrmUserKmaddress)) {
                return false;
            }
            LabXfrmUserKmaddress actual{};
            memcpy(&actual, data, sizeof(actual));
            if (memcmp(&actual, expected_km, sizeof(actual)) != 0) {
                return false;
            }
            km_found = true;
        } else if (type == MINIOS_LAB_IPV6_NL_ATTR_POLICY_TYPE) {
            if (data_length != 6) {
                return false;
            }
            for (size_t i = 0; i < data_length; ++i) {
                if (data[i] != 0) {
                    return false;
                }
            }
            policy_type_found = true;
        } else {
            return false;
        }
        offset += (attr.length + 3U) & ~3U;
    }
    if (migrate_count != count || !policy_type_found) {
        return false;
    }
    if (expected_km && !km_found) {
        return false;
    }
    const auto expected_length = sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyId) +
                                 (expected_km ? sizeof(LabNetlinkAttr) + sizeof(LabXfrmUserKmaddress) : 0) +
                                 sizeof(LabNetlinkAttr) + 8 +
                                 count * (sizeof(LabNetlinkAttr) + sizeof(LabXfrmUserMigrate));
    return received == expected_length;
}

bool nl_check_migrated_state(int32_t fd, uint32_t sequence, uint32_t spi, const uint8_t* source,
                             const uint8_t* destination, uint32_t expected_reqid,
                             const LabXfrmSelector& expected_selector, uint8_t expected_dir) {
    LabNetlinkMessage message{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, sequence)) {
        return false;
    }
    LabXfrmUsersaId id{};
    memcpy(id.daddr, destination, 4);
    id.spi = htonl(spi);
    id.family = MINIOS_LAB_IPV6_NL_AF_INET;
    id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    if (!nl_append(message, &id, sizeof(id))) {
        return false;
    }
    nl_finish(message);
    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!nl_send(fd, message.bytes, message.length)) {
        return false;
    }
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return false;
    }
    if (received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo))) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSA || header.sequence != sequence) {
        return false;
    }
    if (header.length != static_cast<uint32_t>(received)) {
        return false;
    }
    LabXfrmUsersaInfo info{};
    memcpy(&info, reply + sizeof(LabNetlinkHeader), sizeof(info));
    if (info.id.proto != MINIOS_LAB_IPV6_NL_PROTO_AH || ntohl(info.id.spi) != spi) {
        return false;
    }
    if (info.family != MINIOS_LAB_IPV6_NL_AF_INET || info.mode != MINIOS_LAB_IPV6_NL_MODE_TUNNEL) {
        return false;
    }
    if (info.reqid != expected_reqid) {
        return false;
    }
    if (memcmp(info.saddr, source, 4) != 0 || memcmp(info.id.daddr, destination, 4) != 0) {
        return false;
    }
    if (memcmp(&info.sel, &expected_selector, sizeof(info.sel)) != 0) {
        return false;
    }
    const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo);
    const auto attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUsersaInfo);
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR, data, length)) {
        return false;
    }
    if (length != 1 || data[0] != expected_dir) {
        return false;
    }
    if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_AUTH_TRUNC, data, length)) {
        return false;
    }
    return length == sizeof(LabXfrmAlgoAuthHeader) + sizeof(MINIOS_LAB_IPV6_NL_AUTH_KEY);
}

bool nl_check_missing_state(int32_t fd, uint32_t sequence, uint32_t spi, const uint8_t* destination) {
    LabNetlinkMessage message{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, sequence)) {
        return false;
    }
    LabXfrmUsersaId id{};
    memcpy(id.daddr, destination, 4);
    id.spi = htonl(spi);
    id.family = MINIOS_LAB_IPV6_NL_AF_INET;
    id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    if (!nl_append(message, &id, sizeof(id))) {
        return false;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length)) {
        return false;
    }
    return nl_expect_ack(fd, sequence, -2);
}

bool nl_send_migrate_traffic() {
    const auto client = socket(AF_INET, SOCK_DGRAM, 0);
    if (client < 0) {
        return false;
    }
    sockaddr_in destination{};
    destination.sin_family = AF_INET;
    destination.sin_port = htons(MINIOS_LAB_IPV6_NL_ACQUIRE_PORT);
    memcpy(&destination.sin_addr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    const auto payload = "xfrm-migrate-state";
    const auto sent =
        sendto(client, payload, 18, 0, reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
    close(client);
    return sent == 18;
}

bool nl_build_ipv4_policy_lifetime(LabNetlinkMessage& message, uint16_t type, uint16_t flags, uint32_t sequence,
                                   uint16_t destination_port, uint64_t soft_add, uint64_t hard_add) {
    if (!nl_reset(message, type, flags, sequence)) {
        return false;
    }
    LabXfrmUserpolicyInfo policy{};
    memcpy(policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(policy.sel.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    policy.sel.prefixlen_s = 32;
    policy.sel.prefixlen_d = 32;
    policy.sel.proto = 17;
    policy.sel.dport = htons(destination_port);
    policy.sel.dport_mask = 0xffff;
    for (auto& field : policy.lft.fields) {
        field = UINT64_MAX;
    }
    policy.lft.fields[4] = soft_add;
    policy.lft.fields[5] = hard_add;
    policy.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
    policy.action = MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    if (!nl_append(message, &policy, sizeof(policy))) {
        return false;
    }
    nl_finish(message);
    return true;
}

bool nl_build_ipv4_policy_get(LabNetlinkMessage& message, uint32_t sequence, uint16_t destination_port) {
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, sequence)) {
        return false;
    }
    LabXfrmUserpolicyId id{};
    memcpy(id.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(id.sel.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    id.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    id.sel.prefixlen_s = 32;
    id.sel.prefixlen_d = 32;
    id.sel.proto = 17;
    id.sel.dport = htons(destination_port);
    id.sel.dport_mask = 0xffff;
    id.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
    if (!nl_append(message, &id, sizeof(id))) {
        return false;
    }
    nl_finish(message);
    return true;
}

bool nl_read_policy_info(int32_t fd, uint8_t* reply, size_t capacity, uint32_t sequence, uint32_t wait_ms,
                         LabXfrmUserpolicyInfo& out) {
    ssize_t received = 0;
    if (!nl_wait(fd, reply, capacity, wait_ms, received)) {
        return false;
    }
    if (received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo))) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY || header.sequence != sequence) {
        return false;
    }
    if (header.length != static_cast<uint32_t>(received)) {
        return false;
    }
    memcpy(&out, reply + sizeof(LabNetlinkHeader), sizeof(out));
    return true;
}

bool nl_check_policy_expire(const uint8_t* reply, size_t received, bool expected_hard, uint32_t expected_index,
                            uint64_t expected_soft_add, uint64_t expected_hard_add) {
    if (received < sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyExpire)) {
        return false;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_POLEXPIRE || header.sequence != 0) {
        return false;
    }
    if (header.pid != 0) {
        return false;
    }
    if (header.length != static_cast<uint32_t>(received)) {
        return false;
    }
    LabXfrmUserpolicyExpire expire{};
    memcpy(&expire, reply + sizeof(LabNetlinkHeader), sizeof(expire));
    if (expire.hard != (expected_hard ? 1U : 0U) || expire.pol.index != expected_index) {
        return false;
    }
    if (expire.pol.dir != MINIOS_LAB_IPV6_NL_POLICY_OUT || expire.pol.action != MINIOS_LAB_IPV6_NL_POLICY_ALLOW) {
        return false;
    }
    if (expire.pol.lft.fields[4] != expected_soft_add || expire.pol.lft.fields[5] != expected_hard_add) {
        return false;
    }
    const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyExpire);
    const auto attrs_length = received - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyExpire);
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_POLICY_TYPE, data, length) || length != 6) {
        return false;
    }
    for (size_t i = 0; i < length; ++i) {
        if (data[i] != 0) {
            return false;
        }
    }
    return true;
}

int32_t netlink_xfrm_policy_lifetime_checks(int32_t fd) {
    const auto subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (subscriber < 0) {
        return 1;
    }
    LabNetlinkAddr bind_address{};
    bind_address.family = MINIOS_LAB_IPV6_NL_FAMILY;
    bind_address.groups = MINIOS_LAB_IPV6_NL_GROUP_EXPIRE;
    if (bind(subscriber, reinterpret_cast<sockaddr*>(&bind_address), sizeof(bind_address)) != 0) {
        close(subscriber);
        return 1;
    }
    LabNetlinkMessage message{};
    const auto create_flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                              MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL;
    if (!nl_build_ipv4_policy_lifetime(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY, create_flags, 230,
                                       MINIOS_LAB_IPV6_NL_ACQUIRE_PORT, 1, 2)) {
        close(subscriber);
        return 2;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 230, 0)) {
        close(subscriber);
        return 2;
    }
    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    if (!nl_build_ipv4_policy_get(message, 231, MINIOS_LAB_IPV6_NL_ACQUIRE_PORT) || !nl_send_message(fd, message)) {
        close(subscriber);
        return 3;
    }
    LabXfrmUserpolicyInfo policy{};
    if (!nl_read_policy_info(fd, reply, sizeof(reply), 231, MINIOS_LAB_IPV6_NL_WAIT_MS, policy)) {
        close(subscriber);
        return 3;
    }
    if (policy.lft.fields[4] != 1 || policy.lft.fields[5] != 2) {
        close(subscriber);
        return 4;
    }
    if (policy.index == 0) {
        close(subscriber);
        return 4;
    }
    const auto policy_index = policy.index;
    timespec policy_delay{1, 150000000L};
    if (nanosleep(&policy_delay, nullptr) != 0) {
        close(subscriber);
        return 5;
    }
    if (!nl_build_ipv4_policy_get(message, 232, MINIOS_LAB_IPV6_NL_ACQUIRE_PORT) || !nl_send_message(fd, message)) {
        close(subscriber);
        return 6;
    }
    ssize_t received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(subscriber);
        return 6;
    }
    if (!nl_check_policy_expire(reply, static_cast<size_t>(received), false, policy_index, 1, 2)) {
        close(subscriber);
        return 7;
    }
    if (!nl_read_policy_info(fd, reply, sizeof(reply), 232, MINIOS_LAB_IPV6_NL_WAIT_MS, policy)) {
        close(subscriber);
        return 8;
    }
    if (nanosleep(&policy_delay, nullptr) != 0) {
        close(subscriber);
        return 9;
    }
    if (!nl_build_ipv4_policy_get(message, 233, MINIOS_LAB_IPV6_NL_ACQUIRE_PORT) || !nl_send_message(fd, message)) {
        close(subscriber);
        return 10;
    }
    received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(subscriber);
        return 10;
    }
    if (!nl_check_policy_expire(reply, static_cast<size_t>(received), true, policy_index, 1, 2)) {
        close(subscriber);
        return 11;
    }
    if (!nl_expect_ack(fd, 233, -2)) {
        close(subscriber);
        return 12;
    }
    if (!nl_build_ipv4_policy_get(message, 234, MINIOS_LAB_IPV6_NL_ACQUIRE_PORT)) {
        close(subscriber);
        return 13;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 234, -2)) {
        close(subscriber);
        return 13;
    }

    if (!nl_build_ipv4_policy_lifetime(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY, create_flags, 235,
                                       MINIOS_LAB_IPV6_NL_ACQUIRE_PORT, UINT64_MAX, UINT64_MAX)) {
        close(subscriber);
        return 14;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 235, 0)) {
        close(subscriber);
        return 14;
    }
    if (!nl_build_ipv4_policy_get(message, 236, MINIOS_LAB_IPV6_NL_ACQUIRE_PORT) || !nl_send_message(fd, message)) {
        close(subscriber);
        return 15;
    }
    if (!nl_read_policy_info(fd, reply, sizeof(reply), 236, MINIOS_LAB_IPV6_NL_WAIT_MS, policy)) {
        close(subscriber);
        return 15;
    }
    const auto synthetic_index = policy.index;
    LabXfrmUserpolicyExpire expire{};
    memcpy(&expire.pol, &policy, sizeof(expire.pol));
    expire.hard = 0;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_POLEXPIRE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 237)) {
        close(subscriber);
        return 16;
    }
    if (!nl_append(message, &expire, sizeof(expire))) {
        close(subscriber);
        return 16;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 237, 0)) {
        close(subscriber);
        return 16;
    }
    received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(subscriber);
        return 17;
    }
    if (!nl_check_policy_expire(reply, static_cast<size_t>(received), false, synthetic_index, UINT64_MAX, UINT64_MAX)) {
        close(subscriber);
        return 17;
    }
    if (!nl_build_ipv4_policy_get(message, 238, MINIOS_LAB_IPV6_NL_ACQUIRE_PORT) || !nl_send_message(fd, message)) {
        close(subscriber);
        return 18;
    }
    if (!nl_read_policy_info(fd, reply, sizeof(reply), 238, MINIOS_LAB_IPV6_NL_WAIT_MS, policy)) {
        close(subscriber);
        return 18;
    }
    expire.hard = 1;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_POLEXPIRE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 239)) {
        close(subscriber);
        return 19;
    }
    if (!nl_append(message, &expire, sizeof(expire))) {
        close(subscriber);
        return 19;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 239, 0)) {
        close(subscriber);
        return 19;
    }
    received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(subscriber);
        return 20;
    }
    if (!nl_check_policy_expire(reply, static_cast<size_t>(received), true, synthetic_index, UINT64_MAX, UINT64_MAX)) {
        close(subscriber);
        return 20;
    }
    if (!nl_build_ipv4_policy_get(message, 240, MINIOS_LAB_IPV6_NL_ACQUIRE_PORT)) {
        close(subscriber);
        return 21;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 240, -2)) {
        close(subscriber);
        return 21;
    }
    close(subscriber);
    return 0;
}

int32_t netlink_xfrm_migrate_state_checks(int32_t fd) {
    const auto subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (subscriber < 0) {
        return 1;
    }
    LabNetlinkAddr bind_address{};
    bind_address.family = MINIOS_LAB_IPV6_NL_FAMILY;
    bind_address.groups = MINIOS_LAB_IPV6_NL_GROUP_MIGRATE;
    if (bind(subscriber, reinterpret_cast<sockaddr*>(&bind_address), sizeof(bind_address)) != 0) {
        close(subscriber);
        return 1;
    }
    LabNetlinkMessage message{};
    const auto state_flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                             MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL;
    if (!nl_build_ipv4_ah_tunnel_state(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 200,
                                       MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPI, MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC,
                                       MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST, 7, true, 4000, 5000,
                                       MINIOS_LAB_IPV6_NL_SA_DIR_OUT)) {
        close(subscriber);
        return 2;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 200, 0)) {
        close(subscriber);
        return 2;
    }
    LabXfrmUserMigrateState migrate{};
    memcpy(migrate.id.daddr, MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST, 4);
    migrate.id.spi = htonl(MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPI);
    migrate.id.family = MINIOS_LAB_IPV6_NL_AF_INET;
    migrate.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    memcpy(migrate.new_daddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST, 4);
    memcpy(migrate.new_saddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC, 4);
    memcpy(migrate.new_sel.saddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC, 4);
    memcpy(migrate.new_sel.daddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST, 4);
    migrate.new_sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    migrate.new_sel.prefixlen_s = 32;
    migrate.new_sel.prefixlen_d = 32;
    migrate.new_sel.proto = 17;
    migrate.new_sel.sport = htons(MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPORT1);
    migrate.new_sel.sport_mask = 0xffff;
    migrate.new_sel.dport = htons(MINIOS_LAB_IPV6_NL_MIGRATE_STATE_DPORT1);
    migrate.new_sel.dport_mask = 0x1fff;
    migrate.new_reqid = 9;
    migrate.new_family = MINIOS_LAB_IPV6_NL_AF_INET;

    // 错误路径：零 SPI、保留字段、未知 flags、非零标记、缺失 SA、非法选择器与不支持属性。
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 201)) {
        close(subscriber);
        return 3;
    }
    LabXfrmUserMigrateState invalid = migrate;
    invalid.id.spi = 0;
    if (!nl_append(message, &invalid, sizeof(invalid))) {
        close(subscriber);
        return 3;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 3;
    }
    if (!nl_expect_ack(fd, 201, -22)) {
        close(subscriber);
        return 3;
    }

    invalid = migrate;
    invalid.reserved = 1;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 202)) {
        close(subscriber);
        return 4;
    }
    if (!nl_append(message, &invalid, sizeof(invalid))) {
        close(subscriber);
        return 4;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 4;
    }
    if (!nl_expect_ack(fd, 202, -22)) {
        close(subscriber);
        return 4;
    }

    invalid = migrate;
    invalid.flags = 4;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 203)) {
        close(subscriber);
        return 5;
    }
    if (!nl_append(message, &invalid, sizeof(invalid))) {
        close(subscriber);
        return 5;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 5;
    }
    if (!nl_expect_ack(fd, 203, -22)) {
        close(subscriber);
        return 5;
    }

    invalid = migrate;
    invalid.old_mark.value = 1;
    invalid.old_mark.mask = 1;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 204)) {
        close(subscriber);
        return 6;
    }
    if (!nl_append(message, &invalid, sizeof(invalid))) {
        close(subscriber);
        return 6;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 6;
    }
    if (!nl_expect_ack(fd, 204, MINIOS_LAB_IPV6_NL_ERRNO_ESRCH)) {
        close(subscriber);
        return 6;
    }

    invalid = migrate;
    invalid.id.spi = htonl(0x77889977U);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 205)) {
        close(subscriber);
        return 7;
    }
    if (!nl_append(message, &invalid, sizeof(invalid))) {
        close(subscriber);
        return 7;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 7;
    }
    if (!nl_expect_ack(fd, 205, MINIOS_LAB_IPV6_NL_ERRNO_ESRCH)) {
        close(subscriber);
        return 7;
    }

    invalid = migrate;
    invalid.new_sel.prefixlen_s = 33;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 206)) {
        close(subscriber);
        return 8;
    }
    if (!nl_append(message, &invalid, sizeof(invalid))) {
        close(subscriber);
        return 8;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 8;
    }
    if (!nl_expect_ack(fd, 206, -22)) {
        close(subscriber);
        return 8;
    }

    const uint8_t unsupported_attr[4]{0, 0, 0, 0};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 207)) {
        close(subscriber);
        return 9;
    }
    if (!nl_append(message, &migrate, sizeof(migrate))) {
        close(subscriber);
        return 9;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_KMADDRESS, unsupported_attr, sizeof(unsupported_attr))) {
        close(subscriber);
        return 9;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 9;
    }
    if (!nl_expect_ack(fd, 207, -95)) {
        close(subscriber);
        return 9;
    }

    // 显式 new_sel 迁移：保留密钥并回报实际 selector、reqid 与 SA_DIR。
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 208)) {
        close(subscriber);
        return 10;
    }
    if (!nl_append(message, &migrate, sizeof(migrate))) {
        close(subscriber);
        return 10;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 10;
    }
    if (!nl_expect_ack(fd, 208, 0)) {
        close(subscriber);
        return 10;
    }

    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(subscriber);
        return 11;
    }
    if (!nl_check_migrate_state_event(reply, static_cast<size_t>(received), 208, migrate,
                                      MINIOS_LAB_IPV6_NL_SA_DIR_OUT)) {
        close(subscriber);
        return 11;
    }
    if (!nl_check_missing_state(fd, 209, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPI, MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST)) {
        close(subscriber);
        return 12;
    }
    if (!nl_check_migrated_state(fd, 210, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPI, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC,
                                 MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST, 9, migrate.new_sel,
                                 MINIOS_LAB_IPV6_NL_SA_DIR_OUT)) {
        close(subscriber);
        return 12;
    }

    // 定义一个选择器匹配但端点不同的冲突 SA，验证迁移目标已被占用时保持原状态。
    if (!nl_build_ipv4_ah_tunnel_state(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 211,
                                       MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPI, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC,
                                       MINIOS_LAB_IPV6_NL_MIGRATE_STATE_COLLISION_DST, 77, false, 0, 0, 0)) {
        close(subscriber);
        return 13;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 211, 0)) {
        close(subscriber);
        return 13;
    }
    LabXfrmUserMigrateState collision = migrate;
    memcpy(collision.id.daddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST, 4);
    memcpy(collision.new_daddr, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_COLLISION_DST, 4);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 212)) {
        close(subscriber);
        return 14;
    }
    if (!nl_append(message, &collision, sizeof(collision))) {
        close(subscriber);
        return 14;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 14;
    }
    if (!nl_expect_ack(fd, 212, -17)) {
        close(subscriber);
        return 14;
    }

    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_DELSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  213)) {
        close(subscriber);
        return 15;
    }
    LabXfrmUsersaId remove_id{};
    memcpy(remove_id.daddr, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_COLLISION_DST, 4);
    remove_id.spi = htonl(MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPI);
    remove_id.family = MINIOS_LAB_IPV6_NL_AF_INET;
    remove_id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    if (!nl_append(message, &remove_id, sizeof(remove_id))) {
        close(subscriber);
        return 15;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 15;
    }
    if (!nl_expect_ack(fd, 213, 0)) {
        close(subscriber);
        return 15;
    }

    // UPDATE_H2H_SEL 从新端点派生选择器并保留旧选择器的端口等字段。
    LabXfrmUserMigrateState update = migrate;
    memcpy(update.id.daddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST, 4);
    memcpy(update.new_daddr, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_DST2, 4);
    memcpy(update.new_saddr, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SRC2, 4);
    update.new_reqid = 11;
    update.flags = MINIOS_LAB_IPV6_NL_MIGRATE_STATE_UPDATE_H2H_SEL | MINIOS_LAB_IPV6_NL_MIGRATE_STATE_CLEAR_OFFLOAD;
    update.new_sel.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    update.new_sel.prefixlen_s = 0;
    update.new_sel.prefixlen_d = 0;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 214)) {
        close(subscriber);
        return 16;
    }
    if (!nl_append(message, &update, sizeof(update))) {
        close(subscriber);
        return 16;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 16;
    }
    if (!nl_expect_ack(fd, 214, 0)) {
        close(subscriber);
        return 16;
    }

    received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(subscriber);
        return 17;
    }
    LabXfrmUserMigrateState expected_update = update;
    expected_update.new_sel = migrate.new_sel;
    memcpy(expected_update.new_sel.saddr, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SRC2, 4);
    memcpy(expected_update.new_sel.daddr, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_DST2, 4);
    if (!nl_check_migrate_state_event(reply, static_cast<size_t>(received), 214, expected_update,
                                      MINIOS_LAB_IPV6_NL_SA_DIR_OUT)) {
        close(subscriber);
        return 17;
    }
    if (!nl_check_missing_state(fd, 215, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPI, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST)) {
        close(subscriber);
        return 18;
    }
    if (!nl_check_migrated_state(fd, 216, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SPI, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SRC2,
                                 MINIOS_LAB_IPV6_NL_MIGRATE_STATE_DST2, 11, expected_update.new_sel,
                                 MINIOS_LAB_IPV6_NL_SA_DIR_OUT)) {
        close(subscriber);
        return 18;
    }

    // 非完整主机选择器的 SA 不允许 UPDATE_H2H_SEL。
    if (!nl_build_ipv4_ah_tunnel_state(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 217,
                                       MINIOS_LAB_IPV6_NL_MIGRATE_STATE_TEMP_SPI, MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC,
                                       MINIOS_LAB_IPV6_NL_MIGRATE_STATE_TEMP_DST, 0, false, 0, 0, 0)) {
        close(subscriber);
        return 19;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 217, 0)) {
        close(subscriber);
        return 19;
    }
    LabXfrmUserMigrateState temp_update = migrate;
    temp_update.id.spi = htonl(MINIOS_LAB_IPV6_NL_MIGRATE_STATE_TEMP_SPI);
    memcpy(temp_update.id.daddr, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_TEMP_DST, 4);
    temp_update.flags = MINIOS_LAB_IPV6_NL_MIGRATE_STATE_UPDATE_H2H_SEL;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 218)) {
        close(subscriber);
        return 20;
    }
    if (!nl_append(message, &temp_update, sizeof(temp_update))) {
        close(subscriber);
        return 20;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 20;
    }
    if (!nl_expect_ack(fd, 218, -22)) {
        close(subscriber);
        return 20;
    }

    remove_id.spi = htonl(MINIOS_LAB_IPV6_NL_MIGRATE_STATE_TEMP_SPI);
    memcpy(remove_id.daddr, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_TEMP_DST, 4);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_DELSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  219)) {
        close(subscriber);
        return 21;
    }
    if (!nl_append(message, &remove_id, sizeof(remove_id))) {
        close(subscriber);
        return 21;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 21;
    }
    if (!nl_expect_ack(fd, 219, 0)) {
        close(subscriber);
        return 21;
    }

    // 配置策略后通过迁移后的隧道 SA 实际发送 AH 流量，验证密钥与隧道端点持续可用。
    if (!nl_build_ipv4_ah_tunnel_policy(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY, state_flags, 220,
                                        MINIOS_LAB_IPV6_NL_MIGRATE_STATE_SRC2, MINIOS_LAB_IPV6_NL_MIGRATE_STATE_DST2)) {
        close(subscriber);
        return 22;
    }
    if (!nl_send_message(fd, message)) {
        close(subscriber);
        return 22;
    }
    if (!nl_expect_ack(fd, 220, 0)) {
        close(subscriber);
        return 22;
    }

    uint64_t ah_before = 0;
    if (!ipsec_runtime_stat("ah_ok", ah_before) || !nl_send_migrate_traffic()) {
        close(subscriber);
        return 23;
    }
    uint64_t ah_after = 0;
    if (!ipsec_runtime_stat("ah_ok", ah_after) || ah_after <= ah_before) {
        close(subscriber);
        return 24;
    }
    close(subscriber);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 221)) {
        return 25;
    }
    nl_finish(message);
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 221, 0)) {
        return 25;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 222)) {
        return 26;
    }
    const uint8_t flush_proto = 0;
    if (!nl_append(message, &flush_proto, 1)) {
        return 26;
    }
    nl_finish(message);
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 222, 0)) {
        return 26;
    }
    return 0;
}

int32_t netlink_xfrm_migrate_multi_checks(int32_t fd) {
    LabNetlinkMessage message{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 240)) {
        return 1;
    }
    const uint8_t flush_proto = 0;
    if (!nl_append(message, &flush_proto, 1)) {
        return 1;
    }
    nl_finish(message);
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 240, 0)) {
        return 2;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 241)) {
        return 3;
    }
    nl_finish(message);
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 241, 0)) {
        return 3;
    }
    const auto subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (subscriber < 0) {
        return 4;
    }
    LabNetlinkAddr bind_address{};
    bind_address.family = MINIOS_LAB_IPV6_NL_FAMILY;
    bind_address.groups = MINIOS_LAB_IPV6_NL_GROUP_MIGRATE;
    if (bind(subscriber, reinterpret_cast<sockaddr*>(&bind_address), sizeof(bind_address)) != 0) {
        close(subscriber);
        return 4;
    }
    const auto state_flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                             MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL;
    if (!nl_build_ipv4_ah_tunnel_state(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 242,
                                       MINIOS_LAB_IPV6_NL_MIGRATE_MULTI_SPI_A, MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC,
                                       MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST, 0, false, 0, 0, 0)) {
        close(subscriber);
        return 5;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 242, 0)) {
        close(subscriber);
        return 5;
    }
    if (!nl_build_ipv4_ah_tunnel_state(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 243,
                                       MINIOS_LAB_IPV6_NL_MIGRATE_MULTI_SPI_B,
                                       MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_OLD_SRC_B,
                                       MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_OLD_DST_B, 0, false, 0, 0, 0)) {
        close(subscriber);
        return 6;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 243, 0)) {
        close(subscriber);
        return 6;
    }
    if (!nl_build_ipv4_ah_tunnel_state(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 244,
                                       MINIOS_LAB_IPV6_NL_MIGRATE_MULTI_SPI_B,
                                       MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_COLLISION_SRC,
                                       MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_COLLISION_DST, 0, false, 0, 0, 0)) {
        close(subscriber);
        return 7;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 244, 0)) {
        close(subscriber);
        return 7;
    }
    if (!nl_build_ipv4_ah_tunnel_policy(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY, state_flags, 245,
                                        MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC, MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST)) {
        close(subscriber);
        return 8;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 245, 0)) {
        close(subscriber);
        return 8;
    }
    LabXfrmUserpolicyId policy_id{};
    memcpy(policy_id.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(policy_id.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    policy_id.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    policy_id.sel.prefixlen_s = 32;
    policy_id.sel.prefixlen_d = 32;
    policy_id.sel.proto = 17;
    policy_id.sel.dport = htons(MINIOS_LAB_IPV6_NL_ACQUIRE_PORT);
    policy_id.sel.dport_mask = 0xffff;
    policy_id.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
    LabXfrmUserMigrate entries[MINIOS_LAB_IPV6_NL_MIGRATE_MAX_BUNDLES]{};
    nl_fill_ipv4_migrate_entry(entries[0], MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL, 0,
                               MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC, MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST,
                               MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST);
    nl_fill_ipv4_migrate_entry(entries[1], MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL, 0,
                               MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_OLD_SRC_B,
                               MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_OLD_DST_B,
                               MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_NEW_SRC_B,
                               MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_COLLISION_DST);
    if (!nl_build_ipv4_migrate_request(message, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 250,
                                       policy_id, entries, 2, nullptr)) {
        close(subscriber);
        return 9;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 250, -17)) {
        close(subscriber);
        return 9;
    }
    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_DEFAULT_WAIT_MS, received)) {
        close(subscriber);
        return 10;
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000003 77889971") || !ipsec_state_contains("tunnel 7f000004 7f000003")) {
        close(subscriber);
        return 11;
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000007 77889972") || !ipsec_state_contains("tunnel 7f000008 7f000007")) {
        close(subscriber);
        return 11;
    }
    if (ipsec_state_contains("sa ah ipv4 7f000005 77889971") || ipsec_state_contains("sa ah ipv4 7f000009 77889972")) {
        close(subscriber);
        return 12;
    }
    uint64_t ah_before = 0;
    uint64_t ah_after = 0;
    if (!ipsec_runtime_stat("ah_ok", ah_before) || !nl_send_migrate_traffic()) {
        close(subscriber);
        return 13;
    }
    if (!ipsec_runtime_stat("ah_ok", ah_after) || ah_after <= ah_before) {
        close(subscriber);
        return 14;
    }
    memcpy(entries[1].new_daddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_MULTI_NEW_DST_B, 4);
    for (size_t i = 2; i < MINIOS_LAB_IPV6_NL_MIGRATE_MAX_BUNDLES; ++i) {
        uint8_t old_source[4]{};
        uint8_t old_destination[4]{};
        uint8_t new_source[4]{};
        uint8_t new_destination[4]{};
        memcpy(old_source, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
        memcpy(old_destination, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
        memcpy(new_source, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
        memcpy(new_destination, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
        const auto base = static_cast<uint8_t>(MINIOS_LAB_IPV6_NL_MIGRATE_MULTI_DUMMY_OLD_SOURCE_OCTET +
                                               (i - 2) * MINIOS_LAB_IPV6_NL_MIGRATE_MULTI_DUMMY_STEP);
        old_source[3] = base;
        old_destination[3] = static_cast<uint8_t>(base + 1);
        new_source[3] = static_cast<uint8_t>(base + 2);
        new_destination[3] = static_cast<uint8_t>(base + 3);
        nl_fill_ipv4_migrate_entry(entries[i], MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL, 0,
                                   old_source, old_destination, new_source, new_destination);
    }
    LabXfrmUserKmaddress kmaddress{};
    memcpy(kmaddress.local, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC, 4);
    memcpy(kmaddress.remote, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST, 4);
    kmaddress.family = MINIOS_LAB_IPV6_NL_AF_INET;
    if (!nl_build_ipv4_migrate_request(message, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 251,
                                       policy_id, entries, MINIOS_LAB_IPV6_NL_MIGRATE_MAX_BUNDLES, &kmaddress)) {
        close(subscriber);
        return 15;
    }
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 251, 0)) {
        close(subscriber);
        return 15;
    }
    received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(subscriber);
        return 16;
    }
    if (!nl_check_migrate_event(reply, static_cast<size_t>(received), policy_id, entries,
                                MINIOS_LAB_IPV6_NL_MIGRATE_MAX_BUNDLES, &kmaddress)) {
        close(subscriber);
        return 17;
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000005 77889971") || !ipsec_state_contains("tunnel 7f000006 7f000005")) {
        close(subscriber);
        return 18;
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000009 77889972") || !ipsec_state_contains("tunnel 7f00000a 7f000009")) {
        close(subscriber);
        return 18;
    }
    if (ipsec_state_contains("sa ah ipv4 7f000003 77889971") || ipsec_state_contains("sa ah ipv4 7f000007 77889972")) {
        close(subscriber);
        return 19;
    }
    if (!ipsec_runtime_stat("ah_ok", ah_before) || !nl_send_migrate_traffic()) {
        close(subscriber);
        return 20;
    }
    if (!ipsec_runtime_stat("ah_ok", ah_after) || ah_after <= ah_before) {
        close(subscriber);
        return 21;
    }
    close(subscriber);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 252)) {
        return 22;
    }
    nl_finish(message);
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 252, 0)) {
        return 22;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 253)) {
        return 23;
    }
    if (!nl_append(message, &flush_proto, 1)) {
        return 23;
    }
    nl_finish(message);
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 253, 0)) {
        return 23;
    }
    return 0;
}

int32_t netlink_xfrm_attribute_checks(int32_t fd) {
    LabNetlinkMessage message{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 300)) {
        return 1;
    }
    const uint8_t flush_proto = 0;
    if (!nl_append(message, &flush_proto, 1)) {
        return 1;
    }
    auto send_and_ack = [&](uint32_t sequence, int32_t expected_error) {
        return nl_send_message(fd, message) && nl_expect_ack(fd, sequence, expected_error);
    };
    auto attr_u32 = [&](const uint8_t* attrs, size_t attrs_length, uint16_t type, uint32_t& value) {
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, type, data, length)) {
            return false;
        }
        if (length != sizeof(uint32_t)) {
            return false;
        }
        memcpy(&value, data, sizeof(value));
        return true;
    };
    auto attr_mark = [&](const uint8_t* attrs, size_t attrs_length, uint16_t type, uint32_t& value, uint32_t& mask) {
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, type, data, length)) {
            return false;
        }
        if (length != sizeof(LabXfrmMark)) {
            return false;
        }
        LabXfrmMark mark{};
        memcpy(&mark, data, sizeof(mark));
        value = mark.value;
        mask = mark.mask;
        return true;
    };
    auto attr_encap = [&](const uint8_t* attrs, size_t attrs_length, uint16_t type, LabXfrmEncapTmpl& out) {
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, type, data, length)) {
            return false;
        }
        if (length != sizeof(LabXfrmEncapTmpl)) {
            return false;
        }
        memcpy(&out, data, sizeof(out));
        return true;
    };
    auto attr_sec_ctx = [&](const uint8_t* attrs, size_t attrs_length, uint16_t type, LabXfrmUserSecCtx& header,
                            const uint8_t*& context_data, size_t& context_length) {
        const uint8_t* payload = nullptr;
        size_t payload_length = 0;
        if (!nl_find_attr(attrs, attrs_length, type, payload, payload_length)) {
            return false;
        }
        if (payload_length < sizeof(header)) {
            return false;
        }
        memcpy(&header, payload, sizeof(header));
        if (payload_length != header.len) {
            return false;
        }
        if (header.ctx_len != payload_length - sizeof(header)) {
            return false;
        }
        context_data = payload + sizeof(header);
        context_length = header.ctx_len;
        return true;
    };
    nl_finish(message);
    if (!send_and_ack(300, 0)) {
        return 2;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 301)) {
        return 3;
    }
    nl_finish(message);
    if (!send_and_ack(301, 0)) {
        return 3;
    }
    const auto state_flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                             MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL;
    if (!nl_build_state_add(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 302, MINIOS_LAB_IPV6_NL_PROTO_ESP,
                            MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI, false)) {
        return 4;
    }
    if (!nl_append_mark(message, 1, 0)) {
        return 4;
    }
    nl_finish(message);
    if (!send_and_ack(302, -22)) {
        return 4;
    }
    if (!nl_build_state_add(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 303, MINIOS_LAB_IPV6_NL_PROTO_ESP,
                            MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI, false)) {
        return 5;
    }
    LabXfrmEncapTmpl invalid_encap{};
    invalid_encap.encap_type = 3;
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_ENCAP, &invalid_encap, sizeof(invalid_encap))) {
        return 5;
    }
    nl_finish(message);
    if (!send_and_ack(303, -22)) {
        return 5;
    }
    if (!nl_build_state_add(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 304, MINIOS_LAB_IPV6_NL_PROTO_ESP,
                            MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI, false)) {
        return 6;
    }
    LabXfrmUserSecCtx invalid_context{};
    invalid_context.len = MINIOS_LAB_IPV6_NL_SEC_CTX_HEADER_BYTES;
    invalid_context.exttype = MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX;
    invalid_context.ctx_alg = MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG;
    invalid_context.ctx_doi = MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI;
    invalid_context.ctx_len = 4;
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX, &invalid_context, sizeof(invalid_context))) {
        return 6;
    }
    nl_finish(message);
    if (!send_and_ack(304, -22)) {
        return 6;
    }
    const uint32_t mtimer = MINIOS_LAB_IPV6_NL_ATTR_MTIMER_SECONDS;
    const uint32_t set_mark_value = MINIOS_LAB_IPV6_NL_ATTR_SET_MARK_VALUE;
    const uint32_t set_mark_mask = MINIOS_LAB_IPV6_NL_ATTR_SET_MARK_MASK_VALUE;
    const uint32_t updated_set_mark_value = MINIOS_LAB_IPV6_NL_ATTR_UPDATED_SET_MARK_VALUE;
    const uint32_t updated_set_mark_mask = MINIOS_LAB_IPV6_NL_ATTR_UPDATED_SET_MARK_MASK_VALUE;
    const uint8_t sa_dir_in = MINIOS_LAB_IPV6_NL_ATTR_SA_DIR_IN;
    auto build_state_with_attrs = [&](uint16_t type, uint16_t flags, uint32_t sequence, uint32_t sm_value,
                                      uint32_t sm_mask) {
        if (!nl_build_state_add(message, type, flags, sequence, MINIOS_LAB_IPV6_NL_PROTO_ESP,
                                MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI, false)) {
            return false;
        }
        if (!nl_append_mark(message, MINIOS_LAB_IPV6_NL_ATTR_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
            return false;
        }
        if (!nl_append_encap(message, MINIOS_LAB_IPV6_NL_ATTR_ENCAP_SPORT, MINIOS_LAB_IPV6_NL_ATTR_ENCAP_DPORT,
                             MINIOS_LAB_IPV6_NL_ATTR_ENCAP_OA)) {
            return false;
        }
        if (!nl_append_sec_ctx(message, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI,
                               MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA)) {
            return false;
        }
        if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SET_MARK, &sm_value, sizeof(sm_value))) {
            return false;
        }
        if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SET_MARK_MASK, &sm_mask, sizeof(sm_mask))) {
            return false;
        }
        if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_MTIMER_THRESH, &mtimer, sizeof(mtimer))) {
            return false;
        }
        if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR, &sa_dir_in, sizeof(sa_dir_in))) {
            return false;
        }
        nl_finish(message);
        return true;
    };
    if (!build_state_with_attrs(MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 305, set_mark_value, set_mark_mask)) {
        return 7;
    }
    if (!send_and_ack(305, 0)) {
        return 7;
    }
    if (!build_state_with_attrs(MINIOS_LAB_IPV6_NL_MSG_UPDSA,
                                MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 340,
                                updated_set_mark_value, updated_set_mark_mask)) {
        return 7;
    }
    if (!send_and_ack(340, 0)) {
        return 7;
    }
    auto build_state_lookup = [&](uint32_t sequence, bool marked, uint32_t mark_value, uint32_t mark_mask) {
        if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, sequence)) {
            return false;
        }
        LabXfrmUsersaId id{};
        memcpy(id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(id.daddr));
        id.spi = htonl(MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI);
        id.family = MINIOS_LAB_IPV6_NL_AF_INET6;
        id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
        if (!nl_append(message, &id, sizeof(id))) {
            return false;
        }
        if (marked && !nl_append_mark(message, mark_value, mark_mask)) {
            return false;
        }
        nl_finish(message);
        return true;
    };
    if (!build_state_lookup(306, false, 0, 0) || !send_and_ack(306, -2)) {
        return 8;
    }
    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    ssize_t received = 0;
    auto get_state_with_mark = [&](uint32_t sequence, uint32_t mark_value, uint32_t mark_mask) {
        if (!build_state_lookup(sequence, true, mark_value, mark_mask) || !nl_send_message(fd, message)) {
            return false;
        }
        received = 0;
        return nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) &&
               nl_check_state_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_NL_MSG_NEWSA, sequence,
                                      MINIOS_LAB_IPV6_NL_PROTO_ESP, MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI, false);
    };
    if (!build_state_lookup(307, true, MINIOS_LAB_IPV6_NL_ATTR_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) ||
        !nl_send_message(fd, message)) {
        return 9;
    }
    received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo))) {
        return 9;
    }
    {
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSA || header.sequence != 307) {
            return 9;
        }
        if (header.length != static_cast<uint32_t>(received)) {
            return 9;
        }
        const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo);
        const auto attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUsersaInfo);
        uint32_t actual_mark_value = 0;
        uint32_t actual_mark_mask = 0;
        if (!attr_mark(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MARK, actual_mark_value, actual_mark_mask)) {
            return 10;
        }
        if (actual_mark_value != MINIOS_LAB_IPV6_NL_ATTR_MARK_VALUE ||
            actual_mark_mask != MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) {
            return 10;
        }
        LabXfrmEncapTmpl actual_encap{};
        if (!attr_encap(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_ENCAP, actual_encap)) {
            return 11;
        }
        if (actual_encap.encap_type != 2 || ntohs(actual_encap.encap_sport) != MINIOS_LAB_IPV6_NL_ATTR_ENCAP_SPORT) {
            return 11;
        }
        if (ntohs(actual_encap.encap_dport) != MINIOS_LAB_IPV6_NL_ATTR_ENCAP_DPORT) {
            return 11;
        }
        if (memcmp(actual_encap.encap_oa, MINIOS_LAB_IPV6_NL_ATTR_ENCAP_OA, 4) != 0) {
            return 11;
        }
        LabXfrmUserSecCtx actual_context{};
        const uint8_t* context_data = nullptr;
        size_t context_length = 0;
        if (!attr_sec_ctx(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX, actual_context, context_data,
                          context_length)) {
            return 12;
        }
        if (actual_context.exttype != MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX ||
            actual_context.ctx_alg != MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG) {
            return 12;
        }
        if (actual_context.ctx_doi != MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI) {
            return 12;
        }
        if (context_length != strlen(MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA)) {
            return 12;
        }
        if (memcmp(context_data, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA, context_length) != 0) {
            return 12;
        }
        uint32_t observed = 0;
        if (!attr_u32(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SET_MARK, observed)) {
            return 13;
        }
        if (observed != updated_set_mark_value) {
            return 13;
        }
        if (!attr_u32(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SET_MARK_MASK, observed)) {
            return 13;
        }
        if (observed != updated_set_mark_mask) {
            return 13;
        }
        if (!attr_u32(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MTIMER_THRESH, observed)) {
            return 14;
        }
        if (observed != mtimer) {
            return 14;
        }
        const uint8_t* nat_keepalive_data = nullptr;
        size_t nat_keepalive_length = 0;
        if (nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_NAT_KEEPALIVE_INTERVAL, nat_keepalive_data,
                         nat_keepalive_length)) {
            return 14;
        }
        const uint8_t* sa_dir_data = nullptr;
        size_t sa_dir_length = 0;
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR, sa_dir_data, sa_dir_length)) {
            return 15;
        }
        if (sa_dir_length != 1 || sa_dir_data[0] != MINIOS_LAB_IPV6_NL_ATTR_SA_DIR_IN) {
            return 15;
        }
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_DUMP,
                  348)) {
        return 16;
    }
    nl_finish(message);
    if (!nl_send_message(fd, message)) {
        return 16;
    }
    size_t state_dump_count = 0;
    bool state_dump_done = false;
    bool state_dump_mark_found = false;
    for (int32_t index = 0; index < 4; ++index) {
        received = 0;
        if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
            return 16;
        }
        LabNetlinkHeader dump_header{};
        memcpy(&dump_header, reply, sizeof(dump_header));
        if (dump_header.sequence != 348) {
            return 16;
        }
        if (dump_header.type == MINIOS_LAB_IPV6_NL_MSG_DONE) {
            state_dump_done = true;
            break;
        }
        if (dump_header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSA ||
            (dump_header.flags & MINIOS_LAB_IPV6_NL_FLAG_MULTI) == 0) {
            return 16;
        }
        ++state_dump_count;
        const uint8_t* dump_attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo);
        const auto dump_attrs_length =
            static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUsersaInfo);
        const uint8_t* dump_data = nullptr;
        size_t dump_length = 0;
        if (nl_find_attr(dump_attrs, dump_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MARK, dump_data, dump_length) &&
            dump_length == sizeof(LabXfrmMark)) {
            LabXfrmMark dump_mark{};
            memcpy(&dump_mark, dump_data, sizeof(dump_mark));
            if (dump_mark.value == MINIOS_LAB_IPV6_NL_ATTR_MARK_VALUE &&
                dump_mark.mask == MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) {
                state_dump_mark_found = true;
            }
        }
    }
    if (!state_dump_done || state_dump_count != 1) {
        return 16;
    }
    if (!state_dump_mark_found) {
        return 16;
    }
    if (!build_state_lookup(308, true, 0x9999, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return 16;
    }
    if (!send_and_ack(308, -2)) {
        return 16;
    }
    const auto subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (subscriber < 0) {
        return 17;
    }
    LabNetlinkAddr bind_address{};
    bind_address.family = MINIOS_LAB_IPV6_NL_FAMILY;
    bind_address.groups = MINIOS_LAB_IPV6_NL_GROUP_MIGRATE;
    if (bind(subscriber, reinterpret_cast<sockaddr*>(&bind_address), sizeof(bind_address)) != 0) {
        close(subscriber);
        return 17;
    }
    auto fail = [&](int32_t code) {
        close(subscriber);
        return code;
    };
    LabXfrmUserMigrateState migrate{};
    memcpy(migrate.id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(migrate.id.daddr));
    migrate.id.spi = htonl(MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI);
    migrate.id.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    migrate.id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
    migrate.old_mark.value = MINIOS_LAB_IPV6_NL_ATTR_MARK_VALUE;
    migrate.old_mark.mask = MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK;
    memcpy(migrate.new_daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(migrate.new_daddr));
    memcpy(migrate.new_saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(migrate.new_saddr));
    migrate.new_sel.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    migrate.new_family = MINIOS_LAB_IPV6_NL_AF_INET6;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 309) ||
        !nl_append(message, &migrate, sizeof(migrate))) {
        return fail(18);
    }
    const auto migrated_mtimer = MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MTIMER_SECONDS;
    const auto migrated_nat = MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_NAT_KEEPALIVE_SECONDS;
    const uint32_t migrated_set_mark_value = 5;
    const uint32_t migrated_set_mark_mask = 7;
    if (!nl_append_mark(message, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(18);
    }
    if (!nl_append_encap(message, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_ENCAP_SPORT,
                         MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_ENCAP_DPORT, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_ENCAP_OA)) {
        return fail(18);
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SET_MARK, &migrated_set_mark_value,
                        sizeof(migrated_set_mark_value))) {
        return fail(18);
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SET_MARK_MASK, &migrated_set_mark_mask,
                        sizeof(migrated_set_mark_mask))) {
        return fail(18);
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_MTIMER_THRESH, &migrated_mtimer, sizeof(migrated_mtimer))) {
        return fail(18);
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_NAT_KEEPALIVE_INTERVAL, &migrated_nat, sizeof(migrated_nat))) {
        return fail(18);
    }
    nl_finish(message);
    if (!send_and_ack(309, 0)) {
        return fail(19);
    }
    received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserMigrateState))) {
        return fail(20);
    }
    {
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE) {
            return fail(20);
        }
        if (header.sequence != 309) {
            return fail(20);
        }
        if (header.pid != 0) {
            return fail(20);
        }
        const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserMigrateState);
        const auto attrs_length =
            static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserMigrateState);
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MARK, data, length) ||
            length != sizeof(LabXfrmMark)) {
            return fail(21);
        }
        LabXfrmMark actual_mark{};
        memcpy(&actual_mark, data, sizeof(actual_mark));
        if (actual_mark.value != MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE ||
            actual_mark.mask != MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) {
            return fail(21);
        }
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_ENCAP, data, length) ||
            length != sizeof(LabXfrmEncapTmpl)) {
            return fail(22);
        }
        LabXfrmEncapTmpl actual_encap{};
        memcpy(&actual_encap, data, sizeof(actual_encap));
        if (ntohs(actual_encap.encap_sport) != MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_ENCAP_SPORT) {
            return fail(22);
        }
        if (ntohs(actual_encap.encap_dport) != MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_ENCAP_DPORT) {
            return fail(22);
        }
        if (memcmp(actual_encap.encap_oa, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_ENCAP_OA, 4) != 0) {
            return fail(22);
        }
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MTIMER_THRESH, data, length)) {
            return fail(23);
        }
        if (*reinterpret_cast<const uint32_t*>(data) != migrated_mtimer) {
            return fail(23);
        }
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_NAT_KEEPALIVE_INTERVAL, data, length)) {
            return fail(23);
        }
        if (*reinterpret_cast<const uint32_t*>(data) != migrated_nat) {
            return fail(23);
        }
    }
    if (!get_state_with_mark(310, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(24);
    }
    if (!build_state_lookup(311, true, MINIOS_LAB_IPV6_NL_ATTR_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) ||
        !send_and_ack(311, -2)) {
        return fail(25);
    }
    LabXfrmUserMigrateState remove_encap = migrate;
    remove_encap.old_mark.value = MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE;
    remove_encap.old_mark.mask = MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK;
    LabXfrmEncapTmpl removed_encap{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 367)) {
        return fail(50);
    }
    if (!nl_append(message, &remove_encap, sizeof(remove_encap))) {
        return fail(50);
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_ENCAP, &removed_encap, sizeof(removed_encap))) {
        return fail(50);
    }
    nl_finish(message);
    if (!send_and_ack(367, 0)) {
        return fail(50);
    }
    received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserMigrateState))) {
        return fail(50);
    }
    {
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE || header.sequence != 367) {
            return fail(50);
        }
        const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserMigrateState);
        const auto attrs_length =
            static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserMigrateState);
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_ENCAP, data, length) ||
            length != sizeof(LabXfrmEncapTmpl)) {
            return fail(50);
        }
        LabXfrmEncapTmpl actual_encap{};
        memcpy(&actual_encap, data, sizeof(actual_encap));
        if (actual_encap.encap_type != 0) {
            return fail(50);
        }
        if (nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MTIMER_THRESH, data, length)) {
            return fail(50);
        }
        if (nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_NAT_KEEPALIVE_INTERVAL, data, length)) {
            return fail(50);
        }
        if (nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MARK, data, length)) {
            return fail(50);
        }
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR, data, length)) {
            return fail(50);
        }
    }
    const uint32_t removed_mtimer = MINIOS_LAB_IPV6_NL_ATTR_MTIMER_SECONDS;
    const uint32_t removed_nat = MINIOS_LAB_IPV6_NL_ATTR_NAT_KEEPALIVE_SECONDS;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 368)) {
        return fail(51);
    }
    if (!nl_append(message, &remove_encap, sizeof(remove_encap))) {
        return fail(51);
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_MTIMER_THRESH, &removed_mtimer, sizeof(removed_mtimer))) {
        return fail(51);
    }
    nl_finish(message);
    if (!send_and_ack(368, -22)) {
        return fail(51);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE_STATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 369)) {
        return fail(51);
    }
    if (!nl_append(message, &remove_encap, sizeof(remove_encap))) {
        return fail(51);
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_NAT_KEEPALIVE_INTERVAL, &removed_nat, sizeof(removed_nat))) {
        return fail(51);
    }
    nl_finish(message);
    if (!send_and_ack(369, -22)) {
        return fail(51);
    }
    if (!build_state_lookup(371, true, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE,
                            MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) ||
        !nl_send_message(fd, message)) {
        return fail(52);
    }
    received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo))) {
        return fail(52);
    }
    {
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSA || header.sequence != 371) {
            return fail(52);
        }
        const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo);
        const auto attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUsersaInfo);
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MARK, data, length) ||
            length != sizeof(LabXfrmMark)) {
            return fail(52);
        }
        LabXfrmMark actual_mark{};
        memcpy(&actual_mark, data, sizeof(actual_mark));
        if (actual_mark.value != MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE ||
            actual_mark.mask != MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) {
            return fail(52);
        }
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SET_MARK, data, length)) {
            return fail(52);
        }
        if (length != sizeof(uint32_t)) {
            return fail(52);
        }
        if (*reinterpret_cast<const uint32_t*>(data) != migrated_set_mark_value) {
            return fail(52);
        }
        if (nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_ENCAP, data, length)) {
            return fail(52);
        }
        if (nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MTIMER_THRESH, data, length)) {
            return fail(52);
        }
        if (nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_NAT_KEEPALIVE_INTERVAL, data, length)) {
            return fail(52);
        }
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX, data, length)) {
            return fail(52);
        }
    }
    LabXfrmAeventId aevent{};
    memcpy(aevent.sa_id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(aevent.sa_id.daddr));
    aevent.sa_id.spi = htonl(MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI);
    aevent.sa_id.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    aevent.sa_id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
    memcpy(aevent.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(aevent.saddr));
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETAE, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 360) ||
        !nl_append(message, &aevent, sizeof(aevent))) {
        return fail(41);
    }
    nl_finish(message);
    if (!send_and_ack(360, -2)) {
        return fail(41);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETAE, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 361)) {
        return fail(42);
    }
    if (!nl_append(message, &aevent, sizeof(aevent))) {
        return fail(42);
    }
    if (!nl_append_mark(message, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(42);
    }
    nl_finish(message);
    if (!nl_send_message(fd, message)) {
        return fail(42);
    }
    received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmAeventId))) {
        return fail(42);
    }
    {
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWAE) {
            return fail(42);
        }
        if (header.sequence != 361) {
            return fail(42);
        }
        if (header.length != static_cast<uint32_t>(received)) {
            return fail(42);
        }
        const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmAeventId);
        const auto attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmAeventId);
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MARK, data, length) ||
            length != sizeof(LabXfrmMark)) {
            return fail(43);
        }
        LabXfrmMark actual_mark{};
        memcpy(&actual_mark, data, sizeof(actual_mark));
        if (actual_mark.value != MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE ||
            actual_mark.mask != MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) {
            return fail(43);
        }
    }
    LabXfrmLifetimeCur ae_ltime{};
    ae_ltime.fields[0] = MINIOS_LAB_IPV6_NL_AE_BYTES;
    ae_ltime.fields[1] = MINIOS_LAB_IPV6_NL_AE_PACKETS;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWAE, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  362)) {
        return fail(44);
    }
    if (!nl_append(message, &aevent, sizeof(aevent))) {
        return fail(44);
    }
    if (!nl_append_mark(message, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(44);
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_LTIME_VAL, &ae_ltime, sizeof(ae_ltime))) {
        return fail(44);
    }
    nl_finish(message);
    if (!send_and_ack(362, 0)) {
        return fail(44);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETAE, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 363)) {
        return fail(45);
    }
    if (!nl_append(message, &aevent, sizeof(aevent))) {
        return fail(45);
    }
    if (!nl_append_mark(message, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(45);
    }
    nl_finish(message);
    if (!nl_send_message(fd, message)) {
        return fail(45);
    }
    received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmAeventId))) {
        return fail(45);
    }
    {
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWAE || header.sequence != 363) {
            return fail(45);
        }
        const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmAeventId);
        const auto attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmAeventId);
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_LTIME_VAL, data, length) ||
            length != sizeof(LabXfrmLifetimeCur)) {
            return fail(45);
        }
        LabXfrmLifetimeCur actual_ltime{};
        memcpy(&actual_ltime, data, sizeof(actual_ltime));
        if (actual_ltime.fields[0] != MINIOS_LAB_IPV6_NL_AE_BYTES ||
            actual_ltime.fields[1] != MINIOS_LAB_IPV6_NL_AE_PACKETS) {
            return fail(45);
        }
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_DELSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  364)) {
        return fail(46);
    }
    {
        LabXfrmUsersaId del_id{};
        memcpy(del_id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(del_id.daddr));
        del_id.spi = htonl(MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI);
        del_id.family = MINIOS_LAB_IPV6_NL_AF_INET6;
        del_id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
        if (!nl_append(message, &del_id, sizeof(del_id)) ||
            !nl_append_mark(message, MINIOS_LAB_IPV6_NL_ATTR_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
            return fail(46);
        }
    }
    nl_finish(message);
    if (!send_and_ack(364, -2)) {
        return fail(46);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_DELSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  365)) {
        return fail(47);
    }
    {
        LabXfrmUsersaId del_id{};
        memcpy(del_id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(del_id.daddr));
        del_id.spi = htonl(MINIOS_LAB_IPV6_NL_ATTR_STATE_SPI);
        del_id.family = MINIOS_LAB_IPV6_NL_AF_INET6;
        del_id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
        if (!nl_append(message, &del_id, sizeof(del_id)) ||
            !nl_append_mark(message, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
            return fail(47);
        }
    }
    nl_finish(message);
    if (!send_and_ack(365, 0)) {
        return fail(47);
    }
    if (!build_state_lookup(366, true, MINIOS_LAB_IPV6_NL_ATTR_MIGRATED_MARK_VALUE,
                            MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) ||
        !send_and_ack(366, -2)) {
        return fail(48);
    }
    if (!nl_build_policy_add(message, state_flags, 320, false, false, true)) {
        return fail(26);
    }
    if (!nl_append_mark(message, 0x4321, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(26);
    }
    if (!nl_append_sec_ctx(message, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI,
                           MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA)) {
        return fail(26);
    }
    nl_finish(message);
    if (!send_and_ack(320, 0)) {
        return fail(26);
    }
    auto build_policy_lookup = [&](uint16_t type, uint32_t sequence, bool marked, uint32_t mark_value,
                                   bool with_sec_ctx) {
        auto flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST;
        if (type == MINIOS_LAB_IPV6_NL_MSG_DELPOLICY) {
            flags |= MINIOS_LAB_IPV6_NL_FLAG_ACK;
        }
        if (!nl_build_policy_id(message, type, flags, sequence, false, false)) {
            return false;
        }
        if (marked && !nl_append_mark(message, mark_value, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
            return false;
        }
        if (with_sec_ctx &&
            !nl_append_sec_ctx(message, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI,
                               MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA)) {
            return false;
        }
        nl_finish(message);
        return true;
    };
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, 321, false, 0, false)) {
        return fail(27);
    }
    if (!nl_send_message(fd, message)) {
        return fail(27);
    }
    if (!nl_expect_ack(fd, 321, -2)) {
        return fail(27);
    }
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, 322, true, 0x4321, true) ||
        !nl_send_message(fd, message)) {
        return fail(28);
    }
    received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo))) {
        return fail(28);
    }
    {
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY || header.sequence != 322) {
            return fail(28);
        }
        const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo);
        const auto attrs_length =
            static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyInfo);
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MARK, data, length) ||
            length != sizeof(LabXfrmMark)) {
            return fail(29);
        }
        LabXfrmMark actual_mark{};
        memcpy(&actual_mark, data, sizeof(actual_mark));
        if (actual_mark.value != 0x4321 || actual_mark.mask != MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) {
            return fail(29);
        }
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX, data, length) ||
            length != MINIOS_LAB_IPV6_NL_SEC_CTX_HEADER_BYTES + strlen(MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA)) {
            return fail(30);
        }
        LabXfrmUserSecCtx actual_context{};
        memcpy(&actual_context, data, sizeof(actual_context));
        if (actual_context.ctx_alg != MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG) {
            return fail(30);
        }
        if (actual_context.ctx_doi != MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI) {
            return fail(30);
        }
        if (memcmp(data + sizeof(actual_context), MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA, actual_context.ctx_len) != 0) {
            return fail(30);
        }
    }
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, 334, true, 0x4321, false) || !send_and_ack(334, -2)) {
        return fail(30);
    }
    if (!nl_build_policy_add(message, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 323, false, true,
                             false)) {
        return fail(31);
    }
    if (!nl_append_mark(message, 0x4321, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(31);
    }
    if (!nl_append_sec_ctx(message, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI,
                           MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA)) {
        return fail(31);
    }
    {
        LabNetlinkHeader header{};
        memcpy(&header, message.bytes, sizeof(header));
        header.type = MINIOS_LAB_IPV6_NL_MSG_UPDPOLICY;
        memcpy(message.bytes, &header, sizeof(header));
    }
    nl_finish(message);
    if (!send_and_ack(323, 0)) {
        return fail(31);
    }
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, 324, true, 0x4321, true) ||
        !nl_send_message(fd, message)) {
        return fail(32);
    }
    received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo))) {
        return fail(32);
    }
    {
        LabXfrmUserpolicyInfo info{};
        memcpy(&info, reply + sizeof(LabNetlinkHeader), sizeof(info));
        if (info.action != MINIOS_LAB_IPV6_NL_POLICY_BLOCK) {
            return fail(32);
        }
    }
    if (!nl_build_policy_add(message, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 325, false, false,
                             true)) {
        return fail(33);
    }
    if (!nl_append_mark(message, 0x4321, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(33);
    }
    if (!nl_append_sec_ctx(message, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI,
                           MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA)) {
        return fail(33);
    }
    nl_finish(message);
    if (!send_and_ack(325, -17)) {
        return fail(33);
    }
    if (!nl_build_policy_add(message, state_flags, 341, false, false, true) ||
        !nl_append_mark(message, 0x4321, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(33);
    }
    nl_finish(message);
    if (!send_and_ack(341, 0)) {
        return fail(33);
    }
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, 342, true, 0x4321, false) ||
        !nl_send_message(fd, message)) {
        return fail(33);
    }
    received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo))) {
        return fail(33);
    }
    {
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY || header.sequence != 342) {
            return fail(33);
        }
        const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo);
        const auto attrs_length =
            static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyInfo);
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX, data, length)) {
            return fail(33);
        }
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_DUMP, 351)) {
        return fail(33);
    }
    nl_finish(message);
    if (!nl_send_message(fd, message)) {
        return fail(33);
    }
    size_t policy_dump_count = 0;
    size_t policy_dump_sec_ctx_count = 0;
    bool policy_dump_done = false;
    for (int32_t index = 0; index < 5; ++index) {
        received = 0;
        if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
            return fail(33);
        }
        LabNetlinkHeader dump_header{};
        memcpy(&dump_header, reply, sizeof(dump_header));
        if (dump_header.sequence != 351) {
            return fail(33);
        }
        if (dump_header.type == MINIOS_LAB_IPV6_NL_MSG_DONE) {
            policy_dump_done = true;
            break;
        }
        if (dump_header.type != MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY ||
            (dump_header.flags & MINIOS_LAB_IPV6_NL_FLAG_MULTI) == 0) {
            return fail(33);
        }
        ++policy_dump_count;
        const uint8_t* dump_attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo);
        const auto dump_attrs_length =
            static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyInfo);
        const uint8_t* dump_data = nullptr;
        size_t dump_length = 0;
        if (!nl_find_attr(dump_attrs, dump_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MARK, dump_data, dump_length) ||
            dump_length != sizeof(LabXfrmMark)) {
            return fail(33);
        }
        LabXfrmMark dump_mark{};
        memcpy(&dump_mark, dump_data, sizeof(dump_mark));
        if (dump_mark.value != 0x4321 || dump_mark.mask != MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) {
            return fail(33);
        }
        if (nl_find_attr(dump_attrs, dump_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX, dump_data, dump_length)) {
            ++policy_dump_sec_ctx_count;
        }
    }
    if (!policy_dump_done) {
        return fail(33);
    }
    if (policy_dump_count != 2) {
        return fail(33);
    }
    if (policy_dump_sec_ctx_count != 1) {
        return fail(33);
    }
    if (!nl_build_policy_add(message, state_flags, 326, false, false, true) || !nl_append_mark(message, 1, 0)) {
        return fail(34);
    }
    nl_finish(message);
    if (!send_and_ack(326, -22)) {
        return fail(34);
    }
    LabXfrmUserpolicyExpire policy_expire{};
    memcpy(policy_expire.pol.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, sizeof(policy_expire.pol.sel.saddr));
    memcpy(policy_expire.pol.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, sizeof(policy_expire.pol.sel.daddr));
    policy_expire.pol.sel.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    policy_expire.pol.sel.prefixlen_s = 128;
    policy_expire.pol.sel.prefixlen_d = 128;
    policy_expire.pol.sel.proto = 17;
    policy_expire.pol.dir = MINIOS_LAB_IPV6_NL_POLICY_IN;
    policy_expire.pol.action = MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_POLEXPIRE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 343)) {
        return fail(35);
    }
    if (!nl_append(message, &policy_expire, sizeof(policy_expire))) {
        return fail(35);
    }
    if (!nl_append_mark(message, 0x4321, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(35);
    }
    if (!nl_append_sec_ctx(message, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI,
                           MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA)) {
        return fail(35);
    }
    nl_finish(message);
    const auto policy_expire_subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (policy_expire_subscriber < 0) {
        return fail(35);
    }
    LabNetlinkAddr policy_expire_bind{};
    policy_expire_bind.family = MINIOS_LAB_IPV6_NL_FAMILY;
    policy_expire_bind.groups = MINIOS_LAB_IPV6_NL_GROUP_EXPIRE;
    if (bind(policy_expire_subscriber, reinterpret_cast<sockaddr*>(&policy_expire_bind), sizeof(policy_expire_bind)) !=
        0) {
        close(policy_expire_subscriber);
        return fail(35);
    }
    if (!send_and_ack(343, 0)) {
        close(policy_expire_subscriber);
        return fail(35);
    }
    received = 0;
    if (!nl_wait(policy_expire_subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(policy_expire_subscriber);
        return fail(35);
    }
    close(policy_expire_subscriber);
    {
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_POLEXPIRE) {
            return fail(35);
        }
        if (header.sequence != 0) {
            return fail(35);
        }
        if (header.pid != 0) {
            return fail(35);
        }
        if (header.length != static_cast<uint32_t>(received)) {
            return fail(35);
        }
        if (received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyExpire))) {
            return fail(35);
        }
        const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyExpire);
        const auto attrs_length =
            static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyExpire);
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MARK, data, length) ||
            length != sizeof(LabXfrmMark)) {
            return fail(35);
        }
        LabXfrmMark actual_mark{};
        memcpy(&actual_mark, data, sizeof(actual_mark));
        if (actual_mark.value != 0x4321 || actual_mark.mask != MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) {
            return fail(35);
        }
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX, data, length) ||
            length != MINIOS_LAB_IPV6_NL_SEC_CTX_HEADER_BYTES + strlen(MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA)) {
            return fail(35);
        }
    }
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_DELPOLICY, 327, true, 0x9999, true) || !send_and_ack(327, -2)) {
        return fail(35);
    }
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_DELPOLICY, 328, true, 0x4321, true) || !send_and_ack(328, 0)) {
        return fail(36);
    }
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, 329, true, 0x4321, true) || !send_and_ack(329, -2)) {
        return fail(37);
    }
    if (!nl_build_policy_add(message, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 344, false, false,
                             true)) {
        return fail(37);
    }
    if (!nl_append_mark(message, 0x4321, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        return fail(37);
    }
    if (!nl_append_sec_ctx(message, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_ALG, MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DOI,
                           MINIOS_LAB_IPV6_NL_ATTR_SEC_CTX_DATA)) {
        return fail(37);
    }
    {
        LabNetlinkHeader header{};
        memcpy(&header, message.bytes, sizeof(header));
        header.type = MINIOS_LAB_IPV6_NL_MSG_UPDPOLICY;
        memcpy(message.bytes, &header, sizeof(header));
    }
    nl_finish(message);
    if (!send_and_ack(344, 0)) {
        return fail(37);
    }
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, 345, true, 0x4321, true) ||
        !nl_send_message(fd, message)) {
        return fail(37);
    }
    received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyInfo))) {
        return fail(37);
    }
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_DELPOLICY, 346, true, 0x4321, true) || !send_and_ack(346, 0)) {
        return fail(37);
    }
    if (!build_policy_lookup(MINIOS_LAB_IPV6_NL_MSG_DELPOLICY, 347, true, 0x4321, false) || !send_and_ack(347, 0)) {
        return fail(37);
    }
    const auto policy_server = socket(AF_INET, SOCK_DGRAM, 0);
    if (policy_server < 0) {
        return fail(38);
    }
    sockaddr_in policy_server_address{};
    policy_server_address.sin_family = AF_INET;
    policy_server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(policy_server, reinterpret_cast<const sockaddr*>(&policy_server_address), sizeof(policy_server_address)) !=
        0) {
        close(policy_server);
        return fail(38);
    }
    socklen_t policy_server_length = sizeof(policy_server_address);
    if (getsockname(policy_server, reinterpret_cast<sockaddr*>(&policy_server_address), &policy_server_length) != 0) {
        close(policy_server);
        return fail(38);
    }
    const auto policy_client = socket(AF_INET, SOCK_DGRAM, 0);
    if (policy_client < 0) {
        close(policy_server);
        return fail(38);
    }
    auto build_ipv4_block_policy = [&](uint32_t sequence, bool marked) {
        if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY, state_flags, sequence)) {
            return false;
        }
        LabXfrmUserpolicyInfo policy{};
        memcpy(policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
        memcpy(policy.sel.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
        policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
        policy.sel.prefixlen_s = 32;
        policy.sel.prefixlen_d = 32;
        policy.sel.proto = 17;
        policy.sel.dport = policy_server_address.sin_port;
        policy.sel.dport_mask = 0xffff;
        for (auto& field : policy.lft.fields) {
            field = UINT64_MAX;
        }
        policy.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
        policy.action = MINIOS_LAB_IPV6_NL_POLICY_BLOCK;
        if (!nl_append(message, &policy, sizeof(policy))) {
            return false;
        }
        if (marked && !nl_append_mark(message, MINIOS_LAB_IPV6_NL_ATTR_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
            return false;
        }
        nl_finish(message);
        return true;
    };
    const auto policy_payload_length = strlen(MINIOS_LAB_IPV6_NL_ATTR_POLICY_PAYLOAD);
    if (!build_ipv4_block_policy(352, true) || !send_and_ack(352, 0)) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    if (sendto(policy_client, MINIOS_LAB_IPV6_NL_ATTR_POLICY_PAYLOAD, policy_payload_length, 0,
               reinterpret_cast<const sockaddr*>(&policy_server_address),
               sizeof(policy_server_address)) != static_cast<ssize_t>(policy_payload_length)) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    received = 0;
    if (!wait_receive(policy_server, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    if (received != static_cast<ssize_t>(policy_payload_length) ||
        memcmp(reply, MINIOS_LAB_IPV6_NL_ATTR_POLICY_PAYLOAD, policy_payload_length) != 0) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    const uint32_t policy_socket_mark = MINIOS_LAB_IPV6_NL_ATTR_MARK_VALUE;
    if (setsockopt(policy_client, SOL_SOCKET, SO_MARK, &policy_socket_mark, sizeof(policy_socket_mark)) != 0) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    if (sendto(policy_client, MINIOS_LAB_IPV6_NL_ATTR_POLICY_PAYLOAD, policy_payload_length, 0,
               reinterpret_cast<const sockaddr*>(&policy_server_address),
               sizeof(policy_server_address)) != static_cast<ssize_t>(policy_payload_length)) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    received = 0;
    if (wait_receive(policy_server, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_DEFAULT_WAIT_MS, received)) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    const uint32_t clear_socket_mark = 0;
    if (setsockopt(policy_client, SOL_SOCKET, SO_MARK, &clear_socket_mark, sizeof(clear_socket_mark)) != 0) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    if (!build_ipv4_block_policy(353, false) || !send_and_ack(353, 0)) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    if (sendto(policy_client, MINIOS_LAB_IPV6_NL_ATTR_POLICY_PAYLOAD, policy_payload_length, 0,
               reinterpret_cast<const sockaddr*>(&policy_server_address),
               sizeof(policy_server_address)) != static_cast<ssize_t>(policy_payload_length)) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    received = 0;
    if (wait_receive(policy_server, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_DEFAULT_WAIT_MS, received)) {
        close(policy_client);
        close(policy_server);
        return fail(38);
    }
    close(policy_client);
    close(policy_server);

    const auto state_expire_subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (state_expire_subscriber < 0) {
        return fail(39);
    }
    LabNetlinkAddr state_expire_bind{};
    state_expire_bind.family = MINIOS_LAB_IPV6_NL_FAMILY;
    state_expire_bind.groups = MINIOS_LAB_IPV6_NL_GROUP_EXPIRE;
    if (bind(state_expire_subscriber, reinterpret_cast<sockaddr*>(&state_expire_bind), sizeof(state_expire_bind)) !=
        0) {
        close(state_expire_subscriber);
        return fail(39);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 354)) {
        close(state_expire_subscriber);
        return fail(39);
    }
    LabXfrmUsersaInfo state_expire_info{};
    memcpy(state_expire_info.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(state_expire_info.id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    state_expire_info.id.spi = htonl(MINIOS_LAB_IPV6_NL_ATTR_EXPIRE_SPI);
    state_expire_info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    state_expire_info.family = MINIOS_LAB_IPV6_NL_AF_INET;
    state_expire_info.mode = MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
    state_expire_info.replay_window = 64;
    for (auto& field : state_expire_info.lft.fields) {
        field = UINT64_MAX;
    }
    state_expire_info.lft.fields[5] = 1;
    if (!nl_append(message, &state_expire_info, sizeof(state_expire_info))) {
        close(state_expire_subscriber);
        return fail(39);
    }
    if (!nl_append_auth_trunc(message)) {
        close(state_expire_subscriber);
        return fail(39);
    }
    if (!nl_append_mark(message, MINIOS_LAB_IPV6_NL_ATTR_EXPIRE_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
        close(state_expire_subscriber);
        return fail(39);
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR, &sa_dir_in, sizeof(sa_dir_in))) {
        close(state_expire_subscriber);
        return fail(39);
    }
    nl_finish(message);
    if (!send_and_ack(354, 0)) {
        close(state_expire_subscriber);
        return fail(39);
    }
    timespec state_expire_delay{1, 300000000L};
    if (nanosleep(&state_expire_delay, nullptr) != 0) {
        close(state_expire_subscriber);
        return fail(39);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 355)) {
        close(state_expire_subscriber);
        return fail(39);
    }
    {
        LabXfrmUsersaId expire_check_id{};
        memcpy(expire_check_id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
        expire_check_id.spi = htonl(MINIOS_LAB_IPV6_NL_ATTR_EXPIRE_SPI);
        expire_check_id.family = MINIOS_LAB_IPV6_NL_AF_INET;
        expire_check_id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
        if (!nl_append(message, &expire_check_id, sizeof(expire_check_id)) ||
            !nl_append_mark(message, MINIOS_LAB_IPV6_NL_ATTR_EXPIRE_MARK_VALUE, MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK)) {
            close(state_expire_subscriber);
            return fail(39);
        }
    }
    nl_finish(message);
    if (!send_and_ack(355, -2)) {
        close(state_expire_subscriber);
        return fail(39);
    }
    received = 0;
    if (!nl_wait(state_expire_subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(state_expire_subscriber);
        return fail(39);
    }
    close(state_expire_subscriber);
    {
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_EXPIRE) {
            return fail(39);
        }
        if (header.sequence != 0) {
            return fail(39);
        }
        if (header.pid != 0) {
            return fail(39);
        }
        if (header.length != static_cast<uint32_t>(received)) {
            return fail(39);
        }
        if (received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserExpire))) {
            return fail(39);
        }
        const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserExpire);
        const auto attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserExpire);
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MARK, data, length) ||
            length != sizeof(LabXfrmMark)) {
            return fail(39);
        }
        LabXfrmMark actual_mark{};
        memcpy(&actual_mark, data, sizeof(actual_mark));
        if (actual_mark.value != MINIOS_LAB_IPV6_NL_ATTR_EXPIRE_MARK_VALUE ||
            actual_mark.mask != MINIOS_LAB_IPV6_NL_ATTR_MARK_MASK) {
            return fail(39);
        }
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR, data, length)) {
            return fail(39);
        }
        if (length != 1) {
            return fail(39);
        }
        if (data[0] != MINIOS_LAB_IPV6_NL_ATTR_SA_DIR_IN) {
            return fail(39);
        }
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_REPORT, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  330)) {
        return fail(38);
    }
    nl_finish(message);
    if (!send_and_ack(330, -22)) {
        return fail(38);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MAPPING,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 331)) {
        return fail(39);
    }
    nl_finish(message);
    if (!send_and_ack(331, -22)) {
        return fail(39);
    }
    close(subscriber);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 332)) {
        return 40;
    }
    nl_finish(message);
    if (!send_and_ack(332, 0)) {
        return 40;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 333)) {
        return 41;
    }
    if (!nl_append(message, &flush_proto, 1)) {
        return 41;
    }
    nl_finish(message);
    if (!send_and_ack(333, 0)) {
        return 41;
    }
    return 0;
}

constexpr uint_least8_t MINIOS_LAB_IPV6_ESP_CTR_MATERIAL[] = {
    0xff, 0x7a, 0x61, 0x7c, 0xe6, 0x91, 0x48, 0xe4, 0xf1, 0x72, 0x6e, 0x2f, 0x43, 0x58, 0x1d, 0xe2, 0xaa, 0x62,
    0xd9, 0xf8, 0x05, 0x53, 0x2e, 0xdf, 0xf1, 0xee, 0xd6, 0x87, 0xfb, 0x54, 0x15, 0x3d, 0x00, 0x1c, 0xc5, 0xb7,
};

int32_t netlink_algorithm_case(int32_t fd, bool salted, uint_least16_t gcm_bits = 0) {
    constexpr char MINIOS_LAB_IPV6_NL_ALG_GCM_NAME[] = "rfc4106(gcm(aes))";
    LabNetlinkMessage message{};
    const uint32_t state_flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                 MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL;
    auto build_state = [&](uint32_t sequence, uint32_t spi, const char* auth_name, const uint8_t* auth_key,
                           size_t auth_length, uint16_t trunc_bits, const char* crypt_name, const uint8_t* crypt_key,
                           size_t crypt_length, uint32_t crypt_bits) {
        if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, sequence)) {
            return false;
        }
        LabXfrmUsersaInfo info{};
        memcpy(info.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, 16);
        memcpy(info.id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, 16);
        info.id.spi = htonl(spi);
        info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
        info.family = MINIOS_LAB_IPV6_NL_AF_INET6;
        info.mode = MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
        info.replay_window = 64;
        for (auto& field : info.lft.fields) {
            field = UINT64_MAX;
        }
        if (!nl_append(message, &info, sizeof(info))) {
            return false;
        }
        if (gcm_bits) {
            // xfrm_algo_aead has the same three header fields as
            // xfrm_algo_auth, with the third field holding the ICV length.
            LabXfrmAlgoAuthHeader aead{};
            memcpy(aead.name, MINIOS_LAB_IPV6_NL_ALG_GCM_NAME, sizeof(MINIOS_LAB_IPV6_NL_ALG_GCM_NAME));
            aead.key_length_bits = crypt_bits;
            aead.trunc_length_bits = trunc_bits;
            uint_least8_t payload[sizeof(aead) + sizeof(MINIOS_LAB_IPV6_ESP_CTR_MATERIAL)]{};
            if (crypt_length > sizeof(payload) - sizeof(aead)) {
                return false;
            }
            memcpy(payload, &aead, sizeof(aead));
            memcpy(payload + sizeof(aead), crypt_key, crypt_length);
            if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_AEAD, payload, sizeof(aead) + crypt_length)) {
                return false;
            }
            nl_finish(message);
            return true;
        }
        LabXfrmAlgoAuthHeader auth{};
        strncpy(auth.name, auth_name, sizeof(auth.name) - 1);
        auth.key_length_bits = static_cast<uint32_t>(auth_length * 8);
        auth.trunc_length_bits = trunc_bits;
        uint8_t auth_payload[sizeof(auth) + sizeof(MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY)]{};
        memcpy(auth_payload, &auth, sizeof(auth));
        memcpy(auth_payload + sizeof(auth), auth_key, auth_length);
        if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_AUTH_TRUNC, auth_payload, sizeof(auth) + auth_length)) {
            return false;
        }
        LabXfrmAlgoHeader crypt{};
        strncpy(crypt.name, crypt_name, sizeof(crypt.name) - 1);
        crypt.key_length_bits = crypt_bits;
        uint_least8_t crypt_payload[sizeof(crypt) + sizeof(MINIOS_LAB_IPV6_ESP_CTR_MATERIAL)]{};
        if (crypt_length > sizeof(crypt_payload) - sizeof(crypt)) {
            return false;
        }
        memcpy(crypt_payload, &crypt, sizeof(crypt));
        memcpy(crypt_payload + sizeof(crypt), crypt_key, crypt_length);
        if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_CRYPT, crypt_payload, sizeof(crypt) + crypt_length)) {
            return false;
        }
        nl_finish(message);
        return true;
    };
    const char auth_name[] = "hmac(sha512)";
    constexpr char MINIOS_LAB_IPV6_NL_ALG_CBC_NAME[] = "cbc(aes)";
    constexpr char MINIOS_LAB_IPV6_NL_ALG_CTR_NAME[] = "rfc3686(ctr(aes))";
    const auto* const crypt_name = salted ? MINIOS_LAB_IPV6_NL_ALG_CTR_NAME : MINIOS_LAB_IPV6_NL_ALG_CBC_NAME;
    const auto* const material = salted ? MINIOS_LAB_IPV6_ESP_CTR_MATERIAL : MINIOS_LAB_IPV6_NL_ALG_CRYPT_KEY;
    const auto bytes = salted ? sizeof(MINIOS_LAB_IPV6_ESP_CTR_MATERIAL) : sizeof(MINIOS_LAB_IPV6_NL_ALG_CRYPT_KEY);
    const auto tag_bits = gcm_bits ? gcm_bits : MINIOS_LAB_IPV6_NL_ALG_TRUNC_BITS;
    const auto bits = static_cast<decltype(UINT32_C(0))>(bytes * __CHAR_BIT__);
    if (!build_state(400, MINIOS_LAB_IPV6_NL_ALG_SPI, auth_name, MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY,
                     sizeof(MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY), tag_bits, crypt_name, material, bytes, bits)) {
        return 1;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 400, 0)) {
        return 2;
    }
    if (!build_state(401, MINIOS_LAB_IPV6_NL_ALG_INVALID_SPI, "hmac(sha256)", MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY,
                     sizeof(MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY), MINIOS_LAB_IPV6_NL_ALG_INVALID_TRUNC_BITS, crypt_name,
                     material, bytes, bits)) {
        return 3;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 401, -22)) {
        return 4;
    }
    if (!build_state(402, MINIOS_LAB_IPV6_NL_ALG_INVALID_SPI, auth_name, MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY,
                     sizeof(MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY), tag_bits, crypt_name,
                     salted ? MINIOS_LAB_IPV6_NL_ALG_CRYPT_KEY : MINIOS_LAB_IPV6_NL_ALG_INVALID_CRYPT_KEY,
                     salted ? sizeof(MINIOS_LAB_IPV6_NL_ALG_CRYPT_KEY)
                            : sizeof(MINIOS_LAB_IPV6_NL_ALG_INVALID_CRYPT_KEY),
                     salted ? sizeof(MINIOS_LAB_IPV6_NL_ALG_CRYPT_KEY) * __CHAR_BIT__
                            : MINIOS_LAB_IPV6_NL_ALG_INVALID_CRYPT_BITS)) {
        return 5;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 402, -22)) {
        return 6;
    }
    if (!nl_build_state_id(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 403,
                           MINIOS_LAB_IPV6_NL_PROTO_ESP, MINIOS_LAB_IPV6_NL_ALG_SPI, sizeof(LabXfrmUsersaId))) {
        return 7;
    }
    if (!nl_send(fd, message.bytes, message.length)) {
        return 8;
    }
    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received) ||
        received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo))) {
        return 8;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSA || header.sequence != 403) {
        return 9;
    }
    const uint8_t* attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo);
    const auto attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUsersaInfo);
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (gcm_bits) {
        constexpr auto MINIOS_LAB_IPV6_NL_GCM_REPLY_ERROR = 16;
        if (nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_AUTH_TRUNC, data, length) ||
            nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_CRYPT, data, length)) {
            return MINIOS_LAB_IPV6_NL_GCM_REPLY_ERROR;
        }
        LabXfrmAlgoAuthHeader aead{};
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_AEAD, data, length) ||
            length != sizeof(aead) + bytes) {
            return MINIOS_LAB_IPV6_NL_GCM_REPLY_ERROR;
        }
        memcpy(&aead, data, sizeof(aead));
        if (strcmp(aead.name, MINIOS_LAB_IPV6_NL_ALG_GCM_NAME) || aead.trunc_length_bits != tag_bits) {
            return MINIOS_LAB_IPV6_NL_GCM_REPLY_ERROR;
        }
        if (aead.key_length_bits != bits || memcmp(data + sizeof(aead), material, bytes)) {
            return MINIOS_LAB_IPV6_NL_GCM_REPLY_ERROR;
        }
    } else {
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_AUTH_TRUNC, data, length) ||
            length != sizeof(LabXfrmAlgoAuthHeader) + sizeof(MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY)) {
            return 10;
        }
        LabXfrmAlgoAuthHeader auth{};
        memcpy(&auth, data, sizeof(auth));
        if (strcmp(auth.name, auth_name) != 0 || auth.key_length_bits != 512) {
            return 11;
        }
        if (auth.trunc_length_bits != MINIOS_LAB_IPV6_NL_ALG_TRUNC_BITS) {
            return 11;
        }
        if (memcmp(data + sizeof(auth), MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY, sizeof(MINIOS_LAB_IPV6_NL_ALG_AUTH_KEY)) !=
            0) {
            return 11;
        }
        if (!nl_find_attr(attrs, attrs_length, MINIOS_LAB_IPV6_NL_ATTR_CRYPT, data, length) ||
            length != sizeof(LabXfrmAlgoHeader) + bytes) {
            return 12;
        }
        LabXfrmAlgoHeader crypt{};
        memcpy(&crypt, data, sizeof(crypt));
        if (strcmp(crypt.name, crypt_name) != 0 || crypt.key_length_bits != bits) {
            return 13;
        }
        if (memcmp(data + sizeof(crypt), material, bytes) != 0) {
            return 13;
        }
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 404)) {
        return 14;
    }
    const uint8_t flush_proto = 0;
    if (!nl_append(message, &flush_proto, 1)) {
        return 14;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 404, 0)) {
        return 15;
    }
    return 0;
}

auto netlink_algorithm_checks(decltype(STDIN_FILENO) fd) {
    const auto cbc = netlink_algorithm_case(fd, false);
    if (cbc) {
        return cbc;
    }
    constexpr uint_least16_t MINIOS_LAB_IPV6_NL_GCM_TAG_BITS[] = {64, 96, 128};
    for (const auto bits : MINIOS_LAB_IPV6_NL_GCM_TAG_BITS) {
        const auto result = netlink_algorithm_case(fd, true, bits);
        if (result) {
            return result;
        }
    }
    return netlink_algorithm_case(fd, true);
}

int32_t netlink_xfrm_ipv4_checks(int32_t fd) {
    LabNetlinkMessage message{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE |
                      MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                  30)) {
        return 1;
    }
    LabXfrmUsersaInfo info{};
    memcpy(info.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(info.id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    info.id.spi = htonl(MINIOS_LAB_IPV6_NL_IPV4_SPI);
    info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    info.family = MINIOS_LAB_IPV6_NL_AF_INET;
    info.mode = 1;
    info.replay_window = 64;
    for (auto& field : info.lft.fields) {
        field = UINT64_MAX;
    }
    if (!nl_append(message, &info, sizeof(info)) || !nl_append_auth_trunc(message)) {
        return 1;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 30, 0)) {
        return 1;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_DELSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  31)) {
        return 3;
    }
    LabXfrmUsersaId id{};
    memcpy(id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    id.spi = htonl(MINIOS_LAB_IPV6_NL_IPV4_SPI);
    id.family = MINIOS_LAB_IPV6_NL_AF_INET;
    id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    if (!nl_append(message, &id, sizeof(id))) {
        return 3;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 31, 0)) {
        return 3;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_ALLOCSPI, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 32)) {
        return 4;
    }
    LabXfrmUserspiInfo userspi{};
    memcpy(userspi.info.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(userspi.info.id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    userspi.info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    userspi.info.family = MINIOS_LAB_IPV6_NL_AF_INET;
    userspi.info.mode = MINIOS_LAB_IPV6_NL_MODE_TUNNEL;
    userspi.info.replay_window = 64;
    for (auto& field : userspi.info.lft.fields) {
        field = UINT64_MAX;
    }
    userspi.min_spi = MINIOS_LAB_IPV6_NL_SPI_RANGE_MIN;
    userspi.max_spi = MINIOS_LAB_IPV6_NL_SPI_RANGE_MAX;
    if (!nl_append(message, &userspi, sizeof(userspi))) {
        return 4;
    }
    nl_finish(message);
    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return 5;
    }
    if (received < static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo))) {
        return 5;
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSA || header.sequence != 32) {
        return 5;
    }
    if (header.length != static_cast<uint32_t>(received)) {
        return 5;
    }
    LabXfrmUsersaInfo allocated{};
    memcpy(&allocated, reply + sizeof(LabNetlinkHeader), sizeof(allocated));
    const auto allocated_spi = ntohl(allocated.id.spi);
    if (allocated_spi < MINIOS_LAB_IPV6_NL_SPI_RANGE_MIN || allocated_spi > MINIOS_LAB_IPV6_NL_SPI_RANGE_MAX) {
        return 6;
    }
    if (allocated.id.proto != MINIOS_LAB_IPV6_NL_PROTO_AH || allocated.family != MINIOS_LAB_IPV6_NL_AF_INET) {
        return 6;
    }
    if (allocated.mode != MINIOS_LAB_IPV6_NL_MODE_TUNNEL ||
        memcmp(allocated.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4) != 0) {
        return 6;
    }
    if (memcmp(allocated.id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4) != 0) {
        return 6;
    }
    if (received != static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo))) {
        return 6;
    }
    if (!ipsec_state_contains("auth_bits 0 crypt_bits 0 tunnel 7f000001 7f000002 larval")) {
        return 7;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_DELSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  33)) {
        return 8;
    }
    LabXfrmUsersaId allocated_id{};
    memcpy(allocated_id.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    allocated_id.spi = allocated.id.spi;
    allocated_id.family = MINIOS_LAB_IPV6_NL_AF_INET;
    allocated_id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    if (!nl_append(message, &allocated_id, sizeof(allocated_id))) {
        return 8;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 33, 0)) {
        return 8;
    }
    const auto subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (subscriber < 0) {
        return 9;
    }
    LabNetlinkAddr invalid_bind{};
    invalid_bind.family = MINIOS_LAB_IPV6_NL_FAMILY;
    invalid_bind.groups = MINIOS_LAB_IPV6_NL_GROUP_UNSUPPORTED;
    if (bind(subscriber, reinterpret_cast<sockaddr*>(&invalid_bind), sizeof(invalid_bind)) == 0) {
        close(subscriber);
        return 10;
    }
    if (errno != MINIOS_LAB_IPV6_NL_ERRNO_EOPNOTSUPP) {
        close(subscriber);
        return 10;
    }
    LabNetlinkAddr subscriber_bind{};
    subscriber_bind.family = MINIOS_LAB_IPV6_NL_FAMILY;
    subscriber_bind.groups = MINIOS_LAB_IPV6_NL_GROUP_ACQUIRE;
    if (bind(subscriber, reinterpret_cast<sockaddr*>(&subscriber_bind), sizeof(subscriber_bind)) != 0) {
        close(subscriber);
        return 11;
    }
    socklen_t subscriber_length = sizeof(subscriber_bind);
    if (getsockname(subscriber, reinterpret_cast<sockaddr*>(&subscriber_bind), &subscriber_length) != 0) {
        close(subscriber);
        return 11;
    }
    if (subscriber_length != sizeof(subscriber_bind) || subscriber_bind.groups != MINIOS_LAB_IPV6_NL_GROUP_ACQUIRE) {
        close(subscriber);
        return 11;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE |
                      MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                  34)) {
        close(subscriber);
        return 12;
    }
    LabXfrmUserpolicyInfo policy{};
    memcpy(policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(policy.sel.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    policy.sel.prefixlen_s = 32;
    policy.sel.prefixlen_d = 32;
    policy.sel.proto = 17;
    policy.sel.dport = htons(MINIOS_LAB_IPV6_NL_ACQUIRE_PORT);
    policy.sel.dport_mask = 0xffff;
    for (auto& field : policy.lft.fields) {
        field = UINT64_MAX;
    }
    policy.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
    policy.action = MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    if (!nl_append(message, &policy, sizeof(policy))) {
        close(subscriber);
        return 12;
    }
    LabXfrmUserTmpl tmpl{};
    memcpy(tmpl.id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(tmpl.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    tmpl.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    tmpl.family = MINIOS_LAB_IPV6_NL_AF_INET;
    tmpl.mode = MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
    tmpl.aalgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    tmpl.ealgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    tmpl.calgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_TMPL, &tmpl, sizeof(tmpl))) {
        close(subscriber);
        return 12;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 34, 0)) {
        close(subscriber);
        return 12;
    }
    const auto client = socket(AF_INET, SOCK_DGRAM, 0);
    if (client < 0) {
        close(subscriber);
        return 13;
    }
    sockaddr_in destination{};
    destination.sin_family = AF_INET;
    destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    destination.sin_port = htons(MINIOS_LAB_IPV6_NL_ACQUIRE_PORT);
    const auto acquire_payload = "xfrm-acquire";
    if (sendto(client, acquire_payload, 12, 0, reinterpret_cast<const sockaddr*>(&destination), sizeof(destination)) !=
        12) {
        close(client);
        close(subscriber);
        return 13;
    }
    received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(client);
        close(subscriber);
        return 14;
    }
    close(client);
    close(subscriber);
    if (received != static_cast<ssize_t>(sizeof(LabNetlinkHeader) + MINIOS_LAB_IPV6_NL_USER_ACQUIRE_BYTES)) {
        return 15;
    }
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_ACQUIRE || header.sequence != 0) {
        return 15;
    }
    if (header.length != static_cast<uint32_t>(received) || header.pid != 0) {
        return 15;
    }
    // xfrm_user_acquire 起始为 xfrm_id（daddr 16 + spi 4 + proto 1 + pad 3）
    if (reply[sizeof(LabNetlinkHeader) + 20] != MINIOS_LAB_IPV6_NL_PROTO_AH) {
        return 16;
    }
    if (reply[sizeof(LabNetlinkHeader) + 16] != 0 || reply[sizeof(LabNetlinkHeader) + 17] != 0) {
        return 16;
    }
    if (memcmp(reply + sizeof(LabNetlinkHeader), MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4) != 0) {
        return 16;
    }
    LabXfrmUserpolicyInfo acquire_policy_info{};
    memcpy(&acquire_policy_info,
           reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaId) + 16 + sizeof(LabXfrmSelector),
           sizeof(acquire_policy_info));
    if (acquire_policy_info.dir != MINIOS_LAB_IPV6_NL_POLICY_OUT) {
        return 17;
    }
    if (acquire_policy_info.action != MINIOS_LAB_IPV6_NL_POLICY_ALLOW) {
        return 17;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 35)) {
        return 18;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 35, 0)) {
        return 18;
    }
    const auto expire_subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (expire_subscriber < 0) {
        return 19;
    }
    LabNetlinkAddr expire_bind{};
    expire_bind.family = MINIOS_LAB_IPV6_NL_FAMILY;
    expire_bind.groups = MINIOS_LAB_IPV6_NL_GROUP_EXPIRE | MINIOS_LAB_IPV6_NL_GROUP_AEVENTS;
    if (bind(expire_subscriber, reinterpret_cast<sockaddr*>(&expire_bind), sizeof(expire_bind)) != 0) {
        close(expire_subscriber);
        return 19;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE |
                      MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                  36)) {
        close(expire_subscriber);
        return 20;
    }
    LabXfrmUsersaInfo expire_info{};
    memcpy(expire_info.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(expire_info.id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    expire_info.id.spi = htonl(MINIOS_LAB_IPV6_NL_EXPIRE_SPI);
    expire_info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    expire_info.family = MINIOS_LAB_IPV6_NL_AF_INET;
    expire_info.mode = MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
    expire_info.replay_window = 64;
    for (auto& field : expire_info.lft.fields) {
        field = UINT64_MAX;
    }
    expire_info.lft.fields[3] = 1;
    if (!nl_append(message, &expire_info, sizeof(expire_info)) || !nl_append_auth_trunc(message)) {
        close(expire_subscriber);
        return 20;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 36, 0)) {
        close(expire_subscriber);
        return 20;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE |
                      MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                  37)) {
        close(expire_subscriber);
        return 21;
    }
    LabXfrmUserpolicyInfo expire_policy{};
    memcpy(expire_policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(expire_policy.sel.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    expire_policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    expire_policy.sel.prefixlen_s = 32;
    expire_policy.sel.prefixlen_d = 32;
    expire_policy.sel.proto = 17;
    expire_policy.sel.dport = htons(MINIOS_LAB_IPV6_NL_ACQUIRE_PORT);
    expire_policy.sel.dport_mask = 0xffff;
    for (auto& field : expire_policy.lft.fields) {
        field = UINT64_MAX;
    }
    expire_policy.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
    expire_policy.action = MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    if (!nl_append(message, &expire_policy, sizeof(expire_policy))) {
        close(expire_subscriber);
        return 21;
    }
    LabXfrmUserTmpl expire_tmpl{};
    memcpy(expire_tmpl.id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(expire_tmpl.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    expire_tmpl.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    expire_tmpl.family = MINIOS_LAB_IPV6_NL_AF_INET;
    expire_tmpl.mode = MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
    expire_tmpl.aalgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    expire_tmpl.ealgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    expire_tmpl.calgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_TMPL, &expire_tmpl, sizeof(expire_tmpl))) {
        close(expire_subscriber);
        return 21;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 37, 0)) {
        close(expire_subscriber);
        return 21;
    }
    const auto expire_client = socket(AF_INET, SOCK_DGRAM, 0);
    if (expire_client < 0) {
        close(expire_subscriber);
        return 22;
    }
    sockaddr_in expire_destination{};
    expire_destination.sin_family = AF_INET;
    expire_destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    expire_destination.sin_port = htons(MINIOS_LAB_IPV6_NL_ACQUIRE_PORT);
    if (sendto(expire_client, "xfrm-expire", 11, 0, reinterpret_cast<const sockaddr*>(&expire_destination),
               sizeof(expire_destination)) != 11) {
        close(expire_client);
        close(expire_subscriber);
        return 22;
    }
    received = 0;
    if (!nl_wait(expire_subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 23;
    }
    if (!nl_check_expire_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_NL_EXPIRE_SPI,
                                 MINIOS_LAB_IPV6_NL_PROTO_AH, true, UINT64_MAX, 1, 1)) {
        close(expire_client);
        close(expire_subscriber);
        return 24;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 38)) {
        close(expire_client);
        close(expire_subscriber);
        return 25;
    }
    LabXfrmUsersaId expired_id{};
    memcpy(expired_id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    expired_id.spi = htonl(MINIOS_LAB_IPV6_NL_EXPIRE_SPI);
    expired_id.family = MINIOS_LAB_IPV6_NL_AF_INET;
    expired_id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    if (!nl_append(message, &expired_id, sizeof(expired_id))) {
        close(expire_client);
        close(expire_subscriber);
        return 25;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 38, -2)) {
        close(expire_client);
        close(expire_subscriber);
        return 25;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 39)) {
        close(expire_client);
        close(expire_subscriber);
        return 26;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 39, 0)) {
        close(expire_client);
        close(expire_subscriber);
        return 26;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE |
                      MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                  40)) {
        close(expire_client);
        close(expire_subscriber);
        return 27;
    }
    memcpy(expire_info.id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    expire_info.id.spi = htonl(MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI);
    for (auto& field : expire_info.lft.fields) {
        field = UINT64_MAX;
    }
    expire_info.lft.fields[2] = 1;
    if (!nl_append(message, &expire_info, sizeof(expire_info)) || !nl_append_auth_trunc(message)) {
        close(expire_client);
        close(expire_subscriber);
        return 27;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 40, 0)) {
        close(expire_client);
        close(expire_subscriber);
        return 27;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE |
                      MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                  41)) {
        close(expire_client);
        close(expire_subscriber);
        return 28;
    }
    if (!nl_append(message, &expire_policy, sizeof(expire_policy)) ||
        !nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_TMPL, &expire_tmpl, sizeof(expire_tmpl))) {
        close(expire_client);
        close(expire_subscriber);
        return 28;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 41, 0)) {
        close(expire_client);
        close(expire_subscriber);
        return 28;
    }
    if (sendto(expire_client, "xfrm-soft", 9, 0, reinterpret_cast<const sockaddr*>(&expire_destination),
               sizeof(expire_destination)) != 9) {
        close(expire_client);
        close(expire_subscriber);
        return 29;
    }
    received = 0;
    if (!nl_wait(expire_subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 30;
    }
    if (!nl_check_expire_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI,
                                 MINIOS_LAB_IPV6_NL_PROTO_AH, false, 1, UINT64_MAX, 1)) {
        close(expire_client);
        close(expire_subscriber);
        return 31;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 42)) {
        close(expire_client);
        close(expire_subscriber);
        return 32;
    }
    memcpy(expired_id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    expired_id.spi = htonl(MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI);
    if (!nl_append(message, &expired_id, sizeof(expired_id))) {
        close(expire_client);
        close(expire_subscriber);
        return 32;
    }
    nl_finish(message);
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 33;
    }
    if (!nl_check_state_lifetime(reply, static_cast<size_t>(received), 42, MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI, 1,
                                 UINT64_MAX, 2)) {
        close(expire_client);
        close(expire_subscriber);
        return 33;
    }
    LabXfrmAeventId aevent{};
    memcpy(aevent.sa_id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    aevent.sa_id.spi = htonl(MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI);
    aevent.sa_id.family = MINIOS_LAB_IPV6_NL_AF_INET;
    aevent.sa_id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    memcpy(aevent.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWAE, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  45)) {
        close(expire_client);
        close(expire_subscriber);
        return 34;
    }
    if (!nl_append(message, &aevent, sizeof(aevent))) {
        close(expire_client);
        close(expire_subscriber);
        return 34;
    }
    LabXfrmLifetimeCur ae_ltime{};
    ae_ltime.fields[0] = MINIOS_LAB_IPV6_NL_AE_BYTES;
    ae_ltime.fields[1] = MINIOS_LAB_IPV6_NL_AE_PACKETS;
    LabXfrmReplayState ae_replay{};
    ae_replay.oseq = 3;
    ae_replay.seq = 5;
    ae_replay.bitmap = 3;
    const uint32_t replay_threshold = MINIOS_LAB_IPV6_NL_AE_REPLAY_THRESHOLD;
    const uint32_t event_timer_threshold = MINIOS_LAB_IPV6_NL_AE_EVENT_TIMER_THRESHOLD;
    const uint32_t extra_flags = 1;
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_LTIME_VAL, &ae_ltime, sizeof(ae_ltime))) {
        close(expire_client);
        close(expire_subscriber);
        return 34;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_REPLAY_VAL, &ae_replay, sizeof(ae_replay))) {
        close(expire_client);
        close(expire_subscriber);
        return 34;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_REPLAY_THRESH, &replay_threshold, sizeof(replay_threshold))) {
        close(expire_client);
        close(expire_subscriber);
        return 34;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_ETIMER_THRESH, &event_timer_threshold,
                        sizeof(event_timer_threshold))) {
        close(expire_client);
        close(expire_subscriber);
        return 34;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SA_EXTRA_FLAGS, &extra_flags, sizeof(extra_flags))) {
        close(expire_client);
        close(expire_subscriber);
        return 34;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 45, 0)) {
        close(expire_client);
        close(expire_subscriber);
        return 35;
    }
    received = 0;
    if (!nl_wait(expire_subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 36;
    }
    if (received != static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmAeventId) + 4 + 32 + 4 + 12)) {
        close(expire_client);
        close(expire_subscriber);
        return 37;
    }
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWAE || header.sequence != 0) {
        close(expire_client);
        close(expire_subscriber);
        return 37;
    }
    if (header.pid != 0) {
        close(expire_client);
        close(expire_subscriber);
        return 37;
    }
    LabXfrmAeventId ae_event{};
    memcpy(&ae_event, reply + sizeof(LabNetlinkHeader), sizeof(ae_event));
    if (ae_event.sa_id.proto != MINIOS_LAB_IPV6_NL_PROTO_AH ||
        ntohl(ae_event.sa_id.spi) != MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI) {
        close(expire_client);
        close(expire_subscriber);
        return 38;
    }
    if (ae_event.flags != MINIOS_LAB_IPV6_NL_AE_CU) {
        close(expire_client);
        close(expire_subscriber);
        return 38;
    }
    const uint8_t* ae_attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmAeventId);
    const auto ae_attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmAeventId);
    const uint8_t* ae_data = nullptr;
    size_t ae_length = 0;
    if (!nl_find_attr(ae_attrs, ae_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_LTIME_VAL, ae_data, ae_length) ||
        ae_length != sizeof(LabXfrmLifetimeCur)) {
        close(expire_client);
        close(expire_subscriber);
        return 39;
    }
    LabXfrmLifetimeCur ae_event_ltime{};
    memcpy(&ae_event_ltime, ae_data, sizeof(ae_event_ltime));
    if (ae_event_ltime.fields[0] != MINIOS_LAB_IPV6_NL_AE_BYTES ||
        ae_event_ltime.fields[1] != MINIOS_LAB_IPV6_NL_AE_PACKETS) {
        close(expire_client);
        close(expire_subscriber);
        return 39;
    }
    if (!nl_find_attr(ae_attrs, ae_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_REPLAY_VAL, ae_data, ae_length) ||
        ae_length != sizeof(LabXfrmReplayState)) {
        close(expire_client);
        close(expire_subscriber);
        return 40;
    }
    LabXfrmReplayState ae_event_replay{};
    memcpy(&ae_event_replay, ae_data, sizeof(ae_event_replay));
    if (ae_event_replay.oseq != ae_replay.oseq || ae_event_replay.seq != ae_replay.seq) {
        close(expire_client);
        close(expire_subscriber);
        return 40;
    }
    if (ae_event_replay.bitmap != ae_replay.bitmap) {
        close(expire_client);
        close(expire_subscriber);
        return 40;
    }
    aevent.flags = MINIOS_LAB_IPV6_NL_AE_RTHR | MINIOS_LAB_IPV6_NL_AE_ETHR;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETAE, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 46)) {
        close(expire_client);
        close(expire_subscriber);
        return 41;
    }
    if (!nl_append(message, &aevent, sizeof(aevent))) {
        close(expire_client);
        close(expire_subscriber);
        return 41;
    }
    nl_finish(message);
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 42;
    }
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWAE || header.sequence != 46) {
        close(expire_client);
        close(expire_subscriber);
        return 43;
    }
    memcpy(&ae_event, reply + sizeof(LabNetlinkHeader), sizeof(ae_event));
    if (ae_event.flags != aevent.flags || ae_event.sa_id.proto != MINIOS_LAB_IPV6_NL_PROTO_AH) {
        close(expire_client);
        close(expire_subscriber);
        return 43;
    }
    ae_attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmAeventId);
    const auto get_ae_attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmAeventId);
    if (!nl_find_attr(ae_attrs, get_ae_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_LTIME_VAL, ae_data, ae_length)) {
        close(expire_client);
        close(expire_subscriber);
        return 44;
    }
    memcpy(&ae_event_ltime, ae_data, sizeof(ae_event_ltime));
    if (ae_event_ltime.fields[0] != MINIOS_LAB_IPV6_NL_AE_BYTES ||
        ae_event_ltime.fields[1] != MINIOS_LAB_IPV6_NL_AE_PACKETS) {
        close(expire_client);
        close(expire_subscriber);
        return 44;
    }
    if (!nl_find_attr(ae_attrs, get_ae_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_REPLAY_VAL, ae_data, ae_length)) {
        close(expire_client);
        close(expire_subscriber);
        return 45;
    }
    memcpy(&ae_event_replay, ae_data, sizeof(ae_event_replay));
    if (ae_event_replay.oseq != ae_replay.oseq || ae_event_replay.seq != ae_replay.seq) {
        close(expire_client);
        close(expire_subscriber);
        return 45;
    }
    if (ae_event_replay.bitmap != ae_replay.bitmap) {
        close(expire_client);
        close(expire_subscriber);
        return 45;
    }
    if (!nl_find_attr(ae_attrs, get_ae_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_REPLAY_THRESH, ae_data, ae_length)) {
        close(expire_client);
        close(expire_subscriber);
        return 46;
    }
    uint32_t observed_threshold = 0;
    memcpy(&observed_threshold, ae_data, sizeof(observed_threshold));
    if (observed_threshold != replay_threshold) {
        close(expire_client);
        close(expire_subscriber);
        return 46;
    }
    if (!nl_find_attr(ae_attrs, get_ae_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_ETIMER_THRESH, ae_data, ae_length)) {
        close(expire_client);
        close(expire_subscriber);
        return 47;
    }
    memcpy(&observed_threshold, ae_data, sizeof(observed_threshold));
    if (observed_threshold != event_timer_threshold) {
        close(expire_client);
        close(expire_subscriber);
        return 47;
    }
    aevent.sa_id.spi = htonl(0x77889944U);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETAE, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 47)) {
        close(expire_client);
        close(expire_subscriber);
        return 48;
    }
    if (!nl_append(message, &aevent, sizeof(aevent))) {
        close(expire_client);
        close(expire_subscriber);
        return 48;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 47, -2)) {
        close(expire_client);
        close(expire_subscriber);
        return 48;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 48)) {
        close(expire_client);
        close(expire_subscriber);
        return 49;
    }
    expired_id.spi = htonl(MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI);
    if (!nl_append(message, &expired_id, sizeof(expired_id))) {
        close(expire_client);
        close(expire_subscriber);
        return 49;
    }
    nl_finish(message);
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 50;
    }
    if (!nl_check_state_lifetime(reply, static_cast<size_t>(received), 48, MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI, 1,
                                 UINT64_MAX, MINIOS_LAB_IPV6_NL_AE_PACKETS)) {
        close(expire_client);
        close(expire_subscriber);
        return 50;
    }
    ae_attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUsersaInfo);
    const auto state_attrs_length =
        static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUsersaInfo);
    if (!nl_find_attr(ae_attrs, state_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SA_EXTRA_FLAGS, ae_data, ae_length)) {
        close(expire_client);
        close(expire_subscriber);
        return 51;
    }
    memcpy(&observed_threshold, ae_data, sizeof(observed_threshold));
    if (observed_threshold != extra_flags) {
        close(expire_client);
        close(expire_subscriber);
        return 51;
    }
    const uint32_t low_replay_threshold = MINIOS_LAB_IPV6_NL_AE_REPLAY_THRESHOLD_LOW;
    LabXfrmReplayState zero_replay{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWAE, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  49)) {
        close(expire_client);
        close(expire_subscriber);
        return 52;
    }
    aevent.flags = 0;
    aevent.reqid = 0;
    aevent.sa_id.spi = htonl(MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI);
    if (!nl_append(message, &aevent, sizeof(aevent))) {
        close(expire_client);
        close(expire_subscriber);
        return 52;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_REPLAY_VAL, &zero_replay, sizeof(zero_replay))) {
        close(expire_client);
        close(expire_subscriber);
        return 52;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_REPLAY_THRESH, &low_replay_threshold,
                        sizeof(low_replay_threshold))) {
        close(expire_client);
        close(expire_subscriber);
        return 52;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 49, 0)) {
        close(expire_client);
        close(expire_subscriber);
        return 53;
    }
    received = 0;
    if (!nl_wait(expire_subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 54;
    }
    if (!nl_check_aevent_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_NL_AE_CU,
                                 MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI, 0, 0, MINIOS_LAB_IPV6_NL_AE_PACKETS)) {
        close(expire_client);
        close(expire_subscriber);
        return 55;
    }
    for (int32_t packet = 0; packet < 2; ++packet) {
        if (sendto(expire_client, "ae-replay", 9, 0, reinterpret_cast<const sockaddr*>(&expire_destination),
                   sizeof(expire_destination)) != 9) {
            close(expire_client);
            close(expire_subscriber);
            return 56;
        }
    }
    received = 0;
    if (!nl_wait(expire_subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 57;
    }
    if (!nl_check_aevent_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_NL_AE_CAUSE_REPLAY,
                                 MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI, 2, 3, 11)) {
        close(expire_client);
        close(expire_subscriber);
        return 58;
    }
    const uint32_t low_timer_threshold = MINIOS_LAB_IPV6_NL_AE_EVENT_TIMER_THRESHOLD_LOW;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWAE, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  50)) {
        close(expire_client);
        close(expire_subscriber);
        return 59;
    }
    if (!nl_append(message, &aevent, sizeof(aevent)) ||
        !nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_ETIMER_THRESH, &low_timer_threshold,
                        sizeof(low_timer_threshold))) {
        close(expire_client);
        close(expire_subscriber);
        return 59;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 50, 0)) {
        close(expire_client);
        close(expire_subscriber);
        return 60;
    }
    received = 0;
    if (!nl_wait(expire_subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 61;
    }
    if (!nl_check_aevent_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_NL_AE_CU,
                                 MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI, 2, 3, 11)) {
        close(expire_client);
        close(expire_subscriber);
        return 62;
    }
    timespec ae_timer_delay{1, 150000000L};
    if (nanosleep(&ae_timer_delay, nullptr) != 0) {
        close(expire_client);
        close(expire_subscriber);
        return 63;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 51)) {
        close(expire_client);
        close(expire_subscriber);
        return 64;
    }
    expired_id.spi = htonl(MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI);
    if (!nl_append(message, &expired_id, sizeof(expired_id))) {
        close(expire_client);
        close(expire_subscriber);
        return 64;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length)) {
        close(expire_client);
        close(expire_subscriber);
        return 64;
    }
    received = 0;
    if (!nl_wait(expire_subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 65;
    }
    if (!nl_check_aevent_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_NL_AE_CAUSE_TIMER,
                                 MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI, 2, 3, 11)) {
        close(expire_client);
        close(expire_subscriber);
        return 66;
    }
    received = 0;
    if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(expire_client);
        close(expire_subscriber);
        return 67;
    }
    if (!nl_check_state_lifetime(reply, static_cast<size_t>(received), 51, MINIOS_LAB_IPV6_NL_SOFT_EXPIRE_SPI, 1,
                                 UINT64_MAX, 11)) {
        close(expire_client);
        close(expire_subscriber);
        return 67;
    }
    close(expire_client);
    close(expire_subscriber);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 52)) {
        return 68;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 52, 0)) {
        return 68;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 53)) {
        return 69;
    }
    const uint8_t flush_lifetime_proto = 0;
    if (!nl_append(message, &flush_lifetime_proto, 1)) {
        return 69;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 53, 0)) {
        return 69;
    }
    const auto migrate_subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (migrate_subscriber < 0) {
        return 70;
    }
    LabNetlinkAddr migrate_bind{};
    migrate_bind.family = MINIOS_LAB_IPV6_NL_FAMILY;
    migrate_bind.groups = MINIOS_LAB_IPV6_NL_GROUP_MIGRATE;
    if (bind(migrate_subscriber, reinterpret_cast<sockaddr*>(&migrate_bind), sizeof(migrate_bind)) != 0) {
        close(migrate_subscriber);
        return 70;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE |
                      MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                  54)) {
        close(migrate_subscriber);
        return 71;
    }
    LabXfrmUsersaInfo migrate_info{};
    memcpy(migrate_info.saddr, MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC, 4);
    memcpy(migrate_info.id.daddr, MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST, 4);
    migrate_info.id.spi = htonl(MINIOS_LAB_IPV6_NL_MIGRATE_SPI);
    migrate_info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    migrate_info.family = MINIOS_LAB_IPV6_NL_AF_INET;
    migrate_info.mode = MINIOS_LAB_IPV6_NL_MODE_TUNNEL;
    migrate_info.replay_window = 64;
    for (auto& field : migrate_info.lft.fields) {
        field = UINT64_MAX;
    }
    if (!nl_append(message, &migrate_info, sizeof(migrate_info)) || !nl_append_auth_trunc(message)) {
        close(migrate_subscriber);
        return 71;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 54, 0)) {
        close(migrate_subscriber);
        return 71;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE |
                      MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                  55)) {
        close(migrate_subscriber);
        return 72;
    }
    LabXfrmUserpolicyInfo migrate_policy{};
    memcpy(migrate_policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(migrate_policy.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    migrate_policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    migrate_policy.sel.prefixlen_s = 32;
    migrate_policy.sel.prefixlen_d = 32;
    migrate_policy.sel.proto = 17;
    migrate_policy.sel.dport = htons(MINIOS_LAB_IPV6_NL_ACQUIRE_PORT);
    migrate_policy.sel.dport_mask = 0xffff;
    for (auto& field : migrate_policy.lft.fields) {
        field = UINT64_MAX;
    }
    migrate_policy.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
    migrate_policy.action = MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    if (!nl_append(message, &migrate_policy, sizeof(migrate_policy))) {
        close(migrate_subscriber);
        return 72;
    }
    LabXfrmUserTmpl migrate_tmpl{};
    memcpy(migrate_tmpl.id.daddr, MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST, 4);
    memcpy(migrate_tmpl.saddr, MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC, 4);
    migrate_tmpl.id.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    migrate_tmpl.family = MINIOS_LAB_IPV6_NL_AF_INET;
    migrate_tmpl.mode = MINIOS_LAB_IPV6_NL_MODE_TUNNEL;
    migrate_tmpl.aalgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    migrate_tmpl.ealgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    migrate_tmpl.calgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_TMPL, &migrate_tmpl, sizeof(migrate_tmpl))) {
        close(migrate_subscriber);
        return 72;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 55, 0)) {
        close(migrate_subscriber);
        return 72;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_MIGRATE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 56)) {
        close(migrate_subscriber);
        return 73;
    }
    LabXfrmUserpolicyId migrate_id{};
    memcpy(migrate_id.sel.saddr, migrate_policy.sel.saddr, 4);
    memcpy(migrate_id.sel.daddr, migrate_policy.sel.daddr, 4);
    migrate_id.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    migrate_id.sel.prefixlen_s = 32;
    migrate_id.sel.prefixlen_d = 32;
    migrate_id.sel.proto = 17;
    migrate_id.sel.dport = migrate_policy.sel.dport;
    migrate_id.sel.dport_mask = 0xffff;
    migrate_id.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
    if (!nl_append(message, &migrate_id, sizeof(migrate_id))) {
        close(migrate_subscriber);
        return 73;
    }
    LabXfrmUserMigrate migrate_entry{};
    memcpy(migrate_entry.old_daddr, MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST, 4);
    memcpy(migrate_entry.old_saddr, MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC, 4);
    memcpy(migrate_entry.new_daddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST, 4);
    memcpy(migrate_entry.new_saddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC, 4);
    migrate_entry.proto = MINIOS_LAB_IPV6_NL_PROTO_AH;
    migrate_entry.mode = MINIOS_LAB_IPV6_NL_MODE_TUNNEL;
    migrate_entry.old_family = MINIOS_LAB_IPV6_NL_AF_INET;
    migrate_entry.new_family = MINIOS_LAB_IPV6_NL_AF_INET;
    LabXfrmUserKmaddress migrate_km{};
    memcpy(migrate_km.local, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC, 4);
    memcpy(migrate_km.remote, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST, 4);
    migrate_km.family = MINIOS_LAB_IPV6_NL_AF_INET;
    const uint8_t migrate_policy_type[6]{};
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_MIGRATE, &migrate_entry, sizeof(migrate_entry))) {
        close(migrate_subscriber);
        return 73;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_KMADDRESS, &migrate_km, sizeof(migrate_km))) {
        close(migrate_subscriber);
        return 73;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_POLICY_TYPE, migrate_policy_type,
                        sizeof(migrate_policy_type))) {
        close(migrate_subscriber);
        return 73;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 56, 0)) {
        close(migrate_subscriber);
        return 74;
    }
    received = 0;
    if (!nl_wait(migrate_subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(migrate_subscriber);
        return 75;
    }
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_MIGRATE || header.sequence != 0) {
        close(migrate_subscriber);
        return 75;
    }
    if (header.pid != 0) {
        close(migrate_subscriber);
        return 75;
    }
    LabXfrmUserpolicyId migrated_id{};
    memcpy(&migrated_id, reply + sizeof(LabNetlinkHeader), sizeof(migrated_id));
    if (migrated_id.index != 0 || migrated_id.dir != MINIOS_LAB_IPV6_NL_POLICY_OUT) {
        close(migrate_subscriber);
        return 76;
    }
    const uint8_t* migrate_attrs = reply + sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserpolicyId);
    const auto migrate_attrs_length =
        static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(LabXfrmUserpolicyId);
    const uint8_t* migrate_data = nullptr;
    size_t migrate_length = 0;
    if (!nl_find_attr(migrate_attrs, migrate_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_MIGRATE, migrate_data,
                      migrate_length) ||
        migrate_length != sizeof(LabXfrmUserMigrate)) {
        close(migrate_subscriber);
        return 77;
    }
    LabXfrmUserMigrate migrated_entry{};
    memcpy(&migrated_entry, migrate_data, sizeof(migrated_entry));
    if (memcmp(migrated_entry.new_daddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST, 4) != 0 ||
        memcmp(migrated_entry.new_saddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC, 4) != 0) {
        close(migrate_subscriber);
        return 77;
    }
    if (!nl_find_attr(migrate_attrs, migrate_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_KMADDRESS, migrate_data,
                      migrate_length) ||
        migrate_length != sizeof(LabXfrmUserKmaddress)) {
        close(migrate_subscriber);
        return 78;
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000005 77889955") || !ipsec_state_contains("tunnel 7f000006 7f000005")) {
        close(migrate_subscriber);
        return 79;
    }
    uint64_t ah_before = 0;
    if (!ipsec_runtime_stat("ah_ok", ah_before)) {
        close(migrate_subscriber);
        return 80;
    }
    const auto migrate_client = socket(AF_INET, SOCK_DGRAM, 0);
    if (migrate_client < 0) {
        close(migrate_subscriber);
        return 81;
    }
    sockaddr_in migrate_destination{};
    migrate_destination.sin_family = AF_INET;
    migrate_destination.sin_port = htons(MINIOS_LAB_IPV6_NL_ACQUIRE_PORT);
    memcpy(&migrate_destination.sin_addr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    const auto migrate_payload = "xfrm-migrate";
    if (sendto(migrate_client, migrate_payload, 12, 0, reinterpret_cast<const sockaddr*>(&migrate_destination),
               sizeof(migrate_destination)) != 12) {
        close(migrate_client);
        close(migrate_subscriber);
        return 82;
    }
    close(migrate_client);
    uint64_t ah_after = 0;
    if (!ipsec_runtime_stat("ah_ok", ah_after) || ah_after <= ah_before) {
        close(migrate_subscriber);
        return 82;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSADINFO, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 57)) {
        close(migrate_subscriber);
        return 83;
    }
    const uint32_t info_flags = 0;
    if (!nl_append(message, &info_flags, sizeof(info_flags))) {
        close(migrate_subscriber);
        return 83;
    }
    nl_finish(message);
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(migrate_subscriber);
        return 84;
    }
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSADINFO || header.sequence != 57) {
        close(migrate_subscriber);
        return 84;
    }
    const uint8_t* sad_attrs = reply + sizeof(LabNetlinkHeader) + sizeof(uint32_t);
    const auto sad_attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(uint32_t);
    const uint8_t* sad_data = nullptr;
    size_t sad_length = 0;
    if (!nl_find_attr(sad_attrs, sad_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SAD_CNT, sad_data, sad_length) ||
        sad_length != sizeof(uint32_t)) {
        close(migrate_subscriber);
        return 85;
    }
    uint32_t sad_count = 0;
    memcpy(&sad_count, sad_data, sizeof(sad_count));
    if (sad_count != 1) {
        close(migrate_subscriber);
        return 85;
    }
    if (!nl_find_attr(sad_attrs, sad_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SAD_HINFO, sad_data, sad_length) ||
        sad_length != sizeof(LabXfrmuSadhinfo)) {
        close(migrate_subscriber);
        return 86;
    }
    LabXfrmuSadhinfo sad_info{};
    memcpy(&sad_info, sad_data, sizeof(sad_info));
    if (sad_info.fields[0] == 0 || sad_info.fields[1] == 0) {
        close(migrate_subscriber);
        return 86;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSPDINFO, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 58)) {
        close(migrate_subscriber);
        return 87;
    }
    if (!nl_append(message, &info_flags, sizeof(info_flags))) {
        close(migrate_subscriber);
        return 87;
    }
    nl_finish(message);
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(migrate_subscriber);
        return 88;
    }
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSPDINFO || header.sequence != 58) {
        close(migrate_subscriber);
        return 88;
    }
    const uint8_t* spd_attrs = reply + sizeof(LabNetlinkHeader) + sizeof(uint32_t);
    const auto spd_attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(uint32_t);
    const uint8_t* spd_data = nullptr;
    size_t spd_length = 0;
    if (!nl_find_attr(spd_attrs, spd_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SPD_INFO, spd_data, spd_length) ||
        spd_length != sizeof(LabXfrmuSpdinfo)) {
        close(migrate_subscriber);
        return 89;
    }
    LabXfrmuSpdinfo spd_info{};
    memcpy(&spd_info, spd_data, sizeof(spd_info));
    if (spd_info.fields[0] != 0 || spd_info.fields[1] != 1) {
        close(migrate_subscriber);
        return 90;
    }
    if (spd_info.fields[2] != 0 || spd_info.fields[3] != 0) {
        close(migrate_subscriber);
        return 90;
    }
    if (spd_info.fields[4] != 1 || spd_info.fields[5] != 0) {
        close(migrate_subscriber);
        return 90;
    }
    if (!nl_find_attr(spd_attrs, spd_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SPD_HINFO, spd_data, spd_length) ||
        spd_length != sizeof(LabXfrmuSpdhinfo)) {
        close(migrate_subscriber);
        return 91;
    }
    LabXfrmuSpdhinfo spd_hinfo{};
    memcpy(&spd_hinfo, spd_data, sizeof(spd_hinfo));
    if (spd_hinfo.fields[0] == 0 || spd_hinfo.fields[1] == 0) {
        close(migrate_subscriber);
        return 91;
    }
    if (!nl_find_attr(spd_attrs, spd_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV4_HTHRESH, spd_data, spd_length) ||
        spd_length != sizeof(LabXfrmuSpdhthresh)) {
        close(migrate_subscriber);
        return 92;
    }
    LabXfrmuSpdhthresh threshold4{};
    memcpy(&threshold4, spd_data, sizeof(threshold4));
    if (threshold4.lbits != 32 || threshold4.rbits != 32) {
        close(migrate_subscriber);
        return 92;
    }
    if (!nl_find_attr(spd_attrs, spd_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV6_HTHRESH, spd_data, spd_length) ||
        spd_length != sizeof(LabXfrmuSpdhthresh)) {
        close(migrate_subscriber);
        return 93;
    }
    LabXfrmuSpdhthresh threshold6{};
    memcpy(&threshold6, spd_data, sizeof(threshold6));
    if (threshold6.lbits != 128 || threshold6.rbits != 128) {
        close(migrate_subscriber);
        return 93;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSPDINFO,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 223)) {
        close(migrate_subscriber);
        return 117;
    }
    const uint32_t spd_flags = 0;
    LabXfrmuSpdhthresh new_threshold4{MINIOS_LAB_IPV6_NL_SPD_V4_LBITS, MINIOS_LAB_IPV6_NL_SPD_V4_RBITS};
    LabXfrmuSpdhthresh new_threshold6{MINIOS_LAB_IPV6_NL_SPD_V6_LBITS, MINIOS_LAB_IPV6_NL_SPD_V6_RBITS};
    if (!nl_append(message, &spd_flags, sizeof(spd_flags)) ||
        !nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV4_HTHRESH, &new_threshold4, sizeof(new_threshold4))) {
        close(migrate_subscriber);
        return 117;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV6_HTHRESH, &new_threshold6, sizeof(new_threshold6))) {
        close(migrate_subscriber);
        return 117;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 223, 0)) {
        close(migrate_subscriber);
        return 117;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSPDINFO, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 224)) {
        close(migrate_subscriber);
        return 118;
    }
    if (!nl_append(message, &spd_flags, sizeof(spd_flags))) {
        close(migrate_subscriber);
        return 118;
    }
    nl_finish(message);
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(migrate_subscriber);
        return 118;
    }
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSPDINFO || header.sequence != 224) {
        close(migrate_subscriber);
        return 118;
    }
    spd_attrs = reply + sizeof(LabNetlinkHeader) + sizeof(uint32_t);
    const auto updated_spd_attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(uint32_t);
    if (!nl_find_attr(spd_attrs, updated_spd_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV4_HTHRESH, spd_data,
                      spd_length) ||
        spd_length != sizeof(LabXfrmuSpdhthresh)) {
        close(migrate_subscriber);
        return 119;
    }
    memcpy(&threshold4, spd_data, sizeof(threshold4));
    if (threshold4.lbits != new_threshold4.lbits || threshold4.rbits != new_threshold4.rbits) {
        close(migrate_subscriber);
        return 119;
    }
    if (!nl_find_attr(spd_attrs, updated_spd_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV6_HTHRESH, spd_data,
                      spd_length) ||
        spd_length != sizeof(LabXfrmuSpdhthresh)) {
        close(migrate_subscriber);
        return 120;
    }
    memcpy(&threshold6, spd_data, sizeof(threshold6));
    if (threshold6.lbits != new_threshold6.lbits || threshold6.rbits != new_threshold6.rbits) {
        close(migrate_subscriber);
        return 120;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSPDINFO,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 225)) {
        close(migrate_subscriber);
        return 121;
    }
    LabXfrmuSpdhthresh invalid_threshold4{33, 32};
    if (!nl_append(message, &spd_flags, sizeof(spd_flags)) ||
        !nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV4_HTHRESH, &invalid_threshold4,
                        sizeof(invalid_threshold4))) {
        close(migrate_subscriber);
        return 121;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 225, -22)) {
        close(migrate_subscriber);
        return 121;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSPDINFO,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 226)) {
        close(migrate_subscriber);
        return 122;
    }
    LabXfrmuSpdhthresh default_threshold4{32, 32};
    LabXfrmuSpdhthresh default_threshold6{128, 128};
    if (!nl_append(message, &spd_flags, sizeof(spd_flags)) ||
        !nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV4_HTHRESH, &default_threshold4,
                        sizeof(default_threshold4))) {
        close(migrate_subscriber);
        return 122;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SPD_IPV6_HTHRESH, &default_threshold6,
                        sizeof(default_threshold6))) {
        close(migrate_subscriber);
        return 122;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 226, 0)) {
        close(migrate_subscriber);
        return 122;
    }
    LabXfrmAddressFilter address_filter{};
    memcpy(address_filter.saddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC, 4);
    memcpy(address_filter.daddr, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST, 4);
    address_filter.family = MINIOS_LAB_IPV6_NL_AF_INET;
    address_filter.splen = 32;
    address_filter.dplen = 32;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_DUMP,
                  61)) {
        close(migrate_subscriber);
        return 94;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_ADDRESS_FILTER, &address_filter, sizeof(address_filter))) {
        close(migrate_subscriber);
        return 94;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length)) {
        close(migrate_subscriber);
        return 94;
    }
    size_t filtered_count = 0;
    bool filtered_done = false;
    for (int32_t index = 0; index < 4; ++index) {
        received = 0;
        if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
            close(migrate_subscriber);
            return 95;
        }
        memcpy(&header, reply, sizeof(header));
        if (header.sequence != 61) {
            close(migrate_subscriber);
            return 95;
        }
        if (header.type == MINIOS_LAB_IPV6_NL_MSG_DONE) {
            filtered_done = true;
            break;
        }
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSA) {
            close(migrate_subscriber);
            return 95;
        }
        ++filtered_count;
    }
    if (!filtered_done || filtered_count != 1) {
        close(migrate_subscriber);
        return 96;
    }
    memcpy(address_filter.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_DUMP,
                  62)) {
        close(migrate_subscriber);
        return 97;
    }
    if (!nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_ADDRESS_FILTER, &address_filter, sizeof(address_filter))) {
        close(migrate_subscriber);
        return 97;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length)) {
        close(migrate_subscriber);
        return 97;
    }
    filtered_count = 0;
    filtered_done = false;
    for (int32_t index = 0; index < 4; ++index) {
        received = 0;
        if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
            close(migrate_subscriber);
            return 98;
        }
        memcpy(&header, reply, sizeof(header));
        if (header.sequence != 62 || header.type != MINIOS_LAB_IPV6_NL_MSG_DONE) {
            close(migrate_subscriber);
            return 98;
        }
        filtered_done = true;
        break;
    }
    if (!filtered_done || filtered_count != 0) {
        close(migrate_subscriber);
        return 99;
    }
    close(migrate_subscriber);
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 59)) {
        return 100;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 59, 0)) {
        return 100;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 60)) {
        return 101;
    }
    const uint8_t flush_migrate_proto = 0;
    if (!nl_append(message, &flush_migrate_proto, 1)) {
        return 101;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 60, 0)) {
        return 101;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETDEFAULT, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 63)) {
        return 102;
    }
    nl_finish(message);
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return 103;
    }
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_GETDEFAULT || header.sequence != 63) {
        return 103;
    }
    LabXfrmUserpolicyDefault defaults{};
    memcpy(&defaults, reply + sizeof(LabNetlinkHeader), sizeof(defaults));
    if (defaults.in != MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT || defaults.fwd != MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT) {
        return 104;
    }
    if (defaults.out != MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT) {
        return 104;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_SETDEFAULT,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 64)) {
        return 105;
    }
    defaults.in = MINIOS_LAB_IPV6_NL_USERPOLICY_BLOCK;
    defaults.fwd = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    defaults.out = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    if (!nl_append(message, &defaults, sizeof(defaults))) {
        return 105;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 64, 0)) {
        return 106;
    }
    const auto default_server = socket(AF_INET, SOCK_DGRAM, 0);
    if (default_server < 0) {
        return 107;
    }
    sockaddr_in default_server_address{};
    default_server_address.sin_family = AF_INET;
    default_server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(default_server, reinterpret_cast<const sockaddr*>(&default_server_address),
             sizeof(default_server_address)) != 0) {
        close(default_server);
        return 107;
    }
    socklen_t default_server_length = sizeof(default_server_address);
    if (getsockname(default_server, reinterpret_cast<sockaddr*>(&default_server_address), &default_server_length) !=
        0) {
        close(default_server);
        return 107;
    }
    const auto default_client = socket(AF_INET, SOCK_DGRAM, 0);
    if (default_client < 0) {
        close(default_server);
        return 108;
    }
    const auto default_payload = "default-policy";
    const auto send_default_payload = [&]() {
        return sendto(default_client, default_payload, 14, 0,
                      reinterpret_cast<const sockaddr*>(&default_server_address), sizeof(default_server_address)) == 14;
    };
    if (!send_default_payload()) {
        close(default_client);
        close(default_server);
        return 109;
    }
    received = 0;
    if (wait_receive(default_server, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_DEFAULT_WAIT_MS, received)) {
        close(default_client);
        close(default_server);
        return 110;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_SETDEFAULT,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 65)) {
        close(default_client);
        close(default_server);
        return 111;
    }
    defaults.in = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    defaults.out = MINIOS_LAB_IPV6_NL_USERPOLICY_BLOCK;
    if (!nl_append(message, &defaults, sizeof(defaults))) {
        close(default_client);
        close(default_server);
        return 111;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 65, 0)) {
        close(default_client);
        close(default_server);
        return 111;
    }
    if (!send_default_payload()) {
        close(default_client);
        close(default_server);
        return 112;
    }
    received = 0;
    if (wait_receive(default_server, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_DEFAULT_WAIT_MS, received)) {
        close(default_client);
        close(default_server);
        return 113;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_SETDEFAULT,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 66)) {
        close(default_client);
        close(default_server);
        return 114;
    }
    defaults.in = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    defaults.out = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    if (!nl_append(message, &defaults, sizeof(defaults))) {
        close(default_client);
        close(default_server);
        return 114;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 66, 0)) {
        close(default_client);
        close(default_server);
        return 114;
    }
    if (!send_default_payload()) {
        close(default_client);
        close(default_server);
        return 115;
    }
    received = 0;
    if (!wait_receive(default_server, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(default_client);
        close(default_server);
        return 116;
    }
    if (received != 14 || memcmp(reply, default_payload, 14) != 0) {
        close(default_client);
        close(default_server);
        return 116;
    }
    close(default_client);
    close(default_server);
    const auto migrate_state_result = netlink_xfrm_migrate_state_checks(fd);
    if (migrate_state_result) {
        return 117 + (migrate_state_result % 9);
    }
    const auto policy_lifetime_result = netlink_xfrm_policy_lifetime_checks(fd);
    if (policy_lifetime_result) {
        return 117 + (policy_lifetime_result % 9);
    }
    const auto migrate_multi_result = netlink_xfrm_migrate_multi_checks(fd);
    if (migrate_multi_result) {
        return 130 + (migrate_multi_result % 20);
    }
    const auto attribute_result = netlink_xfrm_attribute_checks(fd);
    if (attribute_result) {
        return 160 + (attribute_result % 30);
    }
    const auto algorithm_result = netlink_algorithm_checks(fd);
    if (algorithm_result) {
        return 160 + (algorithm_result % 30);
    }
    return 0;
}

int32_t netlink_xfrm_fwd_policy_checks(int32_t fd) {
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_FLUSH = 800;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_ADD = 801;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_GET = 802;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_SPDINFO = 803;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_DUMP = 804;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_DELETE = 805;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_GET_MISSING = 806;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_ADD_BLOCK = 807;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_GET_BLOCK = 808;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_EXPIRE_BLOCK = 809;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_GET_EXPIRED = 810;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_EXPIRE_SOFT = 811;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_GET_AFTER_SOFT = 812;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_FLUSHSA = 820;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_ADD_MIGRATE_STATE = 821;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_ADD_MIGRATE_POLICY = 822;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_MIGRATE = 823;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_FLUSH_POLICY_END = 830;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SEQ_FLUSH_SA_END = 831;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_MIGRATE_SPI = 0x77889991U;
    constexpr size_t MINIOS_LAB_IPV6_FWD_DUMP_ATTEMPTS = 8;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SPD_INFO_INDEX = 2;
    constexpr uint32_t MINIOS_LAB_IPV6_FWD_SPD_SCNT_INDEX = 5;
    const auto subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (subscriber < 0) {
        return 1;
    }
    LabNetlinkAddr subscribe_address{};
    subscribe_address.family = MINIOS_LAB_IPV6_NL_FAMILY;
    subscribe_address.groups = MINIOS_LAB_IPV6_NL_GROUP_EXPIRE;
    if (bind(subscriber, reinterpret_cast<sockaddr*>(&subscribe_address), sizeof(subscribe_address)) != 0) {
        close(subscriber);
        return 1;
    }
    auto fail = [&](int32_t code) {
        close(subscriber);
        return code;
    };
    LabNetlinkMessage message{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, MINIOS_LAB_IPV6_FWD_SEQ_FLUSH)) {
        return fail(1);
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_FLUSH, 0)) {
        return fail(1);
    }
    if (!nl_build_fwd_policy_add(message,
                                 MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                     MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                                 MINIOS_LAB_IPV6_FWD_SEQ_ADD, false)) {
        return fail(2);
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_ADD, 0)) {
        return fail(2);
    }
    if (!ipsec_state_contains("policy fwd ")) {
        return fail(3);
    }
    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!nl_build_fwd_policy_id(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, MINIOS_LAB_IPV6_NL_FLAG_REQUEST,
                                MINIOS_LAB_IPV6_FWD_SEQ_GET)) {
        return fail(4);
    }
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return fail(4);
    }
    uint32_t fwd_index = 0;
    LabXfrmUserpolicyInfo fwd_policy{};
    if (!nl_check_fwd_policy_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_FWD_SEQ_GET, false,
                                     fwd_index, &fwd_policy)) {
        return fail(4);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSPDINFO, MINIOS_LAB_IPV6_NL_FLAG_REQUEST,
                  MINIOS_LAB_IPV6_FWD_SEQ_SPDINFO)) {
        return fail(5);
    }
    const uint32_t spd_flags = 0;
    if (!nl_append(message, &spd_flags, sizeof(spd_flags))) {
        return fail(5);
    }
    nl_finish(message);
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return fail(5);
    }
    LabNetlinkHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSPDINFO || header.sequence != MINIOS_LAB_IPV6_FWD_SEQ_SPDINFO) {
        return fail(5);
    }
    const uint8_t* spd_attrs = reply + sizeof(LabNetlinkHeader) + sizeof(uint32_t);
    const auto spd_attrs_length = static_cast<size_t>(received) - sizeof(LabNetlinkHeader) - sizeof(uint32_t);
    const uint8_t* spd_data = nullptr;
    size_t spd_length = 0;
    if (!nl_find_attr(spd_attrs, spd_attrs_length, MINIOS_LAB_IPV6_NL_ATTR_SPD_INFO, spd_data, spd_length) ||
        spd_length != sizeof(LabXfrmuSpdinfo)) {
        return fail(5);
    }
    LabXfrmuSpdinfo spd_info{};
    memcpy(&spd_info, spd_data, sizeof(spd_info));
    if (spd_info.fields[0] != 0 || spd_info.fields[1] != 0) {
        return fail(5);
    }
    if (spd_info.fields[MINIOS_LAB_IPV6_FWD_SPD_INFO_INDEX] != 1) {
        return fail(5);
    }
    if (spd_info.fields[MINIOS_LAB_IPV6_FWD_SPD_SCNT_INDEX] != 1) {
        return fail(5);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_DUMP, MINIOS_LAB_IPV6_FWD_SEQ_DUMP)) {
        return fail(6);
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length)) {
        return fail(6);
    }
    size_t dump_count = 0;
    bool done = false;
    for (size_t attempt = 0; attempt < MINIOS_LAB_IPV6_FWD_DUMP_ATTEMPTS; ++attempt) {
        received = 0;
        if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
            return fail(6);
        }
        memcpy(&header, reply, sizeof(header));
        if (header.sequence != MINIOS_LAB_IPV6_FWD_SEQ_DUMP) {
            return fail(6);
        }
        if (header.type == MINIOS_LAB_IPV6_NL_MSG_DONE) {
            done = true;
            break;
        }
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY || (header.flags & MINIOS_LAB_IPV6_NL_FLAG_MULTI) == 0) {
            return fail(6);
        }
        LabXfrmUserpolicyInfo policy{};
        memcpy(&policy, reply + sizeof(LabNetlinkHeader), sizeof(policy));
        if (policy.dir != MINIOS_LAB_IPV6_NL_POLICY_FWD || policy.index != fwd_index) {
            return fail(6);
        }
        ++dump_count;
    }
    if (!done || dump_count != 1) {
        return fail(6);
    }
    LabXfrmUserpolicyExpire expire{};
    memcpy(&expire.pol, &fwd_policy, sizeof(expire.pol));
    expire.hard = 0;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_POLEXPIRE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, MINIOS_LAB_IPV6_FWD_SEQ_EXPIRE_SOFT)) {
        return fail(7);
    }
    if (!nl_append(message, &expire, sizeof(expire))) {
        return fail(7);
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_EXPIRE_SOFT, 0)) {
        return fail(7);
    }
    received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return fail(7);
    }
    if (!nl_check_fwd_policy_expire(reply, static_cast<size_t>(received), false, fwd_index,
                                    MINIOS_LAB_IPV6_NL_POLICY_ALLOW)) {
        return fail(7);
    }
    if (!nl_build_fwd_policy_id(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, MINIOS_LAB_IPV6_NL_FLAG_REQUEST,
                                MINIOS_LAB_IPV6_FWD_SEQ_GET_AFTER_SOFT)) {
        return fail(8);
    }
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return fail(8);
    }
    uint32_t after_soft_index = 0;
    if (!nl_check_fwd_policy_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_FWD_SEQ_GET_AFTER_SOFT,
                                     false, after_soft_index) ||
        after_soft_index != fwd_index) {
        return fail(8);
    }
    if (!nl_build_fwd_policy_id(message, MINIOS_LAB_IPV6_NL_MSG_DELPOLICY,
                                MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                                MINIOS_LAB_IPV6_FWD_SEQ_DELETE)) {
        return fail(9);
    }
    LabXfrmUserpolicyId delete_id{};
    memcpy(&delete_id, message.bytes + sizeof(LabNetlinkHeader), sizeof(delete_id));
    delete_id.index = fwd_index;
    memcpy(message.bytes + sizeof(LabNetlinkHeader), &delete_id, sizeof(delete_id));
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_DELETE, 0)) {
        return fail(9);
    }
    if (!nl_build_fwd_policy_id(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, MINIOS_LAB_IPV6_NL_FLAG_REQUEST,
                                MINIOS_LAB_IPV6_FWD_SEQ_GET_MISSING)) {
        return fail(10);
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_GET_MISSING, -2)) {
        return fail(10);
    }
    if (!nl_build_fwd_policy_add(message,
                                 MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                     MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                                 MINIOS_LAB_IPV6_FWD_SEQ_ADD_BLOCK, true)) {
        return fail(11);
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_ADD_BLOCK, 0)) {
        return fail(11);
    }
    if (!nl_build_fwd_policy_id(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, MINIOS_LAB_IPV6_NL_FLAG_REQUEST,
                                MINIOS_LAB_IPV6_FWD_SEQ_GET_BLOCK)) {
        return fail(12);
    }
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return fail(12);
    }
    uint32_t block_index = 0;
    LabXfrmUserpolicyInfo block_policy{};
    if (!nl_check_fwd_policy_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_FWD_SEQ_GET_BLOCK, true,
                                     block_index, &block_policy)) {
        return fail(12);
    }
    memcpy(&expire.pol, &block_policy, sizeof(expire.pol));
    expire.hard = 1;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_POLEXPIRE,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  MINIOS_LAB_IPV6_FWD_SEQ_EXPIRE_BLOCK)) {
        return fail(13);
    }
    if (!nl_append(message, &expire, sizeof(expire))) {
        return fail(13);
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_EXPIRE_BLOCK, 0)) {
        return fail(13);
    }
    received = 0;
    if (!nl_wait(subscriber, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return fail(13);
    }
    if (!nl_check_fwd_policy_expire(reply, static_cast<size_t>(received), true, block_index,
                                    MINIOS_LAB_IPV6_NL_POLICY_BLOCK)) {
        return fail(13);
    }
    if (!nl_build_fwd_policy_id(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, MINIOS_LAB_IPV6_NL_FLAG_REQUEST,
                                MINIOS_LAB_IPV6_FWD_SEQ_GET_EXPIRED)) {
        return fail(14);
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_GET_EXPIRED, -2)) {
        return fail(14);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, MINIOS_LAB_IPV6_FWD_SEQ_FLUSHSA)) {
        return fail(15);
    }
    const uint8_t flush_protocol = 0;
    if (!nl_append(message, &flush_protocol, sizeof(flush_protocol))) {
        return fail(15);
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_FLUSHSA, 0)) {
        return fail(15);
    }
    const auto state_flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                             MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL;
    if (!nl_build_ipv4_ah_tunnel_state(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags,
                                       MINIOS_LAB_IPV6_FWD_SEQ_ADD_MIGRATE_STATE, MINIOS_LAB_IPV6_FWD_MIGRATE_SPI,
                                       MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC, MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST, 0, false,
                                       0, 0, 0)) {
        return fail(16);
    }
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_ADD_MIGRATE_STATE, 0)) {
        return fail(16);
    }
    if (!nl_build_ipv4_ah_tunnel_policy(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY, state_flags,
                                        MINIOS_LAB_IPV6_FWD_SEQ_ADD_MIGRATE_POLICY, MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC,
                                        MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST, MINIOS_LAB_IPV6_NL_POLICY_FWD)) {
        return fail(17);
    }
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_ADD_MIGRATE_POLICY, 0)) {
        return fail(17);
    }
    LabXfrmUserpolicyId migrate_policy_id{};
    memcpy(migrate_policy_id.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(migrate_policy_id.sel.daddr, MINIOS_LAB_IPV6_NL_PEER_ADDR_IPV4, 4);
    migrate_policy_id.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    migrate_policy_id.sel.prefixlen_s = 32;
    migrate_policy_id.sel.prefixlen_d = 32;
    migrate_policy_id.sel.proto = 17;
    migrate_policy_id.sel.dport = htons(MINIOS_LAB_IPV6_NL_ACQUIRE_PORT);
    migrate_policy_id.sel.dport_mask = 0xffff;
    migrate_policy_id.dir = MINIOS_LAB_IPV6_NL_POLICY_FWD;
    LabXfrmUserMigrate entries[1]{};
    nl_fill_ipv4_migrate_entry(entries[0], MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL, 0,
                               MINIOS_LAB_IPV6_NL_IPV4_OUTER_SRC, MINIOS_LAB_IPV6_NL_IPV4_OUTER_DST,
                               MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_SRC, MINIOS_LAB_IPV6_NL_IPV4_MIGRATE_DST);
    if (!nl_build_ipv4_migrate_request(message, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                                       MINIOS_LAB_IPV6_FWD_SEQ_MIGRATE, migrate_policy_id, entries, 1, nullptr)) {
        return fail(18);
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_MIGRATE, 0)) {
        return fail(18);
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000005 77889991") || !ipsec_state_contains("tunnel 7f000006 7f000005")) {
        return fail(19);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  MINIOS_LAB_IPV6_FWD_SEQ_FLUSH_POLICY_END)) {
        return fail(20);
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_FLUSH_POLICY_END, 0)) {
        return fail(20);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK,
                  MINIOS_LAB_IPV6_FWD_SEQ_FLUSH_SA_END)) {
        return fail(21);
    }
    if (!nl_append(message, &flush_protocol, sizeof(flush_protocol))) {
        return fail(21);
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, MINIOS_LAB_IPV6_FWD_SEQ_FLUSH_SA_END, 0)) {
        return fail(21);
    }
    close(subscriber);
    return 0;
}

int32_t netlink_xfrm_multi_template_checks(int32_t fd) {
    constexpr uint16_t MINIOS_LAB_IPV6_NL_MULTI_CRUD_PORT = 54100;
    constexpr uint16_t MINIOS_LAB_IPV6_NL_MULTI_DATA_SERVER_PORT = 54101;
    constexpr uint16_t MINIOS_LAB_IPV6_NL_MULTI_DATA_CLIENT_PORT = 54102;
    constexpr uint16_t MINIOS_LAB_IPV6_NL_MULTI_MIGRATE_PORT = 54103;
    constexpr uint16_t MINIOS_LAB_IPV6_NL_MULTI_INVALID_PORT = 54104;
    constexpr uint32_t MINIOS_LAB_IPV6_NL_MULTI_ESP_SPI = 0x778899D1U;
    constexpr uint32_t MINIOS_LAB_IPV6_NL_MULTI_AH_SPI = 0x778899D2U;
    constexpr uint32_t MINIOS_LAB_IPV6_NL_MULTI_TUNNEL_SPI_A = 0x778899D3U;
    constexpr uint32_t MINIOS_LAB_IPV6_NL_MULTI_TUNNEL_SPI_B = 0x778899D4U;
    constexpr uint32_t MINIOS_LAB_IPV6_NL_MULTI_TEMPLATE_SPI = 0x12345678U;
    constexpr uint32_t MINIOS_LAB_IPV6_NL_MULTI_REQID_ESP = 7;
    constexpr uint32_t MINIOS_LAB_IPV6_NL_MULTI_REQID_AH = 9;
    constexpr uint16_t MINIOS_LAB_IPV6_NL_MULTI_INVALID_MODE = 7;
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_INVALID_PROTO = 99;
    constexpr int32_t MINIOS_LAB_IPV6_NL_MULTI_DROP_WAIT_MS = 200;
    constexpr char MINIOS_LAB_IPV6_NL_MULTI_REQUEST[] = "xfrm-multi-template";
    constexpr char MINIOS_LAB_IPV6_NL_MULTI_REPLY[] = "xfrm-multi-reply";
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_TUN_SRC[4] = {127, 0, 0, 21};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_TUN_DST[4] = {127, 0, 0, 22};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_OLD_SRC_A[4] = {127, 0, 0, 31};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_OLD_DST_A[4] = {127, 0, 0, 32};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_OLD_SRC_B[4] = {127, 0, 0, 33};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_OLD_DST_B[4] = {127, 0, 0, 34};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_NEW_SRC_A[4] = {127, 0, 0, 35};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_NEW_DST_A[4] = {127, 0, 0, 36};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_NEW_SRC_B[4] = {127, 0, 0, 37};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_NEW_DST_B[4] = {127, 0, 0, 38};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK[4] = {127, 0, 0, 1};
    constexpr uint8_t MINIOS_LAB_IPV6_NL_MULTI_TOO_MANY_TEMPLATES = 7;
    const auto state_flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                             MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL;
    LabNetlinkMessage message{};
    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    ssize_t received = 0;
    auto flush_all = [&](uint32_t state_sequence, uint32_t policy_sequence) {
        if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                      MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, state_sequence)) {
            return false;
        }
        const uint8_t flush_protocol = 0;
        if (!nl_append(message, &flush_protocol, 1)) {
            return false;
        }
        nl_finish(message);
        if (!nl_send_message(fd, message) || !nl_expect_ack(fd, state_sequence, 0)) {
            return false;
        }
        if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                      MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, policy_sequence)) {
            return false;
        }
        nl_finish(message);
        return nl_send_message(fd, message) && nl_expect_ack(fd, policy_sequence, 0);
    };
    auto make_tmpl = [](uint8_t protocol, uint8_t mode, const uint8_t source[4], const uint8_t destination[4],
                        uint32_t reqid, uint32_t spi) {
        LabXfrmUserTmpl tmpl{};
        memcpy(tmpl.saddr, source, 4);
        memcpy(tmpl.id.daddr, destination, 4);
        tmpl.id.spi = htonl(spi);
        tmpl.id.proto = protocol;
        tmpl.family = MINIOS_LAB_IPV6_NL_AF_INET;
        tmpl.reqid = reqid;
        tmpl.mode = mode;
        tmpl.aalgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
        tmpl.ealgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
        tmpl.calgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
        return tmpl;
    };
    auto add_ipv4_state = [&](uint32_t sequence, uint8_t protocol, uint32_t spi) {
        if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, sequence)) {
            return false;
        }
        LabXfrmUsersaInfo info{};
        memcpy(info.saddr, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, 4);
        memcpy(info.id.daddr, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, 4);
        info.id.spi = htonl(spi);
        info.id.proto = protocol;
        info.family = MINIOS_LAB_IPV6_NL_AF_INET;
        info.mode = MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
        info.replay_window = 64;
        for (auto& field : info.lft.fields) {
            field = UINT64_MAX;
        }
        if (!nl_append(message, &info, sizeof(info)) || !nl_append_auth_trunc(message)) {
            return false;
        }
        if (protocol == MINIOS_LAB_IPV6_NL_PROTO_ESP && !nl_append_crypt(message)) {
            return false;
        }
        nl_finish(message);
        return nl_send_message(fd, message) && nl_expect_ack(fd, sequence, 0);
    };
    auto delete_ipv4_state = [&](uint32_t sequence, uint8_t protocol, uint32_t spi) {
        if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_DELSA,
                      MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, sequence)) {
            return false;
        }
        LabXfrmUsersaId id{};
        memcpy(id.daddr, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, 4);
        id.spi = htonl(spi);
        id.family = MINIOS_LAB_IPV6_NL_AF_INET;
        id.proto = protocol;
        if (!nl_append(message, &id, sizeof(id))) {
            return false;
        }
        nl_finish(message);
        return nl_send_message(fd, message) && nl_expect_ack(fd, sequence, 0);
    };
    auto get_policy = [&](uint32_t sequence, uint8_t direction, uint16_t port) {
        if (!nl_build_policy_selector_id(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, MINIOS_LAB_IPV6_NL_FLAG_REQUEST,
                                         sequence, direction, port)) {
            return false;
        }
        received = 0;
        return nl_send_message(fd, message) && nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received);
    };
    auto send_and_ack = [&](uint32_t sequence, int32_t expected_error) {
        return nl_send_message(fd, message) && nl_expect_ack(fd, sequence, expected_error);
    };

    if (!flush_all(500, 501)) {
        return 1;
    }
    LabXfrmUserTmpl crud_templates[3]{};
    crud_templates[0] = make_tmpl(MINIOS_LAB_IPV6_NL_PROTO_ESP, MINIOS_LAB_IPV6_NL_MODE_TRANSPORT,
                                  MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK,
                                  MINIOS_LAB_IPV6_NL_MULTI_REQID_ESP, MINIOS_LAB_IPV6_NL_MULTI_TEMPLATE_SPI);
    crud_templates[1] =
        make_tmpl(MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL, MINIOS_LAB_IPV6_NL_MULTI_TUN_SRC,
                  MINIOS_LAB_IPV6_NL_MULTI_TUN_DST, MINIOS_LAB_IPV6_NL_MULTI_REQID_AH, 0);
    crud_templates[2] = make_tmpl(MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TRANSPORT,
                                  MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, 0, 0);
    if (!nl_build_policy_with_templates(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                                        MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                            MINIOS_LAB_IPV6_NL_FLAG_CREATE,
                                        502, MINIOS_LAB_IPV6_NL_POLICY_OUT, true, MINIOS_LAB_IPV6_NL_MULTI_CRUD_PORT,
                                        MINIOS_LAB_IPV6_NL_POLICY_ALLOW, crud_templates, 2) ||
        !send_and_ack(502, 0)) {
        return 2;
    }
    if (!ipsec_state_contains("policy out ipv4 7f000001/32 7f000001/32 17 any 54100 ipsec esp,ah:tunnel")) {
        return 3;
    }
    if (!nl_build_policy_with_templates(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                                        MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                            MINIOS_LAB_IPV6_NL_FLAG_CREATE,
                                        503, MINIOS_LAB_IPV6_NL_POLICY_OUT, true, MINIOS_LAB_IPV6_NL_MULTI_CRUD_PORT,
                                        MINIOS_LAB_IPV6_NL_POLICY_ALLOW, crud_templates, 2) ||
        !send_and_ack(503, -17)) {
        return 4;
    }
    if (!get_policy(504, MINIOS_LAB_IPV6_NL_POLICY_OUT, MINIOS_LAB_IPV6_NL_MULTI_CRUD_PORT) ||
        !nl_check_policy_templates(reply, static_cast<size_t>(received), 504, MINIOS_LAB_IPV6_NL_POLICY_OUT,
                                   crud_templates, 2)) {
        return 5;
    }
    if (!nl_build_policy_with_templates(message, MINIOS_LAB_IPV6_NL_MSG_UPDPOLICY,
                                        MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 505,
                                        MINIOS_LAB_IPV6_NL_POLICY_OUT, true, MINIOS_LAB_IPV6_NL_MULTI_CRUD_PORT,
                                        MINIOS_LAB_IPV6_NL_POLICY_ALLOW, crud_templates, 3) ||
        !send_and_ack(505, 0)) {
        return 6;
    }
    if (!get_policy(506, MINIOS_LAB_IPV6_NL_POLICY_OUT, MINIOS_LAB_IPV6_NL_MULTI_CRUD_PORT) ||
        !nl_check_policy_templates(reply, static_cast<size_t>(received), 506, MINIOS_LAB_IPV6_NL_POLICY_OUT,
                                   crud_templates, 3)) {
        return 7;
    }
    if (!nl_build_policy_selector_id(message, MINIOS_LAB_IPV6_NL_MSG_DELPOLICY,
                                     MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 507,
                                     MINIOS_LAB_IPV6_NL_POLICY_OUT, MINIOS_LAB_IPV6_NL_MULTI_CRUD_PORT) ||
        !send_and_ack(507, 0)) {
        return 8;
    }
    if (!nl_build_policy_selector_id(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY,
                                     MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 508,
                                     MINIOS_LAB_IPV6_NL_POLICY_OUT, MINIOS_LAB_IPV6_NL_MULTI_CRUD_PORT) ||
        !send_and_ack(508, -2)) {
        return 9;
    }
    LabXfrmUserTmpl invalid_templates[MINIOS_LAB_IPV6_NL_MULTI_TOO_MANY_TEMPLATES]{};
    for (size_t i = 0; i < MINIOS_LAB_IPV6_NL_MULTI_TOO_MANY_TEMPLATES; ++i) {
        invalid_templates[i] = crud_templates[0];
    }
    if (!nl_build_policy_with_templates(
            message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
            MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE, 509,
            MINIOS_LAB_IPV6_NL_POLICY_OUT, true, MINIOS_LAB_IPV6_NL_MULTI_INVALID_PORT, MINIOS_LAB_IPV6_NL_POLICY_ALLOW,
            invalid_templates, MINIOS_LAB_IPV6_NL_MULTI_TOO_MANY_TEMPLATES) ||
        !send_and_ack(509, -22)) {
        return 10;
    }
    if (!nl_build_policy_with_templates(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                                        MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                            MINIOS_LAB_IPV6_NL_FLAG_CREATE,
                                        510, MINIOS_LAB_IPV6_NL_POLICY_OUT, true, MINIOS_LAB_IPV6_NL_MULTI_INVALID_PORT,
                                        MINIOS_LAB_IPV6_NL_POLICY_BLOCK, crud_templates, 1) ||
        !send_and_ack(510, -22)) {
        return 11;
    }
    LabXfrmUserTmpl bad_template = crud_templates[0];
    bad_template.family = MINIOS_LAB_IPV6_NL_AF_INET6;
    if (!nl_build_policy_with_templates(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                                        MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                            MINIOS_LAB_IPV6_NL_FLAG_CREATE,
                                        511, MINIOS_LAB_IPV6_NL_POLICY_OUT, true, MINIOS_LAB_IPV6_NL_MULTI_INVALID_PORT,
                                        MINIOS_LAB_IPV6_NL_POLICY_ALLOW, &bad_template, 1) ||
        !send_and_ack(511, -22)) {
        return 12;
    }
    bad_template = crud_templates[0];
    bad_template.mode = MINIOS_LAB_IPV6_NL_MULTI_INVALID_MODE;
    if (!nl_build_policy_with_templates(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                                        MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                            MINIOS_LAB_IPV6_NL_FLAG_CREATE,
                                        512, MINIOS_LAB_IPV6_NL_POLICY_OUT, true, MINIOS_LAB_IPV6_NL_MULTI_INVALID_PORT,
                                        MINIOS_LAB_IPV6_NL_POLICY_ALLOW, &bad_template, 1) ||
        !send_and_ack(512, -95)) {
        return 13;
    }
    bad_template = crud_templates[0];
    bad_template.id.proto = MINIOS_LAB_IPV6_NL_MULTI_INVALID_PROTO;
    if (!nl_build_policy_with_templates(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                                        MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                            MINIOS_LAB_IPV6_NL_FLAG_CREATE,
                                        513, MINIOS_LAB_IPV6_NL_POLICY_OUT, true, MINIOS_LAB_IPV6_NL_MULTI_INVALID_PORT,
                                        MINIOS_LAB_IPV6_NL_POLICY_ALLOW, &bad_template, 1) ||
        !send_and_ack(513, -93)) {
        return 14;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE,
                  514)) {
        return 15;
    }
    LabXfrmUserpolicyInfo malformed_policy{};
    memcpy(malformed_policy.sel.saddr, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, 4);
    memcpy(malformed_policy.sel.daddr, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, 4);
    malformed_policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    malformed_policy.sel.prefixlen_s = 32;
    malformed_policy.sel.prefixlen_d = 32;
    malformed_policy.sel.proto = MINIOS_LAB_IPV6_NL_PROTO_UDP;
    malformed_policy.sel.dport = htons(MINIOS_LAB_IPV6_NL_MULTI_INVALID_PORT);
    malformed_policy.sel.dport_mask = 0xffff;
    for (auto& field : malformed_policy.lft.fields) {
        field = UINT64_MAX;
    }
    malformed_policy.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
    malformed_policy.action = MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    const uint8_t malformed_template_byte = 0;
    if (!nl_append(message, &malformed_policy, sizeof(malformed_policy)) ||
        !nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_TMPL, &malformed_template_byte, 1)) {
        return 15;
    }
    nl_finish(message);
    if (!send_and_ack(514, -22)) {
        return 15;
    }

    if (!flush_all(520, 521)) {
        return 16;
    }
    if (!add_ipv4_state(522, MINIOS_LAB_IPV6_NL_PROTO_ESP, MINIOS_LAB_IPV6_NL_MULTI_ESP_SPI) ||
        !add_ipv4_state(523, MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MULTI_AH_SPI)) {
        return 17;
    }
    LabXfrmUserTmpl data_templates[2]{};
    data_templates[0] =
        make_tmpl(MINIOS_LAB_IPV6_NL_PROTO_ESP, MINIOS_LAB_IPV6_NL_MODE_TRANSPORT, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK,
                  MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, 0, MINIOS_LAB_IPV6_NL_MULTI_ESP_SPI);
    data_templates[1] =
        make_tmpl(MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TRANSPORT, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK,
                  MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, 0, MINIOS_LAB_IPV6_NL_MULTI_AH_SPI);
    if (!nl_build_policy_with_templates(
            message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
            MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE, 524,
            MINIOS_LAB_IPV6_NL_POLICY_OUT, false, 0, MINIOS_LAB_IPV6_NL_POLICY_ALLOW, data_templates, 2) ||
        !send_and_ack(524, 0)) {
        return 18;
    }
    if (!nl_build_policy_with_templates(
            message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
            MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK | MINIOS_LAB_IPV6_NL_FLAG_CREATE, 525,
            MINIOS_LAB_IPV6_NL_POLICY_IN, false, 0, MINIOS_LAB_IPV6_NL_POLICY_ALLOW, data_templates, 2) ||
        !send_and_ack(525, 0)) {
        return 19;
    }
    const auto server = socket(AF_INET, SOCK_DGRAM, 0);
    const auto client = socket(AF_INET, SOCK_DGRAM, 0);
    if (server < 0 || client < 0) {
        if (server >= 0) {
            close(server);
        }
        if (client >= 0) {
            close(client);
        }
        return 20;
    }
    sockaddr_in server_address{};
    server_address.sin_family = AF_INET;
    server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server_address.sin_port = htons(MINIOS_LAB_IPV6_NL_MULTI_DATA_SERVER_PORT);
    sockaddr_in client_address{};
    client_address.sin_family = AF_INET;
    client_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    client_address.sin_port = htons(MINIOS_LAB_IPV6_NL_MULTI_DATA_CLIENT_PORT);
    if (bind(server, reinterpret_cast<const sockaddr*>(&server_address), sizeof(server_address)) != 0 ||
        bind(client, reinterpret_cast<const sockaddr*>(&client_address), sizeof(client_address)) != 0) {
        close(server);
        close(client);
        return 21;
    }
    uint64_t esp_before = 0;
    uint64_t ah_before = 0;
    if (!ipsec_runtime_stat("esp_ok", esp_before) || !ipsec_runtime_stat("ah_ok", ah_before)) {
        close(server);
        close(client);
        return 22;
    }
    const auto request_length = strlen(MINIOS_LAB_IPV6_NL_MULTI_REQUEST);
    if (sendto(client, MINIOS_LAB_IPV6_NL_MULTI_REQUEST, request_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(request_length)) {
        close(server);
        close(client);
        return 23;
    }
    uint8_t data_reply[64]{};
    received = 0;
    if (!wait_receive(server, data_reply, sizeof(data_reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(server);
        close(client);
        return 24;
    }
    if (received != static_cast<ssize_t>(request_length) ||
        memcmp(data_reply, MINIOS_LAB_IPV6_NL_MULTI_REQUEST, request_length) != 0) {
        close(server);
        close(client);
        return 24;
    }
    const auto response_length = strlen(MINIOS_LAB_IPV6_NL_MULTI_REPLY);
    if (sendto(server, MINIOS_LAB_IPV6_NL_MULTI_REPLY, response_length, 0,
               reinterpret_cast<const sockaddr*>(&client_address),
               sizeof(client_address)) != static_cast<ssize_t>(response_length)) {
        close(server);
        close(client);
        return 25;
    }
    received = 0;
    if (!wait_receive(client, data_reply, sizeof(data_reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(server);
        close(client);
        return 26;
    }
    if (received != static_cast<ssize_t>(response_length) ||
        memcmp(data_reply, MINIOS_LAB_IPV6_NL_MULTI_REPLY, response_length) != 0) {
        close(server);
        close(client);
        return 26;
    }
    uint64_t esp_after = 0;
    uint64_t ah_after = 0;
    if (!ipsec_runtime_stat("esp_ok", esp_after) || !ipsec_runtime_stat("ah_ok", ah_after)) {
        close(server);
        close(client);
        return 27;
    }
    if (esp_after <= esp_before || ah_after <= ah_before) {
        close(server);
        close(client);
        return 27;
    }
    if (!delete_ipv4_state(526, MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MULTI_AH_SPI)) {
        close(server);
        close(client);
        return 28;
    }
    uint64_t drop_before = 0;
    if (!ipsec_runtime_stat("policy_drop", drop_before)) {
        close(server);
        close(client);
        return 29;
    }
    if (sendto(client, MINIOS_LAB_IPV6_NL_MULTI_REQUEST, request_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(request_length)) {
        close(server);
        close(client);
        return 30;
    }
    received = 0;
    if (wait_receive(server, data_reply, sizeof(data_reply), MINIOS_LAB_IPV6_NL_MULTI_DROP_WAIT_MS, received)) {
        close(server);
        close(client);
        return 31;
    }
    uint64_t drop_after = 0;
    if (!ipsec_runtime_stat("policy_drop", drop_after) || drop_after <= drop_before) {
        close(server);
        close(client);
        return 32;
    }
    close(server);
    close(client);

    if (!flush_all(530, 531)) {
        return 33;
    }
    LabXfrmUserTmpl migrate_templates[2]{};
    migrate_templates[0] = make_tmpl(MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL,
                                     MINIOS_LAB_IPV6_NL_MULTI_OLD_SRC_A, MINIOS_LAB_IPV6_NL_MULTI_OLD_DST_A, 0, 0);
    migrate_templates[1] = make_tmpl(MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL,
                                     MINIOS_LAB_IPV6_NL_MULTI_OLD_SRC_B, MINIOS_LAB_IPV6_NL_MULTI_OLD_DST_B, 0, 0);
    if (!nl_build_policy_with_templates(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY,
                                        MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                            MINIOS_LAB_IPV6_NL_FLAG_CREATE,
                                        532, MINIOS_LAB_IPV6_NL_POLICY_OUT, true, MINIOS_LAB_IPV6_NL_MULTI_MIGRATE_PORT,
                                        MINIOS_LAB_IPV6_NL_POLICY_ALLOW, migrate_templates, 2) ||
        !send_and_ack(532, 0)) {
        return 34;
    }
    if (!nl_build_ipv4_ah_tunnel_state(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 533,
                                       MINIOS_LAB_IPV6_NL_MULTI_TUNNEL_SPI_A, MINIOS_LAB_IPV6_NL_MULTI_OLD_SRC_A,
                                       MINIOS_LAB_IPV6_NL_MULTI_OLD_DST_A, 0, false, 0, 0, 0) ||
        !send_and_ack(533, 0)) {
        return 35;
    }
    if (!nl_build_ipv4_ah_tunnel_state(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 534,
                                       MINIOS_LAB_IPV6_NL_MULTI_TUNNEL_SPI_B, MINIOS_LAB_IPV6_NL_MULTI_OLD_SRC_B,
                                       MINIOS_LAB_IPV6_NL_MULTI_OLD_DST_B, 0, false, 0, 0, 0) ||
        !send_and_ack(534, 0)) {
        return 36;
    }
    LabXfrmUserpolicyId migrate_id{};
    memcpy(migrate_id.sel.saddr, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, 4);
    memcpy(migrate_id.sel.daddr, MINIOS_LAB_IPV6_NL_MULTI_LOOPBACK, 4);
    migrate_id.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    migrate_id.sel.prefixlen_s = 32;
    migrate_id.sel.prefixlen_d = 32;
    migrate_id.sel.proto = MINIOS_LAB_IPV6_NL_PROTO_UDP;
    migrate_id.sel.dport = htons(MINIOS_LAB_IPV6_NL_MULTI_MIGRATE_PORT);
    migrate_id.sel.dport_mask = 0xffff;
    migrate_id.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
    LabXfrmUserMigrate migrate_entries[2]{};
    nl_fill_ipv4_migrate_entry(migrate_entries[0], MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL, 0,
                               MINIOS_LAB_IPV6_NL_MULTI_OLD_SRC_A, MINIOS_LAB_IPV6_NL_MULTI_OLD_DST_A,
                               MINIOS_LAB_IPV6_NL_MULTI_NEW_SRC_A, MINIOS_LAB_IPV6_NL_MULTI_NEW_DST_A);
    nl_fill_ipv4_migrate_entry(migrate_entries[1], MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL, 0,
                               MINIOS_LAB_IPV6_NL_MULTI_OLD_SRC_B, MINIOS_LAB_IPV6_NL_MULTI_OLD_DST_B,
                               MINIOS_LAB_IPV6_NL_MULTI_NEW_SRC_B, MINIOS_LAB_IPV6_NL_MULTI_NEW_DST_B);
    if (!nl_build_ipv4_migrate_request(message, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 535,
                                       migrate_id, migrate_entries, 2, nullptr) ||
        !send_and_ack(535, 0)) {
        return 37;
    }
    LabXfrmUserTmpl migrated_templates[2]{};
    migrated_templates[0] = make_tmpl(MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL,
                                      MINIOS_LAB_IPV6_NL_MULTI_NEW_SRC_A, MINIOS_LAB_IPV6_NL_MULTI_NEW_DST_A, 0, 0);
    migrated_templates[1] = make_tmpl(MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_MODE_TUNNEL,
                                      MINIOS_LAB_IPV6_NL_MULTI_NEW_SRC_B, MINIOS_LAB_IPV6_NL_MULTI_NEW_DST_B, 0, 0);
    if (!get_policy(536, MINIOS_LAB_IPV6_NL_POLICY_OUT, MINIOS_LAB_IPV6_NL_MULTI_MIGRATE_PORT) ||
        !nl_check_policy_templates(reply, static_cast<size_t>(received), 536, MINIOS_LAB_IPV6_NL_POLICY_OUT,
                                   migrated_templates, 2)) {
        return 38;
    }
    if (!flush_all(540, 541)) {
        return 39;
    }
    return 0;
}

int32_t netlink_xfrm_checks() {
    const auto fd = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (fd < 0) {
        return 1;
    }
    LabNetlinkAddr bind_address{};
    bind_address.family = MINIOS_LAB_IPV6_NL_FAMILY;
    if (bind(fd, reinterpret_cast<sockaddr*>(&bind_address), sizeof(bind_address)) != 0) {
        close(fd);
        return 2;
    }
    LabNetlinkAddr local_address{};
    socklen_t local_length = sizeof(local_address);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&local_address), &local_length) != 0) {
        close(fd);
        return 3;
    }
    if (local_length != sizeof(local_address) || local_address.family != MINIOS_LAB_IPV6_NL_FAMILY) {
        close(fd);
        return 3;
    }
    if (local_address.pid == 0 || local_address.groups != 0) {
        close(fd);
        return 3;
    }
    LabNetlinkMessage message{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 1)) {
        close(fd);
        return 4;
    }
    const uint8_t flush_proto = 0;
    if (!nl_append(message, &flush_proto, 1)) {
        close(fd);
        return 4;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 1, 0)) {
        close(fd);
        return 4;
    }
    if (!nl_build_state_add(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA,
                            MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                            2, MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_AUTH_SPI, false)) {
        close(fd);
        return 5;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 2, 0)) {
        close(fd);
        return 5;
    }
    if (!ipsec_state_contains("sa ah fd000000000000000000000000001234 11223344")) {
        close(fd);
        return 6;
    }
    if (!nl_build_state_add(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA,
                            MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                            3, MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_AUTH_SPI, false)) {
        close(fd);
        return 7;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 3, -17)) {
        close(fd);
        return 7;
    }
    if (!nl_build_state_id(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 4,
                           MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_AUTH_SPI, sizeof(LabXfrmUsersaId))) {
        close(fd);
        return 8;
    }
    uint8_t reply[MINIOS_LAB_IPV6_NL_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(fd);
        return 8;
    }
    if (!nl_check_state_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_NL_MSG_NEWSA, 4,
                                MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_AUTH_SPI, false)) {
        close(fd);
        return 8;
    }
    if (!nl_build_state_add(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA,
                            MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                            5, MINIOS_LAB_IPV6_NL_PROTO_ESP, MINIOS_LAB_IPV6_NL_ESP_SPI, true)) {
        close(fd);
        return 9;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 5, 0)) {
        close(fd);
        return 9;
    }
    if (!nl_build_state_id(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 6,
                           MINIOS_LAB_IPV6_NL_PROTO_ESP, MINIOS_LAB_IPV6_NL_ESP_SPI, sizeof(LabXfrmUsersaId))) {
        close(fd);
        return 10;
    }
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(fd);
        return 10;
    }
    if (!nl_check_state_message(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_NL_MSG_NEWSA, 6,
                                MINIOS_LAB_IPV6_NL_PROTO_ESP, MINIOS_LAB_IPV6_NL_ESP_SPI, true)) {
        close(fd);
        return 10;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETSA, MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_DUMP,
                  7)) {
        close(fd);
        return 11;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length)) {
        close(fd);
        return 11;
    }
    size_t dump_count = 0;
    bool done = false;
    for (int32_t index = 0; index < 8; ++index) {
        received = 0;
        if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
            close(fd);
            return 11;
        }
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.sequence != 7) {
            close(fd);
            return 11;
        }
        if (header.type == MINIOS_LAB_IPV6_NL_MSG_DONE) {
            done = true;
            break;
        }
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWSA || (header.flags & MINIOS_LAB_IPV6_NL_FLAG_MULTI) == 0) {
            close(fd);
            return 11;
        }
        ++dump_count;
    }
    if (!done || dump_count != 2) {
        close(fd);
        return 11;
    }
    if (!nl_build_state_id(message, MINIOS_LAB_IPV6_NL_MSG_DELSA,
                           MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 8,
                           MINIOS_LAB_IPV6_NL_PROTO_AH, MINIOS_LAB_IPV6_NL_AUTH_SPI, sizeof(LabXfrmUsersaId))) {
        close(fd);
        return 12;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 8, 0)) {
        close(fd);
        return 12;
    }
    if (!nl_build_policy_add(message,
                             MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                 MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                             9, true, false, true)) {
        close(fd);
        return 13;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 9, 0)) {
        close(fd);
        return 13;
    }
    if (!ipsec_state_contains("policy out fd000000000000000000000000000001/128 "
                              "fd000000000000000000000000001234/128 17 any 5353 ipsec ah")) {
        close(fd);
        return 14;
    }
    if (!nl_build_policy_add(message,
                             MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                 MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                             10, true, false, true)) {
        close(fd);
        return 15;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 10, -17)) {
        close(fd);
        return 15;
    }
    if (!nl_build_policy_id(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 11, true,
                            false)) {
        close(fd);
        return 16;
    }
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(fd);
        return 16;
    }
    if (!nl_check_policy_message(reply, static_cast<size_t>(received), 11, true, false)) {
        close(fd);
        return 16;
    }
    if (!nl_build_policy_add(message,
                             MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                 MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                             12, false, true, false)) {
        close(fd);
        return 17;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 12, 0)) {
        close(fd);
        return 17;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_DUMP, 13)) {
        close(fd);
        return 18;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length)) {
        close(fd);
        return 18;
    }
    dump_count = 0;
    done = false;
    for (int32_t index = 0; index < 8; ++index) {
        received = 0;
        if (!nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
            close(fd);
            return 18;
        }
        LabNetlinkHeader header{};
        memcpy(&header, reply, sizeof(header));
        if (header.sequence != 13) {
            close(fd);
            return 18;
        }
        if (header.type == MINIOS_LAB_IPV6_NL_MSG_DONE) {
            done = true;
            break;
        }
        if (header.type != MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY || (header.flags & MINIOS_LAB_IPV6_NL_FLAG_MULTI) == 0) {
            close(fd);
            return 18;
        }
        ++dump_count;
    }
    if (!done || dump_count != 2) {
        close(fd);
        return 18;
    }
    if (!nl_build_policy_id(message, MINIOS_LAB_IPV6_NL_MSG_DELPOLICY,
                            MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 14, false, true)) {
        close(fd);
        return 19;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 14, 0)) {
        close(fd);
        return 19;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 15)) {
        close(fd);
        return 20;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 15, 0)) {
        close(fd);
        return 20;
    }
    if (!nl_build_policy_add(message,
                             MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                                 MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL,
                             17, true, false, true, true)) {
        close(fd);
        return 22;
    }
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 17, 0)) {
        close(fd);
        return 22;
    }
    if (!ipsec_state_contains("policy out fd000000000000000000000000000001/128 "
                              "fd000000000000000000000000001234/128 17 any 5353 ipsec ah tunnel")) {
        close(fd);
        return 23;
    }
    if (!nl_build_policy_id(message, MINIOS_LAB_IPV6_NL_MSG_GETPOLICY, MINIOS_LAB_IPV6_NL_FLAG_REQUEST, 18, true,
                            false)) {
        close(fd);
        return 24;
    }
    received = 0;
    if (!nl_send(fd, message.bytes, message.length) ||
        !nl_wait(fd, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(fd);
        return 24;
    }
    if (!nl_check_policy_message(reply, static_cast<size_t>(received), 18, true, false, true)) {
        close(fd);
        return 24;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 19)) {
        close(fd);
        return 25;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 19, 0)) {
        close(fd);
        return 25;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 16)) {
        close(fd);
        return 21;
    }
    if (!nl_append(message, &flush_proto, 1)) {
        close(fd);
        return 21;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 16, 0)) {
        close(fd);
        return 21;
    }
    const auto ipv4_result = netlink_xfrm_ipv4_checks(fd);
    if (ipv4_result) {
        close(fd);
        return 30 + ipv4_result;
    }
    const auto fwd_result = netlink_xfrm_fwd_policy_checks(fd);
    if (fwd_result) {
        close(fd);
        return 40 + fwd_result;
    }
    const auto multi_result = netlink_xfrm_multi_template_checks(fd);
    if (multi_result) {
        close(fd);
        return 50 + multi_result;
    }
    close(fd);
    return 0;
}

constexpr int32_t MINIOS_LAB_IPV6_PFKEY_FAMILY = 15;
constexpr int32_t MINIOS_LAB_IPV6_PFKEY_PROTOCOL = 2;
constexpr int32_t MINIOS_LAB_IPV6_PFKEY_SOCK_RAW = 3;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_VERSION_V2 = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC = 0;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_SATYPE_AH = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP = 3;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_GETSPI = 1;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_UPDATE = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_ADD = 3;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_DELETE = 4;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_GET = 5;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_ACQUIRE = 6;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_REGISTER = 7;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_EXPIRE = 8;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH = 9;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_DUMP = 10;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_SPDUPDATE = 13;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD = 14;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_SPDDELETE = 15;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET = 16;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_SPDDUMP = 18;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH = 19;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_SPDEXPIRE = 21;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_SPDDELETE2 = 22;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MSG_MIGRATE = 24;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_SA = 1;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_CURRENT = 2;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_HARD = 3;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_SOFT = 4;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC = 5;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST = 6;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_KEY_AUTH = 8;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_KEY_ENCRYPT = 9;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_SUPPORTED_AUTH = 14;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_SUPPORTED_ENCRYPT = 15;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_SPIRANGE = 16;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_POLICY = 18;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_KMADDRESS = 25;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_EXT_SA2 = 19;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_PROTO_AH = 51;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_PROTO_ESP = 50;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_PROTO_UDP = 17;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ALG_AUTH = 5;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_SHA384 = 6;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_SHA512 = 7;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ALG_INVALID_AUTH = 8;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT = 12;
constexpr auto MINIOS_LAB_IPV6_PFKEY_ALG_CTR = 13;
constexpr auto MINIOS_LAB_IPV6_PFKEY_CTR_IV_BYTES = 8;
constexpr auto MINIOS_LAB_IPV6_PFKEY_CTR_MIN_BITS = 160;
constexpr auto MINIOS_LAB_IPV6_PFKEY_CTR_MAX_BITS = 288;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_MIN_BITS = 96;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_MAX_BITS = 512;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT_MIN_BITS = 128;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT_MAX_BITS = 256;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT_IV_BYTES = 16;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_SUPPORTED_EXT_BYTES = 16;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_SUPPORTED_HEADER_BYTES = 8;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_SUPPORTED_ENTRY_BYTES = 8;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_SUPPORTED_AUTH_COUNT = 3;
constexpr auto MINIOS_LAB_IPV6_PFKEY_SUPPORTED_CRYPT_COUNT = 5;
constexpr uint_least8_t MINIOS_LAB_IPV6_PFKEY_GCM_ALGORITHMS[] = {18, 19, 20};
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_ALG_SPI = 0x22334456U;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY_BYTES = 64;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_STRONG_CRYPT_KEY_BYTES = 32;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_INVALID_CRYPT_KEY_BYTES = 20;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT = 1;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_DIR_IN = 1;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_DIR_OUT = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_DIR_FWD = 3;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD = 0;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_POLICY_NONE = 1;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_LEVEL_REQUIRE = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_SASTATE_LARVAL = 0;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_SASTATE_MATURE = 1;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_SASTATE_DYING = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_SASTATE_DEAD = 3;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_AF_INET = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_AF_INET6 = 10;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ERRNO_EEXIST = 17;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ERRNO_ESRCH = 3;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ERRNO_ENOENT = 2;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ERRNO_EOPNOTSUPP = 95;
constexpr int32_t MINIOS_LAB_IPV6_PFKEY_ERRNO_ESOCKTNOSUPPORT = 94;
constexpr int32_t MINIOS_LAB_IPV6_PFKEY_ERRNO_EPROTONOSUPPORT = 93;
constexpr int32_t MINIOS_LAB_IPV6_PFKEY_ERRNO_EAGAIN = 11;
constexpr int32_t MINIOS_LAB_IPV6_PFKEY_ERRNO_EMSGSIZE = 90;
constexpr int32_t MINIOS_LAB_IPV6_PFKEY_ERRNO_EINVAL = 22;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_PID = 0x4242U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_AH_SPI = 0x11223344U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_ESP_SPI = 0x22334455U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_TUNNEL_SPI = 0x33445566U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_MISSING_SPI = 0x55667788U;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES = 1280;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_STATE_COUNT = 2;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_POLICY_COUNT = 3;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_BYTES_PER_KEY_BIT = 8;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES = 32;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES = 16;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_SHORT_BYTES = 8;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN = 8;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES = 16;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES = 16;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_REQUEST_BYTES = 16;
constexpr int32_t MINIOS_LAB_IPV6_PFKEY_SOCK_DGRAM = 2;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_ECHO_PORT = 5353;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL = 128;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4 = 32;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK[4] = {127, 0, 0, 1};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_INNER_DST[4] = {127, 0, 0, 2};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST[4] = {127, 0, 0, 3};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC[4] = {127, 0, 0, 4};
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_AH_SPI = 0x77889922U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_ESP_SPI = 0x77889933U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_SPI_RANGE_MIN = 0x55660000U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_SPI_RANGE_MAX = 0x556600FFU;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_LIFETIME_AH_SPI = 0x8899AA11U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_LIFETIME_ESP_SPI = 0x8899AA22U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_LIFETIME_TIME_SPI = 0x8899AA33U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_AH_SPI = 0x8899BB11U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_SPI_A = 0x8899BB21U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_SPI_B = 0x8899BB22U;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_SRC[4] = {127, 0, 0, 6};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_DST[4] = {127, 0, 0, 5};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_OLD_SRC_B[4] = {127, 0, 0, 8};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_OLD_DST_B[4] = {127, 0, 0, 7};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_NEW_SRC_B[4] = {127, 0, 0, 10};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_NEW_DST_B[4] = {127, 0, 0, 9};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_COLLISION_SRC[4] = {127, 0, 0, 12};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_COLLISION_DST[4] = {127, 0, 0, 11};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_DUMMY_OLD_SOURCE_OCTET = 20;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_DUMMY_STEP = 4;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_PORT = 54546;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_MAX_BUNDLES = 6;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_REQUEST_BYTES = 48;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_POLICY_WORDS = 14;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_POLICY_BYTES = 112;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_PAIR_BYTES = 2 * MINIOS_LAB_IPV6_PFKEY_MIGRATE_REQUEST_BYTES;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_MAX_POLICY_BYTES =
    MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES +
    MINIOS_LAB_IPV6_PFKEY_MIGRATE_MAX_BUNDLES * MINIOS_LAB_IPV6_PFKEY_MIGRATE_PAIR_BYTES;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_KMADDRESS_WORDS = 5;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_MIGRATE_KMADDRESS_BYTES = 40;
constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS = 4;
constexpr char MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_PAYLOAD[] = "pfkey-ipv4-tunnel";
constexpr char MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_ESP_PAYLOAD[] = "pfkey-ipv4-tunnel-esp";
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_IPV4_AH_SPI = 0x55667711U;
constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_SPI = 0x66778822U;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4 = 24;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_WORDS_IPV4 = 3;
constexpr char MINIOS_LAB_IPV6_PFKEY_IPV4_AH_PAYLOAD[] = "pfkey-ipv4-ah";
constexpr char MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_PAYLOAD[] = "pfkey-ipv4-esp";
constexpr char MINIOS_LAB_IPV6_PFKEY_IPV4_BLOCK_PAYLOAD[] = "pfkey-ipv4-block";
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_REPLAY_WINDOW = 64;
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_SOURCE_ADDRESS_EXT_WORDS = 5;
constexpr size_t MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES = 40;
constexpr char MINIOS_LAB_IPV6_PFKEY_POLICY_PROBE_PAYLOAD[] = "policy-probe";
constexpr char MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC_RESPONSE[] = "policy-ipsec";
constexpr char MINIOS_LAB_IPV6_PFKEY_AH_ECHO_PAYLOAD[] = "ipsec-ah-echo";

struct __attribute__((packed)) LabPfkeyHeader {
    uint8_t version;
    uint8_t type;
    uint8_t errno_code;
    uint8_t satype;
    uint16_t length;
    uint16_t reserved;
    uint32_t sequence;
    uint32_t pid;
};
static_assert(sizeof(LabPfkeyHeader) == MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES);

struct __attribute__((packed)) LabPfkeyNatTPort {
    uint16_t length;
    uint16_t ext_type;
    uint16_t port;
    uint16_t reserved;
};
static_assert(sizeof(LabPfkeyNatTPort) == MINIOS_LAB_IPV6_PFKEY_NAT_T_PORT_EXT_BYTES);

struct __attribute__((packed)) LabPfkeyNatTType {
    uint16_t length;
    uint16_t ext_type;
    uint8_t type;
    uint8_t reserved[3];
};
static_assert(sizeof(LabPfkeyNatTType) == MINIOS_LAB_IPV6_PFKEY_NAT_T_TYPE_EXT_BYTES);

struct __attribute__((packed)) LabPfkeySa {
    uint16_t length;
    uint16_t ext_type;
    uint32_t spi;
    uint8_t replay;
    uint8_t state;
    uint8_t auth;
    uint8_t encrypt;
    uint32_t flags;
};
static_assert(sizeof(LabPfkeySa) == 16);

struct __attribute__((packed)) LabPfkeyAddress {
    uint16_t length;
    uint16_t ext_type;
    uint8_t protocol;
    uint8_t prefix_len;
    uint16_t reserved;
};
static_assert(sizeof(LabPfkeyAddress) == 8);

struct __attribute__((packed)) LabPfkeySockaddrIn6 {
    uint16_t family;
    uint16_t port;
    uint32_t flowinfo;
    uint8_t address[16];
    uint32_t scope_id;
};
static_assert(sizeof(LabPfkeySockaddrIn6) == 28);

struct __attribute__((packed)) LabPfkeyAddressWithSockaddr {
    LabPfkeyAddress address;
    LabPfkeySockaddrIn6 socket;
    uint8_t padding[4];
};
static_assert(sizeof(LabPfkeyAddressWithSockaddr) == 40);

struct __attribute__((packed)) LabPfkeySockaddrIn {
    uint16_t family;
    uint16_t port;
    uint8_t address[4];
    uint8_t padding[8];
};
static_assert(sizeof(LabPfkeySockaddrIn) == 16);

struct __attribute__((packed)) LabPfkeyAddressWithSockaddrIn {
    LabPfkeyAddress address;
    LabPfkeySockaddrIn socket;
};
static_assert(sizeof(LabPfkeyAddressWithSockaddrIn) == MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4);

struct __attribute__((packed)) LabPfkeyKey {
    uint16_t length;
    uint16_t ext_type;
    uint16_t bits;
    uint16_t reserved;
};
static_assert(sizeof(LabPfkeyKey) == 8);

struct __attribute__((packed)) LabPfkeyLifetime {
    uint16_t length;
    uint16_t ext_type;
    uint32_t allocations;
    uint64_t bytes;
    uint64_t add_time;
    uint64_t use_time;
};
static_assert(sizeof(LabPfkeyLifetime) == 32);

struct __attribute__((packed)) LabPfkeySa2 {
    uint16_t length;
    uint16_t ext_type;
    uint8_t mode;
    uint8_t reserved1;
    uint16_t reserved2;
    uint32_t sequence;
    uint32_t reqid;
};
static_assert(sizeof(LabPfkeySa2) == 16);

struct __attribute__((packed)) LabPfkeyPolicy {
    uint16_t length;
    uint16_t ext_type;
    uint16_t policy_type;
    uint8_t direction;
    uint8_t reserved;
    uint32_t id;
    uint32_t priority;
};
static_assert(sizeof(LabPfkeyPolicy) == 16);

struct __attribute__((packed)) LabPfkeyRequest {
    uint16_t length;
    uint16_t protocol;
    uint8_t mode;
    uint8_t level;
    uint16_t reserved1;
    uint32_t reqid;
    uint32_t reserved2;
};
static_assert(sizeof(LabPfkeyRequest) == 16);

struct LabPfkeyTemplateSpec {
    uint8_t protocol = 0;
    uint8_t mode = 0;
    uint32_t reqid = 0;
    bool with_addresses = false;
    uint8_t source[4]{};
    uint8_t destination[4]{};
};

struct LabPfkeyMigrateSpec {
    uint8_t protocol = 0;
    uint8_t mode = 0;
    uint32_t reqid = 0;
    uint8_t old_source[4]{};
    uint8_t old_destination[4]{};
    uint8_t new_source[4]{};
    uint8_t new_destination[4]{};
};

struct __attribute__((packed)) LabPfkeySpirange {
    uint16_t length;
    uint16_t ext_type;
    uint32_t min_spi;
    uint32_t max_spi;
    uint32_t reserved;
};
static_assert(sizeof(LabPfkeySpirange) == 16);

struct LabPfkeyMessage {
    uint8_t bytes[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    size_t length = 0;
};

constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_PEER_ADDR[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_AUTH_KEY[MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES] = {
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY[MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES] = {
    'm', 'i', 'n', 'i', 'o', 's', '-', 'i', 'p', 's', 'e', 'c', '-', 'k', 'e', 'y'};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY[64] = {
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66};
constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_STRONG_CRYPT_KEY[32] = {0x6D, 0x69, 0x6E, 0x69, 0x6F, 0x73, 0x2D, 0x69,
                                                                0x70, 0x73, 0x65, 0x63, 0x2D, 0x61, 0x65, 0x73,
                                                                0x32, 0x35, 0x36, 0x2D, 0x6B, 0x65, 0x79, 0x2D,
                                                                0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37};

bool pf_append_raw(LabPfkeyMessage& message, const void* data, size_t length) {
    if (message.length + length > sizeof(message.bytes)) {
        return false;
    }
    memcpy(message.bytes + message.length, data, length);
    message.length += length;
    return true;
}

bool pf_append_padded(LabPfkeyMessage& message, const void* data, size_t length) {
    const auto padded = (length + MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN - 1) & ~(MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN - 1);
    if (message.length + padded > sizeof(message.bytes)) {
        return false;
    }
    memcpy(message.bytes + message.length, data, length);
    for (size_t i = length; i < padded; ++i) {
        message.bytes[message.length + i] = 0;
    }
    message.length += padded;
    return true;
}

bool pf_reset(LabPfkeyMessage& message, uint8_t type, uint8_t satype, uint32_t sequence) {
    memset(message.bytes, 0, sizeof(message.bytes));
    message.length = MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES;
    LabPfkeyHeader header{};
    header.version = MINIOS_LAB_IPV6_PFKEY_VERSION_V2;
    header.type = type;
    header.satype = satype;
    header.length = 2;
    header.sequence = sequence;
    header.pid = MINIOS_LAB_IPV6_PFKEY_PID;
    memcpy(message.bytes, &header, sizeof(header));
    return true;
}

bool pf_finish(LabPfkeyMessage& message) {
    if (message.length % MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN != 0) {
        return false;
    }
    LabPfkeyHeader header{};
    memcpy(&header, message.bytes, sizeof(header));
    header.length = static_cast<uint16_t>(message.length / MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN);
    memcpy(message.bytes, &header, sizeof(header));
    return true;
}

bool pf_append_address(LabPfkeyMessage& message, uint16_t type, uint8_t protocol, uint8_t prefix_len, uint16_t port,
                       const uint8_t address[16]) {
    LabPfkeyAddressWithSockaddr extension{};
    extension.address.length = MINIOS_LAB_IPV6_PFKEY_SOURCE_ADDRESS_EXT_WORDS;
    extension.address.ext_type = type;
    extension.address.protocol = protocol;
    extension.address.prefix_len = prefix_len;
    extension.socket.family = MINIOS_LAB_IPV6_PFKEY_AF_INET6;
    extension.socket.port = htons(port);
    memcpy(extension.socket.address, address, 16);
    return pf_append_raw(message, &extension, sizeof(extension));
}

bool pf_append_address_ipv4(LabPfkeyMessage& message, uint16_t type, uint8_t protocol, uint8_t prefix_len,
                            uint16_t port, const uint8_t address[4]) {
    LabPfkeyAddressWithSockaddrIn extension{};
    extension.address.length = MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_WORDS_IPV4;
    extension.address.ext_type = type;
    extension.address.protocol = protocol;
    extension.address.prefix_len = prefix_len;
    extension.socket.family = MINIOS_LAB_IPV6_PFKEY_AF_INET;
    extension.socket.port = htons(port);
    memcpy(extension.socket.address, address, 4);
    return pf_append_raw(message, &extension, sizeof(extension));
}

bool pf_append_key(LabPfkeyMessage& message, uint16_t type, const uint8_t* key, size_t length) {
    if (!key || !length) {
        return true;
    }
    const auto padded = (length + MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN - 1) & ~(MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN - 1);
    LabPfkeyKey header{};
    header.length = static_cast<uint16_t>((8 + padded) / MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN);
    header.ext_type = type;
    header.bits = static_cast<uint16_t>(length * MINIOS_LAB_IPV6_PFKEY_BYTES_PER_KEY_BIT);
    if (!pf_append_raw(message, &header, sizeof(header))) {
        return false;
    }
    return pf_append_padded(message, key, length);
}

bool pf_build_state(LabPfkeyMessage& message, uint8_t type, uint8_t satype, uint32_t sequence, uint32_t spi,
                    const uint8_t source[16], const uint8_t destination[16], uint8_t sa2_mode, const uint8_t* auth_key,
                    size_t auth_length, const uint8_t* crypt_key, size_t crypt_length,
                    uint8_t auth_algorithm = MINIOS_LAB_IPV6_PFKEY_ALG_AUTH,
                    uint8_t crypt_algorithm = MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT) {
    if (!pf_reset(message, type, satype, sequence)) {
        return false;
    }
    LabPfkeySa sa{};
    sa.length = 2;
    sa.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_SA;
    sa.spi = htonl(spi);
    sa.replay = MINIOS_LAB_IPV6_PFKEY_REPLAY_WINDOW;
    sa.state = MINIOS_LAB_IPV6_PFKEY_SASTATE_MATURE;
    sa.auth = auth_algorithm;
    sa.encrypt = satype == MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP ? crypt_algorithm : 0;
    if (!pf_append_raw(message, &sa, sizeof(sa))) {
        return false;
    }
    if (!pf_append_address(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, 0, 128, 0, source)) {
        return false;
    }
    if (!pf_append_address(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, 0, 128, 0, destination)) {
        return false;
    }
    if (!pf_append_key(message, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_AUTH, auth_key, auth_length)) {
        return false;
    }
    if (!pf_append_key(message, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_ENCRYPT, crypt_key, crypt_length)) {
        return false;
    }
    if (sa2_mode) {
        LabPfkeySa2 sa2{};
        sa2.length = 2;
        sa2.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_SA2;
        sa2.mode = sa2_mode;
        if (!pf_append_raw(message, &sa2, sizeof(sa2))) {
            return false;
        }
    }
    return pf_finish(message);
}

bool pf_build_getspi(LabPfkeyMessage& message, uint32_t sequence, uint8_t satype, const uint8_t source[16],
                     const uint8_t destination[16], uint8_t sa2_mode, uint32_t min_spi, uint32_t max_spi) {
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_GETSPI, satype, sequence)) {
        return false;
    }
    if (!pf_append_address(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, 0, 128, 0, source)) {
        return false;
    }
    if (!pf_append_address(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, 0, 128, 0, destination)) {
        return false;
    }
    LabPfkeySa2 sa2{};
    sa2.length = 2;
    sa2.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_SA2;
    sa2.mode = sa2_mode;
    if (!pf_append_raw(message, &sa2, sizeof(sa2))) {
        return false;
    }
    LabPfkeySpirange range{};
    range.length = 2;
    range.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_SPIRANGE;
    range.min_spi = min_spi;
    range.max_spi = max_spi;
    if (!pf_append_raw(message, &range, sizeof(range))) {
        return false;
    }
    return pf_finish(message);
}

bool pf_build_state_ipv4(LabPfkeyMessage& message, uint8_t type, uint8_t satype, uint32_t sequence, uint32_t spi,
                         uint8_t mode, const uint8_t source[4], const uint8_t destination[4], const uint8_t* auth_key,
                         size_t auth_length, const uint8_t* crypt_key, size_t crypt_length,
                         const LabPfkeyLifetime* hard_lifetime = nullptr,
                         const LabPfkeyLifetime* soft_lifetime = nullptr) {
    if (!pf_reset(message, type, satype, sequence)) {
        return false;
    }
    LabPfkeySa sa{};
    sa.length = 2;
    sa.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_SA;
    sa.spi = htonl(spi);
    sa.replay = MINIOS_LAB_IPV6_PFKEY_REPLAY_WINDOW;
    sa.state = MINIOS_LAB_IPV6_PFKEY_SASTATE_MATURE;
    sa.auth = MINIOS_LAB_IPV6_PFKEY_ALG_AUTH;
    sa.encrypt = satype == MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP ? MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT : 0;
    if (!pf_append_raw(message, &sa, sizeof(sa))) {
        return false;
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, 0,
                                MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, source)) {
        return false;
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, 0,
                                MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, destination)) {
        return false;
    }
    if (!pf_append_key(message, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_AUTH, auth_key, auth_length)) {
        return false;
    }
    if (!pf_append_key(message, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_ENCRYPT, crypt_key, crypt_length)) {
        return false;
    }
    if (hard_lifetime && !pf_append_raw(message, hard_lifetime, sizeof(*hard_lifetime))) {
        return false;
    }
    if (soft_lifetime && !pf_append_raw(message, soft_lifetime, sizeof(*soft_lifetime))) {
        return false;
    }
    if (mode) {
        LabPfkeySa2 sa2{};
        sa2.length = 2;
        sa2.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_SA2;
        sa2.mode = mode;
        if (!pf_append_raw(message, &sa2, sizeof(sa2))) {
            return false;
        }
    }
    return pf_finish(message);
}

void pf_fill_sockaddr_in(LabPfkeySockaddrIn& socket, const uint8_t address[4]) {
    socket = {};
    socket.family = MINIOS_LAB_IPV6_PFKEY_AF_INET;
    memcpy(socket.address, address, 4);
}

bool pf_append_migrate_policy_ipv4(LabPfkeyMessage& message, uint8_t direction, uint8_t protocol, uint8_t mode,
                                   const uint8_t old_source[4], const uint8_t old_destination[4],
                                   const uint8_t new_source[4], const uint8_t new_destination[4]) {
    uint8_t bytes[MINIOS_LAB_IPV6_PFKEY_MIGRATE_POLICY_BYTES]{};
    LabPfkeyPolicy policy{};
    policy.length = MINIOS_LAB_IPV6_PFKEY_MIGRATE_POLICY_WORDS;
    policy.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_POLICY;
    policy.policy_type = MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC;
    policy.direction = direction;
    memcpy(bytes, &policy, sizeof(policy));
    LabPfkeyRequest request{};
    request.length = MINIOS_LAB_IPV6_PFKEY_MIGRATE_REQUEST_BYTES;
    request.protocol = protocol;
    request.mode = mode;
    request.level = MINIOS_LAB_IPV6_PFKEY_LEVEL_REQUIRE;
    memcpy(bytes + 16, &request, sizeof(request));
    LabPfkeySockaddrIn socket{};
    pf_fill_sockaddr_in(socket, old_source);
    memcpy(bytes + 32, &socket, sizeof(socket));
    pf_fill_sockaddr_in(socket, old_destination);
    memcpy(bytes + 48, &socket, sizeof(socket));
    memcpy(bytes + 64, &request, sizeof(request));
    pf_fill_sockaddr_in(socket, new_source);
    memcpy(bytes + 80, &socket, sizeof(socket));
    pf_fill_sockaddr_in(socket, new_destination);
    memcpy(bytes + 96, &socket, sizeof(socket));
    return pf_append_raw(message, bytes, sizeof(bytes));
}

bool pf_append_migrate_policies_ipv4(LabPfkeyMessage& message, uint8_t direction, const LabPfkeyMigrateSpec* specs,
                                     size_t count) {
    if (!specs || count == 0) {
        return false;
    }
    if (count > MINIOS_LAB_IPV6_PFKEY_MIGRATE_MAX_BUNDLES) {
        return false;
    }
    uint8_t bytes[MINIOS_LAB_IPV6_PFKEY_MIGRATE_MAX_POLICY_BYTES]{};
    const auto total_bytes =
        static_cast<size_t>(MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES) + count * MINIOS_LAB_IPV6_PFKEY_MIGRATE_PAIR_BYTES;
    LabPfkeyPolicy policy{};
    policy.length = static_cast<uint16_t>(total_bytes / MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN);
    policy.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_POLICY;
    policy.policy_type = MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC;
    policy.direction = direction;
    memcpy(bytes, &policy, sizeof(policy));
    for (size_t i = 0; i < count; ++i) {
        const auto& spec = specs[i];
        const auto offset = MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES + i * MINIOS_LAB_IPV6_PFKEY_MIGRATE_PAIR_BYTES;
        LabPfkeyRequest request{};
        request.length = MINIOS_LAB_IPV6_PFKEY_MIGRATE_REQUEST_BYTES;
        request.protocol = spec.protocol;
        request.mode = spec.mode;
        request.level = MINIOS_LAB_IPV6_PFKEY_LEVEL_REQUIRE;
        request.reqid = spec.reqid;
        memcpy(bytes + offset, &request, sizeof(request));
        LabPfkeySockaddrIn socket{};
        pf_fill_sockaddr_in(socket, spec.old_source);
        memcpy(bytes + offset + 16, &socket, sizeof(socket));
        pf_fill_sockaddr_in(socket, spec.old_destination);
        memcpy(bytes + offset + 32, &socket, sizeof(socket));
        memcpy(bytes + offset + 48, &request, sizeof(request));
        pf_fill_sockaddr_in(socket, spec.new_source);
        memcpy(bytes + offset + 64, &socket, sizeof(socket));
        pf_fill_sockaddr_in(socket, spec.new_destination);
        memcpy(bytes + offset + 80, &socket, sizeof(socket));
    }
    return pf_append_raw(message, bytes, total_bytes);
}

bool pf_append_kmaddress_ipv4(LabPfkeyMessage& message, const uint8_t local[4], const uint8_t remote[4]) {
    uint8_t bytes[MINIOS_LAB_IPV6_PFKEY_MIGRATE_KMADDRESS_BYTES]{};
    uint16_t length = MINIOS_LAB_IPV6_PFKEY_MIGRATE_KMADDRESS_WORDS;
    uint16_t ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_KMADDRESS;
    memcpy(bytes, &length, sizeof(length));
    memcpy(bytes + 2, &ext_type, sizeof(ext_type));
    LabPfkeySockaddrIn socket{};
    pf_fill_sockaddr_in(socket, local);
    memcpy(bytes + 8, &socket, sizeof(socket));
    pf_fill_sockaddr_in(socket, remote);
    memcpy(bytes + 24, &socket, sizeof(socket));
    return pf_append_raw(message, bytes, sizeof(bytes));
}

bool pf_append_policy_ext(LabPfkeyMessage& message, uint16_t policy_type, uint8_t direction, uint32_t id,
                          uint32_t priority, uint8_t request_protocol, uint8_t request_mode);

bool pf_build_policy_selector_ipv4(LabPfkeyMessage& message, uint8_t type, uint32_t sequence, uint8_t direction,
                                   uint16_t policy_type, uint32_t policy_id, uint32_t priority,
                                   uint8_t address_protocol, const uint8_t source[4], uint8_t source_prefix,
                                   const uint8_t destination[4], uint8_t destination_prefix, uint16_t source_port,
                                   uint16_t destination_port, uint8_t request_protocol, uint8_t request_mode,
                                   const LabPfkeyLifetime* hard_lifetime = nullptr,
                                   const LabPfkeyLifetime* soft_lifetime = nullptr) {
    if (!pf_reset(message, type, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, sequence)) {
        return false;
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, address_protocol, source_prefix,
                                source_port, source)) {
        return false;
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, address_protocol, destination_prefix,
                                destination_port, destination)) {
        return false;
    }
    if (!pf_append_policy_ext(message, policy_type, direction, policy_id, priority, request_protocol, request_mode)) {
        return false;
    }
    if (hard_lifetime && !pf_append_raw(message, hard_lifetime, sizeof(*hard_lifetime))) {
        return false;
    }
    if (soft_lifetime && !pf_append_raw(message, soft_lifetime, sizeof(*soft_lifetime))) {
        return false;
    }
    return pf_finish(message);
}

bool pf_append_policy_ext(LabPfkeyMessage& message, uint16_t policy_type, uint8_t direction, uint32_t id,
                          uint32_t priority, uint8_t request_protocol, uint8_t request_mode) {
    LabPfkeyPolicy policy{};
    policy.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_POLICY;
    policy.policy_type = policy_type;
    policy.direction = direction;
    policy.id = id;
    policy.priority = priority;
    if (request_protocol) {
        policy.length =
            static_cast<uint16_t>((MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES + MINIOS_LAB_IPV6_PFKEY_REQUEST_BYTES) /
                                  MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN);
    } else {
        policy.length = static_cast<uint16_t>(MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES / MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN);
    }
    if (!pf_append_raw(message, &policy, sizeof(policy))) {
        return false;
    }
    if (!request_protocol) {
        return true;
    }
    LabPfkeyRequest request{};
    request.length = MINIOS_LAB_IPV6_PFKEY_REQUEST_BYTES;
    request.protocol = request_protocol;
    request.mode = request_mode;
    request.level = MINIOS_LAB_IPV6_PFKEY_LEVEL_REQUIRE;
    return pf_append_raw(message, &request, sizeof(request));
}

bool pf_build_policy_selector_ipv4_templates(LabPfkeyMessage& message, uint8_t type, uint32_t sequence,
                                             uint8_t direction, uint16_t policy_type, uint32_t policy_id,
                                             uint32_t priority, uint8_t address_protocol, const uint8_t source[4],
                                             uint8_t source_prefix, const uint8_t destination[4],
                                             uint8_t destination_prefix, uint16_t source_port,
                                             uint16_t destination_port, const LabPfkeyTemplateSpec* specs,
                                             size_t count) {
    if (!pf_reset(message, type, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, sequence)) {
        return false;
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, address_protocol, source_prefix,
                                source_port, source) ||
        !pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, address_protocol, destination_prefix,
                                destination_port, destination)) {
        return false;
    }
    size_t total_bytes = MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES;
    for (size_t i = 0; i < count; ++i) {
        total_bytes +=
            MINIOS_LAB_IPV6_PFKEY_REQUEST_BYTES + (specs[i].with_addresses ? 2 * sizeof(LabPfkeySockaddrIn) : 0);
    }
    LabPfkeyPolicy policy{};
    policy.length = static_cast<uint16_t>(total_bytes / MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN);
    policy.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_POLICY;
    policy.policy_type = policy_type;
    policy.direction = direction;
    policy.id = policy_id;
    policy.priority = priority;
    if (!pf_append_raw(message, &policy, sizeof(policy))) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        LabPfkeyRequest request{};
        request.length = static_cast<uint16_t>(MINIOS_LAB_IPV6_PFKEY_REQUEST_BYTES +
                                               (specs[i].with_addresses ? 2 * sizeof(LabPfkeySockaddrIn) : 0));
        request.protocol = specs[i].protocol;
        request.mode = specs[i].mode;
        request.level = MINIOS_LAB_IPV6_PFKEY_LEVEL_REQUIRE;
        request.reqid = specs[i].reqid;
        if (!pf_append_raw(message, &request, sizeof(request))) {
            return false;
        }
        if (!specs[i].with_addresses) {
            continue;
        }
        LabPfkeySockaddrIn socket{};
        pf_fill_sockaddr_in(socket, specs[i].source);
        if (!pf_append_raw(message, &socket, sizeof(socket))) {
            return false;
        }
        pf_fill_sockaddr_in(socket, specs[i].destination);
        if (!pf_append_raw(message, &socket, sizeof(socket))) {
            return false;
        }
    }
    return pf_finish(message);
}

bool pf_build_policy_selector(LabPfkeyMessage& message, uint8_t type, uint32_t sequence, uint8_t direction,
                              uint16_t policy_type, uint32_t policy_id, uint32_t priority, uint8_t address_protocol,
                              const uint8_t source[16], uint8_t source_prefix, const uint8_t destination[16],
                              uint8_t destination_prefix, uint16_t source_port, uint16_t destination_port,
                              uint8_t request_protocol, uint8_t request_mode) {
    if (!pf_reset(message, type, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, sequence)) {
        return false;
    }
    if (!pf_append_address(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, address_protocol, source_prefix, source_port,
                           source)) {
        return false;
    }
    if (!pf_append_address(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, address_protocol, destination_prefix,
                           destination_port, destination)) {
        return false;
    }
    if (!pf_append_policy_ext(message, policy_type, direction, policy_id, priority, request_protocol, request_mode)) {
        return false;
    }
    return pf_finish(message);
}

bool pf_build_policy_id(LabPfkeyMessage& message, uint8_t type, uint32_t sequence, uint8_t direction,
                        uint32_t policy_id) {
    if (!pf_reset(message, type, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, sequence)) {
        return false;
    }
    if (!pf_append_policy_ext(message, MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, direction, policy_id, 0, 0, 0)) {
        return false;
    }
    return pf_finish(message);
}

bool pf_send(int32_t fd, const LabPfkeyMessage& message) {
    return send(fd, message.bytes, message.length, 0) == static_cast<ssize_t>(message.length);
}

bool pf_wait(int32_t fd, uint8_t* reply, size_t capacity, ssize_t& received) {
    received = 0;
    return wait_receive(fd, reply, capacity, MINIOS_LAB_IPV6_NL_WAIT_MS, received);
}

bool pf_find_extension(const uint8_t* message, size_t received, uint16_t type, const uint8_t*& data, size_t& length) {
    size_t offset = MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES;
    while (offset + MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN <= received) {
        uint16_t words = 0;
        uint16_t ext_type = 0;
        memcpy(&words, message + offset, sizeof(words));
        memcpy(&ext_type, message + offset + 2, sizeof(ext_type));
        if (!words) {
            return false;
        }
        const auto bytes = static_cast<size_t>(words) * MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN;
        if (bytes < MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN || offset + bytes > received) {
            return false;
        }
        if (ext_type == type) {
            data = message + offset;
            length = bytes;
            return true;
        }
        offset += bytes;
    }
    return false;
}

bool pf_copy_header(const uint8_t* reply, size_t received, LabPfkeyHeader& header) {
    if (received < MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES) {
        return false;
    }
    memcpy(&header, reply, sizeof(header));
    return header.version == MINIOS_LAB_IPV6_PFKEY_VERSION_V2 &&
           header.length * MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN == received && header.pid == MINIOS_LAB_IPV6_PFKEY_PID;
}

bool pf_check_migrate_broadcast(const uint8_t* reply, size_t received, uint8_t expected_satype,
                                uint8_t expected_direction, uint8_t expected_address_protocol,
                                const uint8_t expected_source[4], const uint8_t expected_destination[4],
                                uint16_t expected_source_port, uint16_t expected_destination_port,
                                const LabPfkeyMigrateSpec* specs, size_t count, const uint8_t* expected_km_local,
                                const uint8_t* expected_km_remote) {
    if (received < MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES || count == 0) {
        return false;
    }
    LabPfkeyHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.version != MINIOS_LAB_IPV6_PFKEY_VERSION_V2 || header.type != MINIOS_LAB_IPV6_PFKEY_MSG_MIGRATE) {
        return false;
    }
    if (header.satype != expected_satype || header.errno_code != 0) {
        return false;
    }
    if (header.sequence != 0 || header.pid != 0) {
        return false;
    }
    if (header.length * MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN != received) {
        return false;
    }
    const auto policy_bytes =
        static_cast<size_t>(MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES + count * MINIOS_LAB_IPV6_PFKEY_MIGRATE_PAIR_BYTES);
    const auto expected_received = static_cast<size_t>(MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES) +
                                   2 * MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4 + policy_bytes +
                                   (expected_km_local ? MINIOS_LAB_IPV6_PFKEY_MIGRATE_KMADDRESS_BYTES : 0);
    if (received != expected_received) {
        return false;
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, data, length) ||
        length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4) {
        return false;
    }
    LabPfkeyAddressWithSockaddrIn source{};
    memcpy(&source, data, sizeof(source));
    if (source.address.protocol != expected_address_protocol || source.address.prefix_len != 32) {
        return false;
    }
    if (source.socket.family != MINIOS_LAB_IPV6_PFKEY_AF_INET || ntohs(source.socket.port) != expected_source_port) {
        return false;
    }
    if (memcmp(source.socket.address, expected_source, 4) != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, data, length) ||
        length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4) {
        return false;
    }
    LabPfkeyAddressWithSockaddrIn destination{};
    memcpy(&destination, data, sizeof(destination));
    if (destination.address.protocol != expected_address_protocol || destination.address.prefix_len != 32) {
        return false;
    }
    if (destination.socket.family != MINIOS_LAB_IPV6_PFKEY_AF_INET ||
        ntohs(destination.socket.port) != expected_destination_port) {
        return false;
    }
    if (memcmp(destination.socket.address, expected_destination, 4) != 0) {
        return false;
    }
    if (expected_km_local) {
        if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_KMADDRESS, data, length) ||
            length != MINIOS_LAB_IPV6_PFKEY_MIGRATE_KMADDRESS_BYTES) {
            return false;
        }
        LabPfkeySockaddrIn local{};
        LabPfkeySockaddrIn remote{};
        memcpy(&local, data + 8, sizeof(local));
        memcpy(&remote, data + 24, sizeof(remote));
        if (local.family != MINIOS_LAB_IPV6_PFKEY_AF_INET || remote.family != MINIOS_LAB_IPV6_PFKEY_AF_INET) {
            return false;
        }
        if (memcmp(local.address, expected_km_local, 4) != 0 || memcmp(remote.address, expected_km_remote, 4) != 0) {
            return false;
        }
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_POLICY, data, length) || length != policy_bytes) {
        return false;
    }
    LabPfkeyPolicy policy{};
    memcpy(&policy, data, sizeof(policy));
    if (policy.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_POLICY ||
        policy.policy_type != MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC) {
        return false;
    }
    if (policy.direction != expected_direction || policy.id != 0) {
        return false;
    }
    if (policy.priority != 0) {
        return false;
    }
    if (policy.length * MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN != policy_bytes) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        const auto& spec = specs[i];
        const auto* const pair =
            data + MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES + i * MINIOS_LAB_IPV6_PFKEY_MIGRATE_PAIR_BYTES;
        LabPfkeyRequest old_request{};
        LabPfkeyRequest new_request{};
        memcpy(&old_request, pair, sizeof(old_request));
        memcpy(&new_request, pair + MINIOS_LAB_IPV6_PFKEY_MIGRATE_REQUEST_BYTES, sizeof(new_request));
        if (old_request.length != MINIOS_LAB_IPV6_PFKEY_MIGRATE_REQUEST_BYTES ||
            new_request.length != MINIOS_LAB_IPV6_PFKEY_MIGRATE_REQUEST_BYTES) {
            return false;
        }
        if (old_request.protocol != spec.protocol || old_request.mode != spec.mode) {
            return false;
        }
        if (old_request.reqid != spec.reqid) {
            return false;
        }
        if (new_request.protocol != spec.protocol || new_request.mode != spec.mode) {
            return false;
        }
        if (new_request.reqid != spec.reqid) {
            return false;
        }
        if (old_request.level != MINIOS_LAB_IPV6_PFKEY_LEVEL_REQUIRE || new_request.level != old_request.level) {
            return false;
        }
        LabPfkeySockaddrIn old_source{};
        LabPfkeySockaddrIn old_destination{};
        LabPfkeySockaddrIn new_source{};
        LabPfkeySockaddrIn new_destination{};
        memcpy(&old_source, pair + 16, sizeof(old_source));
        memcpy(&old_destination, pair + 32, sizeof(old_destination));
        memcpy(&new_source, pair + 64, sizeof(new_source));
        memcpy(&new_destination, pair + 80, sizeof(new_destination));
        if (old_source.family != MINIOS_LAB_IPV6_PFKEY_AF_INET ||
            old_destination.family != MINIOS_LAB_IPV6_PFKEY_AF_INET) {
            return false;
        }
        if (new_source.family != MINIOS_LAB_IPV6_PFKEY_AF_INET ||
            new_destination.family != MINIOS_LAB_IPV6_PFKEY_AF_INET) {
            return false;
        }
        if (memcmp(old_source.address, spec.old_source, 4) != 0 ||
            memcmp(old_destination.address, spec.old_destination, 4) != 0) {
            return false;
        }
        if (memcmp(new_source.address, spec.new_source, 4) != 0 ||
            memcmp(new_destination.address, spec.new_destination, 4) != 0) {
            return false;
        }
    }
    return true;
}

bool pf_expect_base_message(int32_t fd, const LabPfkeyMessage& message, uint8_t type, uint8_t satype, uint32_t sequence,
                            uint8_t expected_errno) {
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, reply, sizeof(reply), received)) {
        return false;
    }
    LabPfkeyHeader header{};
    if (!pf_copy_header(reply, static_cast<size_t>(received), header)) {
        return false;
    }
    if (header.type != type || header.satype != satype) {
        return false;
    }
    if (header.sequence != sequence || header.errno_code != expected_errno) {
        return false;
    }
    return received == static_cast<ssize_t>(MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES);
}

bool pf_expect_error(int32_t fd, const LabPfkeyMessage& message, uint8_t type, uint8_t satype, uint32_t sequence,
                     uint8_t expected_errno) {
    return pf_expect_base_message(fd, message, type, satype, sequence, expected_errno);
}

bool pf_check_state_response(const uint8_t* reply, size_t received, uint8_t expected_type, uint8_t expected_satype,
                             uint32_t expected_sequence, uint32_t expected_spi, bool expected_tunnel, bool expect_keys,
                             const uint8_t expected_source[16], const uint8_t expected_destination[16]) {
    LabPfkeyHeader header{};
    if (!pf_copy_header(reply, received, header)) {
        return false;
    }
    if (header.type != expected_type || header.satype != expected_satype) {
        return false;
    }
    if (header.sequence != expected_sequence || header.errno_code != 0) {
        return false;
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_SA, data, length) || length < 16) {
        return false;
    }
    LabPfkeySa sa{};
    memcpy(&sa, data, sizeof(sa));
    if (sa.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_SA || sa.length != 2) {
        return false;
    }
    if (ntohl(sa.spi) != expected_spi) {
        return false;
    }
    if (sa.replay != MINIOS_LAB_IPV6_PFKEY_REPLAY_WINDOW || sa.state != MINIOS_LAB_IPV6_PFKEY_SASTATE_MATURE) {
        return false;
    }
    const auto expected_encrypt =
        expected_satype == MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP ? MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT : 0;
    if (sa.auth != MINIOS_LAB_IPV6_PFKEY_ALG_AUTH || sa.encrypt != expected_encrypt) {
        return false;
    }
    if (sa.flags != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, data, length) ||
        length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES) {
        return false;
    }
    LabPfkeyAddressWithSockaddr source{};
    memcpy(&source, data, sizeof(source));
    if (source.address.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC ||
        source.address.length != MINIOS_LAB_IPV6_PFKEY_SOURCE_ADDRESS_EXT_WORDS) {
        return false;
    }
    if (source.socket.family != MINIOS_LAB_IPV6_PFKEY_AF_INET6 ||
        memcmp(source.socket.address, expected_source, 16) != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, data, length) ||
        length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES) {
        return false;
    }
    LabPfkeyAddressWithSockaddr destination{};
    memcpy(&destination, data, sizeof(destination));
    if (destination.address.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST ||
        destination.address.length != MINIOS_LAB_IPV6_PFKEY_SOURCE_ADDRESS_EXT_WORDS) {
        return false;
    }
    if (destination.socket.family != MINIOS_LAB_IPV6_PFKEY_AF_INET6 ||
        memcmp(destination.socket.address, expected_destination, 16) != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_SA2, data, length) || length < 16) {
        return false;
    }
    LabPfkeySa2 sa2{};
    memcpy(&sa2, data, sizeof(sa2));
    const auto expected_mode =
        expected_tunnel ? MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL : MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT;
    if (sa2.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_SA2 || sa2.length != 2) {
        return false;
    }
    if (sa2.mode != expected_mode) {
        return false;
    }
    const bool has_auth = pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_AUTH, data, length);
    if (expect_keys != has_auth) {
        return false;
    }
    if (expect_keys) {
        if (length != 8 + MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES) {
            return false;
        }
        LabPfkeyKey key{};
        memcpy(&key, data, sizeof(key));
        if (key.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_KEY_AUTH ||
            key.bits != MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES * MINIOS_LAB_IPV6_PFKEY_BYTES_PER_KEY_BIT) {
            return false;
        }
        if (memcmp(data + 8, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES) != 0) {
            return false;
        }
        const bool has_encrypt =
            pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_ENCRYPT, data, length);
        if (expected_satype == MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP) {
            if (!has_encrypt || length != 8 + MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES) {
                return false;
            }
            LabPfkeyKey crypt{};
            memcpy(&crypt, data, sizeof(crypt));
            if (crypt.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_KEY_ENCRYPT ||
                crypt.bits != MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES * MINIOS_LAB_IPV6_PFKEY_BYTES_PER_KEY_BIT) {
                return false;
            }
            if (memcmp(data + 8, MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY, MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES) != 0) {
                return false;
            }
        } else if (has_encrypt) {
            return false;
        }
    } else {
        if (pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_ENCRYPT, data, length)) {
            return false;
        }
    }
    return true;
}

bool pf_check_policy_response(const uint8_t* reply, size_t received, uint8_t expected_type, uint32_t expected_sequence,
                              uint8_t expected_direction, uint16_t expected_policy_type, uint32_t expected_priority,
                              uint32_t expected_id, uint32_t* out_id, const uint8_t expected_source[16],
                              uint8_t source_prefix, const uint8_t expected_destination[16], uint8_t destination_prefix,
                              uint8_t expected_address_protocol, uint16_t source_port, uint16_t destination_port,
                              uint8_t expected_request_protocol,
                              uint8_t expected_request_mode = MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT) {
    LabPfkeyHeader header{};
    if (!pf_copy_header(reply, received, header)) {
        return false;
    }
    if (header.type != expected_type || header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC) {
        return false;
    }
    if (header.sequence != expected_sequence || header.errno_code != 0) {
        return false;
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, data, length) ||
        length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES) {
        return false;
    }
    LabPfkeyAddressWithSockaddr source{};
    memcpy(&source, data, sizeof(source));
    if (source.address.protocol != expected_address_protocol || source.address.prefix_len != source_prefix) {
        return false;
    }
    if (ntohs(source.socket.port) != source_port || memcmp(source.socket.address, expected_source, 16) != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, data, length) ||
        length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES) {
        return false;
    }
    LabPfkeyAddressWithSockaddr destination{};
    memcpy(&destination, data, sizeof(destination));
    if (destination.address.protocol != expected_address_protocol ||
        destination.address.prefix_len != destination_prefix) {
        return false;
    }
    if (ntohs(destination.socket.port) != destination_port ||
        memcmp(destination.socket.address, expected_destination, 16) != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_POLICY, data, length) || length < 16) {
        return false;
    }
    LabPfkeyPolicy policy{};
    memcpy(&policy, data, sizeof(policy));
    if (policy.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_POLICY || policy.policy_type != expected_policy_type) {
        return false;
    }
    if (policy.direction != expected_direction || policy.priority != expected_priority) {
        return false;
    }
    if (policy.id == 0) {
        return false;
    }
    if (expected_id && policy.id != expected_id) {
        return false;
    }
    if (out_id) {
        *out_id = policy.id;
    }
    if (expected_policy_type == MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC) {
        if (length < 32) {
            return false;
        }
        LabPfkeyRequest request{};
        memcpy(&request, data + 16, sizeof(request));
        if (request.protocol != expected_request_protocol || request.mode != expected_request_mode) {
            return false;
        }
        if (request.level != MINIOS_LAB_IPV6_PFKEY_LEVEL_REQUIRE || request.length != 16) {
            return false;
        }
        if (request.reqid != 0) {
            return false;
        }
    } else if (length != 16) {
        return false;
    }
    return true;
}

bool pf_check_state_response_ipv4(const uint8_t* reply, size_t received, uint8_t expected_type, uint8_t expected_satype,
                                  uint32_t expected_sequence, uint32_t expected_spi, bool expect_keys) {
    LabPfkeyHeader header{};
    if (!pf_copy_header(reply, received, header)) {
        return false;
    }
    if (header.type != expected_type || header.satype != expected_satype) {
        return false;
    }
    if (header.sequence != expected_sequence || header.errno_code != 0) {
        return false;
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_SA, data, length) || length < 16) {
        return false;
    }
    LabPfkeySa sa{};
    memcpy(&sa, data, sizeof(sa));
    if (ntohl(sa.spi) != expected_spi || sa.auth != MINIOS_LAB_IPV6_PFKEY_ALG_AUTH) {
        return false;
    }
    if (sa.replay != MINIOS_LAB_IPV6_PFKEY_REPLAY_WINDOW || sa.state != MINIOS_LAB_IPV6_PFKEY_SASTATE_MATURE) {
        return false;
    }
    const uint8_t encrypt = expected_satype == MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP ? MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT : 0;
    if (sa.encrypt != encrypt || sa.flags != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, data, length) ||
        length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4) {
        return false;
    }
    LabPfkeyAddressWithSockaddrIn source{};
    memcpy(&source, data, sizeof(source));
    if (source.address.length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_WORDS_IPV4 ||
        source.socket.family != MINIOS_LAB_IPV6_PFKEY_AF_INET) {
        return false;
    }
    if (memcmp(source.socket.address, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4) != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, data, length) ||
        length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4) {
        return false;
    }
    LabPfkeyAddressWithSockaddrIn destination{};
    memcpy(&destination, data, sizeof(destination));
    if (destination.address.length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_WORDS_IPV4 ||
        destination.socket.family != MINIOS_LAB_IPV6_PFKEY_AF_INET) {
        return false;
    }
    if (memcmp(destination.socket.address, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4) != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_SA2, data, length) || length < 16) {
        return false;
    }
    LabPfkeySa2 sa2{};
    memcpy(&sa2, data, sizeof(sa2));
    if (sa2.mode != MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT) {
        return false;
    }
    const bool has_auth = pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_AUTH, data, length);
    if (expect_keys != has_auth) {
        return false;
    }
    if (!expect_keys) {
        return !pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_ENCRYPT, data, length);
    }
    if (length != 8 + MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES) {
        return false;
    }
    if (memcmp(data + 8, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES) != 0) {
        return false;
    }
    const bool has_encrypt = pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_ENCRYPT, data, length);
    if (expected_satype == MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP) {
        if (!has_encrypt || length != 8 + MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES) {
            return false;
        }
        return memcmp(data + 8, MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY, MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES) == 0;
    }
    return !has_encrypt;
}

bool pf_check_policy_response_ipv4(const uint8_t* reply, size_t received, uint8_t expected_type,
                                   uint32_t expected_sequence, uint8_t expected_direction,
                                   uint16_t expected_policy_type, uint32_t expected_priority, uint32_t expected_id,
                                   uint32_t* out_id, uint8_t expected_address_protocol, uint16_t source_port,
                                   uint16_t destination_port, uint8_t expected_request_protocol,
                                   uint8_t expected_request_mode = MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT) {
    LabPfkeyHeader header{};
    if (!pf_copy_header(reply, received, header)) {
        return false;
    }
    if (header.type != expected_type || header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC) {
        return false;
    }
    if (header.sequence != expected_sequence || header.errno_code != 0) {
        return false;
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, data, length) ||
        length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4) {
        return false;
    }
    LabPfkeyAddressWithSockaddrIn source{};
    memcpy(&source, data, sizeof(source));
    if (source.address.protocol != expected_address_protocol ||
        source.address.prefix_len != MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4) {
        return false;
    }
    if (ntohs(source.socket.port) != source_port ||
        memcmp(source.socket.address, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4) != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, data, length) ||
        length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4) {
        return false;
    }
    LabPfkeyAddressWithSockaddrIn destination{};
    memcpy(&destination, data, sizeof(destination));
    if (destination.address.protocol != expected_address_protocol ||
        destination.address.prefix_len != MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4) {
        return false;
    }
    if (ntohs(destination.socket.port) != destination_port ||
        memcmp(destination.socket.address, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4) != 0) {
        return false;
    }
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_POLICY, data, length) || length < 16) {
        return false;
    }
    LabPfkeyPolicy policy{};
    memcpy(&policy, data, sizeof(policy));
    if (policy.policy_type != expected_policy_type || policy.direction != expected_direction) {
        return false;
    }
    if (policy.priority != expected_priority || policy.id == 0) {
        return false;
    }
    if (expected_id && policy.id != expected_id) {
        return false;
    }
    if (out_id) {
        *out_id = policy.id;
    }
    if (expected_policy_type == MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC) {
        if (length < 32) {
            return false;
        }
        LabPfkeyRequest request{};
        memcpy(&request, data + 16, sizeof(request));
        if (request.protocol != expected_request_protocol || request.level != MINIOS_LAB_IPV6_PFKEY_LEVEL_REQUIRE) {
            return false;
        }
        return request.mode == expected_request_mode && request.reqid == 0;
    }
    return length == 16;
}

bool pf_roundtrip_state_ipv4(int32_t fd, const LabPfkeyMessage& message, uint8_t expected_type, uint8_t expected_satype,
                             uint32_t expected_sequence, uint32_t expected_spi, bool expect_keys) {
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, reply, sizeof(reply), received)) {
        return false;
    }
    return pf_check_state_response_ipv4(reply, static_cast<size_t>(received), expected_type, expected_satype,
                                        expected_sequence, expected_spi, expect_keys);
}

bool pf_roundtrip_policy_ipv4(int32_t fd, const LabPfkeyMessage& message, uint8_t expected_type,
                              uint32_t expected_sequence, uint8_t expected_direction, uint16_t expected_policy_type,
                              uint32_t expected_priority, uint32_t expected_id, uint32_t* out_id,
                              uint8_t expected_address_protocol, uint16_t source_port, uint16_t destination_port,
                              uint8_t expected_request_protocol,
                              uint8_t expected_request_mode = MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT) {
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, reply, sizeof(reply), received)) {
        return false;
    }
    return pf_check_policy_response_ipv4(reply, static_cast<size_t>(received), expected_type, expected_sequence,
                                         expected_direction, expected_policy_type, expected_priority, expected_id,
                                         out_id, expected_address_protocol, source_port, destination_port,
                                         expected_request_protocol, expected_request_mode);
}

bool ipsec_runtime_stat(const char* name, uint64_t& value) {
    const auto fd = open(MINIOS_LAB_IPV6_IPSEC_STATE_PATH, O_RDONLY);
    if (fd < 0) {
        return false;
    }
    char buffer[MINIOS_LAB_IPV6_IPSEC_STATE_BYTES]{};
    const auto length = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);
    if (length <= 0) {
        return false;
    }
    const auto* const found = strstr(buffer, name);
    if (!found) {
        return false;
    }
    const auto* cursor = found + strlen(name);
    while (*cursor == ' ' || *cursor == '\t') {
        ++cursor;
    }
    if (*cursor < '0' || *cursor > '9') {
        return false;
    }
    value = strtoull(cursor, nullptr, 10);
    return true;
}

bool pf_roundtrip_state(int32_t fd, const LabPfkeyMessage& message, uint8_t expected_type, uint8_t expected_satype,
                        uint32_t expected_sequence, uint32_t expected_spi, bool expected_tunnel, bool expect_keys,
                        const uint8_t expected_source[16], const uint8_t expected_destination[16]) {
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, reply, sizeof(reply), received)) {
        return false;
    }
    return pf_check_state_response(reply, static_cast<size_t>(received), expected_type, expected_satype,
                                   expected_sequence, expected_spi, expected_tunnel, expect_keys, expected_source,
                                   expected_destination);
}

bool pf_roundtrip_policy(int32_t fd, const LabPfkeyMessage& message, uint8_t expected_type, uint32_t expected_sequence,
                         uint8_t expected_direction, uint16_t expected_policy_type, uint32_t expected_priority,
                         uint32_t expected_id, uint32_t* out_id, const uint8_t expected_source[16],
                         uint8_t source_prefix, const uint8_t expected_destination[16], uint8_t destination_prefix,
                         uint8_t expected_address_protocol, uint16_t source_port, uint16_t destination_port,
                         uint8_t expected_request_protocol,
                         uint8_t expected_request_mode = MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT) {
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, reply, sizeof(reply), received)) {
        return false;
    }
    return pf_check_policy_response(reply, static_cast<size_t>(received), expected_type, expected_sequence,
                                    expected_direction, expected_policy_type, expected_priority, expected_id, out_id,
                                    expected_source, source_prefix, expected_destination, destination_prefix,
                                    expected_address_protocol, source_port, destination_port, expected_request_protocol,
                                    expected_request_mode);
}

int32_t pfkey_state_checks(int32_t fd) {
    LabPfkeyMessage message{};
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 1)) {
        return 1;
    }
    if (!pf_finish(message)) {
        return 1;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 1,
                                0)) {
        return 1;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 2)) {
        return 2;
    }
    if (!pf_finish(message)) {
        return 2;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 2,
                                0)) {
        return 2;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 3) ||
        !pf_finish(message)) {
        return 3;
    }
    message.bytes[0] = 1;
    if (send(fd, message.bytes, message.length, 0) >= 0 || errno != MINIOS_LAB_IPV6_PFKEY_ERRNO_EINVAL) {
        return 3;
    }
    const uint8_t short_message[MINIOS_LAB_IPV6_PFKEY_SHORT_BYTES]{};
    if (send(fd, short_message, sizeof(short_message), 0) >= 0 || errno != MINIOS_LAB_IPV6_PFKEY_ERRNO_EMSGSIZE) {
        return 4;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 5) || !pf_finish(message)) {
        return 5;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 5,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_EINVAL)) {
        return 5;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_REGISTER, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 6) ||
        !pf_finish(message)) {
        return 6;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_REGISTER, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 6,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_EOPNOTSUPP)) {
        return 6;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 7,
                        MINIOS_LAB_IPV6_PFKEY_AH_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                        0, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return 7;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 7,
                            MINIOS_LAB_IPV6_PFKEY_AH_SPI, false, false, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 8;
    }
    if (!ipsec_state_contains("sa ah fd000000000000000000000000001234 11223344 auth_bits 128 crypt_bits 0")) {
        return 9;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 8,
                        MINIOS_LAB_IPV6_PFKEY_AH_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                        0, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return 10;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 8,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_EEXIST)) {
        return 10;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_UPDATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 9,
                        MINIOS_LAB_IPV6_PFKEY_MISSING_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY,
                        MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return 11;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_UPDATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 9,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_ESRCH)) {
        return 11;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_UPDATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 10,
                        MINIOS_LAB_IPV6_PFKEY_AH_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY,
                        MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return 12;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_UPDATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 10,
                            MINIOS_LAB_IPV6_PFKEY_AH_SPI, false, false, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 12;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 11,
                        MINIOS_LAB_IPV6_PFKEY_AH_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                        0, nullptr, 0, nullptr, 0)) {
        return 13;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 11,
                            MINIOS_LAB_IPV6_PFKEY_AH_SPI, false, true, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 13;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 12,
                        MINIOS_LAB_IPV6_PFKEY_MISSING_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, nullptr, 0, nullptr, 0)) {
        return 14;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 12,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_ESRCH)) {
        return 14;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 13,
                        MINIOS_LAB_IPV6_PFKEY_ESP_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT,
                        MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES,
                        MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY, MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES)) {
        return 15;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 13,
                            MINIOS_LAB_IPV6_PFKEY_ESP_SPI, false, false, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 15;
    }
    if (!ipsec_state_contains("sa esp fd000000000000000000000000001234 22334455 auth_bits 128 crypt_bits 128")) {
        return 16;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 14,
                        MINIOS_LAB_IPV6_PFKEY_ESP_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, nullptr, 0, nullptr, 0)) {
        return 17;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 14,
                            MINIOS_LAB_IPV6_PFKEY_ESP_SPI, false, true, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 17;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_DUMP, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 15) ||
        !pf_finish(message)) {
        return 18;
    }
    if (!pf_send(fd, message)) {
        return 18;
    }
    size_t state_dump_count = 0;
    bool saw_ah = false;
    bool saw_esp = false;
    bool done = false;
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    for (int32_t attempt = 0; attempt < 8; ++attempt) {
        ssize_t received = 0;
        if (!pf_wait(fd, reply, sizeof(reply), received)) {
            return 18;
        }
        LabPfkeyHeader header{};
        if (!pf_copy_header(reply, static_cast<size_t>(received), header)) {
            return 18;
        }
        if (header.type != MINIOS_LAB_IPV6_PFKEY_MSG_DUMP) {
            return 18;
        }
        uint32_t expected_spi = 0;
        if (header.satype == MINIOS_LAB_IPV6_PFKEY_SATYPE_AH) {
            expected_spi = MINIOS_LAB_IPV6_PFKEY_AH_SPI;
            saw_ah = true;
        } else if (header.satype == MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP) {
            expected_spi = MINIOS_LAB_IPV6_PFKEY_ESP_SPI;
            saw_esp = true;
        } else {
            return 18;
        }
        if (!pf_check_state_response(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_MSG_DUMP,
                                     header.satype, header.sequence, expected_spi, false, true,
                                     MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
            return 18;
        }
        ++state_dump_count;
        if (header.sequence == 0) {
            done = true;
            break;
        }
        if (header.sequence != state_dump_count) {
            return 18;
        }
    }
    if (!done || state_dump_count != MINIOS_LAB_IPV6_PFKEY_STATE_COUNT) {
        return 18;
    }
    if (!saw_ah || !saw_esp) {
        return 18;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_DUMP, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 16) ||
        !pf_finish(message)) {
        return 19;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_DUMP, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 0,
                            MINIOS_LAB_IPV6_PFKEY_AH_SPI, false, true, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 19;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_DELETE, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 17,
                        MINIOS_LAB_IPV6_PFKEY_ESP_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, nullptr, 0, nullptr, 0)) {
        return 20;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_DELETE, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 17,
                            MINIOS_LAB_IPV6_PFKEY_ESP_SPI, false, false, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 20;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_DELETE, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 18,
                        MINIOS_LAB_IPV6_PFKEY_ESP_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, nullptr, 0, nullptr, 0)) {
        return 21;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_DELETE, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 18,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_ESRCH)) {
        return 21;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 19) ||
        !pf_finish(message)) {
        return 22;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 19, 0)) {
        return 22;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 20,
                        MINIOS_LAB_IPV6_PFKEY_AH_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                        0, nullptr, 0, nullptr, 0)) {
        return 23;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 20,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_ESRCH)) {
        return 23;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_DUMP, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 21) ||
        !pf_finish(message)) {
        return 24;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_DUMP, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 0,
                                0)) {
        return 24;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 22,
                        MINIOS_LAB_IPV6_PFKEY_TUNNEL_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL,
                        MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return 25;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 22,
                            MINIOS_LAB_IPV6_PFKEY_TUNNEL_SPI, true, false, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 25;
    }
    if (!ipsec_state_contains("tunnel fd000000000000000000000000000001 fd000000000000000000000000001234")) {
        return 26;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 23,
                        MINIOS_LAB_IPV6_PFKEY_TUNNEL_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, nullptr, 0, nullptr, 0)) {
        return 27;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 23,
                            MINIOS_LAB_IPV6_PFKEY_TUNNEL_SPI, true, true, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 27;
    }
    return 0;
}

int32_t pfkey_getspi_checks(int32_t fd) {
    LabPfkeyMessage message{};
    if (!pf_build_getspi(message, 60, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                         MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL,
                         MINIOS_LAB_IPV6_PFKEY_SPI_RANGE_MIN, MINIOS_LAB_IPV6_PFKEY_SPI_RANGE_MAX)) {
        return 1;
    }
    if (!pf_send(fd, message)) {
        return 1;
    }
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_wait(fd, reply, sizeof(reply), received)) {
        return 2;
    }
    LabPfkeyHeader header{};
    if (!pf_copy_header(reply, static_cast<size_t>(received), header)) {
        return 2;
    }
    if (header.type != MINIOS_LAB_IPV6_PFKEY_MSG_GETSPI || header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_AH) {
        return 3;
    }
    if (header.sequence != 60 || header.errno_code != 0) {
        return 3;
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_SA, data, length)) {
        return 4;
    }
    if (length < 16) {
        return 4;
    }
    LabPfkeySa allocated{};
    memcpy(&allocated, data, sizeof(allocated));
    if (allocated.state != MINIOS_LAB_IPV6_PFKEY_SASTATE_LARVAL) {
        return 4;
    }
    const auto spi = ntohl(allocated.spi);
    if (spi < MINIOS_LAB_IPV6_PFKEY_SPI_RANGE_MIN || spi > MINIOS_LAB_IPV6_PFKEY_SPI_RANGE_MAX) {
        return 4;
    }
    if (spi == 0) {
        return 4;
    }
    if (!pf_find_extension(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_SA2, data, length)) {
        return 5;
    }
    LabPfkeySa2 sa2{};
    memcpy(&sa2, data, sizeof(sa2));
    if (length < 16 || sa2.mode != MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL) {
        return 5;
    }
    if (pf_find_extension(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_KEY_AUTH, data, length)) {
        return 6;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 61, spi,
                        MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, nullptr, 0, nullptr, 0)) {
        return 7;
    }
    if (!pf_send(fd, message)) {
        return 7;
    }
    received = 0;
    if (!pf_wait(fd, reply, sizeof(reply), received)) {
        return 8;
    }
    if (!pf_copy_header(reply, static_cast<size_t>(received), header)) {
        return 8;
    }
    if (header.type != MINIOS_LAB_IPV6_PFKEY_MSG_GET || header.sequence != 61) {
        return 8;
    }
    if (header.errno_code != 0) {
        return 8;
    }
    if (!pf_find_extension(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_SA, data, length) ||
        length < 16) {
        return 9;
    }
    memcpy(&allocated, data, sizeof(allocated));
    if (allocated.state != MINIOS_LAB_IPV6_PFKEY_SASTATE_LARVAL || ntohl(allocated.spi) != spi) {
        return 9;
    }
    if (pf_find_extension(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_KEY_AUTH, data, length)) {
        return 9;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_UPDATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 62, spi,
                        MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY,
                        MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return 10;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_UPDATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 62, spi,
                            true, false, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 10;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 63, spi,
                        MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, nullptr, 0, nullptr, 0)) {
        return 11;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 63, spi, true,
                            true, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 11;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_DELETE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 64, spi,
                        MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, nullptr, 0, nullptr, 0)) {
        return 12;
    }
    return pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_DELETE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 64, spi,
                              true, false, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)
               ? 0
               : 12;
}

int32_t pfkey_policy_checks(int32_t fd) {
    LabPfkeyMessage message{};
    uint32_t outbound_id = 0;
    if (!pf_build_policy_selector(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 30, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 20, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, 0, 5353,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return 1;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 30, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 20, 0, &outbound_id, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                             128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, 5353,
                             MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return 2;
    }
    if (!outbound_id) {
        return 2;
    }
    if (!ipsec_state_contains("policy out fd000000000000000000000000000001/128 "
                              "fd000000000000000000000000001234/128 17 any 5353 ipsec ah")) {
        return 3;
    }
    if (!pf_build_policy_selector(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 31, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 20, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, 0, 5353,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return 4;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 31,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_EEXIST)) {
        return 4;
    }
    uint32_t updated_id = 0;
    if (!pf_build_policy_selector(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDUPDATE, 32, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 7, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, 0, 5353,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return 5;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDUPDATE, 32, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 7, outbound_id, &updated_id,
                             MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128,
                             MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, 5353, MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return 5;
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 33, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                            outbound_id)) {
        return 6;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 33, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 7, outbound_id, nullptr,
                             MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128,
                             MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, 5353, MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return 6;
    }
    uint32_t inbound_id = 0;
    if (!pf_build_policy_selector(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 34, MINIOS_LAB_IPV6_PFKEY_DIR_IN,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 10, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, 0, 0,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return 7;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 34, MINIOS_LAB_IPV6_PFKEY_DIR_IN,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 10, 0, &inbound_id, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                             128, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, 0,
                             MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return 7;
    }
    if (!inbound_id) {
        return 7;
    }
    uint32_t block_id = 0;
    if (!pf_build_policy_selector(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 35, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 0, 5, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, 0, 5354,
                                  0, 0)) {
        return 8;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 35, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 5, 0, &block_id, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                             128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, 5354, 0)) {
        return 8;
    }
    if (!block_id) {
        return 8;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDUMP, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 36) ||
        !pf_finish(message)) {
        return 9;
    }
    if (!pf_send(fd, message)) {
        return 9;
    }
    size_t policy_dump_count = 0;
    uint8_t policy_mask = 0;
    bool policy_done = false;
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    for (int32_t attempt = 0; attempt < 16; ++attempt) {
        ssize_t received = 0;
        if (!pf_wait(fd, reply, sizeof(reply), received)) {
            return 9;
        }
        LabPfkeyHeader header{};
        if (!pf_copy_header(reply, static_cast<size_t>(received), header)) {
            return 9;
        }
        if (header.type != MINIOS_LAB_IPV6_PFKEY_MSG_SPDDUMP || header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC) {
            return 9;
        }
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!pf_find_extension(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_POLICY, data, length) ||
            length < 16) {
            return 9;
        }
        LabPfkeyPolicy policy{};
        memcpy(&policy, data, sizeof(policy));
        if (policy.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_POLICY ||
            policy.length * MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN != length) {
            return 9;
        }
        if (policy.direction == MINIOS_LAB_IPV6_PFKEY_DIR_OUT &&
            policy.policy_type == MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC) {
            policy_mask = static_cast<uint8_t>(policy_mask | 1U);
        } else if (policy.direction == MINIOS_LAB_IPV6_PFKEY_DIR_IN &&
                   policy.policy_type == MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC) {
            policy_mask = static_cast<uint8_t>(policy_mask | 2U);
        } else if (policy.direction == MINIOS_LAB_IPV6_PFKEY_DIR_OUT &&
                   policy.policy_type == MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD) {
            policy_mask = static_cast<uint8_t>(policy_mask | 4U);
        } else {
            return 9;
        }
        ++policy_dump_count;
        if (header.sequence == 0) {
            policy_done = true;
            break;
        }
        if (header.sequence != policy_dump_count) {
            return 9;
        }
    }
    if (!policy_done || policy_dump_count != MINIOS_LAB_IPV6_PFKEY_POLICY_COUNT) {
        return 9;
    }
    if (policy_mask != 7) {
        return 9;
    }
    if (!pf_build_policy_selector(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 37, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, 0, 5354,
                                  0, 0)) {
        return 10;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 37, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 5, block_id, nullptr,
                             MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128,
                             MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, 5354, 0)) {
        return 10;
    }
    if (!pf_build_policy_selector(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDELETE, 38, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, 0, 5354,
                                  0, 0)) {
        return 11;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDELETE, 38, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 5, block_id, nullptr,
                             MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128,
                             MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, 5354, 0)) {
        return 11;
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 39, MINIOS_LAB_IPV6_PFKEY_DIR_OUT, block_id)) {
        return 12;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 39,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_ENOENT)) {
        return 12;
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDELETE2, 40, MINIOS_LAB_IPV6_PFKEY_DIR_IN,
                            inbound_id)) {
        return 13;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDELETE2, 40, MINIOS_LAB_IPV6_PFKEY_DIR_IN,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 10, inbound_id, nullptr,
                             MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128,
                             MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return 13;
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 41, MINIOS_LAB_IPV6_PFKEY_DIR_IN, inbound_id)) {
        return 14;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 41,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_ENOENT)) {
        return 14;
    }
    if (!pf_build_policy_selector(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 42, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, 0, 5355,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL)) {
        return 15;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 42, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, nullptr, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, 128,
                             MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 128, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, 5355,
                             MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL)) {
        return 15;
    }
    if (!ipsec_state_contains("policy out fd000000000000000000000000000001/128 "
                              "fd000000000000000000000000001234/128 17 any 5355 ipsec ah tunnel")) {
        return 15;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 43) ||
        !pf_finish(message)) {
        return 16;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC,
                                43, 0)) {
        return 16;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDUMP, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 44) ||
        !pf_finish(message)) {
        return 17;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDUMP, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 0,
                                0)) {
        return 17;
    }
    if (ipsec_state_contains("policy out fd000000000000000000000000000001/128 "
                             "fd000000000000000000000000001234/128")) {
        return 18;
    }
    return 0;
}

bool pf_flush_all(int32_t fd, uint32_t state_sequence, uint32_t policy_sequence);

int32_t pfkey_fwd_policy_checks(int32_t fd) {
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_STATE_A = 700;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_POLICY_A = 701;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_ADD_DISCARD = 702;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_GET_BY_ID = 703;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_GET_BY_SELECTOR = 704;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_DUMP = 705;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_UPDATE = 706;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_DELETE = 707;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_GET_MISSING = 708;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_STATE_B = 709;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_POLICY_B = 710;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_ADD_SA = 711;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_ADD_DATA_POLICY = 712;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_STATE_C = 713;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_POLICY_C = 714;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_ADD_TUNNEL_SA = 717;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_ADD_MIGRATE_POLICY = 718;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_MIGRATE = 719;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_STATE_E = 720;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_POLICY_E = 721;
    constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT = 5400;
    constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_FWD_MIGRATE_PORT = 54547;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_SA_SPI = 0x55667731U;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_FWD_MIGRATE_SPI = 0x8899CC11U;
    constexpr char MINIOS_LAB_IPV6_PFKEY_FWD_PAYLOAD[] = "pfkey-fwd-policy";
    LabPfkeyMessage message{};
    uint32_t fwd_id = 0;
    if (!pf_flush_all(fd, MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_STATE_A, MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_POLICY_A)) {
        return 1;
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, MINIOS_LAB_IPV6_PFKEY_FWD_ADD_DISCARD,
                                       MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 0, 11,
                                       MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                                       MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                                       MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT,
                                       0, 0)) {
        return 2;
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, MINIOS_LAB_IPV6_PFKEY_FWD_ADD_DISCARD,
                                  MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 11, 0, &fwd_id,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT, 0)) {
        return 2;
    }
    if (!fwd_id) {
        return 2;
    }
    if (!ipsec_state_contains("policy fwd ipv4 7f000001/32 7f000001/32 17 any 5400 block")) {
        return 3;
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, MINIOS_LAB_IPV6_PFKEY_FWD_GET_BY_ID,
                            MINIOS_LAB_IPV6_PFKEY_DIR_FWD, fwd_id)) {
        return 4;
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, MINIOS_LAB_IPV6_PFKEY_FWD_GET_BY_ID,
                                  MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 11, fwd_id,
                                  nullptr, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT,
                                  0)) {
        return 4;
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET,
                                       MINIOS_LAB_IPV6_PFKEY_FWD_GET_BY_SELECTOR, MINIOS_LAB_IPV6_PFKEY_DIR_FWD,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT, 0, 0)) {
        return 5;
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET,
                                  MINIOS_LAB_IPV6_PFKEY_FWD_GET_BY_SELECTOR, MINIOS_LAB_IPV6_PFKEY_DIR_FWD,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 11, fwd_id, nullptr,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT, 0)) {
        return 5;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDUMP, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC,
                  MINIOS_LAB_IPV6_PFKEY_FWD_DUMP) ||
        !pf_finish(message)) {
        return 6;
    }
    if (!pf_send(fd, message)) {
        return 6;
    }
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_wait(fd, reply, sizeof(reply), received)) {
        return 6;
    }
    if (!pf_check_policy_response_ipv4(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_MSG_SPDDUMP, 0,
                                       MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 11, fwd_id,
                                       nullptr, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT,
                                       0)) {
        return 6;
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDUPDATE, MINIOS_LAB_IPV6_PFKEY_FWD_UPDATE,
                                       MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 3,
                                       MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                                       MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                                       MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT,
                                       MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return 7;
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDUPDATE, MINIOS_LAB_IPV6_PFKEY_FWD_UPDATE,
                                  MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 3, fwd_id, nullptr,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return 7;
    }
    if (!ipsec_state_contains("policy fwd ipv4 7f000001/32 7f000001/32 17 any 5400 ipsec ah")) {
        return 8;
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDELETE, MINIOS_LAB_IPV6_PFKEY_FWD_DELETE,
                                       MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 0, 0,
                                       MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                                       MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                                       MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT,
                                       0, 0)) {
        return 9;
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDELETE, MINIOS_LAB_IPV6_PFKEY_FWD_DELETE,
                                  MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 3, fwd_id, nullptr,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, MINIOS_LAB_IPV6_PFKEY_FWD_CRUD_PORT,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return 9;
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, MINIOS_LAB_IPV6_PFKEY_FWD_GET_MISSING,
                            MINIOS_LAB_IPV6_PFKEY_DIR_FWD, fwd_id)) {
        return 10;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC,
                         MINIOS_LAB_IPV6_PFKEY_FWD_GET_MISSING, MINIOS_LAB_IPV6_PFKEY_ERRNO_ENOENT)) {
        return 10;
    }
    if (!pf_flush_all(fd, MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_STATE_B, MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_POLICY_B)) {
        return 11;
    }
    const auto server = socket(AF_INET, SOCK_DGRAM, 0);
    if (server < 0) {
        return 12;
    }
    sockaddr_in server_bind{};
    server_bind.sin_family = AF_INET;
    server_bind.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(server, reinterpret_cast<const sockaddr*>(&server_bind), sizeof(server_bind)) != 0) {
        close(server);
        return 12;
    }
    socklen_t server_length = sizeof(server_bind);
    if (getsockname(server, reinterpret_cast<sockaddr*>(&server_bind), &server_length) != 0) {
        close(server);
        return 12;
    }
    sockaddr_in server_address = server_bind;
    server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const auto server_port = ntohs(server_address.sin_port);
    const auto client = socket(AF_INET, SOCK_DGRAM, 0);
    if (client < 0) {
        close(server);
        return 13;
    }
    auto close_sockets = [&](int32_t code) {
        close(client);
        close(server);
        return code;
    };
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH,
                             MINIOS_LAB_IPV6_PFKEY_FWD_ADD_SA, MINIOS_LAB_IPV6_PFKEY_FWD_SA_SPI,
                             MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return close_sockets(14);
    }
    if (!pf_roundtrip_state_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH,
                                 MINIOS_LAB_IPV6_PFKEY_FWD_ADD_SA, MINIOS_LAB_IPV6_PFKEY_FWD_SA_SPI, false)) {
        return close_sockets(14);
    }
    if (!pf_build_policy_selector_ipv4(
            message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, MINIOS_LAB_IPV6_PFKEY_FWD_ADD_DATA_POLICY,
            MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
            MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
            MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, server_port, 0, 0)) {
        return close_sockets(15);
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD,
                                  MINIOS_LAB_IPV6_PFKEY_FWD_ADD_DATA_POLICY, MINIOS_LAB_IPV6_PFKEY_DIR_FWD,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 0, 0, nullptr, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  0, server_port, 0)) {
        return close_sockets(15);
    }
    uint64_t ah_before = 0;
    if (!ipsec_runtime_stat("ah_ok", ah_before)) {
        return close_sockets(16);
    }
    const auto payload_length = strlen(MINIOS_LAB_IPV6_PFKEY_FWD_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_FWD_PAYLOAD, payload_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(payload_length)) {
        return close_sockets(17);
    }
    uint8_t buffer[64]{};
    sockaddr_in peer{};
    socklen_t peer_length = sizeof(peer);
    const auto received_bytes =
        recvfrom(server, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&peer), &peer_length);
    if (received_bytes != static_cast<ssize_t>(payload_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_FWD_PAYLOAD, payload_length) != 0) {
        return close_sockets(18);
    }
    uint64_t ah_after = 0;
    if (!ipsec_runtime_stat("ah_ok", ah_after) || ah_after <= ah_before) {
        return close_sockets(19);
    }
    if (!pf_flush_all(fd, MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_STATE_C, MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_POLICY_C)) {
        return close_sockets(20);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH,
                             MINIOS_LAB_IPV6_PFKEY_FWD_ADD_TUNNEL_SA, MINIOS_LAB_IPV6_PFKEY_FWD_MIGRATE_SPI,
                             MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return close_sockets(22);
    }
    if (!pf_send(fd, message)) {
        return close_sockets(22);
    }
    received = 0;
    if (!pf_wait(fd, reply, sizeof(reply), received)) {
        return close_sockets(22);
    }
    LabPfkeyHeader tunnel_header{};
    if (!pf_copy_header(reply, static_cast<size_t>(received), tunnel_header)) {
        return close_sockets(22);
    }
    if (tunnel_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_ADD ||
        tunnel_header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_AH) {
        return close_sockets(22);
    }
    if (tunnel_header.sequence != MINIOS_LAB_IPV6_PFKEY_FWD_ADD_TUNNEL_SA || tunnel_header.errno_code != 0) {
        return close_sockets(22);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD,
                                       MINIOS_LAB_IPV6_PFKEY_FWD_ADD_MIGRATE_POLICY, MINIOS_LAB_IPV6_PFKEY_DIR_FWD,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       MINIOS_LAB_IPV6_PFKEY_FWD_MIGRATE_PORT, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL)) {
        return close_sockets(23);
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD,
                                  MINIOS_LAB_IPV6_PFKEY_FWD_ADD_MIGRATE_POLICY, MINIOS_LAB_IPV6_PFKEY_DIR_FWD,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, nullptr, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0,
                                  MINIOS_LAB_IPV6_PFKEY_FWD_MIGRATE_PORT, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                  MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL)) {
        return close_sockets(23);
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_MIGRATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH,
                  MINIOS_LAB_IPV6_PFKEY_FWD_MIGRATE)) {
        return close_sockets(24);
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK)) {
        return close_sockets(24);
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, MINIOS_LAB_IPV6_PFKEY_FWD_MIGRATE_PORT,
                                MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK)) {
        return close_sockets(24);
    }
    if (!pf_append_migrate_policy_ipv4(message, MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_SRC,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_DST) ||
        !pf_finish(message)) {
        return close_sockets(24);
    }
    if (!pf_send(fd, message)) {
        return close_sockets(24);
    }
    received = 0;
    if (!pf_wait(fd, reply, sizeof(reply), received)) {
        return close_sockets(25);
    }
    LabPfkeyMigrateSpec spec{};
    spec.protocol = MINIOS_LAB_IPV6_PFKEY_PROTO_AH;
    spec.mode = MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL;
    memcpy(spec.old_source, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC, 4);
    memcpy(spec.old_destination, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST, 4);
    memcpy(spec.new_source, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_SRC, 4);
    memcpy(spec.new_destination, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_DST, 4);
    if (!pf_check_migrate_broadcast(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_SATYPE_AH,
                                    MINIOS_LAB_IPV6_PFKEY_DIR_FWD, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                    MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 0,
                                    MINIOS_LAB_IPV6_PFKEY_FWD_MIGRATE_PORT, &spec, 1, nullptr, nullptr)) {
        return close_sockets(25);
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000005 8899cc11") || !ipsec_state_contains("tunnel 7f000006 7f000005")) {
        return close_sockets(26);
    }
    if (!pf_flush_all(fd, MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_STATE_E, MINIOS_LAB_IPV6_PFKEY_FWD_FLUSH_POLICY_E)) {
        return close_sockets(27);
    }
    close(client);
    close(server);
    return 0;
}

int32_t pfkey_traffic_checks(int32_t fd) {
    LabPfkeyMessage message{};
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 300) ||
        !pf_finish(message)) {
        return 1;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 300,
                                0)) {
        return 2;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 301) ||
        !pf_finish(message)) {
        return 3;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC,
                                301, 0)) {
        return 3;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 302,
                        MINIOS_LAB_IPV6_PFKEY_AH_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                        0, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return 4;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 302,
                            MINIOS_LAB_IPV6_PFKEY_AH_SPI, false, false, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_PEER_ADDR)) {
        return 4;
    }
    uint32_t policy_id = 0;
    if (!pf_build_policy_selector(
            message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 303, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
            MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
            MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL, 0,
            MINIOS_LAB_IPV6_PFKEY_ECHO_PORT, MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return 5;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 303, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, &policy_id, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                             MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                             MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0,
                             MINIOS_LAB_IPV6_PFKEY_ECHO_PORT, MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return 5;
    }
    const auto udp = socket(AF_INET6, SOCK_DGRAM, 0);
    if (udp < 0) {
        return 6;
    }
    sockaddr_in6 echo{};
    echo.sin6_family = AF_INET6;
    echo.sin6_port = htons(MINIOS_LAB_IPV6_PFKEY_ECHO_PORT);
    memcpy(&echo.sin6_addr, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 16);
    const auto probe_length = strlen(MINIOS_LAB_IPV6_PFKEY_POLICY_PROBE_PAYLOAD);
    if (sendto(udp, MINIOS_LAB_IPV6_PFKEY_POLICY_PROBE_PAYLOAD, probe_length, 0,
               reinterpret_cast<const sockaddr*>(&echo), sizeof(echo)) != static_cast<ssize_t>(probe_length)) {
        close(udp);
        return 7;
    }
    uint8_t reply[64]{};
    ssize_t received = 0;
    if (!wait_receive(udp, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(udp);
        return 8;
    }
    const auto probe_response_length = strlen(MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC_RESPONSE);
    if (received != static_cast<ssize_t>(probe_response_length) ||
        memcmp(reply, MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC_RESPONSE, probe_response_length) != 0) {
        close(udp);
        return 9;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 304) ||
        !pf_finish(message)) {
        close(udp);
        return 10;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 304,
                                0)) {
        close(udp);
        return 10;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 305) ||
        !pf_finish(message)) {
        close(udp);
        return 10;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC,
                                305, 0)) {
        close(udp);
        return 10;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 306,
                        MINIOS_LAB_IPV6_PFKEY_AH_SPI, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        0, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        close(udp);
        return 11;
    }
    if (!pf_roundtrip_state(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 306,
                            MINIOS_LAB_IPV6_PFKEY_AH_SPI, false, false, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                            MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR)) {
        close(udp);
        return 11;
    }
    if (!pf_build_policy_selector(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 307, MINIOS_LAB_IPV6_PFKEY_DIR_IN,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_NONE, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL,
                                  MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL, 0, 0, 0, 0)) {
        close(udp);
        return 12;
    }
    if (!pf_roundtrip_policy(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 307, MINIOS_LAB_IPV6_PFKEY_DIR_IN,
                             MINIOS_LAB_IPV6_PFKEY_POLICY_NONE, 0, 0, &policy_id, MINIOS_LAB_IPV6_PFKEY_PEER_ADDR,
                             MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                             MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, 0, 0)) {
        close(udp);
        return 12;
    }
    const auto ah_echo_length = strlen(MINIOS_LAB_IPV6_PFKEY_AH_ECHO_PAYLOAD);
    if (sendto(udp, MINIOS_LAB_IPV6_PFKEY_AH_ECHO_PAYLOAD, ah_echo_length, 0, reinterpret_cast<const sockaddr*>(&echo),
               sizeof(echo)) != static_cast<ssize_t>(ah_echo_length)) {
        close(udp);
        return 13;
    }
    received = 0;
    if (!wait_receive(udp, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        close(udp);
        return 14;
    }
    if (received != static_cast<ssize_t>(ah_echo_length) ||
        memcmp(reply, MINIOS_LAB_IPV6_PFKEY_AH_ECHO_PAYLOAD, ah_echo_length) != 0) {
        close(udp);
        return 15;
    }
    close(udp);
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 308) ||
        !pf_finish(message)) {
        return 16;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 308,
                                0)) {
        return 16;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 309) ||
        !pf_finish(message)) {
        return 16;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC,
                                309, 0)) {
        return 16;
    }
    return 0;
}

bool pf_flush_all(int32_t fd, uint32_t state_sequence, uint32_t policy_sequence) {
    LabPfkeyMessage message{};
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, state_sequence) ||
        !pf_finish(message)) {
        return false;
    }
    if (!pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_FLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC,
                                state_sequence, 0)) {
        return false;
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, policy_sequence) ||
        !pf_finish(message)) {
        return false;
    }
    return pf_expect_base_message(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDFLUSH, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC,
                                  policy_sequence, 0);
}

__attribute__((noinline)) int32_t pf_ipv4_fail(int32_t client, int32_t server, int32_t code) {
    close(client);
    close(server);
    return code;
}

bool pf_read_lifetime_extension(const uint8_t* reply, size_t received, uint16_t type, LabPfkeyLifetime& out) {
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, type, data, length)) {
        return false;
    }
    if (length < sizeof(out)) {
        return false;
    }
    memcpy(&out, data, sizeof(out));
    return out.length == MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS && out.ext_type == type;
}

bool pf_check_expire_message(const uint8_t* reply, size_t received, uint8_t expected_satype, uint32_t expected_spi,
                             uint8_t expected_state, uint32_t expected_hard_packets, uint32_t expected_soft_packets,
                             uint32_t expected_current_packets, uint64_t expected_hard_add_seconds = 0) {
    if (received < MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES) {
        return false;
    }
    LabPfkeyHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.version != MINIOS_LAB_IPV6_PFKEY_VERSION_V2 || header.type != MINIOS_LAB_IPV6_PFKEY_MSG_EXPIRE) {
        return false;
    }
    if (header.satype != expected_satype || header.errno_code != 0) {
        return false;
    }
    if (header.sequence != 0 || header.pid != 0) {
        return false;
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_SA, data, length)) {
        return false;
    }
    if (length < 16) {
        return false;
    }
    LabPfkeySa sa{};
    memcpy(&sa, data, sizeof(sa));
    if (ntohl(sa.spi) != expected_spi || sa.state != expected_state) {
        return false;
    }
    LabPfkeyLifetime hard{};
    LabPfkeyLifetime soft{};
    LabPfkeyLifetime current{};
    if (!pf_read_lifetime_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_HARD, hard)) {
        return false;
    }
    if (!pf_read_lifetime_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_SOFT, soft)) {
        return false;
    }
    if (!pf_read_lifetime_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_CURRENT, current)) {
        return false;
    }
    if (hard.allocations != expected_hard_packets || soft.allocations != expected_soft_packets) {
        return false;
    }
    if (current.allocations != expected_current_packets) {
        return false;
    }
    if (expected_current_packets > 0 && current.bytes == 0) {
        return false;
    }
    if (expected_hard_add_seconds != 0 && hard.add_time != expected_hard_add_seconds) {
        return false;
    }
    return true;
}

struct LabPfkeyPolicyLifetimeExpectation {
    uint32_t hard_allocations = 0;
    uint32_t soft_allocations = 0;
    uint32_t current_allocations = 0;
    uint64_t hard_bytes = 0;
    uint64_t soft_bytes = 0;
    uint64_t hard_add = 0;
    uint64_t soft_add = 0;
    uint64_t hard_use = 0;
    uint64_t soft_use = 0;
    bool current_bytes_present = false;
};

bool pf_check_policy_lifetime_message(const uint8_t* reply, size_t received, uint8_t expected_type,
                                      uint32_t expected_sequence, uint32_t expected_id,
                                      const LabPfkeyPolicyLifetimeExpectation& expected) {
    if (received < MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES) {
        return false;
    }
    LabPfkeyHeader header{};
    memcpy(&header, reply, sizeof(header));
    if (header.version != MINIOS_LAB_IPV6_PFKEY_VERSION_V2 || header.type != expected_type) {
        return false;
    }
    if (header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC || header.errno_code != 0) {
        return false;
    }
    if (header.sequence != expected_sequence || header.length * MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN != received) {
        return false;
    }
    const uint32_t expected_pid = expected_type == MINIOS_LAB_IPV6_PFKEY_MSG_SPDEXPIRE ? 0U : MINIOS_LAB_IPV6_PFKEY_PID;
    if (header.pid != expected_pid) {
        return false;
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_POLICY, data, length) || length < 16) {
        return false;
    }
    LabPfkeyPolicy policy{};
    memcpy(&policy, data, sizeof(policy));
    if (policy.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_POLICY || policy.id != expected_id) {
        return false;
    }
    LabPfkeyLifetime hard{};
    LabPfkeyLifetime soft{};
    LabPfkeyLifetime current{};
    if (!pf_read_lifetime_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_HARD, hard)) {
        return false;
    }
    if (!pf_read_lifetime_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_SOFT, soft)) {
        return false;
    }
    if (!pf_read_lifetime_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_CURRENT, current)) {
        return false;
    }
    if (hard.allocations != expected.hard_allocations || soft.allocations != expected.soft_allocations) {
        return false;
    }
    if (current.allocations != expected.current_allocations) {
        return false;
    }
    if (hard.bytes != expected.hard_bytes || soft.bytes != expected.soft_bytes) {
        return false;
    }
    if (hard.add_time != expected.hard_add || soft.add_time != expected.soft_add) {
        return false;
    }
    if (hard.use_time != expected.hard_use || soft.use_time != expected.soft_use) {
        return false;
    }
    if (expected.current_bytes_present && current.bytes == 0) {
        return false;
    }
    return true;
}

bool pf_check_state_lifetime_ipv4(const uint8_t* reply, size_t received, uint32_t expected_sequence,
                                  uint8_t expected_satype, uint32_t expected_spi, uint8_t expected_state,
                                  uint32_t expected_hard_packets, uint32_t expected_soft_packets,
                                  uint32_t expected_current_packets) {
    LabPfkeyHeader header{};
    if (!pf_copy_header(reply, received, header)) {
        return false;
    }
    if (header.type != MINIOS_LAB_IPV6_PFKEY_MSG_GET || header.satype != expected_satype) {
        return false;
    }
    if (header.sequence != expected_sequence || header.errno_code != 0) {
        return false;
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_SA, data, length)) {
        return false;
    }
    if (length < 16) {
        return false;
    }
    LabPfkeySa sa{};
    memcpy(&sa, data, sizeof(sa));
    if (ntohl(sa.spi) != expected_spi || sa.state != expected_state) {
        return false;
    }
    LabPfkeyLifetime hard{};
    LabPfkeyLifetime soft{};
    LabPfkeyLifetime current{};
    if (!pf_read_lifetime_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_HARD, hard)) {
        return false;
    }
    if (!pf_read_lifetime_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_SOFT, soft)) {
        return false;
    }
    if (!pf_read_lifetime_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_CURRENT, current)) {
        return false;
    }
    if (hard.allocations != expected_hard_packets || soft.allocations != expected_soft_packets) {
        return false;
    }
    if (current.allocations != expected_current_packets) {
        return false;
    }
    return current.bytes > 0;
}

int32_t pfkey_ipv4_checks(int32_t fd) {
    const auto server = socket(AF_INET, SOCK_DGRAM, 0);
    if (server < 0) {
        return 1;
    }
    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(server, reinterpret_cast<const sockaddr*>(&bind_address), sizeof(bind_address)) != 0) {
        close(server);
        return 1;
    }
    socklen_t server_length = sizeof(bind_address);
    if (getsockname(server, reinterpret_cast<sockaddr*>(&bind_address), &server_length) != 0) {
        close(server);
        return 1;
    }
    const auto server_port = ntohs(bind_address.sin_port);
    sockaddr_in server_address{};
    server_address.sin_family = AF_INET;
    server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    server_address.sin_port = bind_address.sin_port;
    const auto client = socket(AF_INET, SOCK_DGRAM, 0);
    if (client < 0) {
        close(server);
        return 1;
    }
    LabPfkeyMessage message{};
    uint32_t policy_id = 0;
    if (!pf_flush_all(fd, 400, 401)) {
        return pf_ipv4_fail(client, server, 2);
    }
    uint64_t ah_before = 0;
    if (!ipsec_runtime_stat("ah_ok", ah_before)) {
        return pf_ipv4_fail(client, server, 3);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 402,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_AH_SPI, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return pf_ipv4_fail(client, server, 4);
    }
    if (!pf_roundtrip_state_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 402,
                                 MINIOS_LAB_IPV6_PFKEY_IPV4_AH_SPI, false)) {
        return pf_ipv4_fail(client, server, 4);
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000001 55667711")) {
        return pf_ipv4_fail(client, server, 5);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 403, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return pf_ipv4_fail(client, server, 6);
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 403, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, &policy_id, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  0, server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return pf_ipv4_fail(client, server, 6);
    }
    if (!ipsec_state_contains("policy out ipv4 7f000001/32 7f000001/32 17 any")) {
        return pf_ipv4_fail(client, server, 7);
    }
    const auto ah_length = strlen(MINIOS_LAB_IPV6_PFKEY_IPV4_AH_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_IPV4_AH_PAYLOAD, ah_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(ah_length)) {
        return pf_ipv4_fail(client, server, 8);
    }
    uint8_t buffer[64]{};
    sockaddr_in peer{};
    socklen_t peer_length = sizeof(peer);
    auto received = recvfrom(server, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&peer), &peer_length);
    if (received != static_cast<ssize_t>(ah_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_IPV4_AH_PAYLOAD, ah_length)) {
        return pf_ipv4_fail(client, server, 9);
    }
    if (sendto(server, MINIOS_LAB_IPV6_PFKEY_IPV4_AH_PAYLOAD, ah_length, 0, reinterpret_cast<sockaddr*>(&peer),
               peer_length) != static_cast<ssize_t>(ah_length)) {
        return pf_ipv4_fail(client, server, 10);
    }
    received = 0;
    if (!wait_receive(client, buffer, sizeof(buffer), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return pf_ipv4_fail(client, server, 11);
    }
    if (received != static_cast<ssize_t>(ah_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_IPV4_AH_PAYLOAD, ah_length)) {
        return pf_ipv4_fail(client, server, 11);
    }
    uint64_t ah_after = 0;
    if (!ipsec_runtime_stat("ah_ok", ah_after) || ah_after <= ah_before) {
        return pf_ipv4_fail(client, server, 12);
    }
    if (!pf_flush_all(fd, 404, 405)) {
        return pf_ipv4_fail(client, server, 13);
    }
    uint64_t esp_before = 0;
    if (!ipsec_runtime_stat("esp_ok", esp_before)) {
        return pf_ipv4_fail(client, server, 14);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 406,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_SPI, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES,
                             MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY, MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES)) {
        return pf_ipv4_fail(client, server, 15);
    }
    if (!pf_roundtrip_state_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 406,
                                 MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_SPI, false)) {
        return pf_ipv4_fail(client, server, 15);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 407, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_ESP,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return pf_ipv4_fail(client, server, 16);
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 407, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, &policy_id, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  0, server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_ESP)) {
        return pf_ipv4_fail(client, server, 16);
    }
    const auto esp_length = strlen(MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_PAYLOAD, esp_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(esp_length)) {
        return pf_ipv4_fail(client, server, 17);
    }
    peer_length = sizeof(peer);
    received = recvfrom(server, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&peer), &peer_length);
    if (received != static_cast<ssize_t>(esp_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_PAYLOAD, esp_length)) {
        return pf_ipv4_fail(client, server, 18);
    }
    if (sendto(server, MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_PAYLOAD, esp_length, 0, reinterpret_cast<sockaddr*>(&peer),
               peer_length) != static_cast<ssize_t>(esp_length)) {
        return pf_ipv4_fail(client, server, 19);
    }
    received = 0;
    if (!wait_receive(client, buffer, sizeof(buffer), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return pf_ipv4_fail(client, server, 20);
    }
    if (received != static_cast<ssize_t>(esp_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_PAYLOAD, esp_length)) {
        return pf_ipv4_fail(client, server, 20);
    }
    uint64_t esp_after = 0;
    if (!ipsec_runtime_stat("esp_ok", esp_after) || esp_after <= esp_before) {
        return pf_ipv4_fail(client, server, 21);
    }
    if (!pf_flush_all(fd, 408, 409)) {
        return pf_ipv4_fail(client, server, 22);
    }
    uint64_t drop_before = 0;
    if (!ipsec_runtime_stat("policy_drop", drop_before)) {
        return pf_ipv4_fail(client, server, 23);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 410, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, 0, 0)) {
        return pf_ipv4_fail(client, server, 24);
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 410, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_DISCARD, 0, 0, &policy_id,
                                  MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, 0, server_port, 0)) {
        return pf_ipv4_fail(client, server, 24);
    }
    const auto block_length = strlen(MINIOS_LAB_IPV6_PFKEY_IPV4_BLOCK_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_IPV4_BLOCK_PAYLOAD, block_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(block_length)) {
        return pf_ipv4_fail(client, server, 25);
    }
    received = 0;
    if (wait_receive(server, buffer, sizeof(buffer), MINIOS_LAB_IPV6_NL_DEFAULT_WAIT_MS, received)) {
        return pf_ipv4_fail(client, server, 26);
    }
    uint64_t drop_after = 0;
    if (!ipsec_runtime_stat("policy_drop", drop_after) || drop_after <= drop_before) {
        return pf_ipv4_fail(client, server, 27);
    }
    if (!pf_flush_all(fd, 414, 415)) {
        return pf_ipv4_fail(client, server, 29);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 416,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_AH_SPI, MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return pf_ipv4_fail(client, server, 30);
    }
    uint8_t tunnel_reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t tunnel_received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 31);
    }
    LabPfkeyHeader tunnel_header{};
    if (!pf_copy_header(tunnel_reply, static_cast<size_t>(tunnel_received), tunnel_header)) {
        return pf_ipv4_fail(client, server, 32);
    }
    if (tunnel_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_ADD || tunnel_header.errno_code != 0) {
        return pf_ipv4_fail(client, server, 32);
    }
    if (tunnel_header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_AH) {
        return pf_ipv4_fail(client, server, 32);
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000003 77889922 auth_bits 128 crypt_bits 0 tunnel 7f000004 7f000003")) {
        return pf_ipv4_fail(client, server, 33);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 417, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_INNER_DST, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL)) {
        return pf_ipv4_fail(client, server, 34);
    }
    tunnel_received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 35);
    }
    if (!pf_copy_header(tunnel_reply, static_cast<size_t>(tunnel_received), tunnel_header)) {
        return pf_ipv4_fail(client, server, 36);
    }
    if (tunnel_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD || tunnel_header.sequence != 417) {
        return pf_ipv4_fail(client, server, 36);
    }
    if (tunnel_header.errno_code != 0) {
        return pf_ipv4_fail(client, server, 36);
    }
    sockaddr_in inner_address{};
    inner_address.sin_family = AF_INET;
    inner_address.sin_port = bind_address.sin_port;
    memcpy(&inner_address.sin_addr, MINIOS_LAB_IPV6_PFKEY_IPV4_INNER_DST, 4);
    const auto tunnel_length = strlen(MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_PAYLOAD, tunnel_length, 0,
               reinterpret_cast<const sockaddr*>(&inner_address),
               sizeof(inner_address)) != static_cast<ssize_t>(tunnel_length)) {
        return pf_ipv4_fail(client, server, 37);
    }
    peer = {};
    peer_length = sizeof(peer);
    received = recvfrom(server, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&peer), &peer_length);
    if (received != static_cast<ssize_t>(tunnel_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_PAYLOAD, tunnel_length) != 0) {
        return pf_ipv4_fail(client, server, 38);
    }
    if (memcmp(&peer.sin_addr, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4) != 0) {
        return pf_ipv4_fail(client, server, 39);
    }
    if (!pf_flush_all(fd, 418, 419)) {
        return pf_ipv4_fail(client, server, 40);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 420,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_ESP_SPI, MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES,
                             MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY, MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES)) {
        return pf_ipv4_fail(client, server, 41);
    }
    tunnel_received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 42);
    }
    if (!pf_copy_header(tunnel_reply, static_cast<size_t>(tunnel_received), tunnel_header)) {
        return pf_ipv4_fail(client, server, 42);
    }
    if (tunnel_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_ADD || tunnel_header.errno_code != 0) {
        return pf_ipv4_fail(client, server, 42);
    }
    if (tunnel_header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP) {
        return pf_ipv4_fail(client, server, 42);
    }
    if (!ipsec_state_contains("sa esp ipv4 7f000003 77889933 auth_bits 128 crypt_bits 128 tunnel 7f000004 7f000003")) {
        return pf_ipv4_fail(client, server, 43);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 421, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_INNER_DST, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_ESP,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL)) {
        return pf_ipv4_fail(client, server, 44);
    }
    tunnel_received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 45);
    }
    if (!pf_copy_header(tunnel_reply, static_cast<size_t>(tunnel_received), tunnel_header)) {
        return pf_ipv4_fail(client, server, 45);
    }
    if (tunnel_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD || tunnel_header.sequence != 421) {
        return pf_ipv4_fail(client, server, 45);
    }
    if (tunnel_header.errno_code != 0) {
        return pf_ipv4_fail(client, server, 45);
    }
    const auto tunnel_esp_length = strlen(MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_ESP_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_ESP_PAYLOAD, tunnel_esp_length, 0,
               reinterpret_cast<const sockaddr*>(&inner_address),
               sizeof(inner_address)) != static_cast<ssize_t>(tunnel_esp_length)) {
        return pf_ipv4_fail(client, server, 46);
    }
    peer = {};
    peer_length = sizeof(peer);
    received = recvfrom(server, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&peer), &peer_length);
    if (received != static_cast<ssize_t>(tunnel_esp_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_ESP_PAYLOAD, tunnel_esp_length) != 0) {
        return pf_ipv4_fail(client, server, 47);
    }
    if (memcmp(&peer.sin_addr, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4) != 0) {
        return pf_ipv4_fail(client, server, 47);
    }
    if (!pf_flush_all(fd, 422, 423)) {
        return pf_ipv4_fail(client, server, 48);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 424, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL)) {
        return pf_ipv4_fail(client, server, 49);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 49);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 49);
    }
    if (!pf_copy_header(tunnel_reply, static_cast<size_t>(tunnel_received), tunnel_header)) {
        return pf_ipv4_fail(client, server, 49);
    }
    if (tunnel_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD || tunnel_header.sequence != 424) {
        return pf_ipv4_fail(client, server, 49);
    }
    if (tunnel_header.errno_code != 0) {
        return pf_ipv4_fail(client, server, 49);
    }
    const auto acquire_payload_length = strlen(MINIOS_LAB_IPV6_PFKEY_IPV4_BLOCK_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_IPV4_BLOCK_PAYLOAD, acquire_payload_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(acquire_payload_length)) {
        return pf_ipv4_fail(client, server, 50);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 51);
    }
    LabPfkeyHeader acquire_header{};
    if (tunnel_received < static_cast<ssize_t>(sizeof(acquire_header))) {
        return pf_ipv4_fail(client, server, 52);
    }
    memcpy(&acquire_header, tunnel_reply, sizeof(acquire_header));
    if (acquire_header.version != MINIOS_LAB_IPV6_PFKEY_VERSION_V2 ||
        acquire_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_ACQUIRE) {
        return pf_ipv4_fail(client, server, 52);
    }
    if (acquire_header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_AH || acquire_header.errno_code != 0) {
        return pf_ipv4_fail(client, server, 52);
    }
    if (acquire_header.sequence != 0 || acquire_header.pid != 0) {
        return pf_ipv4_fail(client, server, 52);
    }
    const uint8_t* acquire_data = nullptr;
    size_t acquire_length = 0;
    if (!pf_find_extension(tunnel_reply, static_cast<size_t>(tunnel_received), MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC,
                           acquire_data, acquire_length)) {
        return pf_ipv4_fail(client, server, 53);
    }
    if (acquire_length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4) {
        return pf_ipv4_fail(client, server, 53);
    }
    LabPfkeyAddressWithSockaddrIn acquire_source{};
    memcpy(&acquire_source, acquire_data, sizeof(acquire_source));
    if (acquire_source.address.protocol != MINIOS_LAB_IPV6_PFKEY_PROTO_UDP ||
        acquire_source.address.prefix_len != MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4) {
        return pf_ipv4_fail(client, server, 53);
    }
    if (acquire_source.socket.family != MINIOS_LAB_IPV6_PFKEY_AF_INET || ntohs(acquire_source.socket.port) != 0) {
        return pf_ipv4_fail(client, server, 53);
    }
    if (memcmp(acquire_source.socket.address, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4) != 0) {
        return pf_ipv4_fail(client, server, 53);
    }
    if (!pf_find_extension(tunnel_reply, static_cast<size_t>(tunnel_received), MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST,
                           acquire_data, acquire_length)) {
        return pf_ipv4_fail(client, server, 54);
    }
    if (acquire_length != MINIOS_LAB_IPV6_PFKEY_ADDRESS_EXT_BYTES_IPV4) {
        return pf_ipv4_fail(client, server, 54);
    }
    LabPfkeyAddressWithSockaddrIn acquire_destination{};
    memcpy(&acquire_destination, acquire_data, sizeof(acquire_destination));
    if (acquire_destination.socket.family != MINIOS_LAB_IPV6_PFKEY_AF_INET ||
        ntohs(acquire_destination.socket.port) != server_port) {
        return pf_ipv4_fail(client, server, 54);
    }
    if (memcmp(acquire_destination.socket.address, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4) != 0) {
        return pf_ipv4_fail(client, server, 54);
    }
    if (!pf_find_extension(tunnel_reply, static_cast<size_t>(tunnel_received), MINIOS_LAB_IPV6_PFKEY_EXT_POLICY,
                           acquire_data, acquire_length)) {
        return pf_ipv4_fail(client, server, 55);
    }
    if (acquire_length != 32) {
        return pf_ipv4_fail(client, server, 55);
    }
    LabPfkeyPolicy acquire_policy{};
    LabPfkeyRequest acquire_request{};
    memcpy(&acquire_policy, acquire_data, sizeof(acquire_policy));
    memcpy(&acquire_request, acquire_data + 16, sizeof(acquire_request));
    if (acquire_policy.policy_type != MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC ||
        acquire_policy.direction != MINIOS_LAB_IPV6_PFKEY_DIR_OUT) {
        return pf_ipv4_fail(client, server, 55);
    }
    if (acquire_policy.id != 0) {
        return pf_ipv4_fail(client, server, 55);
    }
    if (acquire_request.protocol != MINIOS_LAB_IPV6_PFKEY_PROTO_AH ||
        acquire_request.mode != MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL) {
        return pf_ipv4_fail(client, server, 55);
    }
    if (acquire_request.level != MINIOS_LAB_IPV6_PFKEY_LEVEL_REQUIRE) {
        return pf_ipv4_fail(client, server, 55);
    }
    if (!pf_flush_all(fd, 425, 426)) {
        return pf_ipv4_fail(client, server, 56);
    }
    LabPfkeyLifetime hard_packet{};
    hard_packet.length = MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS;
    hard_packet.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_HARD;
    hard_packet.allocations = 1;
    LabPfkeyLifetime soft_zero{};
    soft_zero.length = MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS;
    soft_zero.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_SOFT;
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 430,
                             MINIOS_LAB_IPV6_PFKEY_LIFETIME_AH_SPI, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0,
                             &hard_packet, &soft_zero)) {
        return pf_ipv4_fail(client, server, 57);
    }
    if (!pf_roundtrip_state_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 430,
                                 MINIOS_LAB_IPV6_PFKEY_LIFETIME_AH_SPI, false)) {
        return pf_ipv4_fail(client, server, 57);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 431, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return pf_ipv4_fail(client, server, 58);
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 431, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, &policy_id, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  0, server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return pf_ipv4_fail(client, server, 58);
    }
    const auto lifetime_ah_length = strlen(MINIOS_LAB_IPV6_PFKEY_IPV4_AH_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_IPV4_AH_PAYLOAD, lifetime_ah_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(lifetime_ah_length)) {
        return pf_ipv4_fail(client, server, 59);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 60);
    }
    if (!pf_check_expire_message(tunnel_reply, static_cast<size_t>(tunnel_received), MINIOS_LAB_IPV6_PFKEY_SATYPE_AH,
                                 MINIOS_LAB_IPV6_PFKEY_LIFETIME_AH_SPI, MINIOS_LAB_IPV6_PFKEY_SASTATE_DEAD, 1, 0, 1)) {
        return pf_ipv4_fail(client, server, 61);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 432,
                             MINIOS_LAB_IPV6_PFKEY_LIFETIME_AH_SPI, 0, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, nullptr, 0, nullptr, 0)) {
        return pf_ipv4_fail(client, server, 62);
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 432,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_ESRCH)) {
        return pf_ipv4_fail(client, server, 62);
    }
    if (!pf_flush_all(fd, 433, 434)) {
        return pf_ipv4_fail(client, server, 63);
    }
    LabPfkeyLifetime hard_zero{};
    hard_zero.length = MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS;
    hard_zero.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_HARD;
    LabPfkeyLifetime soft_packet{};
    soft_packet.length = MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS;
    soft_packet.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_SOFT;
    soft_packet.allocations = 1;
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 435,
                             MINIOS_LAB_IPV6_PFKEY_LIFETIME_ESP_SPI, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES,
                             MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY, MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES, &hard_zero,
                             &soft_packet)) {
        return pf_ipv4_fail(client, server, 64);
    }
    if (!pf_roundtrip_state_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 435,
                                 MINIOS_LAB_IPV6_PFKEY_LIFETIME_ESP_SPI, false)) {
        return pf_ipv4_fail(client, server, 64);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 436, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_ESP,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return pf_ipv4_fail(client, server, 65);
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 436, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, &policy_id, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  0, server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_ESP)) {
        return pf_ipv4_fail(client, server, 65);
    }
    const auto lifetime_esp_length = strlen(MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_PAYLOAD, lifetime_esp_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(lifetime_esp_length)) {
        return pf_ipv4_fail(client, server, 66);
    }
    received = 0;
    if (!wait_receive(server, buffer, sizeof(buffer), MINIOS_LAB_IPV6_NL_DEFAULT_WAIT_MS, received)) {
        return pf_ipv4_fail(client, server, 67);
    }
    if (received != static_cast<ssize_t>(lifetime_esp_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_PAYLOAD, lifetime_esp_length) != 0) {
        return pf_ipv4_fail(client, server, 67);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 68);
    }
    if (!pf_check_expire_message(tunnel_reply, static_cast<size_t>(tunnel_received), MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP,
                                 MINIOS_LAB_IPV6_PFKEY_LIFETIME_ESP_SPI, MINIOS_LAB_IPV6_PFKEY_SASTATE_DYING, 0, 1,
                                 1)) {
        return pf_ipv4_fail(client, server, 69);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 437,
                             MINIOS_LAB_IPV6_PFKEY_LIFETIME_ESP_SPI, 0, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, nullptr, 0, nullptr, 0)) {
        return pf_ipv4_fail(client, server, 70);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 70);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 71);
    }
    if (!pf_check_state_lifetime_ipv4(tunnel_reply, static_cast<size_t>(tunnel_received), 437,
                                      MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, MINIOS_LAB_IPV6_PFKEY_LIFETIME_ESP_SPI,
                                      MINIOS_LAB_IPV6_PFKEY_SASTATE_MATURE, 0, 1, 2)) {
        return pf_ipv4_fail(client, server, 71);
    }
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_IPV4_ESP_PAYLOAD, lifetime_esp_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(lifetime_esp_length)) {
        return pf_ipv4_fail(client, server, 72);
    }
    received = 0;
    if (!wait_receive(server, buffer, sizeof(buffer), MINIOS_LAB_IPV6_NL_DEFAULT_WAIT_MS, received)) {
        return pf_ipv4_fail(client, server, 72);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 438,
                             MINIOS_LAB_IPV6_PFKEY_LIFETIME_ESP_SPI, 0, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, nullptr, 0, nullptr, 0)) {
        return pf_ipv4_fail(client, server, 73);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 73);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 74);
    }
    if (!pf_check_state_lifetime_ipv4(tunnel_reply, static_cast<size_t>(tunnel_received), 438,
                                      MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, MINIOS_LAB_IPV6_PFKEY_LIFETIME_ESP_SPI,
                                      MINIOS_LAB_IPV6_PFKEY_SASTATE_MATURE, 0, 1, 4)) {
        return pf_ipv4_fail(client, server, 74);
    }
    if (!pf_flush_all(fd, 439, 440)) {
        return pf_ipv4_fail(client, server, 75);
    }
    LabPfkeyLifetime hard_time{};
    hard_time.length = MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS;
    hard_time.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_HARD;
    hard_time.add_time = 1;
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 441,
                             MINIOS_LAB_IPV6_PFKEY_LIFETIME_TIME_SPI, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0,
                             &hard_time, &soft_zero)) {
        return pf_ipv4_fail(client, server, 76);
    }
    if (!pf_roundtrip_state_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 441,
                                 MINIOS_LAB_IPV6_PFKEY_LIFETIME_TIME_SPI, false)) {
        return pf_ipv4_fail(client, server, 76);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 442, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT)) {
        return pf_ipv4_fail(client, server, 77);
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 442, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, &policy_id, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  0, server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_AH)) {
        return pf_ipv4_fail(client, server, 77);
    }
    timespec lifetime_delay{1, 150000000L};
    if (nanosleep(&lifetime_delay, nullptr) != 0) {
        return pf_ipv4_fail(client, server, 78);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 443,
                             MINIOS_LAB_IPV6_PFKEY_LIFETIME_TIME_SPI, 0, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, nullptr, 0, nullptr, 0)) {
        return pf_ipv4_fail(client, server, 79);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 79);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 80);
    }
    if (!pf_check_expire_message(tunnel_reply, static_cast<size_t>(tunnel_received), MINIOS_LAB_IPV6_PFKEY_SATYPE_AH,
                                 MINIOS_LAB_IPV6_PFKEY_LIFETIME_TIME_SPI, MINIOS_LAB_IPV6_PFKEY_SASTATE_DEAD, 0, 0, 0,
                                 1)) {
        return pf_ipv4_fail(client, server, 81);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 82);
    }
    if (!pf_copy_header(tunnel_reply, static_cast<size_t>(tunnel_received), tunnel_header)) {
        return pf_ipv4_fail(client, server, 82);
    }
    if (tunnel_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_GET || tunnel_header.sequence != 443) {
        return pf_ipv4_fail(client, server, 82);
    }
    if (tunnel_header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_AH ||
        tunnel_header.errno_code != MINIOS_LAB_IPV6_PFKEY_ERRNO_ESRCH) {
        return pf_ipv4_fail(client, server, 82);
    }
    if (!pf_flush_all(fd, 444, 445)) {
        return pf_ipv4_fail(client, server, 83);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 452,
                             MINIOS_LAB_IPV6_PFKEY_MIGRATE_AH_SPI, MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
        return pf_ipv4_fail(client, server, 84);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 84);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 85);
    }
    if (!pf_copy_header(tunnel_reply, static_cast<size_t>(tunnel_received), tunnel_header)) {
        return pf_ipv4_fail(client, server, 85);
    }
    if (tunnel_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_ADD || tunnel_header.sequence != 452) {
        return pf_ipv4_fail(client, server, 85);
    }
    if (tunnel_header.errno_code != 0) {
        return pf_ipv4_fail(client, server, 85);
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 453, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_INNER_DST, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL)) {
        return pf_ipv4_fail(client, server, 86);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 86);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 86);
    }
    if (!pf_copy_header(tunnel_reply, static_cast<size_t>(tunnel_received), tunnel_header)) {
        return pf_ipv4_fail(client, server, 86);
    }
    if (tunnel_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD || tunnel_header.sequence != 453) {
        return pf_ipv4_fail(client, server, 86);
    }
    if (tunnel_header.errno_code != 0) {
        return pf_ipv4_fail(client, server, 86);
    }
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_MIGRATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 454)) {
        return pf_ipv4_fail(client, server, 87);
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK)) {
        return pf_ipv4_fail(client, server, 87);
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, server_port,
                                MINIOS_LAB_IPV6_PFKEY_IPV4_INNER_DST)) {
        return pf_ipv4_fail(client, server, 87);
    }
    if (!pf_append_migrate_policy_ipv4(message, MINIOS_LAB_IPV6_PFKEY_DIR_OUT, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_SRC,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_DST)) {
        return pf_ipv4_fail(client, server, 87);
    }
    if (!pf_append_kmaddress_ipv4(message, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_SRC,
                                  MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_DST)) {
        return pf_ipv4_fail(client, server, 87);
    }
    if (!pf_finish(message)) {
        return pf_ipv4_fail(client, server, 87);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 88);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 88);
    }
    LabPfkeyMigrateSpec single_migrate_spec{};
    single_migrate_spec.protocol = MINIOS_LAB_IPV6_PFKEY_PROTO_AH;
    single_migrate_spec.mode = MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL;
    memcpy(single_migrate_spec.old_source, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC, 4);
    memcpy(single_migrate_spec.old_destination, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST, 4);
    memcpy(single_migrate_spec.new_source, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_SRC, 4);
    memcpy(single_migrate_spec.new_destination, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_DST, 4);
    if (!pf_check_migrate_broadcast(tunnel_reply, static_cast<size_t>(tunnel_received), MINIOS_LAB_IPV6_PFKEY_SATYPE_AH,
                                    MINIOS_LAB_IPV6_PFKEY_DIR_OUT, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                    MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_IPV4_INNER_DST, 0,
                                    server_port, &single_migrate_spec, 1, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_SRC,
                                    MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_DST)) {
        return pf_ipv4_fail(client, server, 88);
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000005 8899bb11") || !ipsec_state_contains("tunnel 7f000006 7f000005")) {
        return pf_ipv4_fail(client, server, 89);
    }
    const auto migrate_payload_length = strlen(MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_PAYLOAD, migrate_payload_length, 0,
               reinterpret_cast<const sockaddr*>(&inner_address),
               sizeof(inner_address)) != static_cast<ssize_t>(migrate_payload_length)) {
        return pf_ipv4_fail(client, server, 90);
    }
    received = 0;
    if (!wait_receive(server, buffer, sizeof(buffer), MINIOS_LAB_IPV6_NL_DEFAULT_WAIT_MS, received)) {
        return pf_ipv4_fail(client, server, 91);
    }
    if (received != static_cast<ssize_t>(migrate_payload_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_IPV4_TUNNEL_PAYLOAD, migrate_payload_length) != 0) {
        return pf_ipv4_fail(client, server, 91);
    }
    if (!pf_flush_all(fd, 455, 456)) {
        return pf_ipv4_fail(client, server, 92);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 93);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 93);
    }
    if (!pf_copy_header(tunnel_reply, static_cast<size_t>(tunnel_received), tunnel_header)) {
        return pf_ipv4_fail(client, server, 93);
    }
    if (tunnel_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_MIGRATE ||
        tunnel_header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_AH) {
        return pf_ipv4_fail(client, server, 93);
    }
    if (tunnel_header.errno_code != MINIOS_LAB_IPV6_PFKEY_ERRNO_ENOENT) {
        return pf_ipv4_fail(client, server, 94);
    }

    if (!pf_flush_all(fd, 460, 461)) {
        return pf_ipv4_fail(client, server, 95);
    }
    LabPfkeyLifetime policy_hard{};
    policy_hard.length = MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS;
    policy_hard.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_HARD;
    policy_hard.allocations = 2;
    LabPfkeyLifetime policy_soft{};
    policy_soft.length = MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS;
    policy_soft.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_SOFT;
    policy_soft.allocations = 1;
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 462, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_NONE, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, 0, 0, &policy_hard, &policy_soft)) {
        return pf_ipv4_fail(client, server, 96);
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 462, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_NONE, 0, 0, &policy_id, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  0, server_port, 0)) {
        return pf_ipv4_fail(client, server, 96);
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 463, MINIOS_LAB_IPV6_PFKEY_DIR_OUT, policy_id)) {
        return pf_ipv4_fail(client, server, 97);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 97);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 97);
    }
    LabPfkeyPolicyLifetimeExpectation policy_expect{};
    policy_expect.hard_allocations = 2;
    policy_expect.soft_allocations = 1;
    if (!pf_check_policy_lifetime_message(tunnel_reply, static_cast<size_t>(tunnel_received),
                                          MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 463, policy_id, policy_expect)) {
        return pf_ipv4_fail(client, server, 98);
    }
    constexpr char MINIOS_LAB_IPV6_PFKEY_POLICY_PACKET[] = "policy-lifetime";
    const auto policy_packet_length = strlen(MINIOS_LAB_IPV6_PFKEY_POLICY_PACKET);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_POLICY_PACKET, policy_packet_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(policy_packet_length)) {
        return pf_ipv4_fail(client, server, 99);
    }
    received = 0;
    if (!wait_receive(server, buffer, sizeof(buffer), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return pf_ipv4_fail(client, server, 100);
    }
    if (received != static_cast<ssize_t>(policy_packet_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_POLICY_PACKET, policy_packet_length) != 0) {
        return pf_ipv4_fail(client, server, 100);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 101);
    }
    policy_expect = {};
    policy_expect.hard_allocations = 2;
    policy_expect.soft_allocations = 1;
    policy_expect.current_allocations = 1;
    policy_expect.current_bytes_present = true;
    if (!pf_check_policy_lifetime_message(tunnel_reply, static_cast<size_t>(tunnel_received),
                                          MINIOS_LAB_IPV6_PFKEY_MSG_SPDEXPIRE, 0, policy_id, policy_expect)) {
        return pf_ipv4_fail(client, server, 102);
    }
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_POLICY_PACKET, policy_packet_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(policy_packet_length)) {
        return pf_ipv4_fail(client, server, 103);
    }
    received = 0;
    if (!wait_receive(server, buffer, sizeof(buffer), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return pf_ipv4_fail(client, server, 104);
    }
    if (received != static_cast<ssize_t>(policy_packet_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_POLICY_PACKET, policy_packet_length) != 0) {
        return pf_ipv4_fail(client, server, 104);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 105);
    }
    policy_expect = {};
    policy_expect.hard_allocations = 2;
    policy_expect.soft_allocations = 1;
    policy_expect.current_allocations = 2;
    policy_expect.current_bytes_present = true;
    if (!pf_check_policy_lifetime_message(tunnel_reply, static_cast<size_t>(tunnel_received),
                                          MINIOS_LAB_IPV6_PFKEY_MSG_SPDEXPIRE, 0, policy_id, policy_expect)) {
        return pf_ipv4_fail(client, server, 106);
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 464, MINIOS_LAB_IPV6_PFKEY_DIR_OUT, policy_id)) {
        return pf_ipv4_fail(client, server, 107);
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 464,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_ENOENT)) {
        return pf_ipv4_fail(client, server, 107);
    }

    if (!pf_flush_all(fd, 465, 466)) {
        return pf_ipv4_fail(client, server, 108);
    }
    policy_hard = {};
    policy_hard.length = MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS;
    policy_hard.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_HARD;
    policy_hard.add_time = 2;
    policy_soft = {};
    policy_soft.length = MINIOS_LAB_IPV6_PFKEY_LIFETIME_EXT_WORDS;
    policy_soft.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_LIFETIME_SOFT;
    policy_soft.add_time = 1;
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 467, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_NONE, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       server_port, 0, 0, &policy_hard, &policy_soft)) {
        return pf_ipv4_fail(client, server, 109);
    }
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 467, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_NONE, 0, 0, &policy_id, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  0, server_port, 0)) {
        return pf_ipv4_fail(client, server, 109);
    }
    timespec policy_soft_delay{1, 150000000L};
    if (nanosleep(&policy_soft_delay, nullptr) != 0) {
        return pf_ipv4_fail(client, server, 110);
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 468, MINIOS_LAB_IPV6_PFKEY_DIR_OUT, policy_id)) {
        return pf_ipv4_fail(client, server, 111);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 111);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 111);
    }
    policy_expect = {};
    policy_expect.hard_add = 2;
    policy_expect.soft_add = 1;
    if (!pf_check_policy_lifetime_message(tunnel_reply, static_cast<size_t>(tunnel_received),
                                          MINIOS_LAB_IPV6_PFKEY_MSG_SPDEXPIRE, 0, policy_id, policy_expect)) {
        return pf_ipv4_fail(client, server, 112);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 113);
    }
    if (!pf_check_policy_lifetime_message(tunnel_reply, static_cast<size_t>(tunnel_received),
                                          MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 468, policy_id, policy_expect)) {
        return pf_ipv4_fail(client, server, 113);
    }
    timespec policy_hard_delay{1, 150000000L};
    if (nanosleep(&policy_hard_delay, nullptr) != 0) {
        return pf_ipv4_fail(client, server, 114);
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 469, MINIOS_LAB_IPV6_PFKEY_DIR_OUT, policy_id)) {
        return pf_ipv4_fail(client, server, 115);
    }
    if (!pf_send(fd, message)) {
        return pf_ipv4_fail(client, server, 115);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 115);
    }
    if (!pf_check_policy_lifetime_message(tunnel_reply, static_cast<size_t>(tunnel_received),
                                          MINIOS_LAB_IPV6_PFKEY_MSG_SPDEXPIRE, 0, policy_id, policy_expect)) {
        return pf_ipv4_fail(client, server, 116);
    }
    tunnel_received = 0;
    if (!pf_wait(fd, tunnel_reply, sizeof(tunnel_reply), tunnel_received)) {
        return pf_ipv4_fail(client, server, 117);
    }
    LabPfkeyHeader policy_final_header{};
    if (!pf_copy_header(tunnel_reply, static_cast<size_t>(tunnel_received), policy_final_header)) {
        return pf_ipv4_fail(client, server, 117);
    }
    if (policy_final_header.type != MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET || policy_final_header.sequence != 469) {
        return pf_ipv4_fail(client, server, 117);
    }
    if (policy_final_header.errno_code != MINIOS_LAB_IPV6_PFKEY_ERRNO_ENOENT) {
        return pf_ipv4_fail(client, server, 117);
    }
    close(client);
    close(server);
    return 0;
}

int32_t pfkey_migrate_multi_checks(int32_t fd) {
    LabPfkeyMessage message{};
    if (!pf_flush_all(fd, 500, 501)) {
        return 1;
    }
    auto add_tunnel_state = [&](uint32_t sequence, uint32_t spi, const uint8_t source[4],
                                const uint8_t destination[4]) {
        if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, sequence, spi,
                                 MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL, source, destination, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY,
                                 MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES, nullptr, 0)) {
            return false;
        }
        if (!pf_send(fd, message)) {
            return false;
        }
        uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
        ssize_t received = 0;
        if (!pf_wait(fd, reply, sizeof(reply), received)) {
            return false;
        }
        LabPfkeyHeader header{};
        if (!pf_copy_header(reply, static_cast<size_t>(received), header)) {
            return false;
        }
        return header.type == MINIOS_LAB_IPV6_PFKEY_MSG_ADD && header.satype == MINIOS_LAB_IPV6_PFKEY_SATYPE_AH &&
               header.sequence == sequence && header.errno_code == 0;
    };
    if (!add_tunnel_state(502, MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_SPI_A, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC,
                          MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST)) {
        return 2;
    }
    if (!add_tunnel_state(503, MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_SPI_B,
                          MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_OLD_SRC_B,
                          MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_OLD_DST_B)) {
        return 3;
    }
    if (!add_tunnel_state(504, MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_SPI_B,
                          MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_COLLISION_SRC,
                          MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_COLLISION_DST)) {
        return 4;
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 505, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_PORT, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                       MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL)) {
        return 5;
    }
    uint32_t policy_id = 0;
    if (!pf_roundtrip_policy_ipv4(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 505, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                  MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, &policy_id, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                  0, MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_PORT, MINIOS_LAB_IPV6_PFKEY_PROTO_AH,
                                  MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL)) {
        return 5;
    }
    LabPfkeyMigrateSpec specs[MINIOS_LAB_IPV6_PFKEY_MIGRATE_MAX_BUNDLES]{};
    auto set_spec = [](LabPfkeyMigrateSpec& spec, uint8_t protocol, uint8_t mode, const uint8_t old_source[4],
                       const uint8_t old_destination[4], const uint8_t new_source[4],
                       const uint8_t new_destination[4]) {
        spec = {};
        spec.protocol = protocol;
        spec.mode = mode;
        memcpy(spec.old_source, old_source, 4);
        memcpy(spec.old_destination, old_destination, 4);
        memcpy(spec.new_source, new_source, 4);
        memcpy(spec.new_destination, new_destination, 4);
    };
    set_spec(specs[0], MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL,
             MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_SRC, MINIOS_LAB_IPV6_PFKEY_IPV4_OUTER_DST,
             MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_SRC, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_DST);
    set_spec(specs[1], MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL,
             MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_OLD_SRC_B, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_OLD_DST_B,
             MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_NEW_SRC_B,
             MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_COLLISION_DST);
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_MIGRATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 506)) {
        return 6;
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK)) {
        return 6;
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_PORT,
                                MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK)) {
        return 6;
    }
    if (!pf_append_migrate_policies_ipv4(message, MINIOS_LAB_IPV6_PFKEY_DIR_OUT, specs, 2) || !pf_finish(message)) {
        return 6;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_MIGRATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 506,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_EEXIST)) {
        return 7;
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000003 8899bb21") || !ipsec_state_contains("tunnel 7f000004 7f000003")) {
        return 8;
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000007 8899bb22") || !ipsec_state_contains("tunnel 7f000008 7f000007")) {
        return 8;
    }
    if (ipsec_state_contains("sa ah ipv4 7f000005 8899bb21")) {
        return 9;
    }
    if (ipsec_state_contains("sa ah ipv4 7f000009 8899bb22")) {
        return 9;
    }
    for (size_t i = 2; i < MINIOS_LAB_IPV6_PFKEY_MIGRATE_MAX_BUNDLES; ++i) {
        uint8_t old_source[4]{};
        uint8_t old_destination[4]{};
        uint8_t new_source[4]{};
        uint8_t new_destination[4]{};
        memcpy(old_source, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4);
        memcpy(old_destination, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4);
        memcpy(new_source, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4);
        memcpy(new_destination, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, 4);
        const auto base = static_cast<uint8_t>(MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_DUMMY_OLD_SOURCE_OCTET +
                                               (i - 2) * MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_DUMMY_STEP);
        old_source[3] = base;
        old_destination[3] = static_cast<uint8_t>(base + 1);
        new_source[3] = static_cast<uint8_t>(base + 2);
        new_destination[3] = static_cast<uint8_t>(base + 3);
        set_spec(specs[i], MINIOS_LAB_IPV6_PFKEY_PROTO_AH, MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL, old_source,
                 old_destination, new_source, new_destination);
    }
    memcpy(specs[1].new_destination, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_MULTI_NEW_DST_B, 4);
    if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_MIGRATE, MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, 507)) {
        return 10;
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK)) {
        return 10;
    }
    if (!pf_append_address_ipv4(message, MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_PORT,
                                MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK)) {
        return 10;
    }
    if (!pf_append_migrate_policies_ipv4(message, MINIOS_LAB_IPV6_PFKEY_DIR_OUT, specs,
                                         MINIOS_LAB_IPV6_PFKEY_MIGRATE_MAX_BUNDLES)) {
        return 10;
    }
    if (!pf_append_kmaddress_ipv4(message, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_SRC,
                                  MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_DST)) {
        return 10;
    }
    if (!pf_finish(message)) {
        return 10;
    }
    if (!pf_send(fd, message)) {
        return 11;
    }
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_wait(fd, reply, sizeof(reply), received)) {
        return 11;
    }
    if (!pf_check_migrate_broadcast(
            reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_SATYPE_AH, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
            MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
            0, MINIOS_LAB_IPV6_PFKEY_MIGRATE_MULTI_PORT, specs, MINIOS_LAB_IPV6_PFKEY_MIGRATE_MAX_BUNDLES,
            MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_SRC, MINIOS_LAB_IPV6_PFKEY_IPV4_MIGRATE_NEW_DST)) {
        return 12;
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000005 8899bb21") || !ipsec_state_contains("tunnel 7f000006 7f000005")) {
        return 13;
    }
    if (!ipsec_state_contains("sa ah ipv4 7f000009 8899bb22") || !ipsec_state_contains("tunnel 7f00000a 7f000009")) {
        return 13;
    }
    if (ipsec_state_contains("sa ah ipv4 7f000003 8899bb21")) {
        return 14;
    }
    if (ipsec_state_contains("sa ah ipv4 7f000007 8899bb22")) {
        return 14;
    }
    if (!pf_flush_all(fd, 508, 509)) {
        return 15;
    }
    return 0;
}

size_t pf_supported_alg_count(const uint8_t* reply, size_t received, uint16_t type) {
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, type, data, length)) {
        return 0;
    }
    if (length < MINIOS_LAB_IPV6_PFKEY_SUPPORTED_EXT_BYTES) {
        return 0;
    }
    uint16_t words = 0;
    memcpy(&words, data, sizeof(words));
    if (words < 2 || static_cast<size_t>(words) * MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN != length) {
        return 0;
    }
    return (length - MINIOS_LAB_IPV6_PFKEY_SUPPORTED_HEADER_BYTES) / MINIOS_LAB_IPV6_PFKEY_SUPPORTED_ENTRY_BYTES;
}

bool pf_check_supported_alg(const uint8_t* reply, size_t received, uint16_t type, uint8_t alg_id, uint8_t ivlen,
                            uint16_t minbits, uint16_t maxbits) {
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, type, data, length)) {
        return false;
    }
    if (length < MINIOS_LAB_IPV6_PFKEY_SUPPORTED_EXT_BYTES) {
        return false;
    }
    uint16_t words = 0;
    memcpy(&words, data, sizeof(words));
    if (words < 2 || static_cast<size_t>(words) * MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN != length) {
        return false;
    }
    const auto count =
        (length - MINIOS_LAB_IPV6_PFKEY_SUPPORTED_HEADER_BYTES) / MINIOS_LAB_IPV6_PFKEY_SUPPORTED_ENTRY_BYTES;
    for (size_t index = 0; index < count; ++index) {
        const auto* const entry =
            data + MINIOS_LAB_IPV6_PFKEY_SUPPORTED_HEADER_BYTES + index * MINIOS_LAB_IPV6_PFKEY_SUPPORTED_ENTRY_BYTES;
        uint8_t id = 0;
        uint8_t iv = 0;
        uint16_t min_bits = 0;
        uint16_t max_bits = 0;
        memcpy(&id, entry, sizeof(id));
        memcpy(&iv, entry + 1, sizeof(iv));
        memcpy(&min_bits, entry + 2, sizeof(min_bits));
        memcpy(&max_bits, entry + 4, sizeof(max_bits));
        if (id == alg_id) {
            return iv == ivlen && min_bits == minbits && max_bits == maxbits;
        }
    }
    return false;
}

int32_t pfkey_register_checks(int32_t fd) {
    LabPfkeyMessage message{};
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    for (int32_t round = 0; round < 2; ++round) {
        const uint8_t satype = round == 0 ? MINIOS_LAB_IPV6_PFKEY_SATYPE_AH : MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP;
        const uint32_t sequence = 90U + static_cast<uint32_t>(round);
        if (!pf_reset(message, MINIOS_LAB_IPV6_PFKEY_MSG_REGISTER, satype, sequence) || !pf_finish(message)) {
            return 1;
        }
        if (!pf_send(fd, message)) {
            return 1;
        }
        ssize_t received = 0;
        if (!pf_wait(fd, reply, sizeof(reply), received)) {
            return 2;
        }
        LabPfkeyHeader header{};
        if (!pf_copy_header(reply, static_cast<size_t>(received), header)) {
            return 2;
        }
        if (header.type != MINIOS_LAB_IPV6_PFKEY_MSG_REGISTER || header.satype != satype) {
            return 3;
        }
        if (header.sequence != sequence || header.errno_code != 0) {
            return 3;
        }
        if (pf_supported_alg_count(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_SUPPORTED_AUTH) !=
            MINIOS_LAB_IPV6_PFKEY_SUPPORTED_AUTH_COUNT) {
            return 4;
        }
        const uint8_t auth_algorithms[MINIOS_LAB_IPV6_PFKEY_SUPPORTED_AUTH_COUNT] = {
            MINIOS_LAB_IPV6_PFKEY_ALG_AUTH, MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_SHA384,
            MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_SHA512};
        for (const auto algorithm : auth_algorithms) {
            if (!pf_check_supported_alg(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_SUPPORTED_AUTH,
                                        algorithm, 0, MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_MIN_BITS,
                                        MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_MAX_BITS)) {
                return 4;
            }
        }
        const uint8_t* data = nullptr;
        size_t length = 0;
        const auto has_encrypt = pf_find_extension(reply, static_cast<size_t>(received),
                                                   MINIOS_LAB_IPV6_PFKEY_EXT_SUPPORTED_ENCRYPT, data, length);
        if (satype == MINIOS_LAB_IPV6_PFKEY_SATYPE_AH) {
            if (has_encrypt) {
                return 5;
            }
            continue;
        }
        if (pf_supported_alg_count(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_SUPPORTED_ENCRYPT) !=
            MINIOS_LAB_IPV6_PFKEY_SUPPORTED_CRYPT_COUNT) {
            return 6;
        }
        if (!pf_check_supported_alg(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_SUPPORTED_ENCRYPT,
                                    MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT, MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT_IV_BYTES,
                                    MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT_MIN_BITS,
                                    MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT_MAX_BITS)) {
            return 6;
        }
        if (!pf_check_supported_alg(reply, static_cast<decltype(sizeof(reply))>(received),
                                    MINIOS_LAB_IPV6_PFKEY_EXT_SUPPORTED_ENCRYPT, MINIOS_LAB_IPV6_PFKEY_ALG_CTR,
                                    MINIOS_LAB_IPV6_PFKEY_CTR_IV_BYTES, MINIOS_LAB_IPV6_PFKEY_CTR_MIN_BITS,
                                    MINIOS_LAB_IPV6_PFKEY_CTR_MAX_BITS)) {
            constexpr auto MINIOS_LAB_IPV6_PFKEY_CTR_REGISTER_ERROR = 7;
            return MINIOS_LAB_IPV6_PFKEY_CTR_REGISTER_ERROR;
        }
        for (const auto algorithm : MINIOS_LAB_IPV6_PFKEY_GCM_ALGORITHMS) {
            if (!pf_check_supported_alg(reply, static_cast<decltype(sizeof(reply))>(received),
                                        MINIOS_LAB_IPV6_PFKEY_EXT_SUPPORTED_ENCRYPT, algorithm,
                                        MINIOS_LAB_IPV6_PFKEY_CTR_IV_BYTES, MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT_MIN_BITS,
                                        MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT_MAX_BITS)) {
                constexpr auto MINIOS_LAB_IPV6_PFKEY_GCM_REGISTER_ERROR = 8;
                return MINIOS_LAB_IPV6_PFKEY_GCM_REGISTER_ERROR;
            }
        }
    }
    return 0;
}

int32_t pfkey_nat_t_checks(int32_t fd) {
    if (!pf_flush_all(fd, 500, 501)) {
        return 1;
    }
    const auto server = socket(AF_INET, SOCK_DGRAM, 0);
    if (server < 0) {
        return 2;
    }
    sockaddr_in server_address{};
    server_address.sin_family = AF_INET;
    server_address.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(server, reinterpret_cast<const sockaddr*>(&server_address), sizeof(server_address)) != 0) {
        close(server);
        return 3;
    }
    socklen_t server_address_length = sizeof(server_address);
    if (getsockname(server, reinterpret_cast<sockaddr*>(&server_address), &server_address_length) != 0) {
        close(server);
        return 3;
    }
    server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const auto client = socket(AF_INET, SOCK_DGRAM, 0);
    if (client < 0) {
        close(server);
        return 4;
    }
    const auto encap_socket = socket(AF_INET, SOCK_DGRAM, 0);
    if (encap_socket < 0) {
        close(client);
        close(server);
        return 5;
    }
    sockaddr_in encap_address{};
    encap_address.sin_family = AF_INET;
    encap_address.sin_addr.s_addr = htonl(INADDR_ANY);
    encap_address.sin_port = htons(MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT);
    if (bind(encap_socket, reinterpret_cast<const sockaddr*>(&encap_address), sizeof(encap_address)) != 0) {
        close(encap_socket);
        close(client);
        close(server);
        return 6;
    }
    int32_t encap_type = MINIOS_LAB_IPV6_UDP_ENCAP_ESPINUDP;
    if (setsockopt(encap_socket, MINIOS_LAB_IPV6_UDP_OPTION_LEVEL, MINIOS_LAB_IPV6_UDP_ENCAP_OPTION, &encap_type,
                   sizeof(encap_type)) != 0) {
        close(encap_socket);
        close(client);
        close(server);
        return 7;
    }
    auto fail = [&](int32_t code) {
        close(encap_socket);
        close(client);
        close(server);
        return code;
    };
    auto check_nat_reply = [&](const uint8_t* reply, ssize_t received, uint8_t expected_type,
                               uint32_t expected_sequence) {
        if (received < static_cast<ssize_t>(MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES)) {
            return false;
        }
        LabPfkeyHeader header{};
        if (!pf_copy_header(reply, static_cast<size_t>(received), header)) {
            return false;
        }
        if (header.type != expected_type || header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP) {
            return false;
        }
        if (header.sequence != expected_sequence || header.errno_code != 0) {
            return false;
        }
        const uint8_t* data = nullptr;
        size_t length = 0;
        if (!pf_find_extension(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_TYPE, data,
                               length) ||
            length != MINIOS_LAB_IPV6_PFKEY_NAT_T_TYPE_EXT_BYTES) {
            return false;
        }
        LabPfkeyNatTType nat_type{};
        memcpy(&nat_type, data, sizeof(nat_type));
        if (nat_type.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_TYPE || nat_type.length != 1) {
            return false;
        }
        if (nat_type.type != MINIOS_LAB_IPV6_PFKEY_NAT_T_TYPE_ESPINUDP) {
            return false;
        }
        if (!pf_find_extension(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_SPORT, data,
                               length) ||
            length != MINIOS_LAB_IPV6_PFKEY_NAT_T_PORT_EXT_BYTES) {
            return false;
        }
        LabPfkeyNatTPort source_port{};
        memcpy(&source_port, data, sizeof(source_port));
        if (source_port.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_SPORT ||
            ntohs(source_port.port) != MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT) {
            return false;
        }
        if (!pf_find_extension(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_DPORT, data,
                               length) ||
            length != MINIOS_LAB_IPV6_PFKEY_NAT_T_PORT_EXT_BYTES) {
            return false;
        }
        LabPfkeyNatTPort destination_port{};
        memcpy(&destination_port, data, sizeof(destination_port));
        if (destination_port.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_DPORT ||
            ntohs(destination_port.port) != MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT) {
            return false;
        }
        return true;
    };
    auto append_nat_t = [&](LabPfkeyMessage& msg, uint8_t type, uint16_t sport, uint16_t dport, bool with_oa) {
        LabPfkeyNatTType nat_type{};
        nat_type.length = 1;
        nat_type.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_TYPE;
        nat_type.type = type;
        if (!pf_append_raw(msg, &nat_type, sizeof(nat_type))) {
            return false;
        }
        LabPfkeyNatTPort port{};
        port.length = 1;
        port.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_SPORT;
        port.port = htons(sport);
        if (!pf_append_raw(msg, &port, sizeof(port))) {
            return false;
        }
        port.ext_type = MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_DPORT;
        port.port = htons(dport);
        if (!pf_append_raw(msg, &port, sizeof(port))) {
            return false;
        }
        if (with_oa) {
            if (!pf_append_address_ipv4(msg, MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_OA, 0,
                                        MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, MINIOS_LAB_IPV6_NL_ATTR_ENCAP_OA)) {
                return false;
            }
        }
        return pf_finish(msg);
    };
    LabPfkeyMessage message{};
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 520,
                             MINIOS_LAB_IPV6_PFKEY_NAT_T_SPI, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES,
                             MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY, MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES)) {
        return fail(8);
    }
    if (!append_nat_t(message, MINIOS_LAB_IPV6_PFKEY_NAT_T_TYPE_ESPINUDP, MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT,
                      MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT, true)) {
        return fail(9);
    }
    if (!pf_send(fd, message)) {
        return fail(10);
    }
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_wait(fd, reply, sizeof(reply), received)) {
        return fail(11);
    }
    if (!check_nat_reply(reply, received, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, 520)) {
        return fail(12);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 521,
                             MINIOS_LAB_IPV6_PFKEY_NAT_T_SPI, 0, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, nullptr, 0, nullptr, 0)) {
        return fail(13);
    }
    if (!pf_send(fd, message)) {
        return fail(14);
    }
    received = 0;
    if (!pf_wait(fd, reply, sizeof(reply), received)) {
        return fail(15);
    }
    if (!check_nat_reply(reply, received, MINIOS_LAB_IPV6_PFKEY_MSG_GET, 521)) {
        return fail(16);
    }
    if (!pf_build_state_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 522,
                             MINIOS_LAB_IPV6_PFKEY_NAT_T_SECOND_SPI, MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT,
                             MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
                             MINIOS_LAB_IPV6_PFKEY_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_AUTH_KEY_BYTES,
                             MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY, MINIOS_LAB_IPV6_PFKEY_CRYPT_KEY_BYTES)) {
        return fail(17);
    }
    if (!append_nat_t(message, MINIOS_LAB_IPV6_PFKEY_NAT_T_TYPE_INVALID, MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT,
                      MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT, false)) {
        return fail(18);
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 522,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_EINVAL)) {
        return fail(19);
    }
    uint64_t esp_before = 0;
    if (!ipsec_runtime_stat("esp_ok", esp_before)) {
        return fail(20);
    }
    const auto payload_length = strlen(MINIOS_LAB_IPV6_PFKEY_NAT_T_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_PFKEY_NAT_T_PAYLOAD, payload_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(payload_length)) {
        return fail(21);
    }
    uint8_t buffer[64]{};
    received = 0;
    if (!wait_receive(server, buffer, sizeof(buffer), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
        return fail(22);
    }
    if (received != static_cast<ssize_t>(payload_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_PFKEY_NAT_T_PAYLOAD, payload_length) != 0) {
        return fail(23);
    }
    if (recvfrom(encap_socket, buffer, sizeof(buffer), MSG_DONTWAIT, nullptr, nullptr) >= 0 || errno != EAGAIN) {
        return fail(24);
    }
    uint64_t esp_after = 0;
    if (!ipsec_runtime_stat("esp_ok", esp_after) || esp_after <= esp_before) {
        return fail(25);
    }
    if (!pf_flush_all(fd, 523, 524)) {
        return fail(26);
    }
    close(encap_socket);
    close(client);
    close(server);
    return 0;
}

bool pf_check_algorithm_state_response(const uint8_t* reply, size_t received, uint8_t expected_type,
                                       uint32_t expected_sequence, uint32_t expected_spi, bool expect_keys,
                                       uint_least8_t algorithm) {
    const auto gcm = algorithm >= MINIOS_LAB_IPV6_PFKEY_GCM_ALGORITHMS[0];
    const auto salted = algorithm != MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT;
    LabPfkeyHeader header{};
    if (!pf_copy_header(reply, received, header)) {
        return false;
    }
    if (header.type != expected_type || header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP) {
        return false;
    }
    if (header.sequence != expected_sequence || header.errno_code != 0) {
        return false;
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_SA, data, length) || length < 16) {
        return false;
    }
    LabPfkeySa sa{};
    memcpy(&sa, data, sizeof(sa));
    if (ntohl(sa.spi) != expected_spi || sa.auth != (gcm ? 0 : MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_SHA512)) {
        return false;
    }
    if (sa.encrypt != algorithm) {
        return false;
    }
    const bool has_auth = pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_AUTH, data, length);
    if (!expect_keys) {
        return !has_auth && !pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_ENCRYPT, data, length);
    }
    if (has_auth == gcm) {
        return false;
    }
    if (!gcm) {
        if (length != sizeof(LabPfkeyKey) + MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY_BYTES) {
            return false;
        }
        LabPfkeyKey auth_key{};
        memcpy(&auth_key, data, sizeof(auth_key));
        if (auth_key.bits != MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY_BYTES * MINIOS_LAB_IPV6_PFKEY_BYTES_PER_KEY_BIT) {
            return false;
        }
        if (memcmp(data + 8, MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY, MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY_BYTES) != 0) {
            return false;
        }
    }
    const auto* const material = salted ? MINIOS_LAB_IPV6_ESP_CTR_MATERIAL : MINIOS_LAB_IPV6_PFKEY_STRONG_CRYPT_KEY;
    const auto bytes = salted ? sizeof(MINIOS_LAB_IPV6_ESP_CTR_MATERIAL) : MINIOS_LAB_IPV6_PFKEY_STRONG_CRYPT_KEY_BYTES;
    const auto padded = (bytes + MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN - 1) & ~(MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN - 1);
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_KEY_ENCRYPT, data, length) ||
        length != sizeof(LabPfkeyKey) + padded) {
        return false;
    }
    LabPfkeyKey crypt_key{};
    memcpy(&crypt_key, data, sizeof(crypt_key));
    if (crypt_key.bits != bytes * MINIOS_LAB_IPV6_PFKEY_BYTES_PER_KEY_BIT) {
        return false;
    }
    return !memcmp(data + sizeof(crypt_key), material, bytes);
}

int32_t pfkey_algorithm_case(int32_t fd, uint_least8_t algorithm) {
    if (!pf_flush_all(fd, 600, 601)) {
        return 1;
    }
    LabPfkeyMessage message{};
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 602,
                        MINIOS_LAB_IPV6_PFKEY_ALG_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY,
                        MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY_BYTES, MINIOS_LAB_IPV6_PFKEY_STRONG_CRYPT_KEY,
                        MINIOS_LAB_IPV6_PFKEY_STRONG_CRYPT_KEY_BYTES, MINIOS_LAB_IPV6_PFKEY_ALG_INVALID_AUTH,
                        MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT)) {
        return 2;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 602,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_EOPNOTSUPP)) {
        return 3;
    }
    const uint8_t short_crypt[MINIOS_LAB_IPV6_PFKEY_INVALID_CRYPT_KEY_BYTES]{};
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 603,
                        MINIOS_LAB_IPV6_PFKEY_ALG_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY,
                        MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY_BYTES, short_crypt, sizeof(short_crypt),
                        MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_SHA512, MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT)) {
        return 4;
    }
    if (!pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 603,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_EINVAL)) {
        return 5;
    }
    const auto gcm = algorithm >= MINIOS_LAB_IPV6_PFKEY_GCM_ALGORITHMS[0];
    const auto salted = algorithm != MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT;
    const auto* const material = salted ? MINIOS_LAB_IPV6_ESP_CTR_MATERIAL : MINIOS_LAB_IPV6_PFKEY_STRONG_CRYPT_KEY;
    const auto bytes = salted ? sizeof(MINIOS_LAB_IPV6_ESP_CTR_MATERIAL) : MINIOS_LAB_IPV6_PFKEY_STRONG_CRYPT_KEY_BYTES;
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_ADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 604,
                        MINIOS_LAB_IPV6_PFKEY_ALG_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY,
                        gcm ? 0 : MINIOS_LAB_IPV6_PFKEY_STRONG_AUTH_KEY_BYTES, material, bytes,
                        gcm ? 0 : MINIOS_LAB_IPV6_PFKEY_ALG_AUTH_SHA512, algorithm)) {
        return 6;
    }
    if (!pf_send(fd, message)) {
        return 7;
    }
    ssize_t received = 0;
    if (!pf_wait(fd, reply, sizeof(reply), received)) {
        return 7;
    }
    if (!pf_check_algorithm_state_response(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_MSG_ADD, 604,
                                           MINIOS_LAB_IPV6_PFKEY_ALG_SPI, false, algorithm)) {
        return 8;
    }
    if (!pf_build_state(message, MINIOS_LAB_IPV6_PFKEY_MSG_GET, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 605,
                        MINIOS_LAB_IPV6_PFKEY_ALG_SPI, MINIOS_LAB_IPV6_PFKEY_LOCAL_ADDR,
                        MINIOS_LAB_IPV6_PFKEY_PEER_ADDR, 0, nullptr, 0, nullptr, 0)) {
        return 9;
    }
    if (!pf_send(fd, message)) {
        return 10;
    }
    received = 0;
    if (!pf_wait(fd, reply, sizeof(reply), received)) {
        return 10;
    }
    if (!pf_check_algorithm_state_response(reply, static_cast<size_t>(received), MINIOS_LAB_IPV6_PFKEY_MSG_GET, 605,
                                           MINIOS_LAB_IPV6_PFKEY_ALG_SPI, true, algorithm)) {
        return 11;
    }
    if (!pf_flush_all(fd, 606, 607)) {
        return 12;
    }
    return 0;
}

auto pfkey_algorithm_checks(decltype(STDIN_FILENO) fd) {
    const auto cbc = pfkey_algorithm_case(fd, MINIOS_LAB_IPV6_PFKEY_ALG_CRYPT);
    if (cbc) {
        return cbc;
    }
    for (const auto algorithm : MINIOS_LAB_IPV6_PFKEY_GCM_ALGORITHMS) {
        const auto result = pfkey_algorithm_case(fd, algorithm);
        if (result) {
            return result;
        }
    }
    return pfkey_algorithm_case(fd, MINIOS_LAB_IPV6_PFKEY_ALG_CTR);
}

bool pf_check_policy_templates_response(const uint8_t* reply, size_t received, uint8_t expected_type,
                                        uint32_t expected_sequence, uint8_t expected_direction,
                                        uint32_t expected_priority, uint32_t* out_id, const LabPfkeyTemplateSpec* specs,
                                        size_t count) {
    LabPfkeyHeader header{};
    if (!pf_copy_header(reply, received, header)) {
        return false;
    }
    if (header.type != expected_type || header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC) {
        return false;
    }
    if (header.sequence != expected_sequence || header.errno_code != 0) {
        return false;
    }
    size_t expected_bytes = MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES;
    for (size_t i = 0; i < count; ++i) {
        expected_bytes +=
            MINIOS_LAB_IPV6_PFKEY_REQUEST_BYTES + (specs[i].with_addresses ? 2 * sizeof(LabPfkeySockaddrIn) : 0);
    }
    const uint8_t* data = nullptr;
    size_t length = 0;
    if (!pf_find_extension(reply, received, MINIOS_LAB_IPV6_PFKEY_EXT_POLICY, data, length)) {
        return false;
    }
    if (length != expected_bytes) {
        return false;
    }
    LabPfkeyPolicy policy{};
    memcpy(&policy, data, sizeof(policy));
    if (policy.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_POLICY ||
        policy.policy_type != MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC) {
        return false;
    }
    if (policy.direction != expected_direction || policy.priority != expected_priority) {
        return false;
    }
    if (policy.id == 0) {
        return false;
    }
    if (out_id) {
        *out_id = policy.id;
    }
    size_t offset = MINIOS_LAB_IPV6_PFKEY_POLICY_EXT_BYTES;
    for (size_t i = 0; i < count; ++i) {
        LabPfkeyRequest request{};
        memcpy(&request, data + offset, sizeof(request));
        const auto expected_length = static_cast<uint16_t>(
            MINIOS_LAB_IPV6_PFKEY_REQUEST_BYTES + (specs[i].with_addresses ? 2 * sizeof(LabPfkeySockaddrIn) : 0));
        if (request.length != expected_length || request.protocol != specs[i].protocol) {
            return false;
        }
        if (request.mode != specs[i].mode || request.level != MINIOS_LAB_IPV6_PFKEY_LEVEL_REQUIRE) {
            return false;
        }
        if (request.reqid != specs[i].reqid) {
            return false;
        }
        const auto address_offset = offset + MINIOS_LAB_IPV6_PFKEY_REQUEST_BYTES;
        offset += request.length;
        if (!specs[i].with_addresses) {
            continue;
        }
        LabPfkeySockaddrIn source{};
        LabPfkeySockaddrIn destination{};
        memcpy(&source, data + address_offset, sizeof(source));
        memcpy(&destination, data + address_offset + sizeof(source), sizeof(destination));
        if (source.family != MINIOS_LAB_IPV6_PFKEY_AF_INET || memcmp(source.address, specs[i].source, 4) != 0) {
            return false;
        }
        if (destination.family != MINIOS_LAB_IPV6_PFKEY_AF_INET ||
            memcmp(destination.address, specs[i].destination, 4) != 0) {
            return false;
        }
    }
    return offset == length;
}

bool pf_send_and_wait_policy_templates(int32_t fd, const LabPfkeyMessage& message, uint8_t expected_type,
                                       uint32_t expected_sequence, uint8_t expected_direction,
                                       uint32_t expected_priority, uint32_t* out_id, const LabPfkeyTemplateSpec* specs,
                                       size_t count) {
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, reply, sizeof(reply), received)) {
        return false;
    }
    return pf_check_policy_templates_response(reply, static_cast<size_t>(received), expected_type, expected_sequence,
                                              expected_direction, expected_priority, out_id, specs, count);
}

int32_t pfkey_multi_template_checks(int32_t fd) {
    constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_MULTI_PORT = 54120;
    constexpr uint16_t MINIOS_LAB_IPV6_PFKEY_MULTI_INVALID_PORT = 54121;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_MULTI_REQID_ESP = 7;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_MULTI_REQID_AH = 9;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_MULTI_PRIORITY = 15;
    constexpr uint32_t MINIOS_LAB_IPV6_PFKEY_MULTI_UPDATED_PRIORITY = 20;
    constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MULTI_TUN_SRC[4] = {127, 0, 0, 41};
    constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MULTI_TUN_DST[4] = {127, 0, 0, 42};
    constexpr uint8_t MINIOS_LAB_IPV6_PFKEY_MULTI_TOO_MANY = 7;
    LabPfkeyMessage message{};
    if (!pf_flush_all(fd, 800, 801)) {
        return 1;
    }
    LabPfkeyTemplateSpec specs[3]{};
    specs[0].protocol = MINIOS_LAB_IPV6_PFKEY_PROTO_ESP;
    specs[0].mode = MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT;
    specs[0].reqid = MINIOS_LAB_IPV6_PFKEY_MULTI_REQID_ESP;
    specs[1].protocol = MINIOS_LAB_IPV6_PFKEY_PROTO_AH;
    specs[1].mode = MINIOS_LAB_IPV6_PFKEY_MODE_TUNNEL;
    specs[1].reqid = MINIOS_LAB_IPV6_PFKEY_MULTI_REQID_AH;
    specs[1].with_addresses = true;
    memcpy(specs[1].source, MINIOS_LAB_IPV6_PFKEY_MULTI_TUN_SRC, 4);
    memcpy(specs[1].destination, MINIOS_LAB_IPV6_PFKEY_MULTI_TUN_DST, 4);
    specs[2].protocol = MINIOS_LAB_IPV6_PFKEY_PROTO_AH;
    specs[2].mode = MINIOS_LAB_IPV6_PFKEY_MODE_TRANSPORT;
    if (!pf_build_policy_selector_ipv4_templates(
            message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 802, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
            MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, MINIOS_LAB_IPV6_PFKEY_MULTI_PRIORITY,
            MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
            MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
            MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, MINIOS_LAB_IPV6_PFKEY_MULTI_PORT, specs, 2)) {
        return 2;
    }
    uint32_t policy_id = 0;
    if (!pf_send_and_wait_policy_templates(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 802,
                                           MINIOS_LAB_IPV6_PFKEY_DIR_OUT, MINIOS_LAB_IPV6_PFKEY_MULTI_PRIORITY,
                                           &policy_id, specs, 2) ||
        policy_id == 0) {
        return 3;
    }
    if (!ipsec_state_contains("policy out ipv4 7f000001/32 7f000001/32 17 any 54120 ipsec esp,ah:tunnel")) {
        return 4;
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 803, MINIOS_LAB_IPV6_PFKEY_DIR_OUT, policy_id)) {
        return 5;
    }
    if (!pf_send_and_wait_policy_templates(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 803,
                                           MINIOS_LAB_IPV6_PFKEY_DIR_OUT, MINIOS_LAB_IPV6_PFKEY_MULTI_PRIORITY, nullptr,
                                           specs, 2)) {
        return 6;
    }
    LabPfkeyTemplateSpec invalid_specs[MINIOS_LAB_IPV6_PFKEY_MULTI_TOO_MANY]{};
    for (size_t i = 0; i < MINIOS_LAB_IPV6_PFKEY_MULTI_TOO_MANY; ++i) {
        invalid_specs[i] = specs[0];
    }
    if (!pf_build_policy_selector_ipv4_templates(
            message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 804, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
            MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
            MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
            MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
            MINIOS_LAB_IPV6_PFKEY_MULTI_INVALID_PORT, invalid_specs, MINIOS_LAB_IPV6_PFKEY_MULTI_TOO_MANY) ||
        !pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 804,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_EINVAL)) {
        return 7;
    }
    LabPfkeyTemplateSpec bad_spec = specs[0];
    bad_spec.protocol = 99;
    if (!pf_build_policy_selector_ipv4_templates(
            message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, 805, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
            MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
            MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
            MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
            MINIOS_LAB_IPV6_PFKEY_MULTI_INVALID_PORT, &bad_spec, 1) ||
        !pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDADD, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 805,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_EPROTONOSUPPORT)) {
        return 8;
    }
    if (!pf_build_policy_selector_ipv4_templates(
            message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDUPDATE, 806, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
            MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, MINIOS_LAB_IPV6_PFKEY_MULTI_UPDATED_PRIORITY,
            MINIOS_LAB_IPV6_PFKEY_PROTO_UDP, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
            MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK,
            MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0, MINIOS_LAB_IPV6_PFKEY_MULTI_PORT, specs, 3) ||
        !pf_send_and_wait_policy_templates(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDUPDATE, 806,
                                           MINIOS_LAB_IPV6_PFKEY_DIR_OUT, MINIOS_LAB_IPV6_PFKEY_MULTI_UPDATED_PRIORITY,
                                           nullptr, specs, 3)) {
        return 9;
    }
    if (!pf_build_policy_selector_ipv4(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDDELETE, 807, MINIOS_LAB_IPV6_PFKEY_DIR_OUT,
                                       MINIOS_LAB_IPV6_PFKEY_POLICY_IPSEC, 0, 0, MINIOS_LAB_IPV6_PFKEY_PROTO_UDP,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4,
                                       MINIOS_LAB_IPV6_PFKEY_IPV4_LOOPBACK, MINIOS_LAB_IPV6_PFKEY_PREFIX_FULL_IPV4, 0,
                                       MINIOS_LAB_IPV6_PFKEY_MULTI_PORT, 0, 0)) {
        return 10;
    }
    uint8_t reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t received = 0;
    if (!pf_send(fd, message) || !pf_wait(fd, reply, sizeof(reply), received)) {
        return 10;
    }
    LabPfkeyHeader header{};
    if (!pf_copy_header(reply, static_cast<size_t>(received), header)) {
        return 11;
    }
    if (header.type != MINIOS_LAB_IPV6_PFKEY_MSG_SPDDELETE || header.sequence != 807) {
        return 11;
    }
    if (header.errno_code != 0) {
        return 11;
    }
    if (!pf_build_policy_id(message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, 808, MINIOS_LAB_IPV6_PFKEY_DIR_OUT, policy_id) ||
        !pf_expect_error(fd, message, MINIOS_LAB_IPV6_PFKEY_MSG_SPDGET, MINIOS_LAB_IPV6_PFKEY_SATYPE_UNSPEC, 808,
                         MINIOS_LAB_IPV6_PFKEY_ERRNO_ENOENT)) {
        return 12;
    }
    if (!pf_flush_all(fd, 809, 810)) {
        return 13;
    }
    return 0;
}

int32_t pfkey_checks() {
    const auto invalid_type =
        socket(MINIOS_LAB_IPV6_PFKEY_FAMILY, MINIOS_LAB_IPV6_PFKEY_SOCK_DGRAM, MINIOS_LAB_IPV6_PFKEY_PROTOCOL);
    if (invalid_type >= 0) {
        close(invalid_type);
        return 1;
    }
    if (errno != MINIOS_LAB_IPV6_PFKEY_ERRNO_ESOCKTNOSUPPORT) {
        return 2;
    }
    const auto invalid_protocol = socket(MINIOS_LAB_IPV6_PFKEY_FAMILY, MINIOS_LAB_IPV6_PFKEY_SOCK_RAW, 0);
    if (invalid_protocol >= 0) {
        close(invalid_protocol);
        return 3;
    }
    if (errno != MINIOS_LAB_IPV6_PFKEY_ERRNO_EPROTONOSUPPORT) {
        return 4;
    }
    const auto fd =
        socket(MINIOS_LAB_IPV6_PFKEY_FAMILY, MINIOS_LAB_IPV6_PFKEY_SOCK_RAW, MINIOS_LAB_IPV6_PFKEY_PROTOCOL);
    if (fd < 0) {
        return 5;
    }
    sockaddr_in6 endpoint{};
    endpoint.sin6_family = AF_INET6;
    if (bind(fd, reinterpret_cast<sockaddr*>(&endpoint), sizeof(endpoint)) == 0 ||
        errno != MINIOS_LAB_IPV6_PFKEY_ERRNO_EOPNOTSUPP) {
        close(fd);
        return 6;
    }
    socklen_t endpoint_length = sizeof(endpoint);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&endpoint), &endpoint_length) == 0 ||
        errno != MINIOS_LAB_IPV6_PFKEY_ERRNO_EOPNOTSUPP) {
        close(fd);
        return 7;
    }
    uint8_t empty_reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    if (recv(fd, empty_reply, sizeof(empty_reply), MSG_DONTWAIT) >= 0 || errno != MINIOS_LAB_IPV6_PFKEY_ERRNO_EAGAIN) {
        close(fd);
        return 8;
    }
    const auto register_result = pfkey_register_checks(fd);
    if (register_result) {
        close(fd);
        return 9 + register_result;
    }
    const auto state_result = pfkey_state_checks(fd);
    if (state_result) {
        close(fd);
        return 10 + state_result;
    }
    const auto getspi_result = pfkey_getspi_checks(fd);
    if (getspi_result) {
        close(fd);
        return 25 + getspi_result;
    }
    const auto policy_result = pfkey_policy_checks(fd);
    if (policy_result) {
        close(fd);
        return 40 + policy_result;
    }
    const auto traffic_result = pfkey_traffic_checks(fd);
    if (traffic_result) {
        close(fd);
        return 60 + traffic_result;
    }
    const auto ipv4_result = pfkey_ipv4_checks(fd);
    if (ipv4_result) {
        close(fd);
        return 78 + ipv4_result;
    }
    const auto migrate_multi_result = pfkey_migrate_multi_checks(fd);
    const auto nat_t_result = pfkey_nat_t_checks(fd);
    const auto algorithm_result = pfkey_algorithm_checks(fd);
    const auto fwd_result = pfkey_fwd_policy_checks(fd);
    const auto multi_result = pfkey_multi_template_checks(fd);
    close(fd);
    if (migrate_multi_result) {
        return 100 + migrate_multi_result;
    }
    if (nat_t_result) {
        return 120 + nat_t_result;
    }
    if (algorithm_result) {
        return 150 + algorithm_result;
    }
    if (fwd_result) {
        return 170 + fwd_result;
    }
    if (multi_result) {
        return 190 + multi_result;
    }
    return 0;
}

int32_t nat_t_checks() {
    const auto fd = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (fd < 0) {
        return 1;
    }
    LabNetlinkAddr bind_address{};
    bind_address.family = MINIOS_LAB_IPV6_NL_FAMILY;
    if (bind(fd, reinterpret_cast<sockaddr*>(&bind_address), sizeof(bind_address)) != 0) {
        close(fd);
        return 2;
    }
    LabNetlinkMessage message{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 1)) {
        close(fd);
        return 3;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 1, 0)) {
        close(fd);
        return 3;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 2)) {
        close(fd);
        return 4;
    }
    const uint8_t flush_proto = 0;
    if (!nl_append(message, &flush_proto, 1)) {
        close(fd);
        return 4;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 2, 0)) {
        close(fd);
        return 4;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_SETDEFAULT,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 3)) {
        close(fd);
        return 5;
    }
    LabXfrmUserpolicyDefault defaults{};
    defaults.in = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    defaults.fwd = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    defaults.out = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    if (!nl_append(message, &defaults, sizeof(defaults))) {
        close(fd);
        return 5;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 3, 0)) {
        close(fd);
        return 5;
    }

    const auto encap_socket = socket(AF_INET, SOCK_DGRAM, 0);
    if (encap_socket < 0) {
        close(fd);
        return 6;
    }
    sockaddr_in encap_address{};
    encap_address.sin_family = AF_INET;
    encap_address.sin_addr.s_addr = htonl(INADDR_ANY);
    encap_address.sin_port = htons(MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT);
    if (bind(encap_socket, reinterpret_cast<const sockaddr*>(&encap_address), sizeof(encap_address)) != 0) {
        close(encap_socket);
        close(fd);
        return 7;
    }
    int32_t encap_type = MINIOS_LAB_IPV6_UDP_ENCAP_ESPINUDP;
    if (setsockopt(encap_socket, MINIOS_LAB_IPV6_UDP_OPTION_LEVEL, MINIOS_LAB_IPV6_UDP_ENCAP_OPTION, &encap_type,
                   sizeof(encap_type)) != 0) {
        close(encap_socket);
        close(fd);
        return 8;
    }
    int32_t observed_encap = 0;
    socklen_t observed_encap_length = sizeof(observed_encap);
    if (getsockopt(encap_socket, MINIOS_LAB_IPV6_UDP_OPTION_LEVEL, MINIOS_LAB_IPV6_UDP_ENCAP_OPTION, &observed_encap,
                   &observed_encap_length) != 0) {
        close(encap_socket);
        close(fd);
        return 9;
    }
    if (observed_encap != MINIOS_LAB_IPV6_UDP_ENCAP_ESPINUDP) {
        close(encap_socket);
        close(fd);
        return 9;
    }
    if (observed_encap_length != sizeof(observed_encap)) {
        close(encap_socket);
        close(fd);
        return 9;
    }
    const int32_t unsupported_encap = MINIOS_LAB_IPV6_UDP_ENCAP_UNSUPPORTED;
    if (setsockopt(encap_socket, MINIOS_LAB_IPV6_UDP_OPTION_LEVEL, MINIOS_LAB_IPV6_UDP_ENCAP_OPTION, &unsupported_encap,
                   sizeof(unsupported_encap)) != -1 ||
        errno != ENOPROTOOPT) {
        close(encap_socket);
        close(fd);
        return 10;
    }

    const auto server = socket(AF_INET, SOCK_DGRAM, 0);
    if (server < 0) {
        close(encap_socket);
        close(fd);
        return 11;
    }
    sockaddr_in server_address{};
    server_address.sin_family = AF_INET;
    server_address.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(server, reinterpret_cast<const sockaddr*>(&server_address), sizeof(server_address)) != 0) {
        close(server);
        close(encap_socket);
        close(fd);
        return 12;
    }
    socklen_t server_address_length = sizeof(server_address);
    if (getsockname(server, reinterpret_cast<sockaddr*>(&server_address), &server_address_length) != 0) {
        close(server);
        close(encap_socket);
        close(fd);
        return 12;
    }
    server_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const auto client = socket(AF_INET, SOCK_DGRAM, 0);
    if (client < 0) {
        close(server);
        close(encap_socket);
        close(fd);
        return 13;
    }

    const auto state_flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                             MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 4)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 14;
    }
    LabXfrmUsersaInfo info{};
    memcpy(info.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(info.id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    info.id.spi = htonl(MINIOS_LAB_IPV6_NAT_T_SPI);
    info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
    info.family = MINIOS_LAB_IPV6_NL_AF_INET;
    info.mode = MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
    info.replay_window = 64;
    for (auto& field : info.lft.fields) {
        field = UINT64_MAX;
    }
    bool appended = nl_append(message, &info, sizeof(info));
    if (appended) {
        appended = nl_append_auth_trunc(message);
    }
    if (appended) {
        appended = nl_append_crypt(message);
    }
    if (appended) {
        appended = nl_append_encap(message, MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT, MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT,
                                   MINIOS_LAB_IPV6_NL_ATTR_ENCAP_OA);
    }
    if (!appended) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 15;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 4, 0)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 16;
    }
    if (!ipsec_state_contains("sa esp ipv4 7f000001 77889944")) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 17;
    }

    uint64_t esp_before = 0;
    if (!ipsec_runtime_stat("esp_ok", esp_before)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 18;
    }
    const auto payload_length = strlen(MINIOS_LAB_IPV6_NAT_T_PAYLOAD);
    if (sendto(client, MINIOS_LAB_IPV6_NAT_T_PAYLOAD, payload_length, 0,
               reinterpret_cast<const sockaddr*>(&server_address),
               sizeof(server_address)) != static_cast<ssize_t>(payload_length)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 19;
    }
    uint8_t buffer[64]{};
    sockaddr_in peer{};
    socklen_t peer_length = sizeof(peer);
    auto received = recvfrom(server, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&peer), &peer_length);
    if (received != static_cast<ssize_t>(payload_length) ||
        memcmp(buffer, MINIOS_LAB_IPV6_NAT_T_PAYLOAD, payload_length) != 0) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 20;
    }
    if (recvfrom(encap_socket, buffer, sizeof(buffer), MSG_DONTWAIT, nullptr, nullptr) >= 0 || errno != EAGAIN) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 21;
    }
    if (sendto(server, MINIOS_LAB_IPV6_NAT_T_PAYLOAD, payload_length, 0, reinterpret_cast<sockaddr*>(&peer),
               peer_length) != static_cast<ssize_t>(payload_length)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 22;
    }
    received = 0;
    auto response_matches = wait_receive(client, buffer, sizeof(buffer), MINIOS_LAB_IPV6_NL_WAIT_MS, received);
    if (response_matches) {
        response_matches = received == static_cast<ssize_t>(payload_length);
    }
    if (response_matches) {
        response_matches = memcmp(buffer, MINIOS_LAB_IPV6_NAT_T_PAYLOAD, payload_length) == 0;
    }
    if (!response_matches) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 23;
    }
    uint64_t esp_after = 0;
    if (!ipsec_runtime_stat("esp_ok", esp_after) || esp_after <= esp_before) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 24;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 5)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 25;
    }
    if (!nl_append(message, &flush_proto, 1)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 25;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 5, 0)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 26;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, 6)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 27;
    }
    LabXfrmUsersaInfo tunnel_info{};
    memcpy(tunnel_info.saddr, MINIOS_LAB_IPV6_NAT_T_OUTER_SOURCE, 4);
    memcpy(tunnel_info.id.daddr, MINIOS_LAB_IPV6_NAT_T_OUTER_DESTINATION, 4);
    tunnel_info.id.spi = htonl(MINIOS_LAB_IPV6_NAT_T_TUNNEL_SPI);
    tunnel_info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
    tunnel_info.family = MINIOS_LAB_IPV6_NL_AF_INET;
    tunnel_info.mode = MINIOS_LAB_IPV6_NL_MODE_TUNNEL;
    tunnel_info.replay_window = 64;
    for (auto& field : tunnel_info.lft.fields) {
        field = UINT64_MAX;
    }
    appended = nl_append(message, &tunnel_info, sizeof(tunnel_info));
    if (appended) {
        appended = nl_append_auth_trunc(message);
    }
    if (appended) {
        appended = nl_append_crypt(message);
    }
    if (appended) {
        appended = nl_append_encap(message, MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT, MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT,
                                   MINIOS_LAB_IPV6_NL_ATTR_ENCAP_OA);
    }
    if (!appended) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 28;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 6, 0)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 29;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWPOLICY, state_flags, 7)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 30;
    }
    LabXfrmUserpolicyInfo tunnel_policy{};
    memcpy(tunnel_policy.sel.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
    memcpy(tunnel_policy.sel.daddr, MINIOS_LAB_IPV6_NAT_T_INNER_DESTINATION, 4);
    tunnel_policy.sel.family = MINIOS_LAB_IPV6_NL_AF_INET;
    tunnel_policy.sel.prefixlen_s = 32;
    tunnel_policy.sel.prefixlen_d = 32;
    tunnel_policy.sel.proto = 17;
    tunnel_policy.sel.dport = server_address.sin_port;
    tunnel_policy.sel.dport_mask = MINIOS_LAB_IPV6_NL_PORT_MASK;
    for (auto& field : tunnel_policy.lft.fields) {
        field = UINT64_MAX;
    }
    tunnel_policy.dir = MINIOS_LAB_IPV6_NL_POLICY_OUT;
    tunnel_policy.action = MINIOS_LAB_IPV6_NL_POLICY_ALLOW;
    LabXfrmUserTmpl tunnel_template{};
    memcpy(tunnel_template.id.daddr, MINIOS_LAB_IPV6_NAT_T_OUTER_DESTINATION, 4);
    memcpy(tunnel_template.saddr, MINIOS_LAB_IPV6_NAT_T_OUTER_SOURCE, 4);
    tunnel_template.id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
    tunnel_template.family = MINIOS_LAB_IPV6_NL_AF_INET;
    tunnel_template.mode = MINIOS_LAB_IPV6_NL_MODE_TUNNEL;
    tunnel_template.aalgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    tunnel_template.ealgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    tunnel_template.calgos = MINIOS_LAB_IPV6_NL_ALGO_MASK_ALL;
    if (!nl_append(message, &tunnel_policy, sizeof(tunnel_policy)) ||
        !nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_TMPL, &tunnel_template, sizeof(tunnel_template))) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 31;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 7, 0)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 32;
    }
    sockaddr_in inner_address = server_address;
    memcpy(&inner_address.sin_addr, MINIOS_LAB_IPV6_NAT_T_INNER_DESTINATION, 4);
    if (sendto(client, MINIOS_LAB_IPV6_NAT_T_PAYLOAD, payload_length, 0,
               reinterpret_cast<const sockaddr*>(&inner_address),
               sizeof(inner_address)) != static_cast<ssize_t>(payload_length)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 33;
    }
    peer = {};
    peer_length = sizeof(peer);
    received = recvfrom(server, buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&peer), &peer_length);
    auto tunnel_received_ok = received == static_cast<ssize_t>(payload_length);
    if (tunnel_received_ok) {
        tunnel_received_ok = memcmp(buffer, MINIOS_LAB_IPV6_NAT_T_PAYLOAD, payload_length) == 0;
    }
    if (tunnel_received_ok) {
        tunnel_received_ok = memcmp(&peer.sin_addr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4) == 0;
    }
    if (!tunnel_received_ok) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 34;
    }
    uint64_t tunnel_esp_after = 0;
    if (!ipsec_runtime_stat("esp_ok", tunnel_esp_after) || tunnel_esp_after <= esp_after) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 35;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 8)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 36;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 8, 0)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 36;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 9)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 37;
    }
    if (!nl_append(message, &flush_proto, 1)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 37;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 9, 0)) {
        close(client);
        close(server);
        close(encap_socket);
        close(fd);
        return 38;
    }
    close(client);
    close(server);
    close(encap_socket);
    close(fd);
    return 0;
}

int32_t nat_keepalive_checks() {
    const auto fd = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (fd < 0) {
        return 1;
    }
    LabNetlinkAddr bind_address{};
    bind_address.family = MINIOS_LAB_IPV6_NL_FAMILY;
    if (bind(fd, reinterpret_cast<sockaddr*>(&bind_address), sizeof(bind_address)) != 0) {
        close(fd);
        return 2;
    }
    LabNetlinkMessage message{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 1)) {
        close(fd);
        return 3;
    }
    nl_finish(message);
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 1, 0)) {
        close(fd);
        return 3;
    }
    const uint8_t flush_proto = 0;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 2) ||
        !nl_append(message, &flush_proto, 1)) {
        close(fd);
        return 4;
    }
    nl_finish(message);
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 2, 0)) {
        close(fd);
        return 4;
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_SETDEFAULT,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 3)) {
        close(fd);
        return 5;
    }
    LabXfrmUserpolicyDefault defaults{};
    defaults.in = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    defaults.fwd = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    defaults.out = MINIOS_LAB_IPV6_NL_USERPOLICY_ACCEPT;
    if (!nl_append(message, &defaults, sizeof(defaults))) {
        close(fd);
        return 5;
    }
    nl_finish(message);
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 3, 0)) {
        close(fd);
        return 5;
    }
    const auto receiver = socket(AF_INET, SOCK_DGRAM, 0);
    if (receiver < 0) {
        close(fd);
        return 6;
    }
    sockaddr_in receiver_address{};
    receiver_address.sin_family = AF_INET;
    receiver_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    receiver_address.sin_port = htons(MINIOS_LAB_IPV6_NAT_KEEPALIVE_PORT);
    if (bind(receiver, reinterpret_cast<const sockaddr*>(&receiver_address), sizeof(receiver_address)) != 0) {
        close(receiver);
        close(fd);
        return 7;
    }
    auto fail = [&](int32_t code) {
        close(receiver);
        close(fd);
        return code;
    };
    const auto state_flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                             MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL;
    auto send_state = [&](uint32_t sequence, uint8_t sa_dir, bool include_encap, int32_t expected_error) {
        if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, sequence)) {
            return false;
        }
        LabXfrmUsersaInfo info{};
        memcpy(info.saddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
        memcpy(info.id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR_IPV4, 4);
        info.id.spi = htonl(MINIOS_LAB_IPV6_NAT_KEEPALIVE_SPI);
        info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
        info.family = MINIOS_LAB_IPV6_NL_AF_INET;
        info.mode = MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
        info.replay_window = 64;
        for (auto& field : info.lft.fields) {
            field = UINT64_MAX;
        }
        bool appended = nl_append(message, &info, sizeof(info));
        if (appended) {
            appended = nl_append_auth_trunc(message);
        }
        if (appended) {
            appended = nl_append_crypt(message);
        }
        if (appended && include_encap) {
            appended = nl_append_encap(message, MINIOS_LAB_IPV6_NAT_KEEPALIVE_PORT, MINIOS_LAB_IPV6_NAT_KEEPALIVE_PORT,
                                       MINIOS_LAB_IPV6_NL_ATTR_ENCAP_OA);
        }
        if (appended) {
            appended = nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR, &sa_dir, sizeof(sa_dir));
        }
        const auto interval = MINIOS_LAB_IPV6_NAT_KEEPALIVE_INTERVAL_SECONDS;
        if (appended) {
            appended =
                nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_NAT_KEEPALIVE_INTERVAL, &interval, sizeof(interval));
        }
        if (!appended) {
            return false;
        }
        nl_finish(message);
        return nl_send_message(fd, message) && nl_expect_ack(fd, sequence, expected_error);
    };
    if (!send_state(10, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR_IN, true, -22)) {
        return fail(8);
    }
    if (!send_state(11, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR_OUT, false, -22)) {
        return fail(9);
    }
    if (!send_state(12, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR_OUT, true, 0)) {
        return fail(10);
    }
    uint8_t packet[8]{};
    if (recvfrom(receiver, packet, sizeof(packet), MSG_DONTWAIT, nullptr, nullptr) >= 0 || errno != EAGAIN) {
        return fail(11);
    }
    ssize_t received = 0;
    sockaddr_in source{};
    if (!wait_receive_ipv4_from(receiver, packet, sizeof(packet), MINIOS_LAB_IPV6_NAT_KEEPALIVE_WAIT_MS, received,
                                source)) {
        return fail(12);
    }
    if (received != 1 || packet[0] != MINIOS_LAB_IPV6_NAT_KEEPALIVE_BYTE) {
        return fail(13);
    }
    if (ntohs(source.sin_port) != MINIOS_LAB_IPV6_NAT_KEEPALIVE_PORT ||
        source.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
        return fail(14);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 13) ||
        !nl_append(message, &flush_proto, 1)) {
        return fail(15);
    }
    nl_finish(message);
    if (!nl_send_message(fd, message) || !nl_expect_ack(fd, 13, 0)) {
        return fail(16);
    }
    close(receiver);
    close(fd);
    return 0;
}

int32_t nat_t_ipv6_checks() {
    const auto fd = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (fd < 0) {
        return 1;
    }
    LabNetlinkAddr bind_address{};
    bind_address.family = MINIOS_LAB_IPV6_NL_FAMILY;
    if (bind(fd, reinterpret_cast<sockaddr*>(&bind_address), sizeof(bind_address)) != 0) {
        close(fd);
        return 2;
    }
    LabNetlinkMessage message{};
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHPOLICY,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 1)) {
        close(fd);
        return 3;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 1, 0)) {
        close(fd);
        return 3;
    }
    const uint8_t flush_proto = 0;
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 2) ||
        !nl_append(message, &flush_proto, 1)) {
        close(fd);
        return 4;
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 2, 0)) {
        close(fd);
        return 4;
    }
    const auto encap_socket = socket(AF_INET6, SOCK_DGRAM, 0);
    if (encap_socket < 0) {
        close(fd);
        return 5;
    }
    sockaddr_in6 encap_address{};
    encap_address.sin6_family = AF_INET6;
    encap_address.sin6_port = htons(MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT);
    if (bind(encap_socket, reinterpret_cast<const sockaddr*>(&encap_address), sizeof(encap_address)) != 0) {
        close(encap_socket);
        close(fd);
        return 6;
    }
    int32_t encap_type = MINIOS_LAB_IPV6_UDP_ENCAP_ESPINUDP;
    if (setsockopt(encap_socket, MINIOS_LAB_IPV6_UDP_OPTION_LEVEL, MINIOS_LAB_IPV6_UDP_ENCAP_OPTION, &encap_type,
                   sizeof(encap_type)) != 0) {
        close(encap_socket);
        close(fd);
        return 7;
    }
    const auto client = socket(AF_INET6, SOCK_DGRAM, 0);
    if (client < 0) {
        close(encap_socket);
        close(fd);
        return 8;
    }
    const auto mapping_subscriber = socket(AF_NETLINK, MINIOS_LAB_IPV6_NL_SOCK_RAW, MINIOS_LAB_IPV6_NL_PROTOCOL);
    if (mapping_subscriber < 0) {
        close(client);
        close(encap_socket);
        close(fd);
        return 9;
    }
    LabNetlinkAddr mapping_bind{};
    mapping_bind.family = MINIOS_LAB_IPV6_NL_FAMILY;
    mapping_bind.groups = MINIOS_LAB_IPV6_NL_GROUP_MAPPING;
    if (bind(mapping_subscriber, reinterpret_cast<sockaddr*>(&mapping_bind), sizeof(mapping_bind)) != 0) {
        close(mapping_subscriber);
        close(client);
        close(encap_socket);
        close(fd);
        return 10;
    }
    const auto pfkey_fd =
        socket(MINIOS_LAB_IPV6_PFKEY_FAMILY, MINIOS_LAB_IPV6_PFKEY_SOCK_RAW, MINIOS_LAB_IPV6_PFKEY_PROTOCOL);
    if (pfkey_fd < 0) {
        close(mapping_subscriber);
        close(client);
        close(encap_socket);
        close(fd);
        return 11;
    }
    auto fail = [&](int32_t code) {
        close(pfkey_fd);
        close(mapping_subscriber);
        close(client);
        close(encap_socket);
        close(fd);
        return code;
    };
    LabPfkeyMessage register_request{};
    if (!pf_reset(register_request, MINIOS_LAB_IPV6_PFKEY_MSG_REGISTER, MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP, 101)) {
        return fail(12);
    }
    if (!pf_finish(register_request) || !pf_send(pfkey_fd, register_request)) {
        return fail(12);
    }
    uint8_t pf_reply[MINIOS_LAB_IPV6_PFKEY_MESSAGE_BYTES]{};
    ssize_t pf_received = 0;
    if (!pf_wait(pfkey_fd, pf_reply, sizeof(pf_reply), pf_received)) {
        return fail(13);
    }
    const auto state_flags = MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK |
                             MINIOS_LAB_IPV6_NL_FLAG_CREATE | MINIOS_LAB_IPV6_NL_FLAG_EXCL;
    auto add_state = [&](const uint8_t* source, const uint8_t* destination, uint32_t sequence, bool include_mapping) {
        if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_NEWSA, state_flags, sequence)) {
            return false;
        }
        LabXfrmUsersaInfo info{};
        memcpy(info.saddr, source, 16);
        memcpy(info.id.daddr, destination, 16);
        info.id.spi = htonl(MINIOS_LAB_IPV6_NL_ESP_SPI);
        info.id.proto = MINIOS_LAB_IPV6_NL_PROTO_ESP;
        info.family = MINIOS_LAB_IPV6_NL_AF_INET6;
        info.mode = MINIOS_LAB_IPV6_NL_MODE_TRANSPORT;
        info.replay_window = 64;
        for (auto& field : info.lft.fields) {
            field = UINT64_MAX;
        }
        bool appended = nl_append(message, &info, sizeof(info));
        if (appended) {
            appended = nl_append_nat_t_auth_trunc(message);
        }
        if (appended) {
            appended = nl_append_crypt(message);
        }
        if (appended) {
            appended = nl_append_encap(message, MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT, MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT,
                                       MINIOS_LAB_IPV6_NL_ATTR_ENCAP_OA);
        }
        if (appended && include_mapping) {
            const uint32_t maxage = MINIOS_LAB_IPV6_NAT_T_MAPPING_MAXAGE_SECONDS;
            appended = nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_MTIMER_THRESH, &maxage, sizeof(maxage));
        }
        if (appended && include_mapping) {
            const uint8_t sa_dir = MINIOS_LAB_IPV6_NL_ATTR_SA_DIR_IN;
            appended = nl_append_attr(message, MINIOS_LAB_IPV6_NL_ATTR_SA_DIR, &sa_dir, sizeof(sa_dir));
        }
        if (!appended) {
            return false;
        }
        nl_finish(message);
        return nl_send(fd, message.bytes, message.length) && nl_expect_ack(fd, sequence, 0);
    };
    if (!add_state(MINIOS_LAB_IPV6_NL_LOCAL_ADDR, MINIOS_LAB_IPV6_NL_PEER_ADDR, 3, false)) {
        return fail(14);
    }
    if (!add_state(MINIOS_LAB_IPV6_NL_PEER_ADDR, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, 4, true)) {
        return fail(15);
    }
    sockaddr_in6 echo{};
    echo.sin6_family = AF_INET6;
    echo.sin6_port = htons(MINIOS_LAB_IPV6_NAT_T_ECHO_PORT);
    memcpy(&echo.sin6_addr, MINIOS_LAB_IPV6_NL_PEER_ADDR, 16);
    auto roundtrip = [&](const char* payload, size_t length) {
        if (sendto(client, payload, length, 0, reinterpret_cast<const sockaddr*>(&echo), sizeof(echo)) !=
            static_cast<ssize_t>(length)) {
            return false;
        }
        uint8_t reply[64]{};
        ssize_t received = 0;
        if (!wait_receive(client, reply, sizeof(reply), MINIOS_LAB_IPV6_NL_WAIT_MS, received)) {
            return false;
        }
        if (received != static_cast<ssize_t>(length)) {
            return false;
        }
        return memcmp(reply, payload, length) == 0;
    };
    const auto payload_length = strlen(MINIOS_LAB_IPV6_NAT_T_IPV6_PAYLOAD);
    if (!roundtrip(MINIOS_LAB_IPV6_NAT_T_IPV6_PAYLOAD, payload_length)) {
        return fail(16);
    }
    uint8_t buffer[64]{};
    if (recvfrom(mapping_subscriber, buffer, sizeof(buffer), MSG_DONTWAIT, nullptr, nullptr) >= 0 || errno != EAGAIN) {
        return fail(17);
    }
    if (recv(pfkey_fd, pf_reply, sizeof(pf_reply), MSG_DONTWAIT) >= 0 || errno != EAGAIN) {
        return fail(18);
    }
    const auto mapping_length = strlen(MINIOS_LAB_IPV6_NAT_T_MAPPING_PAYLOAD);
    if (!roundtrip(MINIOS_LAB_IPV6_NAT_T_MAPPING_PAYLOAD, mapping_length)) {
        return fail(19);
    }
    uint8_t netlink_reply[128]{};
    ssize_t mapping_received = 0;
    if (!nl_wait(mapping_subscriber, netlink_reply, sizeof(netlink_reply), MINIOS_LAB_IPV6_NL_WAIT_MS,
                 mapping_received)) {
        return fail(20);
    }
    if (mapping_received != static_cast<ssize_t>(sizeof(LabNetlinkHeader) + sizeof(LabXfrmUserMapping))) {
        return fail(21);
    }
    LabNetlinkHeader mapping_header{};
    memcpy(&mapping_header, netlink_reply, sizeof(mapping_header));
    if (mapping_header.type != MINIOS_LAB_IPV6_NL_MSG_MAPPING) {
        return fail(21);
    }
    if (mapping_header.sequence != 0) {
        return fail(21);
    }
    if (mapping_header.pid != 0) {
        return fail(21);
    }
    if (mapping_header.length != static_cast<uint32_t>(mapping_received)) {
        return fail(21);
    }
    LabXfrmUserMapping mapping{};
    memcpy(&mapping, netlink_reply + sizeof(LabNetlinkHeader), sizeof(mapping));
    if (memcmp(mapping.id.daddr, MINIOS_LAB_IPV6_NL_LOCAL_ADDR, 16) != 0) {
        return fail(22);
    }
    if (ntohl(mapping.id.spi) != MINIOS_LAB_IPV6_NL_ESP_SPI) {
        return fail(22);
    }
    if (mapping.id.family != MINIOS_LAB_IPV6_NL_AF_INET6 || mapping.id.proto != MINIOS_LAB_IPV6_NL_PROTO_ESP) {
        return fail(22);
    }
    if (mapping.reqid != 0) {
        return fail(22);
    }
    if (memcmp(mapping.old_saddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, 16) != 0 ||
        memcmp(mapping.new_saddr, MINIOS_LAB_IPV6_NL_PEER_ADDR, 16) != 0) {
        return fail(22);
    }
    if (ntohs(mapping.old_sport) != MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT ||
        ntohs(mapping.new_sport) != MINIOS_LAB_IPV6_NAT_T_MAPPING_PORT) {
        return fail(22);
    }
    pf_received = 0;
    if (!pf_wait(pfkey_fd, pf_reply, sizeof(pf_reply), pf_received)) {
        return fail(23);
    }
    const auto expected_pf_mapping_bytes =
        static_cast<ssize_t>(MINIOS_LAB_IPV6_PFKEY_BASE_LEN_BYTES + sizeof(LabPfkeySa) +
                             2 * sizeof(LabPfkeyAddressWithSockaddr) + 2 * MINIOS_LAB_IPV6_PFKEY_NAT_T_PORT_EXT_BYTES);
    if (pf_received != expected_pf_mapping_bytes) {
        return fail(24);
    }
    LabPfkeyHeader pf_mapping_header{};
    memcpy(&pf_mapping_header, pf_reply, sizeof(pf_mapping_header));
    if (pf_mapping_header.version != MINIOS_LAB_IPV6_PFKEY_VERSION_V2) {
        return fail(24);
    }
    if (pf_mapping_header.type != MINIOS_LAB_IPV6_PFKEY_NAT_T_NEW_MAPPING) {
        return fail(24);
    }
    if (pf_mapping_header.errno_code != 0 || pf_mapping_header.satype != MINIOS_LAB_IPV6_PFKEY_SATYPE_ESP) {
        return fail(24);
    }
    if (pf_mapping_header.reserved != 0) {
        return fail(24);
    }
    if (pf_mapping_header.sequence != 0 || pf_mapping_header.pid != 0) {
        return fail(24);
    }
    if (static_cast<ssize_t>(pf_mapping_header.length * MINIOS_LAB_IPV6_PFKEY_EXT_ALIGN) != pf_received) {
        return fail(24);
    }
    const uint8_t* data = nullptr;
    size_t data_length = 0;
    if (!pf_find_extension(pf_reply, static_cast<size_t>(pf_received), MINIOS_LAB_IPV6_PFKEY_EXT_SA, data,
                           data_length) ||
        data_length != sizeof(LabPfkeySa)) {
        return fail(25);
    }
    LabPfkeySa mapping_sa{};
    memcpy(&mapping_sa, data, sizeof(mapping_sa));
    if (mapping_sa.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_SA || mapping_sa.length != 2) {
        return fail(25);
    }
    if (ntohl(mapping_sa.spi) != MINIOS_LAB_IPV6_NL_ESP_SPI) {
        return fail(25);
    }
    if (!pf_find_extension(pf_reply, static_cast<size_t>(pf_received), MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_SRC, data,
                           data_length) ||
        data_length != sizeof(LabPfkeyAddressWithSockaddr)) {
        return fail(26);
    }
    LabPfkeyAddressWithSockaddr old_address{};
    memcpy(&old_address, data, sizeof(old_address));
    if (old_address.socket.family != MINIOS_LAB_IPV6_PFKEY_AF_INET6 ||
        memcmp(old_address.socket.address, MINIOS_LAB_IPV6_NL_PEER_ADDR, 16) != 0) {
        return fail(26);
    }
    if (!pf_find_extension(pf_reply, static_cast<size_t>(pf_received), MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_SPORT, data,
                           data_length) ||
        data_length != MINIOS_LAB_IPV6_PFKEY_NAT_T_PORT_EXT_BYTES) {
        return fail(27);
    }
    LabPfkeyNatTPort old_port{};
    memcpy(&old_port, data, sizeof(old_port));
    if (old_port.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_SPORT ||
        ntohs(old_port.port) != MINIOS_LAB_IPV6_NAT_T_ENCAP_PORT) {
        return fail(27);
    }
    if (!pf_find_extension(pf_reply, static_cast<size_t>(pf_received), MINIOS_LAB_IPV6_PFKEY_EXT_ADDRESS_DST, data,
                           data_length) ||
        data_length != sizeof(LabPfkeyAddressWithSockaddr)) {
        return fail(28);
    }
    LabPfkeyAddressWithSockaddr new_address{};
    memcpy(&new_address, data, sizeof(new_address));
    if (new_address.socket.family != MINIOS_LAB_IPV6_PFKEY_AF_INET6 ||
        memcmp(new_address.socket.address, MINIOS_LAB_IPV6_NL_PEER_ADDR, 16) != 0) {
        return fail(28);
    }
    if (!pf_find_extension(pf_reply, static_cast<size_t>(pf_received), MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_DPORT, data,
                           data_length) ||
        data_length != MINIOS_LAB_IPV6_PFKEY_NAT_T_PORT_EXT_BYTES) {
        return fail(29);
    }
    LabPfkeyNatTPort new_port{};
    memcpy(&new_port, data, sizeof(new_port));
    if (new_port.ext_type != MINIOS_LAB_IPV6_PFKEY_EXT_NAT_T_DPORT ||
        ntohs(new_port.port) != MINIOS_LAB_IPV6_NAT_T_MAPPING_PORT) {
        return fail(29);
    }
    if (!roundtrip(MINIOS_LAB_IPV6_NAT_T_MAPPING_PAYLOAD, mapping_length)) {
        return fail(30);
    }
    if (recvfrom(mapping_subscriber, buffer, sizeof(buffer), MSG_DONTWAIT, nullptr, nullptr) >= 0 || errno != EAGAIN) {
        return fail(31);
    }
    if (recv(pfkey_fd, pf_reply, sizeof(pf_reply), MSG_DONTWAIT) >= 0 || errno != EAGAIN) {
        return fail(32);
    }
    if (!nl_reset(message, MINIOS_LAB_IPV6_NL_MSG_FLUSHSA,
                  MINIOS_LAB_IPV6_NL_FLAG_REQUEST | MINIOS_LAB_IPV6_NL_FLAG_ACK, 5) ||
        !nl_append(message, &flush_proto, 1)) {
        return fail(33);
    }
    nl_finish(message);
    if (!nl_send(fd, message.bytes, message.length) || !nl_expect_ack(fd, 5, 0)) {
        return fail(34);
    }
    close(pfkey_fd);
    close(mapping_subscriber);
    close(client);
    close(encap_socket);
    close(fd);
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
    const auto external_result = external();
    if (external_result) {
        return 40 + external_result;
    }
    const auto extension_result = extensions();
    if (extension_result) {
        return 45 + extension_result;
    }
    if (running_minios()) {
        const auto netlink_result = netlink_xfrm_checks();
        if (netlink_result) {
            return 100 + netlink_result;
        }
        const auto pfkey_result = pfkey_checks();
        if (pfkey_result) {
            return 140 + pfkey_result;
        }
        const auto nat_t_result = nat_t_checks();
        if (nat_t_result) {
            return 180 + nat_t_result;
        }
        const auto nat_t_ipv6_result = nat_t_ipv6_checks();
        if (nat_t_ipv6_result) {
            return 190 + nat_t_ipv6_result;
        }
        const auto nat_keepalive_result = nat_keepalive_checks();
        if (nat_keepalive_result) {
            return 200 + nat_keepalive_result;
        }
    }
    const auto fragment_result = fragments();
    if (fragment_result) {
        return 50 + fragment_result;
    }
    const auto multicast_result = multicast();
    if (multicast_result) {
        return 120 + multicast_result;
    }
    const auto slaac_result = slaac();
    if (slaac_result) {
        return 60 + slaac_result;
    }
    const auto aging_result = aging();
    if (aging_result) {
        return 80 + aging_result;
    }
    return report("ipv6-ok\n");
}
}  // namespace ipv6_tests
