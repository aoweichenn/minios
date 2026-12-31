#include <arch/ecall.hpp>
#include <fs/pipe.hpp>
#include <mm/page.hpp>
#include <net/detail/transport.hpp>
#include <net/net.hpp>
#include <net/netlink_xfrm.hpp>
#include <net/pfkey.hpp>
#include <net/unix_socket.hpp>
#include <proc/detail/linux_io.hpp>
#include <proc/detail/linux_socket.hpp>
#include <proc/detail/linux_threads.hpp>
#include <proc/syscall.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace proc::linux_abi::detail {
namespace {
constexpr u64 MINIOS_PROC_LINUX_BIND_NUMBER = 200;
constexpr u64 MINIOS_PROC_LINUX_LISTEN_NUMBER = 201;
constexpr u64 MINIOS_PROC_LINUX_ACCEPT_NUMBER = 202;
constexpr u64 MINIOS_PROC_LINUX_CONNECT_NUMBER = 203;
constexpr u64 MINIOS_PROC_LINUX_GETSOCKNAME_NUMBER = 204;
constexpr u64 MINIOS_PROC_LINUX_GETPEERNAME_NUMBER = 205;
constexpr u64 MINIOS_PROC_LINUX_SENDTO_NUMBER = 206;
constexpr u64 MINIOS_PROC_LINUX_RECVFROM_NUMBER = 207;
constexpr u64 MINIOS_PROC_LINUX_SETSOCKOPT_NUMBER = 208;
constexpr u64 MINIOS_PROC_LINUX_GETSOCKOPT_NUMBER = 209;
constexpr i64 MINIOS_PROC_SOCKET_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_SOCKET_EINTR_CODE = -4;
constexpr i64 MINIOS_PROC_SOCKET_EAGAIN_CODE = -11;
constexpr i64 MINIOS_PROC_SOCKET_EPIPE_CODE = -32;
constexpr i64 MINIOS_PROC_SOCKET_ENODEV_CODE = -19;
constexpr i64 MINIOS_PROC_SOCKET_ENOTSOCK_CODE = -88;
constexpr i64 MINIOS_PROC_SOCKET_EDESTADDRREQ_CODE = -89;
constexpr i64 MINIOS_PROC_SOCKET_EMSGSIZE_CODE = -90;
constexpr i64 MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE = -92;
constexpr i64 MINIOS_PROC_SOCKET_EPROTONOSUPPORT_CODE = -93;
constexpr i64 MINIOS_PROC_SOCKET_ESOCKTNOSUPPORT_CODE = -94;
constexpr i64 MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE = -95;
constexpr i64 MINIOS_PROC_SOCKET_EAFNOSUPPORT_CODE = -97;
constexpr i64 MINIOS_PROC_SOCKET_EADDRINUSE_CODE = -98;
constexpr i64 MINIOS_PROC_SOCKET_EADDRNOTAVAIL_CODE = -99;
constexpr i64 MINIOS_PROC_SOCKET_EISCONN_CODE = -106;
constexpr i64 MINIOS_PROC_SOCKET_ENOTCONN_CODE = -107;
constexpr i64 MINIOS_PROC_SOCKET_ECONNREFUSED_CODE = -111;
constexpr i64 MINIOS_PROC_SOCKET_ECONNRESET_CODE = -104;
constexpr i64 MINIOS_PROC_SOCKET_ETIMEDOUT_CODE = -110;
constexpr i64 MINIOS_PROC_SOCKET_EALREADY_CODE = -114;
constexpr i64 MINIOS_PROC_SOCKET_EINPROGRESS_CODE = -115;
constexpr i64 MINIOS_PROC_SOCKET_ECONNABORTED_CODE = -103;
constexpr i64 MINIOS_PROC_SOCKET_ENOBUFS_CODE = -105;
constexpr u16 MINIOS_PROC_SOCKET_UNIX_FAMILY = 1;
constexpr u16 MINIOS_PROC_SOCKET_IPV4_FAMILY = 2;
constexpr u16 MINIOS_PROC_SOCKET_IPV6_FAMILY = 10;
constexpr u16 MINIOS_PROC_SOCKET_NETLINK_FAMILY = 16;
constexpr u64 MINIOS_PROC_SOCKET_RAW_DGRAM_TYPE = 3;
constexpr u64 MINIOS_PROC_SOCKET_NETLINK_OPTION_LEVEL = 270;
constexpr u64 MINIOS_PROC_SOCKET_NETLINK_ERROR_OPTION = 4;
constexpr usize MINIOS_PROC_SOCKET_NETLINK_ADDRESS_BYTES = 12;
constexpr usize MINIOS_PROC_SOCKET_ADDRESS6_BYTES = 28;
constexpr usize MINIOS_PROC_SOCKET_UNIX_ADDRESS_BYTES = 110;
constexpr usize MINIOS_PROC_SOCKET_UNIX_PATH_BYTES = 108;
constexpr usize MINIOS_PROC_SOCKET_UNIX_PATH_OFFSET = 2;
constexpr u64 MINIOS_PROC_SOCKET_NONBLOCK_FLAG = 0x800;
constexpr u64 MINIOS_PROC_SOCKET_OPEN_FLAGS = MINIOS_PROC_SOCKET_NONBLOCK_FLAG | MINIOS_PROC_LINUX_CLOEXEC_FLAG;
constexpr u64 MINIOS_PROC_SOCKET_DONTWAIT_FLAG = 0x40;
constexpr u64 MINIOS_PROC_SOCKET_NOSIGNAL_FLAG = 0x4000;
constexpr u64 MINIOS_PROC_SOCKET_OPTION_LEVEL = 1;
constexpr u64 MINIOS_PROC_SOCKET_REUSE_OPTION = 2;
constexpr u64 MINIOS_PROC_SOCKET_ERROR_OPTION = 4;
constexpr u64 MINIOS_PROC_SOCKET_MARK_OPTION = 36;
constexpr u64 MINIOS_PROC_SOCKET_UDP_OPTION_LEVEL = 17;
constexpr u64 MINIOS_PROC_SOCKET_UDP_ENCAP_OPTION = 100;
constexpr u64 MINIOS_PROC_SOCKET_CAP_NET_ADMIN = 1ULL << 12;
constexpr u64 MINIOS_PROC_SOCKET_CONNECT_TICKS = 500;
constexpr u64 MINIOS_PROC_SOCKET_TYPE_OPTION = 3;
constexpr u64 MINIOS_PROC_SOCKET_LISTEN_OPTION = 30;
constexpr u64 MINIOS_PROC_SOCKET_IPV6_OPTION_LEVEL = 41;
constexpr u64 MINIOS_PROC_SOCKET_IPV6_MULTICAST_IF_OPTION = 17;
constexpr u64 MINIOS_PROC_SOCKET_IPV6_MULTICAST_HOPS_OPTION = 18;
constexpr u64 MINIOS_PROC_SOCKET_IPV6_MULTICAST_LOOP_OPTION = 19;
constexpr u64 MINIOS_PROC_SOCKET_IPV6_JOIN_GROUP_OPTION = 20;
constexpr u64 MINIOS_PROC_SOCKET_IPV6_LEAVE_GROUP_OPTION = 21;
constexpr u64 MINIOS_PROC_SOCKET_MCAST_BLOCK_SOURCE_OPTION = 43;
constexpr u64 MINIOS_PROC_SOCKET_MCAST_UNBLOCK_SOURCE_OPTION = 44;
constexpr u64 MINIOS_PROC_SOCKET_MCAST_JOIN_SOURCE_GROUP_OPTION = 46;
constexpr u64 MINIOS_PROC_SOCKET_MCAST_LEAVE_SOURCE_GROUP_OPTION = 47;
constexpr u64 MINIOS_PROC_SOCKET_MCAST_MSFILTER_OPTION = 48;
constexpr usize MINIOS_PROC_SOCKET_GROUP_FILTER_HEADER_BYTES = 144;
constexpr usize MINIOS_PROC_SOCKET_GROUP_FILTER_SOURCE_BYTES = 128;
constexpr usize MINIOS_PROC_SOCKET_GROUP_SOURCE_REQUEST_BYTES = 264;
constexpr usize MINIOS_PROC_SOCKET_STORAGE_GROUP_OFFSET = 8;
constexpr usize MINIOS_PROC_SOCKET_STORAGE_ADDRESS_OFFSET = 8;
constexpr usize MINIOS_PROC_SOCKET_IPV6_MREQ_BYTES = 20;
constexpr u64 MINIOS_PROC_SOCKET_SHUT_BOTH = 2;
constexpr u64 MINIOS_PROC_SOCKET_SHUT_WRITE = 1;
constexpr usize MINIOS_PROC_SOCKET_DATAGRAM_BYTES = 1472;  // 1500 字节 MTU 扣除 IPv4 和 UDP 首部。
struct Address {
    u16 family;
    u16 port;
    u32 ip;
    u8 padding[8];
};
static_assert(sizeof(Address) == 16);
struct Address6 {
    u16 family;
    u16 port;
    u32 flowinfo;
    u8 address[16];
    u32 scope_id;
};
static_assert(sizeof(Address6) == MINIOS_PROC_SOCKET_ADDRESS6_BYTES);
struct GroupSourceRequest {
    u32 interface_index;
    u32 reserved;
    u8 group[128];
    u8 source[128];
};
static_assert(sizeof(GroupSourceRequest) == MINIOS_PROC_SOCKET_GROUP_SOURCE_REQUEST_BYTES);

struct Ipv6MulticastRequest {
    u8 group[net::MINIOS_NET_SOCKET_IPV6_ADDR_BYTES];
    u32 ifindex;
};
static_assert(sizeof(Ipv6MulticastRequest) == MINIOS_PROC_SOCKET_IPV6_MREQ_BYTES);

struct UnixAddress {
    u16 family;
    char path[MINIOS_PROC_SOCKET_UNIX_PATH_BYTES];
};
static_assert(sizeof(UnixAddress) == MINIOS_PROC_SOCKET_UNIX_ADDRESS_BYTES);

struct NetlinkAddress {
    u16 family;
    u16 pad;
    u32 pid;
    u32 groups;
};
static_assert(sizeof(NetlinkAddress) == MINIOS_PROC_SOCKET_NETLINK_ADDRESS_BYTES);

i64 unix_error_code(net::unix_socket::Error error) {
    return static_cast<i64>(error);
}

i64 parse_unix_address(vaddr_t src, u32 length, UnixAddress& out) {
    if (length < MINIOS_PROC_SOCKET_UNIX_PATH_OFFSET || length > sizeof(UnixAddress)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    UnixAddress address{};
    if (!syscall::copy_from_user(&address, src, length)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (address.family != MINIOS_PROC_SOCKET_UNIX_FAMILY) {
        return MINIOS_PROC_SOCKET_EAFNOSUPPORT_CODE;
    }
    usize path_bytes = length - MINIOS_PROC_SOCKET_UNIX_PATH_OFFSET;
    if (path_bytes > MINIOS_PROC_SOCKET_UNIX_PATH_BYTES) {
        path_bytes = MINIOS_PROC_SOCKET_UNIX_PATH_BYTES;
    }
    usize actual = 0;
    while (actual < path_bytes && address.path[actual] != '\0') {
        ++actual;
    }
    if (!actual) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (actual >= MINIOS_PROC_SOCKET_UNIX_PATH_BYTES) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    out = address;
    out.path[actual] = '\0';
    return static_cast<i64>(actual);
}

i64 parse_netlink_address(vaddr_t src, u64 length, u32& pid, u32& groups) {
    if (length < sizeof(NetlinkAddress)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    NetlinkAddress address{};
    if (!syscall::copy_from_user(&address, src, sizeof(address))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (address.family != MINIOS_PROC_SOCKET_NETLINK_FAMILY) {
        return MINIOS_PROC_SOCKET_EAFNOSUPPORT_CODE;
    }
    if (address.pad != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    pid = address.pid;
    groups = address.groups;
    return 0;
}

i64 store_netlink_address(vaddr_t dst, vaddr_t length, u32 pid, u32 groups) {
    if (!dst || !length) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    i32 size = 0;
    if (!syscall::copy_from_user(&size, length, sizeof(size))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (size < 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    NetlinkAddress address{};
    address.family = MINIOS_PROC_SOCKET_NETLINK_FAMILY;
    address.pid = pid;
    address.groups = groups;
    auto capacity = static_cast<usize>(size);
    if (capacity > sizeof(address)) {
        capacity = sizeof(address);
    }
    if (capacity && !syscall::copy_to_present_user(dst, &address, capacity)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    const u32 stored_length = sizeof(address);
    if (!syscall::copy_to_present_user(length, &stored_length, sizeof(stored_length))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return 0;
}

i64 prepare_unix_output(vaddr_t dst, vaddr_t length, bool optional) {
    if (!dst && !length) {
        if (optional) {
            return 0;
        }
    }
    if (!dst || !length) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    i32 size = 0;
    if (!syscall::copy_from_user(&size, length, sizeof(size))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (size < 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!syscall::prepare_user_write(length, sizeof(size))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    auto capacity = static_cast<usize>(size);
    if (capacity > sizeof(UnixAddress)) {
        capacity = sizeof(UnixAddress);
    }
    if (capacity && !syscall::prepare_user_write(dst, capacity)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return 0;
}

i64 store_unix_output(vaddr_t dst, vaddr_t length, const char* path, usize path_length) {
    if (!dst || !length) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    i32 size = 0;
    if (!syscall::copy_from_user(&size, length, sizeof(size))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (size < 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    UnixAddress address{};
    address.family = MINIOS_PROC_SOCKET_UNIX_FAMILY;
    usize actual = path_length;
    if (actual > MINIOS_PROC_SOCKET_UNIX_PATH_BYTES - 1) {
        actual = MINIOS_PROC_SOCKET_UNIX_PATH_BYTES - 1;
    }
    if (actual) {
        memcpy(address.path, path, actual);
    }
    usize address_length = MINIOS_PROC_SOCKET_UNIX_PATH_OFFSET;
    if (actual) {
        address_length += actual + 1;
    }
    auto capacity = static_cast<usize>(size);
    if (capacity > sizeof(UnixAddress)) {
        capacity = sizeof(UnixAddress);
    }
    if (capacity && !syscall::copy_to_present_user(dst, &address, capacity)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    i32 stored_length = static_cast<i32>(address_length);
    if (!syscall::copy_to_present_user(length, &stored_length, sizeof(stored_length))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return 0;
}

i64 multicast_result_code(net::MulticastOptionResult result) {
    switch (result) {
        case net::MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_OK: {
            return 0;
        }
        case net::MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_INVALID: {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        case net::MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_NO_DEVICE: {
            return MINIOS_PROC_SOCKET_ENODEV_CODE;
        }
        case net::MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_IN_USE: {
            return MINIOS_PROC_SOCKET_EADDRINUSE_CODE;
        }
        case net::MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_ADDRESS_NOT_AVAILABLE: {
            return MINIOS_PROC_SOCKET_EADDRNOTAVAIL_CODE;
        }
        case net::MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_RESOURCE: {
            return MINIOS_PROC_SOCKET_ENOBUFS_CODE;
        }
        case net::MulticastOptionResult::MINIOS_NET_MULTICAST_RESULT_UNSUPPORTED: {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
    }
    return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
}

bool ipv6_multicast_option(u64 option, net::Ipv6MulticastOption& mapped) {
    switch (option) {
        case MINIOS_PROC_SOCKET_IPV6_MULTICAST_IF_OPTION: {
            mapped = net::Ipv6MulticastOption::MINIOS_NET_IPV6_MULTICAST_OPTION_INTERFACE;
            return true;
        }
        case MINIOS_PROC_SOCKET_IPV6_MULTICAST_HOPS_OPTION: {
            mapped = net::Ipv6MulticastOption::MINIOS_NET_IPV6_MULTICAST_OPTION_HOPS;
            return true;
        }
        case MINIOS_PROC_SOCKET_IPV6_MULTICAST_LOOP_OPTION: {
            mapped = net::Ipv6MulticastOption::MINIOS_NET_IPV6_MULTICAST_OPTION_LOOP;
            return true;
        }
        default: {
            return false;
        }
    }
}

i64 address_in(vaddr_t src, u32 len, net::SockAddr& result) {
    if (len < sizeof(u16) || len > 128) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    u16 family = 0;
    if (!syscall::copy_from_user(&family, src, sizeof(family))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (family == MINIOS_PROC_SOCKET_IPV4_FAMILY) {
        if (len < sizeof(Address)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        Address addr{};
        if (!syscall::copy_from_user(&addr, src, sizeof(addr))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        result = {net::ntohl(addr.ip), net::ntohs(addr.port), net::MINIOS_NET_SOCKET_FAMILY_IPV4};
        return 0;
    }
    if (family != MINIOS_PROC_SOCKET_IPV6_FAMILY) {
        return MINIOS_PROC_SOCKET_EAFNOSUPPORT_CODE;
    }
    if (len < sizeof(Address6)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    Address6 addr{};
    if (!syscall::copy_from_user(&addr, src, sizeof(addr))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    net::SockAddr parsed{};
    net::sockaddr_fill_ipv6(parsed, addr.address);
    parsed.port = net::ntohs(addr.port);
    result = parsed;
    return 0;
}

class OutputAddress {
public:
    i64 prepare(vaddr_t dst, vaddr_t length, bool optional = false) {
        if (!dst && optional) {
            return 0;
        }
        i32 size = 0;
        const auto loaded = syscall::copy_from_user(&size, length, sizeof(size));
        if (!loaded) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (size < 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        this->capacity_ = static_cast<usize>(size);
        if (this->capacity_ > sizeof(Address6)) {
            this->capacity_ = sizeof(Address6);
        }
        const auto valid = syscall::prepare_user_write(length, sizeof(size));
        if (!valid) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (this->capacity_) {
            const auto prepared = syscall::prepare_user_write(dst, this->capacity_);
            if (!prepared) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
        }
        this->dst_ = dst;
        this->length_ = length;
        return 0;
    }

    i64 store(net::SockAddr endpoint) const {
        if (!this->length_) {
            return 0;
        }
        if (endpoint.family == net::MINIOS_NET_SOCKET_FAMILY_IPV6) {
            Address6 addr{};
            addr.family = MINIOS_PROC_SOCKET_IPV6_FAMILY;
            addr.port = net::htons(endpoint.port);
            if (net::sockaddr_is_ipv6_loopback(endpoint)) {
                addr.address[net::MINIOS_NET_SOCKET_IPV6_ADDR_BYTES - 1] = 1;
            } else {
                memcpy(addr.address, endpoint.ipv6, net::MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
            }
            if (this->capacity_) {
                const auto ok = syscall::copy_to_present_user(this->dst_, &addr, this->capacity_);
                if (!ok) {
                    return MINIOS_PROC_LINUX_EFAULT_CODE;
                }
            }
            const u32 len = sizeof(addr);
            const auto copied = syscall::copy_to_present_user(this->length_, &len, sizeof(len));
            if (!copied) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            return 0;
        }
        const Address addr{MINIOS_PROC_SOCKET_IPV4_FAMILY, net::htons(endpoint.port), net::htonl(endpoint.ip), {}};
        if (this->capacity_) {
            const auto ok = syscall::copy_to_present_user(this->dst_, &addr, this->capacity_);
            if (!ok) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
        }
        const u32 len = sizeof(addr);
        const auto copied = syscall::copy_to_present_user(this->length_, &len, sizeof(len));
        if (!copied) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return 0;
    }

private:
    vaddr_t dst_ = 0;
    vaddr_t length_ = 0;
    usize capacity_ = 0;
};

i64 install(FileRef& file, u64 flags) {
    if (!file) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    file->flags |= flags & MINIOS_PROC_SOCKET_NONBLOCK_FLAG;
    auto& table = *sched::current()->fd_table;
    const auto fd = table.alloc_fd_from(file.get(), 0, flags & MINIOS_PROC_LINUX_CLOEXEC_FLAG);
    if (fd >= 0) {
        (void)file.release();
    }
    return fd;
}

i64 create_socket(u64 family, u64 flags, u64 protocol) {
    if (family == MINIOS_PROC_SOCKET_NETLINK_FAMILY) {
        const auto type = flags & ~MINIOS_PROC_SOCKET_OPEN_FLAGS;
        if (type != net::MINIOS_NET_SOCKET_DGRAM_TYPE && type != MINIOS_PROC_SOCKET_RAW_DGRAM_TYPE) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (protocol != 0 && protocol != net::netlink_xfrm::MINIOS_NET_NETLINK_XFRM_PROTOCOL) {
            return MINIOS_PROC_SOCKET_EPROTONOSUPPORT_CODE;
        }
        const auto effective_protocol =
            protocol ? protocol : static_cast<u64>(net::netlink_xfrm::MINIOS_NET_NETLINK_XFRM_PROTOCOL);
        FileRef file(net::netlink_xfrm::create(static_cast<usize>(effective_protocol)));
        if (!file) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        return install(file, flags);
    }
    if (family == static_cast<u64>(net::pfkey::MINIOS_NET_PFKEY_SOCKET_FAMILY)) {
        const auto type = flags & ~MINIOS_PROC_SOCKET_OPEN_FLAGS;
        if (type != static_cast<u64>(net::pfkey::MINIOS_NET_PFKEY_SOCKET_RAW_TYPE)) {
            return MINIOS_PROC_SOCKET_ESOCKTNOSUPPORT_CODE;
        }
        if (protocol != net::pfkey::MINIOS_NET_PFKEY_SOCKET_PROTOCOL) {
            return MINIOS_PROC_SOCKET_EPROTONOSUPPORT_CODE;
        }
        i64 error = 0;
        FileRef file(net::pfkey::create(static_cast<usize>(protocol), error));
        if (!file) {
            return error ? error : MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        return install(file, flags);
    }
    if (family == MINIOS_PROC_SOCKET_UNIX_FAMILY) {
        const auto type = flags & ~MINIOS_PROC_SOCKET_OPEN_FLAGS;
        if (type != net::MINIOS_NET_SOCKET_STREAM_TYPE) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (protocol != 0) {
            return MINIOS_PROC_SOCKET_EPROTONOSUPPORT_CODE;
        }
        FileRef file(net::unix_socket::create_stream());
        return install(file, flags);
    }
    if (family != MINIOS_PROC_SOCKET_IPV4_FAMILY && family != MINIOS_PROC_SOCKET_IPV6_FAMILY) {
        return MINIOS_PROC_SOCKET_EAFNOSUPPORT_CODE;
    }
    const auto type = flags & ~MINIOS_PROC_SOCKET_OPEN_FLAGS;
    if (type != net::MINIOS_NET_SOCKET_STREAM_TYPE && type != net::MINIOS_NET_SOCKET_DGRAM_TYPE) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto expected = type == net::MINIOS_NET_SOCKET_STREAM_TYPE ? net::transport::MINIOS_NET_SOCKET_TCP_PROTOCOL
                                                                     : net::transport::MINIOS_NET_SOCKET_UDP_PROTOCOL;
    if (protocol && protocol != expected) {
        return MINIOS_PROC_SOCKET_EPROTONOSUPPORT_CODE;
    }
    const auto net_family = family == MINIOS_PROC_SOCKET_IPV6_FAMILY ? net::MINIOS_NET_SOCKET_FAMILY_IPV6
                                                                     : net::MINIOS_NET_SOCKET_FAMILY_IPV4;
    FileRef file(net::sock_create_family(static_cast<i32>(type), net_family));
    return install(file, flags);
}

bool nonblocking(const fs::File& file, u64 flags) {
    return (file.flags & MINIOS_PROC_SOCKET_NONBLOCK_FLAG) || (flags & MINIOS_PROC_SOCKET_DONTWAIT_FLAG);
}

i64 accept_socket(fs::File& file, vaddr_t dst, vaddr_t len, u64 flags) {
    if (flags & ~MINIOS_PROC_SOCKET_OPEN_FLAGS) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (net::netlink_xfrm::is(file) || net::pfkey::is(file)) {
        return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
    }
    if (net::unix_socket::is_unix(file)) {
        const auto prepared = prepare_unix_output(dst, len, true);
        if (prepared) {
            return prepared;
        }
        fs::File* stream = nullptr;
        const auto status = net::unix_socket::accept(file, nonblocking(file, 0), stream);
        switch (status) {
            case net::AcceptStatus::MINIOS_NET_ACCEPT_AGAIN_STATUS: {
                return MINIOS_PROC_SOCKET_EAGAIN_CODE;
            }
            case net::AcceptStatus::MINIOS_NET_ACCEPT_ABORTED_STATUS: {
                return MINIOS_PROC_SOCKET_ECONNABORTED_CODE;
            }
            case net::AcceptStatus::MINIOS_NET_ACCEPT_INTERRUPTED_STATUS: {
                return MINIOS_PROC_SOCKET_EINTR_CODE;
            }
            case net::AcceptStatus::MINIOS_NET_ACCEPT_NOMEMORY_STATUS: {
                return MINIOS_PROC_LINUX_ENOMEM_CODE;
            }
            case net::AcceptStatus::MINIOS_NET_ACCEPT_INVALID_STATUS: {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            case net::AcceptStatus::MINIOS_NET_ACCEPT_READY_STATUS: {
                break;
            }
        }
        FileRef child(stream);
        if (dst || len) {
            const auto saved = store_unix_output(dst, len, "", 0);
            if (saved) {
                return saved;
            }
        }
        return install(child, flags);
    }
    OutputAddress address;
    const auto error = address.prepare(dst, len, true);
    if (error) {
        return error;
    }
    fs::File* stream = nullptr;
    const auto status = net::accept_stream(file, nonblocking(file, 0), stream);
    switch (status) {
        case net::AcceptStatus::MINIOS_NET_ACCEPT_AGAIN_STATUS: {
            return MINIOS_PROC_SOCKET_EAGAIN_CODE;
        }
        case net::AcceptStatus::MINIOS_NET_ACCEPT_ABORTED_STATUS: {
            return MINIOS_PROC_SOCKET_ECONNABORTED_CODE;
        }
        case net::AcceptStatus::MINIOS_NET_ACCEPT_INTERRUPTED_STATUS: {
            return MINIOS_PROC_SOCKET_EINTR_CODE;
        }
        case net::AcceptStatus::MINIOS_NET_ACCEPT_NOMEMORY_STATUS: {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        case net::AcceptStatus::MINIOS_NET_ACCEPT_INVALID_STATUS: {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        case net::AcceptStatus::MINIOS_NET_ACCEPT_READY_STATUS: {
            break;
        }
    }
    FileRef child(stream);
    const auto saved = address.store(net::socket_info(*child).peer);
    if (saved) {
        return saved;
    }
    return install(child, flags);
}

i64 socket_error(net::SocketError error) {
    using enum net::SocketError;
    switch (error) {
        case MINIOS_NET_SOCKET_ERROR_NONE: {
            return 0;
        }
        case MINIOS_NET_SOCKET_ERROR_REFUSED: {
            return MINIOS_PROC_SOCKET_ECONNREFUSED_CODE;
        }
        case MINIOS_NET_SOCKET_ERROR_RESET: {
            return MINIOS_PROC_SOCKET_ECONNRESET_CODE;
        }
        case MINIOS_NET_SOCKET_ERROR_TIMEOUT: {
            return MINIOS_PROC_SOCKET_ETIMEDOUT_CODE;
        }
        case MINIOS_NET_SOCKET_ERROR_RESOURCE: {
            return MINIOS_PROC_SOCKET_ENOBUFS_CODE;
        }
    }
    return MINIOS_PROC_LINUX_EINVAL_CODE;
}

i64 endpoint(fs::File& file, u64 op, vaddr_t src, u64 length) {
    if (net::pfkey::is(file)) {
        return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
    }
    if (net::netlink_xfrm::is(file)) {
        if (op != MINIOS_PROC_LINUX_BIND_NUMBER) {
            return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
        }
        u32 pid = 0;
        u32 groups = 0;
        const auto parsed = parse_netlink_address(src, length, pid, groups);
        if (parsed) {
            return parsed;
        }
        return net::netlink_xfrm::bind(file, pid, groups);
    }
    if (net::unix_socket::is_unix(file)) {
        UnixAddress address{};
        const auto parsed = parse_unix_address(src, static_cast<u32>(length), address);
        if (parsed < 0) {
            return parsed;
        }
        const auto path_length = static_cast<usize>(parsed);
        if (op == MINIOS_PROC_LINUX_BIND_NUMBER) {
            return unix_error_code(net::unix_socket::bind(file, address.path, path_length));
        }
        const auto state = net::unix_socket::info(file);
        if (state.connected) {
            return MINIOS_PROC_SOCKET_EISCONN_CODE;
        }
        if (state.connecting) {
            return MINIOS_PROC_SOCKET_EALREADY_CODE;
        }
        return unix_error_code(net::unix_socket::connect(file, address.path, path_length));
    }
    net::SockAddr addr{};
    const auto error = address_in(src, length, addr);
    if (error) {
        return error;
    }
    const auto state = net::socket_info(file);
    if (addr.family != state.local.family) {
        return MINIOS_PROC_SOCKET_EAFNOSUPPORT_CODE;
    }
    if (op == MINIOS_PROC_LINUX_BIND_NUMBER) {
        if (state.local.port) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (addr.family == net::MINIOS_NET_SOCKET_FAMILY_IPV4) {
            if (addr.ip && addr.ip != net::MINIOS_NET_IPV4_LOCAL_ADDR) {
                if (addr.ip != net::MINIOS_NET_IPV4_LOOPBACK_ADDR) {
                    return MINIOS_PROC_SOCKET_EADDRNOTAVAIL_CODE;
                }
            }
        }
        const auto bound = net::sock_bind(&file, addr);
        return bound ? 0 : MINIOS_PROC_SOCKET_EADDRINUSE_CODE;
    }
    if (state.connected) {
        return MINIOS_PROC_SOCKET_EISCONN_CODE;
    }
    if (state.type == net::MINIOS_NET_SOCKET_DGRAM_TYPE) {
        if (!addr.port) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        return net::sock_connect(&file, addr, 0) ? 0 : MINIOS_PROC_SOCKET_EADDRNOTAVAIL_CODE;
    }
    if (state.type != net::MINIOS_NET_SOCKET_STREAM_TYPE) {
        return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
    }
    if (state.connecting) {
        return MINIOS_PROC_SOCKET_EALREADY_CODE;
    }
    if (state.listening) {
        return MINIOS_PROC_SOCKET_EISCONN_CODE;
    }
    const auto wait = !nonblocking(file, 0);
    const auto connected = net::sock_connect(&file, addr, wait ? MINIOS_PROC_SOCKET_CONNECT_TICKS : 0);
    if (!wait) {
        // 回环可以在系统调用返回前完成握手或收到 RST。异步结果仍由 SO_ERROR 读取。
        const auto after = net::socket_info(file);
        if (connected || after.connecting) {
            return MINIOS_PROC_SOCKET_EINPROGRESS_CODE;
        }
        if (after.error == net::SocketError::MINIOS_NET_SOCKET_ERROR_REFUSED) {
            return MINIOS_PROC_SOCKET_EINPROGRESS_CODE;
        }
    }
    if (connected) {
        return 0;
    }
    const auto reason = net::take_socket_error(file);
    const auto result = socket_error(reason);
    return result ? result : MINIOS_PROC_SOCKET_ECONNREFUSED_CODE;
}

i64 get_name(fs::File& file, vaddr_t dst, vaddr_t len, bool peer) {
    if (net::pfkey::is(file)) {
        return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
    }
    if (net::netlink_xfrm::is(file)) {
        if (peer) {
            return MINIOS_PROC_SOCKET_ENOTCONN_CODE;
        }
        u32 pid = 0;
        u32 groups = 0;
        if (!net::netlink_xfrm::local_address(file, pid, groups)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        return store_netlink_address(dst, len, pid, groups);
    }
    if (net::unix_socket::is_unix(file)) {
        const auto state = net::unix_socket::info(file);
        if (peer && !state.connected) {
            return MINIOS_PROC_SOCKET_ENOTCONN_CODE;
        }
        const auto prepared = prepare_unix_output(dst, len, false);
        if (prepared) {
            return prepared;
        }
        char path[MINIOS_PROC_SOCKET_UNIX_PATH_BYTES]{};
        const auto path_length = peer ? 0 : net::unix_socket::local_path(file, path, sizeof(path));
        return store_unix_output(dst, len, path, path_length);
    }
    const auto info = net::socket_info(file);
    if (peer && !info.connected) {
        return MINIOS_PROC_SOCKET_ENOTCONN_CODE;
    }
    OutputAddress out;
    const auto error = out.prepare(dst, len);
    if (error) {
        return error;
    }
    return out.store(peer ? info.peer : info.local);
}

i64 set_ipv6_option(fs::File& file, u64 option, vaddr_t src, u64 len) {
    const auto source_channel_option = option == MINIOS_PROC_SOCKET_MCAST_JOIN_SOURCE_GROUP_OPTION ||
                                       option == MINIOS_PROC_SOCKET_MCAST_LEAVE_SOURCE_GROUP_OPTION;
    const auto source_filter_option = option == MINIOS_PROC_SOCKET_MCAST_BLOCK_SOURCE_OPTION ||
                                      option == MINIOS_PROC_SOCKET_MCAST_UNBLOCK_SOURCE_OPTION;
    if (source_channel_option || source_filter_option) {
        if (len < sizeof(GroupSourceRequest)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        GroupSourceRequest request{};
        if (!syscall::copy_from_user(&request, src, sizeof(request))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        u16 group_family = 0;
        u16 source_family = 0;
        memcpy(&group_family, request.group, sizeof(group_family));
        memcpy(&source_family, request.source, sizeof(source_family));
        if (group_family != MINIOS_PROC_SOCKET_IPV6_FAMILY) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (source_family != MINIOS_PROC_SOCKET_IPV6_FAMILY) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        const auto* const group = request.group + MINIOS_PROC_SOCKET_STORAGE_ADDRESS_OFFSET;
        const auto* const source = request.source + MINIOS_PROC_SOCKET_STORAGE_ADDRESS_OFFSET;
        if (option == MINIOS_PROC_SOCKET_MCAST_JOIN_SOURCE_GROUP_OPTION) {
            return multicast_result_code(net::join_ipv6_multicast_source(file, group, source, request.interface_index));
        }
        if (option == MINIOS_PROC_SOCKET_MCAST_LEAVE_SOURCE_GROUP_OPTION) {
            return multicast_result_code(
                net::leave_ipv6_multicast_source(file, group, source, request.interface_index));
        }
        if (option == MINIOS_PROC_SOCKET_MCAST_BLOCK_SOURCE_OPTION) {
            return multicast_result_code(
                net::block_ipv6_multicast_source(file, group, source, request.interface_index));
        }
        return multicast_result_code(net::unblock_ipv6_multicast_source(file, group, source, request.interface_index));
    }
    if (option == MINIOS_PROC_SOCKET_MCAST_MSFILTER_OPTION) {
        if (len < MINIOS_PROC_SOCKET_GROUP_FILTER_HEADER_BYTES) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        u8 header[MINIOS_PROC_SOCKET_GROUP_FILTER_HEADER_BYTES]{};
        if (!syscall::copy_from_user(header, src, sizeof(header))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        u32 interface_index = 0;
        u32 mode = 0;
        u32 source_count = 0;
        memcpy(&interface_index, header, sizeof(interface_index));
        u16 group_family = 0;
        memcpy(&group_family, header + MINIOS_PROC_SOCKET_STORAGE_GROUP_OFFSET, sizeof(group_family));
        memcpy(&mode, header + MINIOS_PROC_SOCKET_STORAGE_GROUP_OFFSET + 128, sizeof(mode));
        memcpy(&source_count, header + MINIOS_PROC_SOCKET_STORAGE_GROUP_OFFSET + 132, sizeof(source_count));
        if (group_family != MINIOS_PROC_SOCKET_IPV6_FAMILY) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (mode != 0 && mode != 1) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (source_count > net::MINIOS_NET_SOCKET_MULTICAST_SOURCE_LIMIT) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        const auto needed = MINIOS_PROC_SOCKET_GROUP_FILTER_HEADER_BYTES +
                            static_cast<u64>(source_count) * MINIOS_PROC_SOCKET_GROUP_FILTER_SOURCE_BYTES;
        if (len < needed) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        u8 sources[net::MINIOS_NET_SOCKET_MULTICAST_SOURCE_LIMIT][net::MINIOS_NET_SOCKET_IPV6_ADDR_BYTES]{};
        for (u32 i = 0; i < source_count; ++i) {
            u8 storage[MINIOS_PROC_SOCKET_GROUP_FILTER_SOURCE_BYTES]{};
            const auto offset = MINIOS_PROC_SOCKET_GROUP_FILTER_HEADER_BYTES +
                                static_cast<u64>(i) * MINIOS_PROC_SOCKET_GROUP_FILTER_SOURCE_BYTES;
            if (!syscall::copy_from_user(storage, src + offset, sizeof(storage))) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            u16 source_family = 0;
            memcpy(&source_family, storage, sizeof(source_family));
            if (source_family != MINIOS_PROC_SOCKET_IPV6_FAMILY) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            memcpy(sources[i], storage + MINIOS_PROC_SOCKET_STORAGE_ADDRESS_OFFSET,
                   net::MINIOS_NET_SOCKET_IPV6_ADDR_BYTES);
        }
        const auto* const group =
            header + MINIOS_PROC_SOCKET_STORAGE_GROUP_OFFSET + MINIOS_PROC_SOCKET_STORAGE_ADDRESS_OFFSET;
        return multicast_result_code(
            net::filter_ipv6_multicast_sources(file, group, sources[0], source_count, mode == 1, interface_index));
    }
    if (option == MINIOS_PROC_SOCKET_IPV6_JOIN_GROUP_OPTION || option == MINIOS_PROC_SOCKET_IPV6_LEAVE_GROUP_OPTION) {
        if (len < sizeof(Ipv6MulticastRequest)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        Ipv6MulticastRequest request{};
        if (!syscall::copy_from_user(&request, src, sizeof(request))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (option == MINIOS_PROC_SOCKET_IPV6_JOIN_GROUP_OPTION) {
            return multicast_result_code(net::join_ipv6_multicast(file, request.group, request.ifindex));
        }
        return multicast_result_code(net::leave_ipv6_multicast(file, request.group, request.ifindex));
    }
    net::Ipv6MulticastOption mapped{};
    if (!ipv6_multicast_option(option, mapped)) {
        return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
    }
    if (len < sizeof(i32)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    i32 value = 0;
    if (!syscall::copy_from_user(&value, src, sizeof(value))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (value < 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    return net::set_ipv6_multicast_option(file, mapped, static_cast<u32>(value)) ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
}

bool current_has_net_admin() {
    auto* const task = sched::current();
    if (!task) {
        return false;
    }
    if (!task->process) {
        return false;
    }
    return proc::userns::capable(*task->process, nullptr, MINIOS_PROC_SOCKET_CAP_NET_ADMIN);
}

i64 set_option(fs::File& file, u64 level, u64 option, vaddr_t src, u64 len) {
    if (net::pfkey::is(file)) {
        return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
    }
    if (net::netlink_xfrm::is(file)) {
        if (level != MINIOS_PROC_SOCKET_NETLINK_OPTION_LEVEL) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        if (len < sizeof(i32)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        i32 value = 0;
        if (!syscall::copy_from_user(&value, src, sizeof(value))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return 0;
    }
    if (net::unix_socket::is_unix(file)) {
        if (level != MINIOS_PROC_SOCKET_OPTION_LEVEL || option != MINIOS_PROC_SOCKET_REUSE_OPTION) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        i32 value = 0;
        if (len < sizeof(value)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!syscall::copy_from_user(&value, src, sizeof(value))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        net::unix_socket::set_reuse_address(file, value != 0);
        return 0;
    }
    if (level == MINIOS_PROC_SOCKET_OPTION_LEVEL && option == MINIOS_PROC_SOCKET_MARK_OPTION) {
        if (!current_has_net_admin()) {
            return MINIOS_PROC_SOCKET_EPERM_CODE;
        }
        i32 value = 0;
        if (len < sizeof(value)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!syscall::copy_from_user(&value, src, sizeof(value))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        net::set_socket_mark(file, static_cast<u32>(value));
        return 0;
    }
    if (level == MINIOS_PROC_SOCKET_UDP_OPTION_LEVEL) {
        if (option != MINIOS_PROC_SOCKET_UDP_ENCAP_OPTION) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        i32 value = 0;
        if (len < sizeof(value)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!syscall::copy_from_user(&value, src, sizeof(value))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (value < 0) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        const auto requested = static_cast<u32>(value);
        if (requested != net::MINIOS_NET_SOCKET_UDP_ENCAP_NONE &&
            requested != net::MINIOS_NET_SOCKET_UDP_ENCAP_ESPINUDP) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        return net::set_udp_encap(file, requested) ? 0 : MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
    }
    if (level == MINIOS_PROC_SOCKET_IPV6_OPTION_LEVEL) {
        return set_ipv6_option(file, option, src, len);
    }
    if (level != MINIOS_PROC_SOCKET_OPTION_LEVEL || option != MINIOS_PROC_SOCKET_REUSE_OPTION) {
        return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
    }
    i32 value = 0;
    if (len < sizeof(value)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto copied = syscall::copy_from_user(&value, src, sizeof(value));
    if (!copied) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    net::set_reuse_address(file, value != 0);
    return 0;
}

i64 get_option(fs::File& file, u64 level, u64 option, vaddr_t dst, vaddr_t len) {
    i32 value = 0;
    if (net::pfkey::is(file)) {
        if (level != MINIOS_PROC_SOCKET_OPTION_LEVEL || option != MINIOS_PROC_SOCKET_TYPE_OPTION) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        value = static_cast<i32>(MINIOS_PROC_SOCKET_RAW_DGRAM_TYPE);
        i32 size = 0;
        if (!syscall::copy_from_user(&size, len, sizeof(size))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (size < 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (static_cast<usize>(size) > sizeof(value)) {
            size = sizeof(value);
        }
        if (!syscall::copy_to_user(dst, &value, size)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(len, &size, sizeof(size))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return 0;
    }
    if (net::netlink_xfrm::is(file)) {
        if (level == MINIOS_PROC_SOCKET_OPTION_LEVEL && option == MINIOS_PROC_SOCKET_TYPE_OPTION) {
            value = static_cast<i32>(MINIOS_PROC_SOCKET_RAW_DGRAM_TYPE);
        } else if (level == MINIOS_PROC_SOCKET_NETLINK_OPTION_LEVEL &&
                   option == MINIOS_PROC_SOCKET_NETLINK_ERROR_OPTION) {
            value = 0;
        } else {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        i32 size = 0;
        if (!syscall::copy_from_user(&size, len, sizeof(size))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (size < 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (static_cast<usize>(size) > sizeof(value)) {
            size = sizeof(value);
        }
        if (!syscall::copy_to_user(dst, &value, size)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(len, &size, sizeof(size))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return 0;
    }
    if (net::unix_socket::is_unix(file)) {
        if (level != MINIOS_PROC_SOCKET_OPTION_LEVEL) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        const auto state = net::unix_socket::info(file);
        switch (option) {
            case MINIOS_PROC_SOCKET_REUSE_OPTION: {
                value = state.reuse ? 1 : 0;
                break;
            }
            case MINIOS_PROC_SOCKET_ERROR_OPTION: {
                const auto reason = net::unix_socket::take_error(file);
                value = static_cast<i32>(-socket_error(reason));
                break;
            }
            case MINIOS_PROC_SOCKET_TYPE_OPTION: {
                value = state.type;
                break;
            }
            case MINIOS_PROC_SOCKET_LISTEN_OPTION: {
                value = state.listening ? 1 : 0;
                break;
            }
            default: {
                return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
            }
        }
        i32 size = 0;
        if (!syscall::copy_from_user(&size, len, sizeof(size))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (size < 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (static_cast<usize>(size) > sizeof(value)) {
            size = sizeof(value);
        }
        if (!syscall::copy_to_user(dst, &value, size)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(len, &size, sizeof(size))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return 0;
    }
    if (level == MINIOS_PROC_SOCKET_UDP_OPTION_LEVEL) {
        if (option != MINIOS_PROC_SOCKET_UDP_ENCAP_OPTION) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        u32 encap = 0;
        if (!net::get_udp_encap(file, encap)) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        value = static_cast<i32>(encap);
    } else if (level == MINIOS_PROC_SOCKET_IPV6_OPTION_LEVEL) {
        net::Ipv6MulticastOption mapped{};
        if (!ipv6_multicast_option(option, mapped)) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        u32 stored = 0;
        if (!net::get_ipv6_multicast_option(file, mapped, stored)) {
            return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
        }
        value = static_cast<i32>(stored);
    } else if (level == MINIOS_PROC_SOCKET_OPTION_LEVEL) {
        const auto info = net::socket_info(file);
        switch (option) {
            case MINIOS_PROC_SOCKET_REUSE_OPTION: {
                value = info.reuse;
                break;
            }
            case MINIOS_PROC_SOCKET_ERROR_OPTION: {
                break;
            }
            case MINIOS_PROC_SOCKET_TYPE_OPTION: {
                value = info.type;
                break;
            }
            case MINIOS_PROC_SOCKET_LISTEN_OPTION: {
                value = info.listening;
                break;
            }
            case MINIOS_PROC_SOCKET_MARK_OPTION: {
                u32 mark = 0;
                if (!net::get_socket_mark(file, mark)) {
                    return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
                }
                value = static_cast<i32>(mark);
                break;
            }
            default: {
                return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
            }
        }
    } else {
        return MINIOS_PROC_SOCKET_ENOPROTOOPT_CODE;
    }
    i32 size = 0;
    const auto loaded = syscall::copy_from_user(&size, len, sizeof(size));
    if (!loaded) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (size < 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (static_cast<usize>(size) > sizeof(value)) {
        size = sizeof(value);
    }
    if (option == MINIOS_PROC_SOCKET_ERROR_OPTION) {
        const auto reason = net::take_socket_error(file);
        value = static_cast<i32>(-socket_error(reason));
    }
    const auto stored = syscall::copy_to_user(dst, &value, size);
    if (!stored) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    const auto copied = syscall::copy_to_user(len, &size, sizeof(size));
    if (!copied) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return 0;
}

// TCP 在一页边界允许短写。UDP 的整个向量必须放入同一个报文。
i64 gather(u8* buffer, vaddr_t src, usize count, bool vectored, bool udp) {
    if (vectored && count > MINIOS_PROC_LINUX_IOV_LIMIT) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto limit = udp ? MINIOS_PROC_SOCKET_DATAGRAM_BYTES : mm::MINIOS_MM_PAGE_SIZE_BYTES;
    usize done = 0;
    const auto parts = vectored ? count : 1;
    for (usize i = 0; i < parts; ++i) {
        IoVec vec{src, count};
        if (vectored) {
            const auto loaded = syscall::copy_from_user(&vec, src + i * sizeof(vec), sizeof(vec));
            if (!loaded) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
        }
        const auto left = limit - done;
        if (vec.length > left && udp) {
            return MINIOS_PROC_SOCKET_EMSGSIZE_CODE;
        }
        const auto size = vec.length < left ? vec.length : left;
        if (!size) {
            continue;
        }
        const auto copied = syscall::copy_from_user(buffer + done, vec.base, size);
        if (!copied) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        done += size;
        if (done == limit && !udp) {
            break;
        }
    }
    return static_cast<i64>(done);
}

i64 transmit_netlink(fs::File& file, vaddr_t src, usize count, u64 flags, vaddr_t address, u64 address_length,
                     bool vectored) {
    if (flags & ~(MINIOS_PROC_SOCKET_DONTWAIT_FLAG | MINIOS_PROC_SOCKET_NOSIGNAL_FLAG)) {
        return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
    }
    u32 destination_pid = 0;
    u32 destination_groups = 0;
    if (address) {
        const auto parsed = parse_netlink_address(address, address_length, destination_pid, destination_groups);
        if (parsed) {
            return parsed;
        }
    }
    auto* const buffer = io_buffer();
    if (!buffer) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto size = gather(buffer, src, count, vectored, false);
    if (size < 0) {
        return size;
    }
    return net::netlink_xfrm::send(file, buffer, static_cast<usize>(size), destination_pid, destination_groups);
}

i64 receive_netlink(fs::File& file, vaddr_t dst, usize count, u64 flags, vaddr_t name, vaddr_t length) {
    if (flags & ~MINIOS_PROC_SOCKET_DONTWAIT_FLAG) {
        return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
    }
    const auto limit = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto bytes = count < limit ? count : limit;
    if (bytes && !syscall::prepare_user_write(dst, bytes)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (name || length) {
        if (!name || !length) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        i32 size = 0;
        if (!syscall::copy_from_user(&size, length, sizeof(size))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (size < 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    const auto received =
        net::netlink_xfrm::receive_into(file, dst, bytes, syscall::copy_to_present_user, nonblocking(file, flags));
    if (received == net::netlink_xfrm::MINIOS_NET_NETLINK_XFRM_RECEIVE_RETRY) {
        return MINIOS_PROC_SOCKET_EAGAIN_CODE;
    }
    if (received == net::netlink_xfrm::MINIOS_NET_NETLINK_XFRM_RECEIVE_FAULT) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (received == net::netlink_xfrm::MINIOS_NET_NETLINK_XFRM_RECEIVE_INTERRUPTED) {
        return MINIOS_PROC_SOCKET_EINTR_CODE;
    }
    if (received < 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (name || length) {
        const auto stored = store_netlink_address(name, length, 0, 0);
        if (stored) {
            return stored;
        }
    }
    return received;
}

i64 transmit_pfkey(fs::File& file, vaddr_t src, usize count, u64 flags, bool vectored) {
    if (flags & ~(MINIOS_PROC_SOCKET_DONTWAIT_FLAG | MINIOS_PROC_SOCKET_NOSIGNAL_FLAG)) {
        return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
    }
    auto* const buffer = io_buffer();
    if (!buffer) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto size = gather(buffer, src, count, vectored, false);
    if (size < 0) {
        return size;
    }
    return net::pfkey::send(file, buffer, static_cast<usize>(size));
}

i64 receive_pfkey(fs::File& file, vaddr_t dst, usize count, u64 flags, vaddr_t name, vaddr_t length) {
    if (flags & ~MINIOS_PROC_SOCKET_DONTWAIT_FLAG) {
        return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
    }
    const auto limit = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto bytes = count < limit ? count : limit;
    if (bytes && !syscall::prepare_user_write(dst, bytes)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (name || length) {
        if (!name || !length) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        i32 size = 0;
        if (!syscall::copy_from_user(&size, length, sizeof(size))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (size < 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    const auto received =
        net::pfkey::receive_into(file, dst, bytes, syscall::copy_to_present_user, nonblocking(file, flags));
    if (received == net::pfkey::MINIOS_NET_PFKEY_RECEIVE_RETRY_RESULT) {
        return MINIOS_PROC_SOCKET_EAGAIN_CODE;
    }
    if (received == net::pfkey::MINIOS_NET_PFKEY_RECEIVE_FAULT_RESULT) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (received == net::pfkey::MINIOS_NET_PFKEY_RECEIVE_INTERRUPTED_RESULT) {
        return MINIOS_PROC_SOCKET_EINTR_CODE;
    }
    if (received < 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (name || length) {
        const u32 empty_length = 0;
        if (!syscall::copy_to_present_user(length, &empty_length, sizeof(empty_length))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    return received;
}

i64 transmit(fs::File& file, vaddr_t src, usize count, u64 flags, net::SockAddr target, bool vectored) {
    if (flags & ~(MINIOS_PROC_SOCKET_DONTWAIT_FLAG | MINIOS_PROC_SOCKET_NOSIGNAL_FLAG)) {
        return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
    }
    if (net::pfkey::is(file)) {
        return transmit_pfkey(file, src, count, flags, vectored);
    }
    if (net::netlink_xfrm::is(file)) {
        return transmit_netlink(file, src, count, flags, 0, 0, vectored);
    }
    if (net::unix_socket::is_unix(file)) {
        auto* const buffer = io_buffer();
        if (!buffer) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        const auto size = gather(buffer, src, count, vectored, false);
        if (size < 0) {
            return size;
        }
        if (!size) {
            return 0;
        }
        for (;;) {
            const auto sent = net::unix_socket::send(file, buffer, static_cast<usize>(size));
            if (sent > 0) {
                return sent;
            }
            if (sent < 0) {
                if (!(flags & MINIOS_PROC_SOCKET_NOSIGNAL_FLAG)) {
                    broken_pipe();
                }
                return sent;
            }
            if (nonblocking(file, flags)) {
                return MINIOS_PROC_SOCKET_EAGAIN_CODE;
            }
            const auto ready = net::unix_socket::wait_writable(file);
            if (!ready) {
                return MINIOS_PROC_SOCKET_EINTR_CODE;
            }
        }
    }
    const auto info = net::socket_info(file);
    const auto udp = info.type == net::MINIOS_NET_SOCKET_DGRAM_TYPE;
    if (udp && !target.port) {
        if (!info.connected) {
            return MINIOS_PROC_SOCKET_EDESTADDRREQ_CODE;
        }
        target = info.peer;
    }
    if (udp && target.port) {
        if (target.family != info.local.family) {
            return MINIOS_PROC_SOCKET_EAFNOSUPPORT_CODE;
        }
    }
    auto* const buffer = io_buffer();
    if (!buffer) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto size = gather(buffer, src, count, vectored, udp);
    if (size < 0) {
        return size;
    }
    if (udp) {
        const auto sent = net::sock_sendto(&file, buffer, size, target);
        return sent < 0 ? MINIOS_PROC_SOCKET_ENOBUFS_CODE : sent;
    }
    if (!size) {
        return 0;
    }
    for (;;) {
        const auto sent = net::sock_send(&file, buffer, size);
        if (sent == net::MINIOS_NET_SEND_NOBUFS_RESULT) {
            return MINIOS_PROC_SOCKET_ENOBUFS_CODE;
        }
        if (sent < 0) {
            if (!(flags & MINIOS_PROC_SOCKET_NOSIGNAL_FLAG)) {
                broken_pipe();
            }
            return MINIOS_PROC_SOCKET_EPIPE_CODE;
        }
        if (sent) {
            return sent;
        }
        if (nonblocking(file, flags)) {
            return MINIOS_PROC_SOCKET_EAGAIN_CODE;
        }
        const auto ready = net::wait_writable(file);
        if (!ready) {
            return MINIOS_PROC_SOCKET_EINTR_CODE;
        }
    }
}

i64 receive(fs::File& file, vaddr_t dst, usize count, u64 flags, vaddr_t name, vaddr_t length) {
    if (flags & ~MINIOS_PROC_SOCKET_DONTWAIT_FLAG) {
        return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
    }
    if (net::pfkey::is(file)) {
        return receive_pfkey(file, dst, count, flags, name, length);
    }
    if (net::netlink_xfrm::is(file)) {
        return receive_netlink(file, dst, count, flags, name, length);
    }
    if (net::unix_socket::is_unix(file)) {
        const auto state = net::unix_socket::info(file);
        if (!state.connected) {
            return MINIOS_PROC_SOCKET_ENOTCONN_CODE;
        }
        const auto prepared = prepare_unix_output(name, length, true);
        if (prepared) {
            return prepared;
        }
        const auto limit = mm::MINIOS_MM_PAGE_SIZE_BYTES;
        const auto bytes = count < limit ? count : limit;
        if (bytes && !syscall::prepare_user_write(dst, bytes)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        const auto received =
            net::unix_socket::receive_into(file, dst, bytes, syscall::copy_to_present_user, nonblocking(file, flags));
        if (received == net::MINIOS_NET_RECEIVE_RETRY_RESULT) {
            return MINIOS_PROC_SOCKET_EAGAIN_CODE;
        }
        if (received == net::MINIOS_NET_RECEIVE_FAULT_RESULT) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (received < 0) {
            return MINIOS_PROC_SOCKET_EINTR_CODE;
        }
        if (name || length) {
            const auto stored = store_unix_output(name, length, "", 0);
            if (stored) {
                return stored;
            }
        }
        return received;
    }
    const auto state = net::socket_info(file);
    if (state.type == net::MINIOS_NET_SOCKET_STREAM_TYPE && !state.connected) {
        return MINIOS_PROC_SOCKET_ENOTCONN_CODE;
    }
    OutputAddress out;
    const auto error = out.prepare(name, length, true);
    if (error) {
        return error;
    }
    const auto limit = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto bytes = count < limit ? count : limit;
    if (bytes) {
        const auto prepared = syscall::prepare_user_write(dst, bytes);
        if (!prepared) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    auto source = state.peer;
    const auto received =
        net::receive_into(file, dst, bytes, syscall::copy_to_present_user, &source, nonblocking(file, flags));
    if (received == net::MINIOS_NET_RECEIVE_RETRY_RESULT) {
        return MINIOS_PROC_SOCKET_EAGAIN_CODE;
    }
    if (received == net::MINIOS_NET_RECEIVE_FAULT_RESULT) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (received < 0) {
        return MINIOS_PROC_SOCKET_EINTR_CODE;
    }
    const auto stored = out.store(source);
    if (stored) {
        return stored;
    }
    return received;
}
}  // namespace

i64 socket_write(fs::File& file, vaddr_t src, usize count, bool vectored) {
    return transmit(file, src, count, 0, {}, vectored);
}

i64 socket_read(fs::File& file, vaddr_t dst, usize count) {
    return receive(file, dst, count, 0, 0, 0);
}

i64 socket_call(const arch::trap::TrapFrame& frame) {
    const auto nr = frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER];
    const auto a = frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
    const auto b = frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT];
    const auto c = frame.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT];
    const auto d = frame.regs[arch::MINIOS_ARCH_ECALL_FOURTH_ARGUMENT];
    const auto e = frame.regs[arch::MINIOS_ARCH_ECALL_FIFTH_ARGUMENT];
    const auto f = frame.regs[arch::MINIOS_ARCH_ECALL_SIXTH_ARGUMENT];
    if (nr == MINIOS_PROC_LINUX_SOCKET_NUMBER) {
        return create_socket(a, b, c);
    }
    const auto file = lookup(a);
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type != fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
        return MINIOS_PROC_SOCKET_ENOTSOCK_CODE;
    }
    switch (nr) {
        case MINIOS_PROC_LINUX_BIND_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_CONNECT_NUMBER: {
            return endpoint(*file, nr, b, c);
        }
        case MINIOS_PROC_LINUX_LISTEN_NUMBER: {
            if (net::netlink_xfrm::is(*file) || net::pfkey::is(*file)) {
                return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
            }
            if (net::unix_socket::is_unix(*file)) {
                return unix_error_code(net::unix_socket::listen(*file, static_cast<i32>(b)));
            }
            const auto state = net::socket_info(*file);
            if (state.type != net::MINIOS_NET_SOCKET_STREAM_TYPE) {
                return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
            }
            if (!state.local.port) {
                const auto bound = net::sock_bind(file.get(), {});
                if (!bound) {
                    return MINIOS_PROC_SOCKET_EADDRINUSE_CODE;
                }
            }
            const auto success = net::sock_listen(file.get(), static_cast<i32>(b));
            return success ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        case MINIOS_PROC_LINUX_ACCEPT_NUMBER: {
            return accept_socket(*file, b, c, 0);
        }
        case MINIOS_PROC_LINUX_ACCEPT4_NUMBER: {
            return accept_socket(*file, b, c, d);
        }
        case MINIOS_PROC_LINUX_GETSOCKNAME_NUMBER: {
            return get_name(*file, b, c, false);
        }
        case MINIOS_PROC_LINUX_GETPEERNAME_NUMBER: {
            return get_name(*file, b, c, true);
        }
        case MINIOS_PROC_LINUX_GETSOCKOPT_NUMBER: {
            return get_option(*file, b, c, d, e);
        }
        case MINIOS_PROC_LINUX_SETSOCKOPT_NUMBER: {
            return set_option(*file, b, c, d, e);
        }
        case MINIOS_PROC_LINUX_SENDTO_NUMBER: {
            if (net::pfkey::is(*file)) {
                return transmit_pfkey(*file, b, c, d, false);
            }
            if (net::netlink_xfrm::is(*file)) {
                return transmit_netlink(*file, b, c, d, e, f, false);
            }
            net::SockAddr to{};
            if (e) {
                const auto err = address_in(e, f, to);
                if (err) {
                    return err;
                }
            }
            return transmit(*file, b, c, d, to, false);
        }
        case MINIOS_PROC_LINUX_RECVFROM_NUMBER: {
            return receive(*file, b, c, d, e, f);
        }
        case MINIOS_PROC_LINUX_SHUTDOWN_NUMBER: {
            if (b > MINIOS_PROC_SOCKET_SHUT_BOTH) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            if (net::pfkey::is(*file)) {
                return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
            }
            if (net::netlink_xfrm::is(*file)) {
                return MINIOS_PROC_SOCKET_ENOTCONN_CODE;
            }
            if (net::unix_socket::is_unix(*file)) {
                if (!net::unix_socket::info(*file).connected) {
                    return MINIOS_PROC_SOCKET_ENOTCONN_CODE;
                }
                const auto ok = net::unix_socket::shutdown(*file, b != MINIOS_PROC_SOCKET_SHUT_WRITE, b != 0);
                return ok ? 0 : MINIOS_PROC_SOCKET_ENOBUFS_CODE;
            }
            if (!net::socket_info(*file).connected) {
                return MINIOS_PROC_SOCKET_ENOTCONN_CODE;
            }
            const auto ok = net::shutdown_stream(*file, b != MINIOS_PROC_SOCKET_SHUT_WRITE, b != 0);
            return ok ? 0 : MINIOS_PROC_SOCKET_ENOBUFS_CODE;
        }
        default: {
            return MINIOS_PROC_SOCKET_EOPNOTSUPP_CODE;
        }
    }
}
}  // namespace proc::linux_abi::detail
