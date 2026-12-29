#pragma once
#include <lib/types.hpp>
namespace net::transport {
constexpr u8 MINIOS_NET_SOCKET_TCP_PROTOCOL = 6;
constexpr u8 MINIOS_NET_SOCKET_UDP_PROTOCOL = 17;

constexpr u8 MINIOS_NET_TCP_FIN_MASK = 0x01;
constexpr u8 MINIOS_NET_TCP_SYN_MASK = 0x02;
constexpr u8 MINIOS_NET_TCP_RST_MASK = 0x04;
constexpr u8 MINIOS_NET_TCP_PSH_MASK = 0x08;
constexpr u8 MINIOS_NET_TCP_ACK_MASK = 0x10;

struct __attribute__((packed)) UdpHdr {
    u16 src_port;
    u16 dst_port;
    u16 length;
    u16 checksum;
};

struct __attribute__((packed)) TcpHdr {
    u16 src_port;
    u16 dst_port;
    u32 seq;
    u32 ack;
    u8 data_off;
    u8 flags;
    u16 window;
    u16 checksum;
    u16 urgent;
};

constexpr u32 MINIOS_NET_TCP_MSS_BYTES = 1460;
constexpr u32 MINIOS_NET_TCP_AVOIDANCE_INCREMENT = 256;
constexpr u32 MINIOS_NET_TCP_CLIENT_ISN = 1000;
constexpr u32 MINIOS_NET_TCP_SERVER_ISN = 5000;
constexpr u16 MINIOS_NET_SOCKET_EPHEMERAL_START = 40000;
constexpr usize MINIOS_NET_TCP_OFFSET_SHIFT = 4;
constexpr usize MINIOS_NET_TCP_WORD_BYTES = sizeof(u32);
constexpr u32 MINIOS_NET_TCP_INITIAL_THRESHOLD = 16384;
static_assert(sizeof(TcpHdr) == 20);
static_assert(sizeof(UdpHdr) == 8);
constexpr usize header_bytes(u8 offset) {
    return (offset >> MINIOS_NET_TCP_OFFSET_SHIFT) * MINIOS_NET_TCP_WORD_BYTES;
}
constexpr u8 data_offset(usize bytes) {
    return static_cast<u8>((bytes / MINIOS_NET_TCP_WORD_BYTES) << MINIOS_NET_TCP_OFFSET_SHIFT);
}

}  // namespace net::transport
