#pragma once

#include <lib/endian.hpp>
#include <lib/list.hpp>
#include <lib/string.hpp>
#include <lib/types.hpp>
#include <proc/container.hpp>

namespace net {

// 宿主网络由空引用表示。数据包、重传批次和套接字分别固定自己的命名空间。
// 复制及释放只更新原子引用计数，最后一个持有者负责释放，不依赖执行收发的当前线程。
class NetworkRef {
public:
    NetworkRef() = default;
    explicit NetworkRef(proc::NetworkNamespace* owner) : owner_(owner) {
        if (owner) {
            proc::container::get_net_ns(owner);
        }
    }
    NetworkRef(const NetworkRef& other) : NetworkRef(other.owner_) {}
    NetworkRef& operator=(NetworkRef other) {
        auto* const previous = this->owner_;
        this->owner_ = other.owner_;
        other.owner_ = previous;
        return *this;
    }
    ~NetworkRef() {
        if (this->owner_) {
            proc::container::put_net_ns(this->owner_);
        }
    }
    proc::NetworkNamespace* get() const { return this->owner_; }
    bool operator==(const NetworkRef&) const = default;

private:
    proc::NetworkNamespace* owner_ = nullptr;
};

// Network byte-order helpers (big-endian on wire, little-endian on RISC-V)
constexpr u16 htons(u16 v) {
    return static_cast<u16>((v << 8) | (v >> 8));
}
constexpr u16 ntohs(u16 v) {
    return htons(v);
}
constexpr u32 htonl(u32 v) {
    return lib::bswap32(v);
}
constexpr u32 ntohl(u32 v) {
    return lib::bswap32(v);
}

constexpr u32 make_ipv4(u8 a, u8 b, u8 c, u8 d) {
    return (static_cast<u32>(a) << 24) | (static_cast<u32>(b) << 16) | (static_cast<u32>(c) << 8) | static_cast<u32>(d);
}

// Standard RFC 1071 16-bit one's complement Internet checksum
inline u16 inet_checksum(const void* data, usize len, u32 initial_sum = 0) {
    const auto* p = static_cast<const u8*>(data);
    u32 sum = initial_sum;
    while (len >= 2) {
        u16 word = static_cast<u16>((static_cast<u16>(p[0]) << 8) | p[1]);
        sum += word;
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += static_cast<u16>(static_cast<u16>(p[0]) << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return static_cast<u16>(~sum);
}

// Linux-style Zero-Copy Socket Buffer (analogous to `struct sk_buff` in
// include/linux/skbuff.h). Pre-reserves HEADROOM bytes so L4 -> L3 -> L2
// headers are prepended in O(1) without copying!
struct SkBuff {
    static constexpr usize MINIOS_NET_SKB_STORAGE_BYTES = 1800;
    static constexpr usize MINIOS_NET_SKB_HEADROOM_BYTES = 192;  // 预留隧道模式 IPv6/AH/ESP/以太网封装头空间。

    u8 storage[MINIOS_NET_SKB_STORAGE_BYTES];
    u8* data = nullptr;
    u8* tail = nullptr;
    lib::ListHead link{};

    NetworkRef network;
    // Metadata populated while traversing stack layers
    u32 src_ip = 0;
    u32 dst_ip = 0;
    u16 src_port = 0;
    u16 dst_port = 0;
    u8 src_mac[6]{};
    u8 src_ip6[16]{};
    u8 dst_ip6[16]{};
    static constexpr usize MINIOS_NET_SKB_IPSEC_LAYERS_MAX = 6;
    u8 ipsec_decapsulated = 0;
    u8 ipsec_protocol = 0;
    u8 ipsec_tunnel_depth = 0;
    u8 ipsec_layer_count = 0;
    u8 ipsec_layer_protocol[MINIOS_NET_SKB_IPSEC_LAYERS_MAX]{};
    u8 ipsec_layer_mode[MINIOS_NET_SKB_IPSEC_LAYERS_MAX]{};
    // Identities of authenticated SAs. No borrowed table pointers or keys.
    u64 ipsec_layer_identity[MINIOS_NET_SKB_IPSEC_LAYERS_MAX]{};
    bool unicast_ingress = false;
    bool multicast_ingress = false;
    u32 ipsec_esn_high = 0;
    u32 mark = 0;

    static SkBuff* alloc(usize reserve_headroom = MINIOS_NET_SKB_HEADROOM_BYTES) {
        auto* skb = new SkBuff();
        if (!skb) {
            return nullptr;
        }
        skb->data = skb->storage + reserve_headroom;
        skb->tail = skb->data;
        skb->link.init();
        return skb;
    }

    static void free(SkBuff* skb) { delete skb; }

    usize len() const { return static_cast<usize>(this->tail - this->data); }
    usize headroom() const { return static_cast<usize>(this->data - this->storage); }
    usize tailroom() const { return static_cast<usize>((this->storage + MINIOS_NET_SKB_STORAGE_BYTES) - this->tail); }

    // Prepend `n` bytes of protocol header (O(1) zero-copy!)
    u8* push(usize n) {
        if (n > this->headroom()) {
            return nullptr;
        }
        this->data -= n;
        return this->data;
    }

    // Strip `n` bytes of protocol header (O(1) zero-copy!)
    u8* pull(usize n) {
        if (n > this->len()) {
            return nullptr;
        }
        u8* old = this->data;
        this->data += n;
        return old;
    }

    // Append `n` bytes of payload at tail
    u8* put(usize n) {
        if (n > this->tailroom()) {
            return nullptr;
        }
        u8* old = this->tail;
        this->tail += n;
        return old;
    }

    bool put_bytes(const void* src, usize n) {
        u8* dst = this->put(n);
        if (!dst) {
            return false;
        }
        memcpy(dst, src, n);
        return true;
    }
};

}  // namespace net
