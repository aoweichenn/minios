#include <net/detail/dns.hpp>

namespace net::dns {
namespace {
constexpr u16 MINIOS_NET_DNS_RESPONSE_MASK = 0x8000;
constexpr u16 MINIOS_NET_DNS_ERROR_MASK = 0x000f;
constexpr u16 MINIOS_NET_DNS_ADDRESS_TYPE = 1;
constexpr u16 MINIOS_NET_DNS_INTERNET_CLASS = 1;
constexpr u8 MINIOS_NET_DNS_POINTER_MASK = 0xc0;
constexpr usize MINIOS_NET_DNS_QUESTION_BYTES = 4;
constexpr usize MINIOS_NET_DNS_TTL_BYTES = 4;
constexpr usize MINIOS_NET_DNS_FIELD_BITS = 8;

// 维护 offset_ <= size_，所有取值都按网络字节序读取，不依赖宿主对齐或字节序。
class Reader {
public:
    Reader(const u8* data, usize size) : data_(data), size_(size) {}
    bool skip(usize count) {
        if (count > this->size_ - this->offset_) {
            return false;
        }
        this->offset_ += count;
        return true;
    }
    bool read(u16& value) {
        const auto start = this->offset_;
        if (!this->skip(sizeof(value))) {
            return false;
        }
        value = static_cast<u16>((this->data_[start] << MINIOS_NET_DNS_FIELD_BITS) | this->data_[start + 1]);
        return true;
    }
    // 只跳过名称。压缩指针占两个字节，永不跟随指针。
    bool skip_name() {
        while (this->offset_ < this->size_) {
            const auto label = this->data_[this->offset_++];
            if (!label) {
                return true;
            }
            if ((label & MINIOS_NET_DNS_POINTER_MASK) == MINIOS_NET_DNS_POINTER_MASK) {
                return this->skip(1);
            }
            if (label > MINIOS_NET_DNS_LABEL_LIMIT) {
                return false;
            }
            if (!this->skip(label)) {
                return false;
            }
        }
        return false;
    }

private:
    const u8* data_;
    usize size_;
    usize offset_ = 0;
};

bool read_counts(Reader& packet, u16 expected, u16& questions, u16& answers) {
    u16 id = 0;
    u16 flags = 0;
    if (!packet.read(id)) {
        return false;
    }
    if (id != expected) {
        return false;
    }
    if (!packet.read(flags)) {
        return false;
    }
    if (!(flags & MINIOS_NET_DNS_RESPONSE_MASK) || (flags & MINIOS_NET_DNS_ERROR_MASK)) {
        return false;
    }
    if (!packet.read(questions)) {
        return false;
    }
    if (!packet.read(answers)) {
        return false;
    }
    // 跳过权威服务器和附加记录的两个计数字段。
    return packet.skip(2 * sizeof(u16));
}

bool find_address(Reader& packet, u16 answers, u32& address) {
    for (u16 i = 0; i < answers; ++i) {
        u16 type = 0;
        u16 record_class = 0;
        u16 length = 0;
        if (!packet.skip_name()) {
            return false;
        }
        if (!packet.read(type)) {
            return false;
        }
        if (!packet.read(record_class)) {
            return false;
        }
        if (!packet.skip(MINIOS_NET_DNS_TTL_BYTES)) {
            return false;
        }
        if (!packet.read(length)) {
            return false;
        }
        const auto ipv4 = type == MINIOS_NET_DNS_ADDRESS_TYPE && record_class == MINIOS_NET_DNS_INTERNET_CLASS;
        if (ipv4 && length == sizeof(u32)) {
            u16 high = 0;
            u16 low = 0;
            if (!packet.read(high)) {
                return false;
            }
            if (!packet.read(low)) {
                return false;
            }
            address = (static_cast<u32>(high) << (2 * MINIOS_NET_DNS_FIELD_BITS)) | low;
            return true;
        }
        if (!packet.skip(length)) {
            return false;
        }
    }
    return false;
}
}  // namespace

bool read_address(const u8* data, usize size, u16 expected, u32& address) {
    if (!data) {
        return false;
    }
    Reader packet(data, size);
    u16 questions = 0;
    u16 answers = 0;
    if (!read_counts(packet, expected, questions, answers)) {
        return false;
    }
    for (u16 i = 0; i < questions; ++i) {
        if (!packet.skip_name()) {
            return false;
        }
        if (!packet.skip(MINIOS_NET_DNS_QUESTION_BYTES)) {
            return false;
        }
    }
    return find_address(packet, answers, address);
}
}  // namespace net::dns
