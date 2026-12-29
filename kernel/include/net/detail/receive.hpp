#pragma once
#include <lib/types.hpp>

namespace net::detail {
// 调用者持有 socket 锁。读写最多处理可用字节数，返回实际进度。
// head 是下一个可读位置，size 在 [0, Capacity] 间，尾部可由这两者推导。
// 环形区不分配，成本与实际复制量成正比，不覆盖尚未读取的数据。
template<usize Capacity>
    requires(Capacity > 0 && Capacity <= UINT16_MAX)
class ReceiveRing {
public:
    void clear() {
        this->head_ = 0;
        this->size_ = 0;
    }
    [[nodiscard]] usize size() const { return this->size_; }
    [[nodiscard]] usize space() const { return Capacity - this->size_; }
    [[nodiscard]] usize write(const u8* bytes, usize length) {
        const auto count = length < this->space() ? length : this->space();
        for (usize i = 0; i < count; ++i) {
            this->bytes_[(this->head_ + this->size_ + i) % Capacity] = bytes[i];
        }
        this->size_ += count;
        return count;
    }
    // 只在两个连续区均复制成功后移动读指针。失败时用户缓冲区可能已写入前缀。
    template<typename Copy>
    [[nodiscard]] bool consume(vaddr_t dst, usize length, Copy copy, usize& count) {
        count = length < this->size_ ? length : this->size_;
        if (!count) {
            return true;
        }
        const auto tail = Capacity - this->head_;
        const auto first = count < tail ? count : tail;
        const auto copied = copy(dst, this->bytes_ + this->head_, first);
        if (!copied) {
            return false;
        }
        if (count > first) {
            const auto rest = copy(dst + first, this->bytes_, count - first);
            if (!rest) {
                return false;
            }
        }
        this->head_ = (this->head_ + count) % Capacity;
        this->size_ -= count;
        return true;
    }
    [[nodiscard]] usize read(u8* out, usize length) {
        const auto count = length < this->size_ ? length : this->size_;
        for (usize i = 0; i < count; ++i) {
            out[i] = this->bytes_[(this->head_ + i) % Capacity];
        }
        this->head_ = (this->head_ + count) % Capacity;
        this->size_ -= count;
        return count;
    }

private:
    u8 bytes_[Capacity];
    usize head_ = 0;
    usize size_ = 0;
};
}  // namespace net::detail
