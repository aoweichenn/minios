#pragma once

#include <lib/types.hpp>

namespace lib {
struct IoVec {
    vaddr_t base;
    usize length;
};

// Borrowed immutable segments. The caller validates address arithmetic and
// supplies the sum of the lengths, capped at the transfer limit.
struct IoBuffers {
    const IoVec* data;
    usize count;
    usize bytes;
};

// An empty descriptor list denotes a direct destination address. With a
// list, the destination is a logical byte offset, including at ring wrap.
// The caller pins the list through the last synchronous callback. No locks
// or allocations; O(segments + bytes) with a linear, nonfaulting copier.
// Failure may leave a copied prefix; the caller decides whether to consume.
class ReceiveCopy {
public:
    using Copy = bool (*)(vaddr_t, const void*, usize);
    constexpr ReceiveCopy(Copy copy, IoBuffers buffers = {}) : copy_(copy), buffers_(buffers) {}
    explicit operator bool() const { return this->copy_ != nullptr; }

    [[nodiscard]] bool operator()(vaddr_t dst, const void* data, usize bytes) const {
        if (!this->copy_) {
            return false;
        }
        if (!this->buffers_.data) {
            return this->copy_(dst, data, bytes);
        }
        if (dst > this->buffers_.bytes || bytes > this->buffers_.bytes - dst) {
            return false;
        }
        const auto* source = static_cast<const u8*>(data);
        for (usize i = 0; i < this->buffers_.count && bytes; ++i) {
            const auto& part = this->buffers_.data[i];
            if (dst >= part.length) {
                dst -= part.length;
                continue;
            }
            const auto room = part.length - dst;
            const auto size = bytes < room ? bytes : room;
            if (!this->copy_(part.base + dst, source, size)) {
                return false;
            }
            source += size;
            bytes -= size;
            dst = 0;
        }
        return bytes == 0;
    }

private:
    Copy copy_;
    IoBuffers buffers_;
};
}  // namespace lib
