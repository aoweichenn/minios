#pragma once

#include <lib/types.hpp>

namespace lib {

// Linux-style intrusive circular doubly-linked list (analogous to
// include/linux/list.h). Zero heap allocations per link; O(1)
// insert/remove/splice.
struct ListHead {
    ListHead *next = this;
    ListHead *prev = this;

    void init() {
        next = this;
        prev = this;
    }

    bool empty() const { return next == this; }

    // Insert `node` immediately after `this` (stack/head push)
    void push_front(ListHead *node) {
        node->next = next;
        node->prev = this;
        next->prev = node;
        next = node;
    }

    // Insert `node` immediately before `this` (queue/tail push)
    void push_back(ListHead *node) {
        node->next = this;
        node->prev = prev;
        prev->next = node;
        prev = node;
    }

    void unlink() {
        prev->next = next;
        next->prev = prev;
        next = this;
        prev = this;
    }

    ListHead *pop_front() {
        if (empty()) {
            return nullptr;
        }
        ListHead *node = next;
        node->unlink();
        return node;
    }
};

// Equivalent to Linux container_of(ptr, type, member)
template <typename T, typename Member>
inline T *container_of(Member *ptr, Member T::*member) {
    auto offset = reinterpret_cast<usize>(
        &(reinterpret_cast<const volatile T *>(0)->*member));
    return reinterpret_cast<T *>(reinterpret_cast<u8 *>(ptr) - offset);
}

} // namespace lib
