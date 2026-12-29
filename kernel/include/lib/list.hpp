#pragma once

#include <lib/types.hpp>

namespace lib {

// Linux-style intrusive circular doubly-linked list (analogous to
// include/linux/list.h). Zero heap allocations per link; O(1)
// insert/remove/splice.
struct ListHead {
    ListHead* next = this;
    ListHead* prev = this;

    void init() {
        this->next = this;
        this->prev = this;
    }

    bool empty() const { return this->next == this; }

    // Insert `node` immediately after `this` (stack/head push)
    void push_front(ListHead* node) {
        node->next = this->next;
        node->prev = this;
        this->next->prev = node;
        this->next = node;
    }

    // Insert `node` immediately before `this` (queue/tail push)
    void push_back(ListHead* node) {
        node->next = this;
        node->prev = this->prev;
        this->prev->next = node;
        this->prev = node;
    }

    void unlink() {
        this->prev->next = this->next;
        this->next->prev = this->prev;
        this->next = this;
        this->prev = this;
    }

    ListHead* pop_front() {
        if (this->empty()) {
            return nullptr;
        }
        ListHead* node = this->next;
        node->unlink();
        return node;
    }
};

// Equivalent to Linux container_of(ptr, type, member)
template<typename T, typename Member>
inline T* container_of(Member* ptr, Member T::* member) {
    auto offset = reinterpret_cast<usize>(&(reinterpret_cast<const volatile T*>(0)->*member));
    return reinterpret_cast<T*>(reinterpret_cast<u8*>(ptr) - offset);
}

}  // namespace lib
