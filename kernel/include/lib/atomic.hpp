#pragma once

#include <lib/types.hpp>

namespace lib {

enum class MemoryOrder : i32 {
    MINIOS_LIB_ATOMIC_RELAXED_ORDER = __ATOMIC_RELAXED,
    MINIOS_LIB_ATOMIC_ACQUIRE_ORDER = __ATOMIC_ACQUIRE,
    MINIOS_LIB_ATOMIC_RELEASE_ORDER = __ATOMIC_RELEASE,
    MINIOS_LIB_ATOMIC_ACQ_REL_ORDER = __ATOMIC_ACQ_REL,
    MINIOS_LIB_ATOMIC_SEQ_CST_ORDER = __ATOMIC_SEQ_CST,
};

// Freestanding C++20 Atomic<T> backed by LLVM/GCC atomic builtins.
// Compiles directly to RISC-V RVWMO atomic instructions (amo*, lr.d/sc.d,
// fence).
template<typename T>
class Atomic {
public:
    constexpr Atomic() : val_(T{}) {}
    constexpr explicit Atomic(T init) : val_(init) {}

    Atomic(const Atomic&) = delete;
    Atomic& operator=(const Atomic&) = delete;

    T load(MemoryOrder order = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER) const {
        return __atomic_load_n(&this->val_, static_cast<i32>(order));
    }

    void store(T v, MemoryOrder order = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER) {
        __atomic_store_n(&this->val_, v, static_cast<i32>(order));
    }

    T exchange(T v, MemoryOrder order = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER) {
        return __atomic_exchange_n(&this->val_, v, static_cast<i32>(order));
    }

    bool compare_exchange_strong(T& expected, T desired,
                                 MemoryOrder success = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER,
                                 MemoryOrder failure = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER) {
        return __atomic_compare_exchange_n(&this->val_, &expected, desired, false, static_cast<i32>(success),
                                           static_cast<i32>(failure));
    }

    bool compare_exchange_weak(T& expected, T desired,
                               MemoryOrder success = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER,
                               MemoryOrder failure = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER) {
        return __atomic_compare_exchange_n(&this->val_, &expected, desired, true, static_cast<i32>(success),
                                           static_cast<i32>(failure));
    }

    T fetch_add(T delta, MemoryOrder order = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER) {
        return __atomic_fetch_add(&this->val_, delta, static_cast<i32>(order));
    }

    T fetch_sub(T delta, MemoryOrder order = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER) {
        return __atomic_fetch_sub(&this->val_, delta, static_cast<i32>(order));
    }

    T fetch_or(T mask, MemoryOrder order = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER) {
        return __atomic_fetch_or(&this->val_, mask, static_cast<i32>(order));
    }

    T fetch_and(T mask, MemoryOrder order = MemoryOrder::MINIOS_LIB_ATOMIC_SEQ_CST_ORDER) {
        return __atomic_fetch_and(&this->val_, mask, static_cast<i32>(order));
    }

private:
    alignas(sizeof(T)) T val_;
};

inline void atomic_thread_fence(MemoryOrder order) {
    __atomic_thread_fence(static_cast<i32>(order));
}

}  // namespace lib
