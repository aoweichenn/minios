#pragma once

#include <lib/types.hpp>

namespace lib {

enum class MemoryOrder : i32 {
    Relaxed = __ATOMIC_RELAXED,
    Acquire = __ATOMIC_ACQUIRE,
    Release = __ATOMIC_RELEASE,
    AcqRel = __ATOMIC_ACQ_REL,
    SeqCst = __ATOMIC_SEQ_CST,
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

    T load(MemoryOrder order = MemoryOrder::SeqCst) const {
        return __atomic_load_n(&this->val_, static_cast<i32>(order));
    }

    void store(T v, MemoryOrder order = MemoryOrder::SeqCst) {
        __atomic_store_n(&this->val_, v, static_cast<i32>(order));
    }

    T exchange(T v, MemoryOrder order = MemoryOrder::SeqCst) {
        return __atomic_exchange_n(&this->val_, v, static_cast<i32>(order));
    }

    bool compare_exchange_strong(T& expected, T desired, MemoryOrder success = MemoryOrder::SeqCst,
                                 MemoryOrder failure = MemoryOrder::SeqCst) {
        return __atomic_compare_exchange_n(&this->val_, &expected, desired, false, static_cast<i32>(success),
                                           static_cast<i32>(failure));
    }

    bool compare_exchange_weak(T& expected, T desired, MemoryOrder success = MemoryOrder::SeqCst,
                               MemoryOrder failure = MemoryOrder::SeqCst) {
        return __atomic_compare_exchange_n(&this->val_, &expected, desired, true, static_cast<i32>(success),
                                           static_cast<i32>(failure));
    }

    T fetch_add(T delta, MemoryOrder order = MemoryOrder::SeqCst) {
        return __atomic_fetch_add(&this->val_, delta, static_cast<i32>(order));
    }

    T fetch_sub(T delta, MemoryOrder order = MemoryOrder::SeqCst) {
        return __atomic_fetch_sub(&this->val_, delta, static_cast<i32>(order));
    }

    T fetch_or(T mask, MemoryOrder order = MemoryOrder::SeqCst) {
        return __atomic_fetch_or(&this->val_, mask, static_cast<i32>(order));
    }

    T fetch_and(T mask, MemoryOrder order = MemoryOrder::SeqCst) {
        return __atomic_fetch_and(&this->val_, mask, static_cast<i32>(order));
    }

private:
    alignas(sizeof(T)) T val_;
};

inline void atomic_thread_fence(MemoryOrder order) {
    __atomic_thread_fence(static_cast<i32>(order));
}

}  // namespace lib
