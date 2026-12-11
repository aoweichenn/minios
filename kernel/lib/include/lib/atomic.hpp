#pragma once

#include <lib/types.hpp>

namespace lib {

enum class MemoryOrder : int {
    Relaxed = __ATOMIC_RELAXED,
    Acquire = __ATOMIC_ACQUIRE,
    Release = __ATOMIC_RELEASE,
    AcqRel = __ATOMIC_ACQ_REL,
    SeqCst = __ATOMIC_SEQ_CST,
};

// Freestanding C++20 Atomic<T> backed by LLVM/GCC atomic builtins.
// Compiles directly to RISC-V RVWMO atomic instructions (amo*, lr.d/sc.d,
// fence).
template <typename T> class Atomic {
  public:
    constexpr Atomic() : val_(T{}) {}
    constexpr explicit Atomic(T init) : val_(init) {}

    Atomic(const Atomic &) = delete;
    Atomic &operator=(const Atomic &) = delete;

    T load(MemoryOrder order = MemoryOrder::SeqCst) const {
        return __atomic_load_n(&val_, static_cast<int>(order));
    }

    void store(T v, MemoryOrder order = MemoryOrder::SeqCst) {
        __atomic_store_n(&val_, v, static_cast<int>(order));
    }

    T exchange(T v, MemoryOrder order = MemoryOrder::SeqCst) {
        return __atomic_exchange_n(&val_, v, static_cast<int>(order));
    }

    bool compare_exchange_strong(T &expected, T desired,
                                 MemoryOrder success = MemoryOrder::SeqCst,
                                 MemoryOrder failure = MemoryOrder::SeqCst) {
        return __atomic_compare_exchange_n(&val_, &expected, desired, false,
                                           static_cast<int>(success),
                                           static_cast<int>(failure));
    }

    bool compare_exchange_weak(T &expected, T desired,
                               MemoryOrder success = MemoryOrder::SeqCst,
                               MemoryOrder failure = MemoryOrder::SeqCst) {
        return __atomic_compare_exchange_n(&val_, &expected, desired, true,
                                           static_cast<int>(success),
                                           static_cast<int>(failure));
    }

    T fetch_add(T delta, MemoryOrder order = MemoryOrder::SeqCst) {
        return __atomic_fetch_add(&val_, delta, static_cast<int>(order));
    }

    T fetch_sub(T delta, MemoryOrder order = MemoryOrder::SeqCst) {
        return __atomic_fetch_sub(&val_, delta, static_cast<int>(order));
    }

    T fetch_or(T mask, MemoryOrder order = MemoryOrder::SeqCst) {
        return __atomic_fetch_or(&val_, mask, static_cast<int>(order));
    }

    T fetch_and(T mask, MemoryOrder order = MemoryOrder::SeqCst) {
        return __atomic_fetch_and(&val_, mask, static_cast<int>(order));
    }

  private:
    alignas(sizeof(T)) T val_;
};

inline void atomic_thread_fence(MemoryOrder order) {
    __atomic_thread_fence(static_cast<int>(order));
}

} // namespace lib
