#pragma once

#include <arch/config.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sync {

// Lock-Free Bounded MPMC Ring Buffer (Dmitry Vyukov algorithm)
// Uses C++20 explicit Acquire/Release memory ordering (RVWMO-safe on RISC-V 64)
// and cache-line padded head/tail pointers to eliminate false sharing across
// SMP cores!
template<typename T, usize Capacity>
class MpmcRing {
    static_assert((Capacity & (Capacity - 1)) == 0 && Capacity >= 2, "MpmcRing Capacity must be a power of two >= 2");

public:
    void init() {
        for (usize i = 0; i < Capacity; ++i) {
            this->cells_[i].seq.store(i, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
        this->enqueue_pos_.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        this->dequeue_pos_.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }

    bool try_push(const T& val) {
        Cell* cell = nullptr;
        u64 pos = this->enqueue_pos_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        for (;;) {
            cell = &this->cells_[pos & MINIOS_SYNC_MPMC_INDEX_MASK];
            u64 seq = cell->seq.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
            i64 diff = static_cast<i64>(seq) - static_cast<i64>(pos);
            if (diff == 0) {
                if (this->enqueue_pos_.compare_exchange_weak(pos, pos + 1,
                                                             lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER,
                                                             lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER)) {
                    break;
                }
            } else if (diff < 0) {
                return false;  // Ring full
            } else {
                pos = this->enqueue_pos_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
        }
        cell->data = val;
        cell->seq.store(pos + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        return true;
    }

    bool try_pop(T& out) {
        Cell* cell = nullptr;
        u64 pos = this->dequeue_pos_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        for (;;) {
            cell = &this->cells_[pos & MINIOS_SYNC_MPMC_INDEX_MASK];
            u64 seq = cell->seq.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
            i64 diff = static_cast<i64>(seq) - static_cast<i64>(pos + 1);
            if (diff == 0) {
                if (this->dequeue_pos_.compare_exchange_weak(pos, pos + 1,
                                                             lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER,
                                                             lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER)) {
                    break;
                }
            } else if (diff < 0) {
                return false;  // Ring empty
            } else {
                pos = this->dequeue_pos_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
        }
        out = cell->data;
        cell->seq.store(pos + Capacity, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        return true;
    }

private:
    static constexpr u64 MINIOS_SYNC_MPMC_INDEX_MASK = Capacity - 1;

    struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) Cell {
        lib::Atomic<u64> seq{0};
        T data{};
    };

    alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) lib::Atomic<u64> enqueue_pos_{0};
    alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) lib::Atomic<u64> dequeue_pos_{0};
    Cell cells_[Capacity]{};
};

}  // namespace sync
