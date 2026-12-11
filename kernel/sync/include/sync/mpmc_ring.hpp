#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sync {

// Lock-Free Bounded MPMC Ring Buffer (Dmitry Vyukov algorithm)
// Uses C++20 explicit Acquire/Release memory ordering (RVWMO-safe on RISC-V 64)
// and cache-line padded head/tail pointers to eliminate false sharing across
// SMP cores!
template <typename T, usize Capacity> class MpmcRing {
    static_assert((Capacity & (Capacity - 1)) == 0 && Capacity >= 2,
                  "MpmcRing Capacity must be a power of two >= 2");

  public:
    void init() {
        for (usize i = 0; i < Capacity; ++i) {
            cells_[i].seq.store(i, lib::MemoryOrder::Relaxed);
        }
        enqueue_pos_.store(0, lib::MemoryOrder::Relaxed);
        dequeue_pos_.store(0, lib::MemoryOrder::Relaxed);
    }

    bool try_push(const T &val) {
        Cell *cell = nullptr;
        u64 pos = enqueue_pos_.load(lib::MemoryOrder::Relaxed);
        for (;;) {
            cell = &cells_[pos & MASK];
            u64 seq = cell->seq.load(lib::MemoryOrder::Acquire);
            i64 diff = static_cast<i64>(seq) - static_cast<i64>(pos);
            if (diff == 0) {
                if (enqueue_pos_.compare_exchange_weak(
                        pos, pos + 1, lib::MemoryOrder::Relaxed,
                        lib::MemoryOrder::Relaxed)) {
                    break;
                }
            } else if (diff < 0) {
                return false; // Ring full
            } else {
                pos = enqueue_pos_.load(lib::MemoryOrder::Relaxed);
            }
        }
        cell->data = val;
        cell->seq.store(pos + 1, lib::MemoryOrder::Release);
        return true;
    }

    bool try_pop(T &out) {
        Cell *cell = nullptr;
        u64 pos = dequeue_pos_.load(lib::MemoryOrder::Relaxed);
        for (;;) {
            cell = &cells_[pos & MASK];
            u64 seq = cell->seq.load(lib::MemoryOrder::Acquire);
            i64 diff = static_cast<i64>(seq) - static_cast<i64>(pos + 1);
            if (diff == 0) {
                if (dequeue_pos_.compare_exchange_weak(
                        pos, pos + 1, lib::MemoryOrder::Relaxed,
                        lib::MemoryOrder::Relaxed)) {
                    break;
                }
            } else if (diff < 0) {
                return false; // Ring empty
            } else {
                pos = dequeue_pos_.load(lib::MemoryOrder::Relaxed);
            }
        }
        out = cell->data;
        cell->seq.store(pos + Capacity, lib::MemoryOrder::Release);
        return true;
    }

  private:
    static constexpr u64 MASK = Capacity - 1;

    struct alignas(CACHE_LINE_SIZE) Cell {
        lib::Atomic<u64> seq{0};
        T data{};
    };

    alignas(CACHE_LINE_SIZE) lib::Atomic<u64> enqueue_pos_{0};
    alignas(CACHE_LINE_SIZE) lib::Atomic<u64> dequeue_pos_{0};
    Cell cells_[Capacity]{};
};

} // namespace sync
