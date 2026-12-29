#pragma once

#include <arch/config.hpp>
#include <lib/atomic.hpp>

namespace arch {
constexpr usize MINIOS_ARCH_SMP_WORD_BITS = sizeof(u64) * __CHAR_BIT__;

// 逻辑 CPU 编号从零开始。热路径只访问一个原子字，清空时调用者须独占集合。
template<usize Capacity = MINIOS_ARCH_SMP_CPU_LIMIT>
    requires(Capacity > 0)
class CpuSet {
public:
    void add(usize cpu) {
        if (cpu < Capacity) {
            this->words_[cpu / MINIOS_ARCH_SMP_WORD_BITS].fetch_or(1ULL << (cpu % MINIOS_ARCH_SMP_WORD_BITS),
                                                                   lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
        }
    }
    bool contains(usize cpu) const {
        if (cpu >= Capacity) {
            return false;
        }
        const auto word =
            this->words_[cpu / MINIOS_ARCH_SMP_WORD_BITS].load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        return (word & (1ULL << (cpu % MINIOS_ARCH_SMP_WORD_BITS))) != 0;
    }
    void clear() {
        for (auto& word : this->words_) {
            word.store(0);
        }
    }

private:
    lib::Atomic<u64> words_[(Capacity + MINIOS_ARCH_SMP_WORD_BITS - 1) / MINIOS_ARCH_SMP_WORD_BITS]{};
};
}  // namespace arch
