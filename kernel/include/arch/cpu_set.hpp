#pragma once

#include <arch/config.hpp>
#include <lib/atomic.hpp>

namespace arch {
constexpr usize MINIOS_ARCH_SMP_WORD_BITS = sizeof(u64) * __CHAR_BIT__;
constexpr usize MINIOS_ARCH_SMP_MASK_WORDS =
    (MINIOS_ARCH_SMP_CPU_LIMIT + MINIOS_ARCH_SMP_WORD_BITS - 1) / MINIOS_ARCH_SMP_WORD_BITS;

// Value snapshot for CPU lists and the RV64 affinity ABI. Words are ordered
// by increasing logical CPU number. No allocation; callers serialize writes.
struct CpuMask {
    u64 words[MINIOS_ARCH_SMP_MASK_WORDS]{};

    constexpr void add(usize cpu) {
        if (cpu < MINIOS_ARCH_SMP_CPU_LIMIT) {
            this->words[cpu / MINIOS_ARCH_SMP_WORD_BITS] |= 1ULL << (cpu % MINIOS_ARCH_SMP_WORD_BITS);
        }
    }
    [[nodiscard]] constexpr bool contains(usize cpu) const {
        if (cpu >= MINIOS_ARCH_SMP_CPU_LIMIT) {
            return false;
        }
        return (this->words[cpu / MINIOS_ARCH_SMP_WORD_BITS] & (1ULL << (cpu % MINIOS_ARCH_SMP_WORD_BITS))) != 0;
    }
    [[nodiscard]] constexpr bool empty() const {
        for (const auto word : this->words) {
            if (word) {
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] constexpr CpuMask intersect(const CpuMask& other) const {
        CpuMask result{};
        for (usize i = 0; i < MINIOS_ARCH_SMP_MASK_WORDS; ++i) {
            result.words[i] = this->words[i] & other.words[i];
        }
        return result;
    }
    [[nodiscard]] constexpr CpuMask without(const CpuMask& other) const {
        CpuMask result{};
        for (usize i = 0; i < MINIOS_ARCH_SMP_MASK_WORDS; ++i) {
            result.words[i] = this->words[i] & ~other.words[i];
        }
        return result;
    }
    constexpr void include(const CpuMask& other) {
        for (usize i = 0; i < MINIOS_ARCH_SMP_MASK_WORDS; ++i) {
            this->words[i] |= other.words[i];
        }
    }
    // Visit inclusive runs in ascending order without allocating a list.
    template<typename Visitor>
    constexpr void visit_ranges(Visitor visitor) const {
        for (usize cpu = 0; cpu < MINIOS_ARCH_SMP_CPU_LIMIT; ++cpu) {
            if (!this->contains(cpu)) {
                continue;
            }
            const auto first = cpu;
            while (this->contains(cpu + 1)) {
                ++cpu;
            }
            visitor(first, cpu);
        }
    }
    bool operator==(const CpuMask&) const = default;
};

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
    // Publish one word at a time. A racing membership check observes either
    // the old or new bit; multi-word readers must hold the writer's lock.
    void replace(const CpuMask& mask)
        requires(Capacity == MINIOS_ARCH_SMP_CPU_LIMIT)
    {
        for (usize i = 0; i < MINIOS_ARCH_SMP_MASK_WORDS; ++i) {
            this->words_[i].store(mask.words[i], lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        }
    }

private:
    lib::Atomic<u64> words_[(Capacity + MINIOS_ARCH_SMP_WORD_BITS - 1) / MINIOS_ARCH_SMP_WORD_BITS]{};
};
}  // namespace arch
