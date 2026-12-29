#pragma once
#include <arch/config.hpp>
#include <lib/list.hpp>
#include <sync/spinlock.hpp>

namespace sync {
struct IndexSample {
    u64 searches = 0;
    u64 probes = 0;
    u64 contended = 0;
};

// 元素及链结由调用者持有。插入和移除为 O(1)，查找为 O(桶长)，均不分配。
// 策略负责将对象映射到稳定的键。发布期间禁止更改键或复用链结。
// 同一对象的发布、摘除、回收须由所有者串行化。不同桶可并发，桶内关中断。
// 谓词和命中回调不得阻塞或重入。需要带出指针时在回调中取得引用。
template<typename T, lib::ListHead T::* Link, typename Policy, bool Measure = false>
class IntrusiveIndex {
    static constexpr usize MINIOS_SYNC_INDEX_BUCKET_COUNT = Policy::MINIOS_SYNC_INDEX_BUCKET_COUNT;
    static_assert(MINIOS_SYNC_INDEX_BUCKET_COUNT > 0);
    struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) Bucket {
        IrqSpinLock lock;
        lib::ListHead items;
        IndexSample sample;
    };
    class Guard {
    public:
        explicit Guard(Bucket& bucket) : bucket_(bucket) {
            if constexpr (Measure) {
                const auto acquired = bucket.lock.try_lock_irqsave(this->enabled_);
                if (acquired) {
                    return;
                }
                this->enabled_ = bucket.lock.lock_irqsave();
                ++bucket.sample.contended;
            } else {
                this->enabled_ = bucket.lock.lock_irqsave();
            }
        }
        ~Guard() { this->bucket_.lock.unlock_irqrestore(this->enabled_); }
        Guard(const Guard&) = delete;
        Guard& operator=(const Guard&) = delete;

    private:
        Bucket& bucket_;
        bool enabled_ = false;
    };

public:
    void insert(T& item) {
        auto& bucket = this->bucket(Policy::key(item));
        IrqLockGuard guard(bucket.lock);
        bucket.items.push_front(&(item.*Link));
    }
    void erase(T& item) {
        auto& bucket = this->bucket(Policy::key(item));
        IrqLockGuard guard(bucket.lock);
        (item.*Link).unlink();
    }

    template<typename Match, typename Retain>
    [[nodiscard]] bool find(usize key, Match matches, Retain retain) {
        auto& bucket = this->bucket(key);
        Guard guard(bucket);
        if constexpr (Measure) {
            ++bucket.sample.searches;
        }
        auto& head = bucket.items;
        for (auto* node = head.next; node != &head; node = node->next) {
            if constexpr (Measure) {
                ++bucket.sample.probes;
            }
            auto& item = *lib::container_of(node, Link);
            if (matches(item)) {
                retain(item);
                return true;
            }
        }
        return false;
    }

    // 只用于实验。逐桶取样清零，调用者负责在负载静止时读取全局精确值。
    [[nodiscard]] IndexSample take_sample()
        requires(Measure)
    {
        IndexSample result;
        for (auto& bucket : this->buckets_) {
            IrqLockGuard guard(bucket.lock);
            result.searches += bucket.sample.searches;
            result.probes += bucket.sample.probes;
            result.contended += bucket.sample.contended;
            bucket.sample = {};
        }
        return result;
    }

private:
    Bucket& bucket(usize key) { return this->buckets_[key % MINIOS_SYNC_INDEX_BUCKET_COUNT]; }
    Bucket buckets_[MINIOS_SYNC_INDEX_BUCKET_COUNT]{};
};
}  // namespace sync
