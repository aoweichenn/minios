#pragma once
#include <sched/task.hpp>

namespace sched::detail {
constexpr u64 MINIOS_SCHED_VIRTUAL_TICK_UNITS = 1024;

// 为避免不同权重的时间片全部舍入为零，先放大 tick。仅用于内核给定的小时间片。
[[nodiscard]] constexpr u64 virtual_delta(u64 ticks, u64 weight) {
    const auto divisor = weight ? weight : MINIOS_SCHED_TASK_NICE0_WEIGHT;
    return ticks * MINIOS_SCHED_VIRTUAL_TICK_UNITS * MINIOS_SCHED_TASK_NICE0_WEIGHT / divisor;
}

// 不拥有任务，不分配。除 load_hint 外，调用者独占当前 CPU 的运行队列锁。
// 调用者须保证一条 rq_link 同时只在一个队列中。摘取时原子维护计数，空队列返回空指针。
// 入队 O(1)，选择下一项和从队尾寻找允许在目标核运行的任务最坏 O(n)。
// 负载只是选核提示，不能代替加锁检查。
class FairQueue {
public:
    // Optional nonblocking quota predicate. Called with the queue lock
    // held, once per candidate in a scheduling pass. It may record wait
    // time on the queued task, but must not alter queue membership.
    using BudgetCheck = bool (*)(Task&);
    void init(BudgetCheck check = nullptr);
    void enqueue(Task* task);
    // O(n) with the queue lock held. A throttled queue can idle until
    // the next timer interrupt or wakeup, even with a nonzero load hint.
    [[nodiscard]] bool has_ready() const;
    [[nodiscard]] Task* pick_next();
    [[nodiscard]] Task* steal_tail(u32 cpu);
    [[nodiscard]] u64 load_hint() const;

private:
    [[nodiscard]] u64 minimum_runtime(bool skip_idle) const;
    [[nodiscard]] u64 eligibility_limit(u64 minimum, bool skip_idle) const;
    Task* detach(Task* task);
    [[nodiscard]] bool available(Task& task) const { return !this->check_ || this->check_(task); }

    BudgetCheck check_ = nullptr;
    lib::ListHead runnable_;
    lib::Atomic<u64> count_{0};
    u64 min_vruntime_ = 0;
};
}  // namespace sched::detail
