#include <sched/detail/fair_queue.hpp>

namespace sched::detail {
namespace {
constexpr auto MINIOS_SCHED_LOAD_HINT_ORDER = lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER;
}

void FairQueue::init(BudgetCheck check) {
    this->check_ = check;
    this->runnable_.init();
    this->count_.store(0, MINIOS_SCHED_LOAD_HINT_ORDER);
    this->min_vruntime_ = 0;
}

u64 FairQueue::load_hint() const {
    return this->count_.load(MINIOS_SCHED_LOAD_HINT_ORDER);
}

void FairQueue::enqueue(Task* task) {
    task->rq_budget_available = this->available(*task);
    if (task->vruntime < this->min_vruntime_) {
        task->vruntime = this->min_vruntime_;
    }
    const auto delta = virtual_delta(task->slice_ticks, task->weight.load());
    const auto available = UINT64_MAX - task->vruntime;
    task->vdeadline = delta > available ? UINT64_MAX : task->vruntime + delta;
    this->runnable_.push_back(&task->rq_link);
    this->count_.fetch_add(1, MINIOS_SCHED_LOAD_HINT_ORDER);
}

bool FairQueue::has_ready() const {
    for (auto* node = this->runnable_.next; node != &this->runnable_; node = node->next) {
        if (this->available(*lib::container_of(node, &Task::rq_link))) {
            return true;
        }
    }
    return false;
}

Task* FairQueue::detach(Task* task) {
    task->rq_link.unlink();
    this->count_.fetch_sub(1, MINIOS_SCHED_LOAD_HINT_ORDER);
    return task;
}

Task* FairQueue::steal_tail(u32 cpu) {
    for (auto* link = this->runnable_.prev; link != &this->runnable_; link = link->prev) {
        auto* const task = lib::container_of(link, &Task::rq_link);
        const auto movable = !task->cpuset_isolated.load() && task->cpu_allowed(cpu);
        if (movable && this->available(*task)) {
            return this->detach(task);
        }
    }
    return nullptr;
}

u64 FairQueue::minimum_runtime(bool skip_idle) const {
    auto minimum = u64{UINT64_MAX};
    for (auto* node = this->runnable_.next; node != &this->runnable_; node = node->next) {
        const auto* task = lib::container_of(node, &Task::rq_link);
        if (!task->rq_budget_available) {
            continue;
        }
        if (skip_idle && task->rq_idle) {
            continue;
        }
        if (task->vruntime < minimum) {
            minimum = task->vruntime;
        }
    }
    return minimum;
}

u64 FairQueue::eligibility_limit(u64 minimum, bool skip_idle) const {
    // 先减去最小值再加权，避免直接累加长时间运行后的绝对虚拟时间。
    u64 sum = 0;
    u64 weights = 0;
    for (auto* node = this->runnable_.next; node != &this->runnable_; node = node->next) {
        const auto* task = lib::container_of(node, &Task::rq_link);
        if (!task->rq_budget_available) {
            continue;
        }
        if (skip_idle && task->rq_idle) {
            continue;
        }
        const auto effective = task->weight.load();
        const auto weight = effective ? effective : MINIOS_SCHED_TASK_NICE0_WEIGHT;
        // 数据超出累加器时只调度最小 vruntime，避免回绕改变候选集合。
        if (weight > UINT64_MAX - weights) {
            return minimum;
        }
        const auto delta = task->vruntime - minimum;
        if (delta > (UINT64_MAX - sum) / weight) {
            return minimum;
        }
        sum += delta * weight;
        weights += weight;
    }
    if (!weights) {
        return minimum;
    }
    return minimum + sum / weights;
}

Task* FairQueue::pick_next() {
    if (this->runnable_.empty()) {
        return nullptr;
    }
    if (this->runnable_.next == this->runnable_.prev) {
        auto* const only = lib::container_of(this->runnable_.next, &Task::rq_link);
        if (!this->available(*only)) {
            return nullptr;
        }
        if (only->vruntime > this->min_vruntime_) {
            this->min_vruntime_ = only->vruntime;
        }
        return this->detach(only);
    }
    bool has_normal = false;
    bool has_candidate = false;
    for (auto* node = this->runnable_.next; node != &this->runnable_; node = node->next) {
        auto* const task = lib::container_of(node, &Task::rq_link);
        task->rq_budget_available = this->available(*task);
        if (!task->rq_budget_available) {
            continue;
        }
        has_candidate = true;
        task->rq_idle = task->cgroup_idle.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (!task->rq_idle) {
            has_normal = true;
        }
    }
    if (!has_candidate) {
        return nullptr;
    }
    const auto skip_idle = has_normal;
    const auto minimum = this->minimum_runtime(skip_idle);
    if (minimum > this->min_vruntime_) {
        this->min_vruntime_ = minimum;
    }
    const auto limit = this->eligibility_limit(minimum, skip_idle);
    Task* best = nullptr;
    for (auto* node = this->runnable_.next; node != &this->runnable_; node = node->next) {
        auto* task = lib::container_of(node, &Task::rq_link);
        if (!task->rq_budget_available) {
            continue;
        }
        if (skip_idle && task->rq_idle) {
            continue;
        }
        if (task->vruntime > limit) {
            continue;
        }
        if (!best || task->vdeadline < best->vdeadline) {
            best = task;
        }
    }
    // limit 不小于 minimum，非空队列至少有一个候选。相同截止时间保留先入队者。
    if (!best) {
        return nullptr;
    }
    return this->detach(best);
}
}  // namespace sched::detail
