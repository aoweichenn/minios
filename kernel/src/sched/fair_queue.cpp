#include <sched/detail/fair_queue.hpp>

namespace sched::detail {
namespace {
constexpr auto MINIOS_SCHED_LOAD_HINT_ORDER = lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER;
}

void FairQueue::init() {
    this->runnable_.init();
    this->count_.store(0, MINIOS_SCHED_LOAD_HINT_ORDER);
    this->min_vruntime_ = 0;
}

u64 FairQueue::load_hint() const {
    return this->count_.load(MINIOS_SCHED_LOAD_HINT_ORDER);
}

void FairQueue::enqueue(Task* task) {
    if (task->vruntime < this->min_vruntime_) {
        task->vruntime = this->min_vruntime_;
    }
    task->vdeadline = task->vruntime + virtual_delta(task->slice_ticks, task->weight);
    task->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    this->runnable_.push_back(&task->rq_link);
    this->count_.fetch_add(1, MINIOS_SCHED_LOAD_HINT_ORDER);
}

Task* FairQueue::detach(Task* task) {
    task->rq_link.unlink();
    this->count_.fetch_sub(1, MINIOS_SCHED_LOAD_HINT_ORDER);
    return task;
}

Task* FairQueue::steal_tail() {
    if (this->runnable_.empty()) {
        return nullptr;
    }
    return this->detach(lib::container_of(this->runnable_.prev, &Task::rq_link));
}

u64 FairQueue::minimum_runtime() const {
    auto minimum = u64{UINT64_MAX};
    for (auto* node = this->runnable_.next; node != &this->runnable_; node = node->next) {
        const auto* task = lib::container_of(node, &Task::rq_link);
        if (task->vruntime < minimum) {
            minimum = task->vruntime;
        }
    }
    return minimum;
}

u64 FairQueue::eligibility_limit(u64 minimum) const {
    // 先减去最小值再加权，避免直接累加长时间运行后的绝对虚拟时间。
    u64 sum = 0;
    u64 weights = 0;
    for (auto* node = this->runnable_.next; node != &this->runnable_; node = node->next) {
        const auto* task = lib::container_of(node, &Task::rq_link);
        const auto weight = task->weight ? task->weight : MINIOS_SCHED_TASK_NICE0_WEIGHT;
        sum += (task->vruntime - minimum) * weight;
        weights += weight;
    }
    return minimum + sum / weights;
}

Task* FairQueue::pick_next() {
    if (this->runnable_.empty()) {
        return nullptr;
    }
    const auto minimum = this->minimum_runtime();
    if (minimum > this->min_vruntime_) {
        this->min_vruntime_ = minimum;
    }
    const auto limit = this->eligibility_limit(minimum);
    Task* best = nullptr;
    for (auto* node = this->runnable_.next; node != &this->runnable_; node = node->next) {
        auto* task = lib::container_of(node, &Task::rq_link);
        if (task->vruntime > limit) {
            continue;
        }
        if (!best || task->vdeadline < best->vdeadline) {
            best = task;
        }
    }
    // limit 不小于 minimum，非空队列至少有一个候选。相同截止时间保留先入队者。
    return this->detach(best);
}
}  // namespace sched::detail
