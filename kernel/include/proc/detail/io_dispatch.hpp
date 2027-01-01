#pragma once

#include <lib/list.hpp>
#include <proc/io_control.hpp>

namespace proc::container {
// Boot CPU only, after device discovery. No allocation.
void init_io_dispatch();
}  // namespace proc::container

namespace proc::detail {

// One caller-owned ticket per submitting CPU. Classes are pinned for the
// lifetime of the ticket and ordered from the top-level child to the leaf.
template<usize depth>
struct IoTicket {
    lib::ListHead link{};
    IoShare* path[depth]{};
    usize levels = 0;
    u64 block = 0;
    u64 submitted_us = 0;
    u64 queued_us = 0;
    bool barrier = false;
    lib::Atomic<bool> granted{false};
};

// Externally serialized. One request is served at a time. A flush or a
// conflict with an older request ends the reorderable prefix. No allocation;
// O(queued requests + depth) enqueue, O(queued requests * depth) selection.
template<usize depth>
class IoDispatchQueue {
public:
    using Ticket = IoTicket<depth>;

    void submit(Ticket& request, u64 now_us) {
        request.submitted_us = now_us;
        if (!this->busy_) {
            this->busy_ = true;
            this->grant(request, now_us);
            return;
        }
        for (auto* node = this->pending_.next; node != &this->pending_; node = node->next) {
            const auto& older = *lib::container_of(node, &Ticket::link);
            if (older.block == request.block) {
                request.barrier = true;
                break;
            }
        }
        this->pending_.push_back(&request.link);
    }

    void complete(u64 now_us) {
        if (this->pending_.empty()) {
            this->busy_ = false;
            this->boosts_ = 0;
            return;
        }
        constexpr usize MINIOS_PROC_IO_DISPATCH_MAX_BOOSTS = 8;
        auto* const oldest = lib::container_of(this->pending_.next, &Ticket::link);
        auto* best = oldest;
        auto* weighted = oldest;
        if (!best->barrier && this->boosts_ < MINIOS_PROC_IO_DISPATCH_MAX_BOOSTS) {
            for (auto* node = best->link.next; node != &this->pending_; node = node->next) {
                auto* const candidate = lib::container_of(node, &Ticket::link);
                if (candidate->barrier) {
                    break;
                }
                if (this->precedes(*candidate, *weighted, now_us, false)) {
                    weighted = candidate;
                }
                if (this->precedes(*candidate, *best, now_us, true)) {
                    best = candidate;
                }
            }
        }
        this->boosts_ = best != weighted ? this->boosts_ + 1 : 0;
        best->link.unlink();
        this->grant(*best, now_us);
    }

private:
    // Idle groups cannot accumulate credit. Service at a common ancestor
    // counts once even when several descendants are continuously backlogged.
    static u64 start(const IoShare& group, u64 clock) {
        return static_cast<i64>(group.pass - clock) < 0 ? clock : group.pass;
    }

    static bool protect_peer(const Ticket& request, usize level, u64 now_us, u64 target, u64 peer_target) {
        if (!target || (peer_target && target >= peer_target)) {
            return false;
        }
        return request.path[level]->latency.urgent(now_us, request.submitted_us, target);
    }

    [[nodiscard]] bool precedes(const Ticket& candidate, const Ticket& current, u64 now_us, bool protect) const {
        auto clock = this->clock_;
        for (usize i = 0; i < candidate.levels && i < current.levels; ++i) {
            const auto* const left = candidate.path[i];
            const auto* const right = current.path[i];
            if (left == right) {
                clock = left->child_clock;
                continue;
            }
            if (protect) {
                const auto left_target = left->latency.target_us();
                const auto right_target = right->latency.target_us();
                if (IoDispatchQueue::protect_peer(candidate, i, now_us, left_target, right_target)) {
                    return true;
                }
                if (IoDispatchQueue::protect_peer(current, i, now_us, right_target, left_target)) {
                    return false;
                }
            }
            const auto lhs = IoDispatchQueue::start(*left, clock);
            const auto rhs = IoDispatchQueue::start(*right, clock);
            return static_cast<i64>(lhs - rhs) < 0;
        }
        return false;
    }

    void grant(Ticket& request, u64 now_us) {
        constexpr u64 MINIOS_PROC_IO_DISPATCH_STRIDE_SCALE = 1'000'000;
        auto* clock = &this->clock_;
        for (usize i = 0; i < request.levels; ++i) {
            auto& group = *request.path[i];
            *clock = IoDispatchQueue::start(group, *clock);
            const auto weight = group.weight.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            group.pass = *clock + MINIOS_PROC_IO_DISPATCH_STRIDE_SCALE / weight;
            clock = &group.child_clock;
        }
        request.queued_us = now_us - request.submitted_us;
        // No access to the stack ticket is allowed after this release.
        request.granted.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }

    lib::ListHead pending_{};
    bool busy_ = false;
    usize boosts_ = 0;
    u64 clock_ = 0;
};
}  // namespace proc::detail
