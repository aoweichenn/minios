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

    void submit(Ticket& request) {
        if (!this->busy_) {
            this->busy_ = true;
            this->grant(request);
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

    void complete() {
        if (this->pending_.empty()) {
            this->busy_ = false;
            return;
        }
        auto* best = lib::container_of(this->pending_.next, &Ticket::link);
        if (!best->barrier) {
            for (auto* node = best->link.next; node != &this->pending_; node = node->next) {
                auto* const candidate = lib::container_of(node, &Ticket::link);
                if (candidate->barrier) {
                    break;
                }
                if (this->precedes(*candidate, *best)) {
                    best = candidate;
                }
            }
        }
        best->link.unlink();
        this->grant(*best);
    }

private:
    // Idle groups cannot accumulate credit. Service at a common ancestor
    // counts once even when several descendants are continuously backlogged.
    static u64 start(const IoShare& group, u64 clock) {
        return static_cast<i64>(group.pass - clock) < 0 ? clock : group.pass;
    }

    [[nodiscard]] bool precedes(const Ticket& candidate, const Ticket& current) const {
        auto clock = this->clock_;
        for (usize i = 0; i < candidate.levels && i < current.levels; ++i) {
            const auto* const left = candidate.path[i];
            const auto* const right = current.path[i];
            if (left != right) {
                const auto lhs = IoDispatchQueue::start(*left, clock);
                const auto rhs = IoDispatchQueue::start(*right, clock);
                return static_cast<i64>(lhs - rhs) < 0;
            }
            clock = left->child_clock;
        }
        return false;
    }

    void grant(Ticket& request) {
        constexpr u64 MINIOS_PROC_IO_DISPATCH_STRIDE_SCALE = 1'000'000;
        auto* clock = &this->clock_;
        for (usize i = 0; i < request.levels; ++i) {
            auto& group = *request.path[i];
            *clock = IoDispatchQueue::start(group, *clock);
            const auto weight = group.weight.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            group.pass = *clock + MINIOS_PROC_IO_DISPATCH_STRIDE_SCALE / weight;
            clock = &group.child_clock;
        }
        // No access to the stack ticket is allowed after this release.
        request.granted.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }

    lib::ListHead pending_{};
    bool busy_ = false;
    u64 clock_ = 0;
};
}  // namespace proc::detail
