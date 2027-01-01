#include <lib/list.hpp>
#include <proc/container.hpp>
#include <proc/detail/cpuset.hpp>

namespace proc::cpuset {
namespace {
using enum CpusetPartition;
constexpr char MINIOS_PROC_CPUSET_EMPTY_REASON[] = "cpuset.cpus and cpuset.cpus.exclusive are empty";
constexpr char MINIOS_PROC_CPUSET_PARENT_REASON[] = "Parent is an invalid partition root";
constexpr char MINIOS_PROC_CPUSET_CONFLICT_REASON[] = "Cpu list in cpuset.cpus not exclusive";
constexpr char MINIOS_PROC_CPUSET_UNAVAILABLE_REASON[] = "Parent unable to distribute cpu downstream";
constexpr char MINIOS_PROC_CPUSET_INVALID_REASON[] = "Invalid cpu list in cpuset.cpus.exclusive";
constexpr char MINIOS_PROC_CPUSET_ACCESS_REASON[] = "Enable partition not permitted";

const arch::CpuMask& requested(const arch::CpuMask& cpus, const arch::CpuMask& exclusive) {
    return exclusive.empty() ? cpus : exclusive;
}

bool siblings_allow(const Cgroup& group, const arch::CpuMask& cpus, const arch::CpuMask& exclusive, bool active) {
    const auto& list = group.parent->children;
    const auto& candidate = requested(cpus, exclusive);
    for (auto* link = list.next; link != &list; link = link->next) {
        const auto* const sibling = lib::container_of(link, &Cgroup::child_link);
        if (sibling == &group) {
            continue;
        }
        const auto& peer = sibling->cpuset;
        const auto& other = requested(sibling->cpuset_cpus, peer.exclusive);
        const auto overlap = candidate.intersect(other);
        if (overlap.empty()) {
            continue;
        }
        if (active || peer.status.active()) {
            return false;
        }
        if (!exclusive.empty() && !peer.exclusive.empty()) {
            return false;
        }
        // An inactive exclusive request can overlap part of a regular
        // sibling's request but may not consume its entire CPU list.
        if (!exclusive.empty() && overlap == other) {
            return false;
        }
        if (!peer.exclusive.empty() && overlap == candidate) {
            return false;
        }
    }
    return true;
}

const char* activate(Cgroup& group, Cgroup& root, arch::CpuMask& isolated) {
    auto& state = group.cpuset;
    auto& parent = group.parent->cpuset;
    if (state.exclusive.empty() && group.cpuset_cpus.empty()) {
        return MINIOS_PROC_CPUSET_EMPTY_REASON;
    }
    if (parent.status.error) {
        return MINIOS_PROC_CPUSET_PARENT_REASON;
    }
    if (!siblings_allow(group, group.cpuset_cpus, state.exclusive, true)) {
        return MINIOS_PROC_CPUSET_CONFLICT_REASON;
    }
    const auto remote = !parent.status.active();
    if (remote && !state.remote_allowed) {
        return MINIOS_PROC_CPUSET_ACCESS_REASON;
    }
    // A remote partition needs an explicit exclusive path up to the top
    // group and cannot take CPUs already assigned to a local partition.
    auto& donor = remote ? root.cpuset : parent;
    if (state.granted.empty() || !state.granted.intersect(donor.delegated).empty()) {
        return MINIOS_PROC_CPUSET_INVALID_REASON;
    }
    const auto remaining = donor.granted.without(donor.delegated);
    if (remaining.without(state.granted).empty()) {
        // Reserve one CPU even in an empty donor so a concurrent migration
        // never observes an empty runnable set.
        return remote ? MINIOS_PROC_CPUSET_INVALID_REASON : MINIOS_PROC_CPUSET_UNAVAILABLE_REASON;
    }
    donor.delegated.include(state.granted);
    if (state.status.mode == MINIOS_PROC_CONTAINER_CPUSET_ISOLATED_MODE) {
        isolated.include(state.granted);
    } else {
        isolated = isolated.without(state.granted);
    }
    return nullptr;
}

Cgroup* next_group(Cgroup& root, Cgroup& current) {
    if (!current.children.empty()) {
        return lib::container_of(current.children.next, &Cgroup::child_link);
    }
    for (auto* cursor = &current; cursor != &root; cursor = cursor->parent) {
        auto* const next = cursor->child_link.next;
        if (next != &cursor->parent->children) {
            return lib::container_of(next, &Cgroup::child_link);
        }
    }
    return nullptr;
}
}  // namespace

bool compatible(const Cgroup& group, const arch::CpuMask& cpus, const arch::CpuMask& exclusive) {
    return siblings_allow(group, cpus, exclusive, group.cpuset.status.active());
}

arch::CpuMask rebuild(Cgroup& root, const arch::CpuMask& online) {
    root.cpuset.status = {MINIOS_PROC_CONTAINER_CPUSET_ROOT_MODE, nullptr};
    root.cpuset.granted = online;
    root.cpuset.delegated = {};
    arch::CpuMask isolated{};
    for (auto* group = next_group(root, root); group; group = next_group(root, *group)) {
        auto& state = group->cpuset;
        state.delegated = {};
        state.status.error = nullptr;
        const auto& available = group->parent->cpuset.granted;
        if (state.status.mode == MINIOS_PROC_CONTAINER_CPUSET_MEMBER_MODE) {
            state.granted = available.intersect(state.exclusive);
            continue;
        }
        state.granted = available.intersect(requested(group->cpuset_cpus, state.exclusive));
        state.status.error = activate(*group, root, isolated);
        if (state.status.error && state.exclusive.empty()) {
            state.granted = {};
        }
    }
    return isolated;
}
}  // namespace proc::cpuset
