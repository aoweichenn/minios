#pragma once

#include <arch/cpu_set.hpp>

namespace proc {
struct Cgroup;

namespace cpuset {
// Caller holds the hierarchy lock. Check a candidate against its siblings
// without modifying the published state. No allocation; O(siblings).
[[nodiscard]] bool compatible(const Cgroup& group, const arch::CpuMask& cpus, const arch::CpuMask& exclusive);
// Recompute exclusive grants top-down and return all isolated CPUs. Requires
// the hierarchy lock. Bounded by groups and sibling comparisons, no recursion
// or heap allocation. The caller refreshes task masks after releasing the lock.
[[nodiscard]] arch::CpuMask rebuild(Cgroup& root, const arch::CpuMask& online);
}  // namespace cpuset
}  // namespace proc
