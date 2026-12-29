#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <proc/container.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::proc;
using namespace ::proc::container;

void check_containers() {
    Cgroup group{};
    group.memory_max_pages = UINT64_MAX;
    const auto initial = group.try_charge_memory(1);
    KASSERT(initial, "配额首笔记账失败");
    const auto overflow = group.try_charge_memory(UINT64_MAX);
    KASSERT(!overflow && group.memory_current_pages == 1, "配额加法回绕");
    group.cpu_quota_ticks = UINT64_MAX;
    const auto allowed = group.account_cpu(1);
    const auto throttled = !group.account_cpu(UINT64_MAX);
    KASSERT(allowed && throttled, "CPU 用量回绕");

    bool ok = run_container_demo("ct-init", /*mem_limit_pages=*/16,
                                 /*cpu_quota_ticks=*/20, /*verbose=*/true);
    KASSERT(group_count() == 1, "容器退出后应仅保留根组");
    KASSERT(ok, "Topic C3 container isolation self-test failed!");
    lib::kprintf(
        "[topic-c] C3 Container (PID NS=1 + Mount NS /overlay + Cgroup v2 "
        "mem/cpu): PASS\n");
}
}  // namespace tests
