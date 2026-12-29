#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <proc/container.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::proc;
using namespace ::proc::container;

void check_containers() {
    bool ok = run_container_demo("ct-init", /*mem_limit_pages=*/16,
                                 /*cpu_quota_ticks=*/20, /*verbose=*/true);
    KASSERT(group_count() == 1, "容器退出后应仅保留根组");
    KASSERT(ok, "Topic C3 container isolation self-test failed!");
    lib::kprintf(
        "[topic-c] C3 Container (PID NS=1 + Mount NS /overlay + Cgroup v2 "
        "mem/cpu): PASS\n");
}
}  // namespace tests
