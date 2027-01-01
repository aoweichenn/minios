#include <arch/timer.hpp>
#include <arch/trap.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <mm/buddy.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <proc/container.hpp>
#include <proc/detail/cpuset.hpp>
#include <proc/elf.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <tests/boot.hpp>

extern "C" {
extern const u8 _binary_user_container_start[];
extern const u8 _binary_user_container_end[];
}

namespace tests {
using namespace ::proc;
using namespace ::proc::container;

namespace {
void check_child(void* data) {
    auto* const parent = static_cast<sched::Task*>(data);
    auto* const child = sched::current();
    KASSERT(child->pid_ns == parent->pid_ns && child->ns_pid == 2, "namespace child pid");
    KASSERT(child->mnt_ns == parent->mnt_ns && child->cgroup == parent->cgroup, "namespace inheritance");
}
void check_family(void*) {
    auto* const pid = create_pid_ns("family");
    auto* const mount = create_mnt_ns("family", "/overlay");
    auto* const group = create_cgroup("family", 64, 0);
    KASSERT(pid && mount, "namespace fixture");
    KASSERT(group, "group fixture");
    auto* const parent = sched::current();
    attach(*parent, *pid, *mount, *group);
    put_pid_ns(pid);
    put_mnt_ns(mount);
    destroy_cgroup(group);
    // 首次缺失查找会给私有目录增加负目录项。与相同缓存状态下的子任务退出后比较。
    const auto absent = fs::path_lookup("/../../proc/meminfo");
    KASSERT(!absent, "host procfs visible");
    const auto baseline = group->kernel_bytes;
    KASSERT(baseline, "private names must be charged");
    auto* const child = sched::kthread_create("ns-child", check_child, parent);
    KASSERT(child, "namespace child");
    const auto waited = sched::wait_pid(child->visible_pid());
    KASSERT(waited == 0 && group->nr_tasks == 1, "namespace child not released");
    auto* const space = mm::mm_create();
    KASSERT(space, "namespace address space");
    const auto bytes = static_cast<usize>(_binary_user_container_end - _binary_user_container_start);
    const auto image = elf::load(space, _binary_user_container_start, bytes);
    KASSERT(image.ok, "namespace image");
    auto* const user = sched::spawn_user_task("ns-user", space, image.entry_pc, image.user_sp);
    KASSERT(user, "namespace user");
    const auto code = sched::wait_pid(user->visible_pid());
    KASSERT(code == 0, "user fork lost namespace");
    KASSERT(pid->task_count.load() == 1 && group->kernel_bytes == baseline, "child kernel charge leaked");
    const auto cached = (baseline + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1) / mm::MINIOS_MM_PAGE_SIZE_BYTES;
    KASSERT(group->memory_current_pages == cached, "child resident charge leaked");
}

constexpr char MINIOS_TEST_CONTAINER_SHARED_PATH[] = "/private.txt";
constexpr u32 MINIOS_TEST_CONTAINER_CREATE_FLAGS =
    fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK | fs::MINIOS_FS_OPEN_RDWR_MODE;

void leave_private_file(void*) {
    auto* const pid = create_pid_ns("private");
    auto* const mount = create_mnt_ns("private", "/overlay");
    auto* const group = create_cgroup("private", 32, 0);
    KASSERT(pid && mount, "private namespace");
    KASSERT(group, "private cgroup");
    attach(*sched::current(), *pid, *mount, *group);
    put_pid_ns(pid);
    put_mnt_ns(mount);
    destroy_cgroup(group);
    auto* const file = fs::open(MINIOS_TEST_CONTAINER_SHARED_PATH, MINIOS_TEST_CONTAINER_CREATE_FLAGS);
    KASSERT(file, "another container owns my file");
    const char marker = 'C';
    const auto written = fs::write(file, &marker, 1);
    const auto synced = fs::fsync(file);
    fs::close(file);
    KASSERT(written == 1 && synced, "private write");
    const auto created = fs::mkdir("/nested");
    KASSERT(created, "private mkdir");
    auto* const nested = fs::open("/nested/child", MINIOS_TEST_CONTAINER_CREATE_FLAGS);
    KASSERT(nested, "private nested child");
    fs::close(nested);
    const auto early = fs::unlink("/nested");
    KASSERT(!early, "removed nonempty private directory");
    const auto removed = fs::unlink("/nested/child");
    const auto empty = fs::unlink("/nested");
    KASSERT(removed && empty, "private directory cleanup");
}

void check_mount_clone_lifetime() {
    auto* const original = create_mnt_ns("clone-origin", "/overlay");
    KASSERT(original, "clone origin");
    auto* const first_clone = clone_mnt_ns(original, nullptr);
    KASSERT(first_clone && first_clone->root == original->root, "clone view");
    KASSERT(first_clone->id != original->id, "clone id");
    auto* const shared_root = first_clone->root;
    put_mnt_ns(original);
    KASSERT(first_clone->root == shared_root, "clone backing released early");
    auto* const second_clone = clone_mnt_ns(first_clone, nullptr);
    KASSERT(second_clone && second_clone->root == shared_root, "second clone view");
    KASSERT(second_clone->id != first_clone->id, "second clone id");
    put_mnt_ns(first_clone);
    KASSERT(second_clone->root == shared_root, "second clone backing released early");
    put_mnt_ns(second_clone);
    auto* const root_clone = clone_mnt_ns(nullptr, nullptr);
    KASSERT(root_clone, "root clone");
    KASSERT(root_clone->root == fs::root_dentry(), "root clone view");
    KASSERT(root_clone->id != root_mnt_namespace()->id, "root clone id");
    put_mnt_ns(root_clone);
}

void check_private_mounts() {
    check_mount_clone_lifetime();
    for (usize i = 0; i < 2; ++i) {
        auto* const child = sched::kthread_create("private", leave_private_file);
        KASSERT(child, "private init");
        const auto status = sched::wait_pid(child->pid);
        KASSERT(!status, "private init exited");
        const auto visible = fs::path_lookup("/overlay/private.txt");
        KASSERT(!visible, "container file leaked to host");
        KASSERT(group_count() == 1, "private group leaked");
    }
}

void check_kernel_charges(void*) {
    auto* const pid = create_pid_ns("kernel-budget");
    auto* const mount = create_mnt_ns("kernel-budget", "/overlay");
    auto* const group = create_cgroup("kernel-budget", 2, 0);
    KASSERT(pid && mount, "allocation namespaces");
    KASSERT(group, "allocation group");
    attach(*sched::current(), *pid, *mount, *group);
    put_pid_ns(pid);
    put_mnt_ns(mount);
    destroy_cgroup(group);
    auto* const small = mm::slub::kmalloc(32);
    auto* const page = mm::slub::kmalloc(mm::MINIOS_MM_PAGE_SIZE_BYTES);
    KASSERT(small && page, "in-budget allocations");
    auto* const excess = mm::slub::kmalloc(mm::MINIOS_MM_PAGE_SIZE_BYTES);
    KASSERT(!excess, "kernel heap bypassed cgroup");
    auto* const child = sched::kthread_create("over-budget", check_child, sched::current());
    KASSERT(!child, "kernel stack bypassed cgroup");
    mm::slub::kfree(small);
    mm::slub::kfree(page);
    KASSERT(!group->memory_current_pages, "failed allocation left a charge");
}

void check_hierarchy_depth() {
    constexpr char MINIOS_TESTS_CONTAINERS_DEPTH_CHILD_NAME[] = "depth";
    const auto before = group_count();
    auto* const root = root_cgroup();
    auto* parent = root;
    for (usize depth = 0; depth < MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT; ++depth) {
        parent = cgroup_create_child(parent, MINIOS_TESTS_CONTAINERS_DEPTH_CHILD_NAME);
        KASSERT(parent, "cgroup: rejected supported depth");
    }
    bool limited = false;
    const auto version = cgroup_hierarchy_version()->load();
    auto* const overflow = cgroup_create_child(parent, MINIOS_TESTS_CONTAINERS_DEPTH_CHILD_NAME, &limited);
    KASSERT(!overflow && limited, "cgroup: accepted unreachable depth");
    KASSERT(cgroup_hierarchy_version()->load() == version, "cgroup: rejected creation published a hierarchy change");
    while (parent != root) {
        auto* const child = parent;
        parent = child->parent;
        const auto removed = cgroup_remove_child(parent, MINIOS_TESTS_CONTAINERS_DEPTH_CHILD_NAME);
        KASSERT(removed, "cgroup: depth fixture cleanup");
        destroy_cgroup(child);
    }
    KASSERT(group_count() == before, "cgroup: depth fixture leaked");
}

void check_job_namespaces() {
    constexpr u32 MINIOS_TESTS_CONTAINERS_JOB_GLOBAL_ID = 41;
    constexpr char MINIOS_TESTS_CONTAINERS_JOB_FIRST_NAME[] = "job-first";
    constexpr char MINIOS_TESTS_CONTAINERS_JOB_OTHER_NAME[] = "job-peer";
    lib::ScopedOwner<PidNamespace, put_pid_ns> first(create_pid_ns(MINIOS_TESTS_CONTAINERS_JOB_FIRST_NAME));
    lib::ScopedOwner<PidNamespace, put_pid_ns> peer(create_pid_ns(MINIOS_TESTS_CONTAINERS_JOB_OTHER_NAME));
    KASSERT(first && peer, "job: fixture namespaces");
    sched::JobId job{};
    {
        lib::ScopedOwner<sched::Task> leader(new sched::Task());
        KASSERT(leader, "job: fixture leader");
        leader->pid = MINIOS_TESTS_CONTAINERS_JOB_GLOBAL_ID;
        leader->pid_ns = first.get();
        leader->pid_by_level[1] = 1;
        job.assign(*leader);
    }
    KASSERT(job.visible(nullptr) == MINIOS_TESTS_CONTAINERS_JOB_GLOBAL_ID, "job: leader identity lost");
    KASSERT(job.visible(first.get()) == 1, "job: missing namespace ID");
    KASSERT(!job.visible(peer.get()), "job: equal-depth namespace ID leak");
}

void check_dying_descendants() {
    constexpr char MINIOS_TESTS_CONTAINERS_DYING_GROUP_NAME[] = "retained";
    constexpr usize MINIOS_TESTS_CONTAINERS_DYING_NESTED_COUNT = 2;
    auto* const root = root_cgroup();
    const auto before = cgroup_descendants(*root);
    auto* const top = cgroup_create_child(root, MINIOS_TESTS_CONTAINERS_DYING_GROUP_NAME);
    KASSERT(top, "cgroup: retained parent");
    auto* const leaf = cgroup_create_child(top, MINIOS_TESTS_CONTAINERS_DYING_GROUP_NAME);
    KASSERT(leaf, "cgroup: retained child");
    KASSERT(!cgroup_remove_child(root, top->name), "cgroup: removed populated branch");
    KASSERT(cgroup_descendants(*root).dying == before.dying, "cgroup: failed removal changed count");
    KASSERT(cgroup_remove_child(top, leaf->name), "cgroup: unlink leaf");
    KASSERT(cgroup_descendants(*top).dying == 1, "cgroup: retained leaf invisible");
    KASSERT(cgroup_remove_child(root, top->name), "cgroup: unlink parent");
    destroy_cgroup(top);
    const auto held = cgroup_descendants(*root);
    KASSERT(held.live == before.live, "cgroup: unlinked groups still live");
    KASSERT(held.dying == before.dying + MINIOS_TESTS_CONTAINERS_DYING_NESTED_COUNT, "cgroup: lost dying chain");
    auto* const replacement = cgroup_create_child(root, MINIOS_TESTS_CONTAINERS_DYING_GROUP_NAME);
    KASSERT(replacement && !cgroup_descendants(*replacement).dying, "cgroup: replacement inherited old state");
    destroy_cgroup(leaf);
    const auto released = cgroup_descendants(*root);
    KASSERT(released.live == before.live + 1 && released.dying == before.dying, "cgroup: dangling dying references");
    KASSERT(cgroup_remove_child(root, replacement->name), "cgroup: replacement removal");
    destroy_cgroup(replacement);
}

__attribute__((noinline)) void check_io_limits() {
    constexpr u64 MINIOS_TESTS_CONTAINERS_IO_BYTES = 4096;
    constexpr u64 MINIOS_TESTS_CONTAINERS_IO_READ_BPS = 8192;
    constexpr u64 MINIOS_TESTS_CONTAINERS_IO_WRITE_BPS = 16384;
    constexpr u64 MINIOS_TESTS_CONTAINERS_IO_READ_IOPS = 4;
    constexpr u64 MINIOS_TESTS_CONTAINERS_IO_WRITE_IOPS = 2;
    constexpr u64 MINIOS_TESTS_CONTAINERS_IO_START_US = 111;
    constexpr u64 MINIOS_TESTS_CONTAINERS_IO_HALF_SECOND_US = 500000;
    constexpr u64 MINIOS_TESTS_CONTAINERS_IO_WIDE_RATE = UINT64_MAX - 1;
    constexpr IoLimits MINIOS_TESTS_CONTAINERS_IO_LIMITS{MINIOS_TESTS_CONTAINERS_IO_READ_BPS,
                                                         MINIOS_TESTS_CONTAINERS_IO_WRITE_BPS,
                                                         MINIOS_TESTS_CONTAINERS_IO_READ_IOPS,
                                                         MINIOS_TESTS_CONTAINERS_IO_WRITE_IOPS};
    IoUsage read{};
    read.add(false, MINIOS_TESTS_CONTAINERS_IO_BYTES, 1);
    IoUsage write{};
    write.add(true, MINIOS_TESTS_CONTAINERS_IO_BYTES, 1);
    IoLimiter limiter{};
    KASSERT(!limiter.reserve(read, MINIOS_TESTS_CONTAINERS_IO_START_US), "io: default rate limited");
    limiter.configure(MINIOS_TESTS_CONTAINERS_IO_LIMITS);
    const auto first = limiter.reserve(read, MINIOS_TESTS_CONTAINERS_IO_START_US);
    KASSERT(first == MINIOS_TESTS_CONTAINERS_IO_START_US + MINIOS_TESTS_CONTAINERS_IO_HALF_SECOND_US,
            "io: read bandwidth");
    KASSERT(limiter.reserve(write, MINIOS_TESTS_CONTAINERS_IO_START_US) == first, "io: independent write iops");
    const auto version = limiter.generation();
    limiter.configure(MINIOS_TESTS_CONTAINERS_IO_LIMITS);
    KASSERT(limiter.generation() == version, "io: identical write cancelled reservations");
    KASSERT(limiter.reserve(read, MINIOS_TESTS_CONTAINERS_IO_START_US) ==
                first + MINIOS_TESTS_CONTAINERS_IO_HALF_SECOND_US,
            "io: competing readers bypassed shared rate");
    limiter.configure({.rbps = MINIOS_TESTS_CONTAINERS_IO_WIDE_RATE});
    KASSERT(limiter.generation() != version, "io: stale reservation after rate change");
    read.read_bytes = MINIOS_TESTS_CONTAINERS_IO_WIDE_RATE >> 1;
    KASSERT(limiter.reserve(read, 0) == MINIOS_TESTS_CONTAINERS_IO_HALF_SECOND_US, "io: duration overflow");
    limiter.configure({.wbps = MINIOS_TESTS_CONTAINERS_IO_WRITE_BPS, .riops = MINIOS_TESTS_CONTAINERS_IO_READ_IOPS});
    const auto quarter = MINIOS_TESTS_CONTAINERS_IO_HALF_SECOND_US >> 1;
    KASSERT(limiter.reserve(write, 0) == quarter, "io: write bandwidth");
    KASSERT(limiter.reserve(read, 0) == quarter, "io: read iops");
    KASSERT(limiter.reserve(write, UINT64_MAX - 1) == UINT64_MAX, "io: deadline wrapped");
    write.add(true, UINT64_MAX, UINT64_MAX);
    KASSERT(write.write_bytes == UINT64_MAX && write.writes == UINT64_MAX, "io: stats wrapped");
    limiter.configure({});
    KASSERT(!limiter.reserve(write, 0), "io: max retained debt");
}

__attribute__((noinline)) void check_pressure_switch() {
    using enum PressureResource;
    constexpr u64 MINIOS_TESTS_CONTAINERS_IO_STALL_US = 715;
    constexpr u64 MINIOS_TESTS_CONTAINERS_IO_PARENT_TASKS = 2;
    lib::ScopedOwner<Cgroup> parent(new Cgroup());
    lib::ScopedOwner<Cgroup> child(new Cgroup());
    lib::ScopedOwner<sched::Task> task(new sched::Task());
    KASSERT(parent && child, "pressure: group fixtures");
    KASSERT(task, "pressure: task fixture");
    child->parent = parent.get();
    child->pids_current = 1;
    parent->pids_current = MINIOS_TESTS_CONTAINERS_IO_PARENT_TASKS;
    task->cgroup = child.get();
    const auto sample = [&]() {
        cgroup_note_pressure(*task, MINIOS_PROC_CONTAINER_PSI_IRQ_RESOURCE, 0, 1);
        cgroup_note_pressure(*task, MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE, MINIOS_TESTS_CONTAINERS_IO_STALL_US,
                             MINIOS_TESTS_CONTAINERS_IO_STALL_US);
    };
    const auto version = []() { return cgroup_hierarchy_version()->load(); };
    const auto before = version();
    cgroup_set_pressure(*child, true);
    KASSERT(version() == before, "pressure: idempotent enable invalidated lookups");
    sample();
    cgroup_set_pressure(*child, false);
    KASSERT(version() != before, "pressure: disable retained stale lookups");
    sample();
    cgroup_note_pressure(*task, MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE, 1, 1);
    cgroup_note_pressure(*task, MINIOS_PROC_CONTAINER_PSI_CPU_RESOURCE, 1, 0);
    cgroup_set_pressure(*child, true);
    const auto io = cgroup_pressure_snapshot(*child, MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE);
    const auto irq = cgroup_pressure_snapshot(*child, MINIOS_PROC_CONTAINER_PSI_IRQ_RESOURCE);
    KASSERT(!irq.some_total_us && irq.full_total_us == 1, "pressure: IRQ must only report full while enabled");
    const auto parent_irq = cgroup_pressure_snapshot(*parent, MINIOS_PROC_CONTAINER_PSI_IRQ_RESOURCE);
    KASSERT(parent_irq.full_total_us == irq.full_total_us + 1, "pressure: IRQ ancestor missing disabled child sample");
    KASSERT(io.some_total_us == MINIOS_TESTS_CONTAINERS_IO_STALL_US, "pressure: disabled child changed total");
    KASSERT(io.full_total_us == io.some_total_us, "pressure: single-task stall");
    KASSERT(!cgroup_pressure_snapshot(*child, MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE).some_total_us,
            "pressure: memory disabled");
    KASSERT(!cgroup_pressure_snapshot(*child, MINIOS_PROC_CONTAINER_PSI_CPU_RESOURCE).some_total_us,
            "pressure: cpu disabled");
    const auto ancestor = cgroup_pressure_snapshot(*parent, MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE);
    KASSERT(ancestor.some_total_us == io.some_total_us + io.some_total_us, "pressure: ancestor lost samples");
    KASSERT(!ancestor.full_total_us, "pressure: inferred full from one of multiple tasks");
    KASSERT(cgroup_pressure_snapshot(*parent, MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE).full_total_us == 1,
            "pressure: memory parent");
    KASSERT(cgroup_pressure_snapshot(*parent, MINIOS_PROC_CONTAINER_PSI_CPU_RESOURCE).some_total_us == 1,
            "pressure: cpu parent");
    cgroup_set_pressure(*parent, false);
    sample();
    KASSERT(cgroup_pressure_snapshot(*child, MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE).some_total_us ==
                ancestor.some_total_us,
            "pressure: disabled parent stopped child");
    cgroup_set_pressure(*parent, true);
    KASSERT(cgroup_pressure_snapshot(*parent, MINIOS_PROC_CONTAINER_PSI_IO_RESOURCE).some_total_us ==
                ancestor.some_total_us,
            "pressure: disabled parent accepted sample");
}

__attribute__((noinline)) void check_cgroup_pressure_and_oom() {
    using enum PressureResource;
    constexpr u64 MINIOS_TESTS_CONTAINERS_PSI_CPU_SOME_US = 1234;
    constexpr u64 MINIOS_TESTS_CONTAINERS_PSI_MEMORY_SOME_US = 2000;
    constexpr u64 MINIOS_TESTS_CONTAINERS_PSI_MEMORY_FULL_US = 3000;
    constexpr u32 MINIOS_TESTS_CONTAINERS_PSI_HUNDREDTHS_MAX = 10000;
    auto* const pressure = new Cgroup();
    auto* const victim = new sched::Task();
    auto* const single = new sched::Task();
    KASSERT(pressure, "cgroup pressure fixture");
    KASSERT(victim, "cgroup pressure victim fixture");
    KASSERT(single, "cgroup pressure single fixture");
    victim->cgroup = pressure;
    cgroup_note_pressure(*victim, MINIOS_PROC_CONTAINER_PSI_CPU_RESOURCE, MINIOS_TESTS_CONTAINERS_PSI_CPU_SOME_US, 0);
    const auto cpu = cgroup_pressure_snapshot(*pressure, MINIOS_PROC_CONTAINER_PSI_CPU_RESOURCE);
    KASSERT(cpu.some_total_us == MINIOS_TESTS_CONTAINERS_PSI_CPU_SOME_US, "cgroup cpu pressure some total mismatch");
    KASSERT(cpu.full_total_us == 0, "cgroup cpu pressure full total mismatch");
    KASSERT(cpu.some_avg10_hundredths <= MINIOS_TESTS_CONTAINERS_PSI_HUNDREDTHS_MAX,
            "cgroup cpu pressure average out of range");
    cgroup_note_pressure(*victim, MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE, MINIOS_TESTS_CONTAINERS_PSI_MEMORY_SOME_US,
                         MINIOS_TESTS_CONTAINERS_PSI_MEMORY_FULL_US);
    const auto memory = cgroup_pressure_snapshot(*pressure, MINIOS_PROC_CONTAINER_PSI_MEMORY_RESOURCE);
    KASSERT(memory.some_total_us == MINIOS_TESTS_CONTAINERS_PSI_MEMORY_FULL_US,
            "cgroup memory pressure some total mismatch");
    KASSERT(memory.full_total_us == MINIOS_TESTS_CONTAINERS_PSI_MEMORY_FULL_US,
            "cgroup memory pressure full total mismatch");
    victim->allocation_group = pressure;
    pressure->memory_oom_group = true;
    KASSERT(proc::container::cgroup_handle_oom(*victim) == OomAction::kExitGroup,
            "cgroup OOM group policy not selected");
    KASSERT(pressure->memory_oom_group_kills == 1, "cgroup OOM group kill count mismatch");
    KASSERT(pressure->memory_oom_group_kills_local == 1, "cgroup OOM local group kill count mismatch");
    KASSERT(pressure->memory_oom_events == 1, "cgroup OOM group event count mismatch");
    KASSERT(pressure->memory_oom_events_local == 1, "cgroup OOM local event count mismatch");
    KASSERT(pressure->memory_oom_kills >= 1, "cgroup OOM group victim count mismatch");
    KASSERT(victim->oom_killed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER), "cgroup OOM victim not marked");
    pressure->memory_oom_group = false;
    single->allocation_group = pressure;
    KASSERT(proc::container::cgroup_handle_oom(*single) == OomAction::kExit, "cgroup OOM group policy leaked");
    KASSERT(pressure->memory_oom_group_kills == 1, "cgroup single OOM group kill changed");
    KASSERT(pressure->memory_oom_group_kills_local == 1, "cgroup single OOM local group kill changed");
    KASSERT(pressure->memory_oom_events == 2, "cgroup single OOM event count mismatch");
    KASSERT(pressure->memory_oom_events_local == 2, "cgroup single OOM local event count mismatch");
    KASSERT(pressure->memory_oom_kills >= 2, "cgroup single OOM victim count mismatch");
    KASSERT(pressure->memory_oom_kills_local >= 2, "cgroup single OOM local victim count mismatch");
    constexpr u64 MINIOS_TESTS_CONTAINERS_HIGH_USAGE_PAGES = 4;
    constexpr u64 MINIOS_TESTS_CONTAINERS_HIGH_LIMIT_PAGES = 2;
    constexpr u64 MINIOS_TESTS_CONTAINERS_HIGH_MAX_PAGES = 4;
    constexpr u64 MINIOS_TESTS_CONTAINERS_HIGH_DELAY_MIN_TICKS = 1;
    constexpr u64 MINIOS_TESTS_CONTAINERS_HIGH_DELAY_MAX_TICKS = 2 * arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
    auto* const parent = new Cgroup();
    auto* const child = new Cgroup();
    KASSERT(parent, "cgroup high parent fixture");
    KASSERT(child, "cgroup high child fixture");
    child->parent = parent;
    child->memory_parent = parent;
    child->memory_high_set = true;
    child->memory_high_pages = MINIOS_TESTS_CONTAINERS_HIGH_LIMIT_PAGES;
    child->memory_max_pages = MINIOS_TESTS_CONTAINERS_HIGH_MAX_PAGES;
    KASSERT(child->try_charge_memory(2), "cgroup high base charge failed");
    KASSERT(child->memory_high_events == 0, "cgroup high event fired below limit");
    KASSERT(child->try_charge_memory(1), "cgroup high overage charge failed");
    KASSERT(child->memory_high_events == 1, "cgroup high event not counted");
    KASSERT(child->memory_high_events_local == 1, "cgroup local high event not counted");
    KASSERT(parent->memory_high_events == 1, "cgroup high event not propagated");
    KASSERT(parent->memory_high_events_local == 0, "cgroup parent local high event changed");
    KASSERT(child->try_charge_memory(1), "cgroup high second overage charge failed");
    KASSERT(child->memory_high_events == 2, "cgroup second high event not counted");
    KASSERT(parent->memory_high_events == 2, "cgroup second high event not propagated");
    KASSERT(!child->try_charge_memory(1), "cgroup max charge limit not enforced");
    KASSERT(child->memory_oom_rejects == 1, "cgroup local max event not counted");
    KASSERT(child->memory_max_events == 1, "cgroup max event not counted");
    KASSERT(parent->memory_max_events == 1, "cgroup max event not propagated");
    KASSERT(parent->memory_oom_rejects == 0, "cgroup parent local max event changed");
    KASSERT(proc::container::cgroup_is_descendant(child, parent), "cgroup descendant check failed");
    KASSERT(!proc::container::cgroup_is_descendant(parent, child), "cgroup reverse descendant should fail");
    const auto delay = proc::container::memory_high_delay_ticks(MINIOS_TESTS_CONTAINERS_HIGH_USAGE_PAGES,
                                                                MINIOS_TESTS_CONTAINERS_HIGH_LIMIT_PAGES, 1);
    KASSERT(delay >= MINIOS_TESTS_CONTAINERS_HIGH_DELAY_MIN_TICKS, "cgroup high delay unexpectedly zero");
    KASSERT(delay <= MINIOS_TESTS_CONTAINERS_HIGH_DELAY_MAX_TICKS, "cgroup high delay out of range");
    delete child;
    delete parent;
    delete single;
    delete victim;
    delete pressure;
}

void check_fault_limit(Cgroup& parent, Cgroup& leaf) {
    lib::ScopedOwner<mm::MmStruct, mm::mm_put> space(mm::mm_create());
    lib::ScopedOwner<sched::Task> faulting(new sched::Task());
    KASSERT(space && faulting, "memory: fault limit fixture");
    KASSERT(mm::bind_memory_group(space.get(), &leaf), "memory: bind fault charge");
    const auto address = mm::mm_mmap_anon(space.get(), 0, mm::MINIOS_MM_PAGE_SIZE_BYTES,
                                          mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(address, "memory: map fault charge");
    const auto fault = arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE;
    Cgroup* refused = nullptr;
    faulting->mm = space.get();
    faulting->allocation_group = &parent;
    leaf.memory_max_pages = UINT64_MAX;
    parent.memory_max_pages = 0;
    parent.memory_oom_group = true;
    leaf.memory_oom_group = true;
    KASSERT(!mm::do_page_fault(space.get(), address, fault, nullptr, &refused) && refused == &parent,
            "memory: missing ancestor refusal");
    KASSERT(cgroup_handle_oom(*faulting, refused) == OomAction::kExitGroup, "memory: missing ancestor group kill");
    KASSERT(parent.memory_oom_events_local == 1 && parent.memory_oom_group_kills_local == 1,
            "memory: ancestor event source");
    KASSERT(!leaf.memory_oom_events_local && !leaf.memory_oom_group_kills_local, "memory: spurious leaf event");
    KASSERT(leaf.memory_oom_kills_local == 1 && !parent.memory_oom_kills_local, "memory: wrong victim event source");
    KASSERT(parent.memory_oom_kills == 1, "memory: victim event did not propagate");
    leaf.memory_oom_group = false;
    leaf.memory_max_pages = 0;
    faulting->oom_killed.store(false);
    KASSERT(!mm::do_page_fault(space.get(), address, fault, nullptr, &refused) && refused == &leaf,
            "memory: missing local refusal");
    KASSERT(cgroup_handle_oom(*faulting, refused) == OomAction::kExit,
            "memory: group kill escaped the limiting subtree");
    KASSERT(leaf.memory_oom_events_local == 1 && parent.memory_oom_group_kills == 1, "memory: local event source");
    KASSERT(!mm::do_page_fault(space.get(), 0, fault, nullptr, &refused) && !refused,
            "memory: stale OOM on invalid VA");
    leaf.memory_max_pages = UINT64_MAX;
    parent.memory_max_pages = UINT64_MAX;
    parent.memory_oom_group = false;
    refused = &leaf;
    KASSERT(mm::do_page_fault(space.get(), address, fault, nullptr, &refused) && !refused,
            "memory: stale OOM on retry");
    faulting->mm = nullptr;
}

__attribute__((noinline)) void check_cgroup_memory_hierarchy() {
    constexpr u64 MINIOS_TESTS_CONTAINERS_MEMORY_PARENT_PAGES = 3;
    constexpr u64 MINIOS_TESTS_CONTAINERS_MEMORY_CHILD_PAGES = 2;
    constexpr char MINIOS_TESTS_CONTAINERS_MEMORY_PARENT_NAME[] = "memory-tree";
    constexpr char MINIOS_TESTS_CONTAINERS_MEMORY_FIRST_NAME[] = "first";
    constexpr char MINIOS_TESTS_CONTAINERS_MEMORY_SECOND_NAME[] = "second";
    const auto before = group_count();
    auto* const parent =
        create_cgroup(MINIOS_TESTS_CONTAINERS_MEMORY_PARENT_NAME, MINIOS_TESTS_CONTAINERS_MEMORY_PARENT_PAGES, 0);
    KASSERT(parent, "memory: parent");
    auto* const first = cgroup_create_child(parent, MINIOS_TESTS_CONTAINERS_MEMORY_FIRST_NAME);
    auto* const second = cgroup_create_child(parent, MINIOS_TESTS_CONTAINERS_MEMORY_SECOND_NAME);
    KASSERT(first && second, "memory: children");
    parent->memory_high_set = true;
    parent->memory_high_pages = MINIOS_TESTS_CONTAINERS_MEMORY_CHILD_PAGES;
    KASSERT(first->try_charge_memory(MINIOS_TESTS_CONTAINERS_MEMORY_CHILD_PAGES), "memory: base charge");
    KASSERT(!second->try_charge_memory(MINIOS_TESTS_CONTAINERS_MEMORY_CHILD_PAGES), "memory: ancestor bypass");
    KASSERT(!second->memory_peak_pages && !second->memory_current_pages, "memory: failed charge published");
    KASSERT(parent->memory_peak_pages == MINIOS_TESTS_CONTAINERS_MEMORY_CHILD_PAGES, "memory: transient peak");
    KASSERT(!second->memory_max_events && parent->memory_oom_rejects == 1, "memory: incorrect rejection domain");
    KASSERT(second->charge_kernel(1), "memory: kernel charge");
    KASSERT(parent->memory_current_pages == MINIOS_TESTS_CONTAINERS_MEMORY_PARENT_PAGES, "memory: combined usage");
    KASSERT(parent->memory_high_events_local == 1 && !second->memory_high_events, "memory: high attribution");
    KASSERT(second->charge_kernel(1), "memory: subpage accounting");
    KASSERT(!second->charge_kernel(mm::MINIOS_MM_PAGE_SIZE_BYTES), "memory: kernel bypassed parent");
    KASSERT(parent->memory_slab_bytes == MINIOS_TESTS_CONTAINERS_MEMORY_CHILD_PAGES, "memory: kernel rollback");
    KASSERT(parent->memory_high_events == 1 && parent->memory_kernel_pages == 1, "memory: repeated rounding");
    first->uncharge_memory(MINIOS_TESTS_CONTAINERS_MEMORY_CHILD_PAGES);
    first->memory_max_pages = 0;
    KASSERT(!first->try_charge_memory(1), "memory: zero limit bypass");
    KASSERT(parent->memory_peak_pages == MINIOS_TESTS_CONTAINERS_MEMORY_PARENT_PAGES, "memory: lost peak");
    parent->memory_swap_max_set = true;
    parent->memory_swap_max_pages = 1;
    parent->memory_swap_high_set = true;
    const auto slot = mm::vmscan::swap_alloc_slot(first);
    KASSERT(slot >= 0, "memory: swap reservation");
    KASSERT(!second->try_charge_swap(1), "memory: ancestor swap bypass");
    KASSERT(!second->memory_swap_peak_pages && second->memory_swap_fail_events == 1, "memory: swap rollback");
    KASSERT(parent->memory_swap_high_events == 1 && parent->memory_swap_max_events == 1, "memory: swap events");
    KASSERT(parent->memory_swap_peak_pages == 1 && parent->memory_swap_current_pages == 1, "memory: swap usage");
    check_fault_limit(*parent, *first);
    KASSERT(cgroup_remove_child(parent, MINIOS_TESTS_CONTAINERS_MEMORY_FIRST_NAME), "memory: swap owner removal");
    KASSERT(cgroup_remove_child(parent, MINIOS_TESTS_CONTAINERS_MEMORY_SECOND_NAME), "memory: kernel owner removal");
    destroy_cgroup(first);
    destroy_cgroup(second);
    KASSERT(parent->memory_current_pages == 1 && parent->memory_swap_current_pages == 1, "memory: early uncharge");
    mm::vmscan::swap_free_slot(static_cast<u64>(slot));
    KASSERT(!parent->memory_swap_current_pages && parent->memory_swap_peak_pages == 1, "memory: slot release");
    second->release_kernel(1);
    KASSERT(parent->memory_current_pages == 1 && parent->memory_slab_bytes == 1, "memory: subpage release");
    destroy_cgroup(parent);
    second->release_kernel(1);
    KASSERT(group_count() == before, "memory: retained ancestors");
}

void check_kernel_memory_classes() {
    constexpr char MINIOS_TESTS_MEMORY_CLASSES_PARENT[] = "kernel-classes";
    constexpr char MINIOS_TESTS_MEMORY_CLASSES_LEAF[] = "allocations";
    const auto before = group_count();
    auto* const parent = create_cgroup(MINIOS_TESTS_MEMORY_CLASSES_PARENT, 0, 0);
    auto* const leaf = cgroup_create_child(parent, MINIOS_TESTS_MEMORY_CLASSES_LEAF);
    KASSERT(parent && leaf, "kernel accounting groups");
    mm::sv39::PageTable* table = nullptr;
    paddr_t stack = 0;
    {
        AllocationScope scope(leaf);
        table = mm::sv39::create_user_page_table();
        KASSERT(table && leaf->memory_classes.table_bytes == mm::MINIOS_MM_PAGE_SIZE_BYTES, "root page table charge");
        parent->memory_max_pages = 1;
        stack = mm::buddy::alloc_kernel_pages(sched::MINIOS_SCHED_STACK_PAGE_ORDER, true,
                                              mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_STACK);
        KASSERT(!stack && !parent->memory_classes.stack_bytes, "rejected stack charge leaked");
        parent->memory_max_pages = UINT64_MAX;
        stack = mm::buddy::alloc_kernel_pages(sched::MINIOS_SCHED_STACK_PAGE_ORDER, true,
                                              mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_STACK);
        KASSERT(stack && leaf->memory_classes.stack_bytes == sched::MINIOS_SCHED_STACK_SIZE_BYTES, "stack charge");
    }
    KASSERT(parent->memory_classes.stack_bytes == leaf->memory_classes.stack_bytes, "ancestor stack charge");
    KASSERT(parent->memory_classes.table_bytes == leaf->memory_classes.table_bytes, "ancestor table charge");
    KASSERT(!parent->memory_slab_bytes, "stack and page table counted as slab");
    KASSERT(cgroup_remove_child(parent, MINIOS_TESTS_MEMORY_CLASSES_LEAF), "remove kernel allocation owner");
    destroy_cgroup(leaf);
    mm::sv39::destroy_user_page_table(table);
    KASSERT(!parent->memory_classes.table_bytes && parent->memory_classes.stack_bytes, "table uncharge");
    mm::buddy::free_pages(stack, sched::MINIOS_SCHED_STACK_PAGE_ORDER);
    KASSERT(!parent->memory_classes.stack_bytes && !parent->memory_current_pages, "stack uncharge");
    destroy_cgroup(parent);
    KASSERT(group_count() == before, "kernel accounting group leak");
}

__attribute__((noinline)) void check_cgroup_memory_protection() {
    constexpr char MINIOS_TESTS_CONTAINERS_BUDGET_PARENT_NAME[] = "budget";
    constexpr char MINIOS_TESTS_CONTAINERS_BUDGET_CHILD_NAME[] = "small";
    constexpr char MINIOS_TESTS_CONTAINERS_BUDGET_PEER_NAME[] = "large";
    constexpr u64 MINIOS_TESTS_CONTAINERS_BUDGET_CHILD_PAGES = 2;
    constexpr u64 MINIOS_TESTS_CONTAINERS_BUDGET_PEER_PAGES = 6;
    constexpr u64 MINIOS_TESTS_CONTAINERS_BUDGET_PARENT_PAGES = 4;
    constexpr u64 MINIOS_TESTS_CONTAINERS_BUDGET_PEER_SHARE = 3;
    auto* const parent = create_cgroup(MINIOS_TESTS_CONTAINERS_BUDGET_PARENT_NAME, 0, 0);
    KASSERT(parent, "protect: parent");
    auto* const child = cgroup_create_child(parent, MINIOS_TESTS_CONTAINERS_BUDGET_CHILD_NAME);
    auto* const peer = cgroup_create_child(parent, MINIOS_TESTS_CONTAINERS_BUDGET_PEER_NAME);
    KASSERT(child && peer, "protect: siblings");
    MemoryReclaim global;
    MemoryReclaim targeted(parent);
    KASSERT(global.allows(nullptr), "protect: uncharged page");
    KASSERT(!targeted.allows(nullptr), "protect: uncharged page in scoped scan");
    KASSERT(child->try_charge_memory(MINIOS_TESTS_CONTAINERS_BUDGET_CHILD_PAGES), "protect: child charge");
    KASSERT(peer->try_charge_memory(MINIOS_TESTS_CONTAINERS_BUDGET_PEER_PAGES), "protect: peer charge");
    KASSERT(global.allows(child), "protect: unexpected default protection");
    child->memory_min_pages = UINT64_MAX;
    peer->memory_min_pages = UINT64_MAX;
    KASSERT(global.allows(child), "protect: zero parent budget ignored");
    KASSERT(!targeted.allows(child), "protect: immediate child minimum ignored");
    parent->memory_min_pages = MINIOS_TESTS_CONTAINERS_BUDGET_PARENT_PAGES;
    KASSERT(global.allows(child), "protect: small overage");
    KASSERT(!global.allows(child, MINIOS_TESTS_CONTAINERS_BUDGET_CHILD_PAGES), "protect: small share lost");
    KASSERT(global.allows(peer, MINIOS_TESTS_CONTAINERS_BUDGET_PEER_SHARE), "protect: large overage");
    KASSERT(!global.allows(peer, MINIOS_TESTS_CONTAINERS_BUDGET_PEER_SHARE + 1), "protect: large share lost");
    peer->uncharge_memory(MINIOS_TESTS_CONTAINERS_BUDGET_PEER_PAGES);
    KASSERT(!global.allows(child), "protect: unused sibling claim still reserved");
    child->memory_min_pages = 0;
    KASSERT(global.allows(child), "protect: protection inherited without recursive option");
    const auto saved_flags = cgroup_mount_flags();
    set_cgroup_mount_flags(saved_flags | MINIOS_PROC_CONTAINER_MOUNT_MEMORY_RECURSIVEPROT_FLAG);
    KASSERT(!global.allows(child), "protect: unused parent minimum not inherited");
    KASSERT(targeted.allows(child), "protect: inherited protection leaked into local reclaim");
    set_cgroup_mount_flags(saved_flags);
    child->memory_low_pages = UINT64_MAX;
    parent->memory_low_pages = UINT64_MAX;
    KASSERT(!global.retry_low(), "protect: minimum triggered fallback");
    child->memory_min_pages = 1;
    KASSERT(!global.allows(child), "protect: low not skipped");
    KASSERT(global.retry_low(), "protect: missing low fallback");
    KASSERT(global.allows(child), "protect: low fallback denied");
    KASSERT(!global.allows(child, MINIOS_TESTS_CONTAINERS_BUDGET_CHILD_PAGES), "protect: COW breached minimum");
    KASSERT(!global.retry_low(), "protect: repeated low fallback");
    child->uncharge_memory(MINIOS_TESTS_CONTAINERS_BUDGET_CHILD_PAGES);
    // The proportional calculation must still work when its product exceeds 64 bits.
    constexpr u64 MINIOS_TESTS_CONTAINERS_BUDGET_LARGE_CLAIM = 1ULL << 40;
    constexpr u64 MINIOS_TESTS_CONTAINERS_BUDGET_HALF_CLAIM = MINIOS_TESTS_CONTAINERS_BUDGET_LARGE_CLAIM >> 1;
    KASSERT(child->try_charge_memory(MINIOS_TESTS_CONTAINERS_BUDGET_LARGE_CLAIM), "protect: large child charge");
    KASSERT(peer->try_charge_memory(MINIOS_TESTS_CONTAINERS_BUDGET_LARGE_CLAIM), "protect: large peer charge");
    parent->memory_min_pages = MINIOS_TESTS_CONTAINERS_BUDGET_LARGE_CLAIM;
    child->memory_min_pages = UINT64_MAX;
    child->memory_low_pages = 0;
    MemoryReclaim wide;
    KASSERT(wide.allows(child, MINIOS_TESTS_CONTAINERS_BUDGET_HALF_CLAIM), "protect: excess large share");
    KASSERT(!wide.allows(child, MINIOS_TESTS_CONTAINERS_BUDGET_HALF_CLAIM + 1), "protect: share product overflow");
    child->uncharge_memory(MINIOS_TESTS_CONTAINERS_BUDGET_LARGE_CLAIM);
    peer->uncharge_memory(MINIOS_TESTS_CONTAINERS_BUDGET_LARGE_CLAIM);
    KASSERT(cgroup_remove_child(parent, MINIOS_TESTS_CONTAINERS_BUDGET_PEER_NAME), "protect: peer removal");
    KASSERT(cgroup_remove_child(parent, MINIOS_TESTS_CONTAINERS_BUDGET_CHILD_NAME), "protect: child removal");
    destroy_cgroup(peer);
    destroy_cgroup(child);
    destroy_cgroup(parent);
}

void check_cgroup_cpu_time() {
    constexpr char MINIOS_TESTS_CGROUP_CPU_TIME_PARENT[] = "cpu-time";
    constexpr char MINIOS_TESTS_CGROUP_CPU_TIME_CHILD[] = "worker";
    constexpr u64 MINIOS_TESTS_CGROUP_CPU_TIME_USER_TICKS = 2;
    auto* const group = create_cgroup(MINIOS_TESTS_CGROUP_CPU_TIME_PARENT, 0, 0);
    KASSERT(group, "CPU time parent");
    auto* const child = cgroup_create_child(group, MINIOS_TESTS_CGROUP_CPU_TIME_CHILD);
    KASSERT(child, "CPU time child");
    KASSERT(!child->charge_tick(0, true), "unlimited user tick");
    KASSERT(!child->charge_tick(1, false), "unlimited kernel tick");
    KASSERT(!group->charge_tick(1, true), "unlimited parent tick");
    const auto own = cgroup_cpu_stats(*child, 1);
    KASSERT(own.user_ticks == 1 && own.system_ticks == 1, "CPU tick mode");
    const auto total = cgroup_cpu_stats(*group, 1);
    KASSERT(total.user_ticks == MINIOS_TESTS_CGROUP_CPU_TIME_USER_TICKS && total.system_ticks == 1, "CPU subtree time");
    KASSERT(cgroup_remove_child(group, MINIOS_TESTS_CGROUP_CPU_TIME_CHILD), "CPU time child removal");
    destroy_cgroup(child);
    const auto retained = cgroup_cpu_stats(*group, 1);
    KASSERT(retained.user_ticks == total.user_ticks && retained.system_ticks == total.system_ticks, "lost CPU history");
    destroy_cgroup(group);
}

void check_cpu_bandwidth_tree() {
    constexpr u64 MINIOS_TESTS_CPU_BUDGET_PERIOD_TICKS = 10;
    constexpr u64 MINIOS_TESTS_CPU_BUDGET_PARENT_TICKS = 2;
    constexpr u64 MINIOS_TESTS_CPU_BUDGET_CHILD_TICKS = 4;
    constexpr u64 MINIOS_TESTS_CPU_BUDGET_SAMPLE_TICK = 3;
    lib::ScopedOwner<Cgroup> parent(new Cgroup());
    lib::ScopedOwner<Cgroup> left(new Cgroup());
    lib::ScopedOwner<Cgroup> right(new Cgroup());
    KASSERT(parent && left, "CPU budget fixture");
    KASSERT(right, "CPU budget sibling");
    left->memory_parent = parent.get();
    right->memory_parent = parent.get();
    parent->cpu_quota_ticks = MINIOS_TESTS_CPU_BUDGET_PARENT_TICKS;
    parent->cpu_quota_us = CgroupCpuStats::microseconds(parent->cpu_quota_ticks);
    parent->cpu_period_ticks = MINIOS_TESTS_CPU_BUDGET_PERIOD_TICKS;
    left->cpu_quota_ticks = 1;
    left->cpu_period_ticks = MINIOS_TESTS_CPU_BUDGET_CHILD_TICKS;
    const auto period = parent->cpu_period_ticks;
    KASSERT(left->charge_tick(1) == left->cpu_period_ticks - 1, "child budget did not expire");
    KASSERT(!right->cpu_throttled(1), "child throttled its sibling");
    const auto exhausted = MINIOS_TESTS_CPU_BUDGET_PARENT_TICKS;
    KASSERT(right->charge_tick(exhausted) == period - exhausted, "parent quota bypass");
    KASSERT(left->cpu_throttled(left->cpu_period_ticks), "child refill bypassed parent");
    KASSERT(left->charge_tick(exhausted) == period - exhausted, "concurrent budget expiration");
    KASSERT(parent->cpu_throttles == 1 && left->cpu_throttles == 1, "duplicate throttle in one period");
    const auto partial = cgroup_cpu_stats(*parent, MINIOS_TESTS_CPU_BUDGET_SAMPLE_TICK);
    KASSERT(partial.throttled_ticks == 1 && partial.throttles == 1, "bandwidth snapshot double counted child");
    KASSERT(!left->cpu_throttled(period) && !right->cpu_throttled(period), "expired ancestor quota");
    KASSERT(!right->charge_tick(period), "parent failed to replenish");
    const auto after = cgroup_cpu_stats(*parent, period);
    KASSERT(after.throttled_ticks == period - exhausted && after.periods == 1, "throttle duration");
    KASSERT(right->charge_tick(period) == period, "same-tick sibling charge lost");
    KASSERT(cgroup_set_cpu_limits({*parent, parent->cpu_epoch.load()}, 0, 0) == 0, "lifting parent quota");
    KASSERT(!right->cpu_throttled(period), "stale throttle after unlimited update");
}

__attribute__((noinline)) void check_cgroup_controls() {
    check_cgroup_cpu_time();
    check_cpu_bandwidth_tree();
    auto* const clock = new Cgroup();
    KASSERT(clock, "cgroup clock fixture");
    clock->cpu_quota_ticks = 2;
    const auto tick = clock->charge_tick(1);
    const auto delay = clock->charge_tick(2);
    const auto refreshed = clock->charge_tick(clock->cpu_period_ticks);
    KASSERT(!tick && delay == clock->cpu_period_ticks - 2, "CPU throttling");
    KASSERT(!refreshed && clock->cpu_used_ticks == 1, "CPU period reset");
    delete clock;

    auto* const group = new Cgroup();
    KASSERT(group, "cgroup accounting fixture");
    group->memory_max_pages = UINT64_MAX;
    const auto initial = group->try_charge_memory(1);
    KASSERT(initial, "配额首笔记账失败");
    const auto overflow = group->try_charge_memory(UINT64_MAX);
    KASSERT(!overflow && group->memory_current_pages == 1, "配额加法回绕");
    group->cpu_quota_ticks = UINT64_MAX;
    const auto allowed = group->account_cpu(1);
    const auto throttled = !group->account_cpu(UINT64_MAX);
    KASSERT(allowed && throttled, "CPU 用量回绕");
    const auto saturated = cgroup_cpu_stats(*group, 1);
    KASSERT(saturated.user_ticks == UINT64_MAX && saturated.total_ticks() == UINT64_MAX, "CPU time overflow");
    KASSERT(CgroupCpuStats::microseconds(saturated.total_ticks()) == UINT64_MAX, "CPU time conversion overflow");
    delete group;

    auto* const burst = new Cgroup();
    KASSERT(burst, "cgroup burst fixture");
    burst->cpu_quota_ticks = 4;
    burst->cpu_period_ticks = 10;
    burst->cpu_burst_ticks = 2;
    KASSERT(!burst->charge_tick(1), "burst 首周期未计费");
    KASSERT(!burst->charge_tick(10), "burst 周期重置未累计额度");
    KASSERT(!burst->charge_tick(11), "burst 基础额度提前限流");
    KASSERT(!burst->charge_tick(12), "burst 基础额度提前限流");
    KASSERT(!burst->charge_tick(13), "burst 基础额度提前限流");
    KASSERT(!burst->charge_tick(14), "burst 额外额度未生效");
    const auto burst_delay = burst->charge_tick(15);
    KASSERT(burst_delay == 5, "burst 限流延迟错误");
    KASSERT(burst->cpu_nr_bursts == 1, "burst 周期计数错误");
    KASSERT(burst->cpu_burst_ticks_used == 2, "burst 用量统计错误");
    delete burst;

    auto* const cpu_ctl = new Cgroup();
    KASSERT(cpu_ctl, "cgroup cpu control fixture");
    const CpuControl control{*cpu_ctl, cpu_ctl->cpu_epoch.load()};
    KASSERT(cgroup_set_cpu_weight(control, 0) == -34, "cpu.weight 下界未拒绝");
    KASSERT(cgroup_set_cpu_weight(control, 500) == 0, "cpu.weight 写入失败");
    KASSERT(cgroup_cpu_weight_value(cpu_ctl) == 500, "cpu.weight 回读错误");
    KASSERT(cgroup_cpu_weight_nice_value(cpu_ctl) == -7, "cpu.weight nice 映射错误");
    KASSERT(cgroup_set_cpu_weight_nice(control, -20) == 0, "cpu.weight.nice 写入失败");
    KASSERT(cgroup_cpu_weight_value(cpu_ctl) == 8668, "cpu.weight.nice 映射错误");
    KASSERT(cgroup_set_cpu_idle(control, 1) == 0, "cpu.idle 写入失败");
    KASSERT(cgroup_cpu_weight_value(cpu_ctl) == 1, "cpu.idle 权重显示错误");
    KASSERT(cgroup_cpu_weight_nice_value(cpu_ctl) == 19, "cpu.idle nice 显示错误");
    KASSERT(cgroup_set_cpu_weight(control, 50) == -22, "idle 组仍接受权重写入");
    KASSERT(cgroup_set_cpu_idle(control, 0) == 0, "退出 idle 失败");
    KASSERT(cgroup_cpu_weight_value(cpu_ctl) == 100, "退出 idle 未恢复默认权重");
    constexpr u64 MINIOS_TESTS_CPU_LIMIT_QUOTA_US = 50000;
    constexpr u64 MINIOS_TESTS_CPU_LIMIT_PERIOD_US = 100000;
    KASSERT(!cgroup_set_cpu_limits(control, MINIOS_TESTS_CPU_LIMIT_QUOTA_US, MINIOS_TESTS_CPU_LIMIT_PERIOD_US),
            "CPU limit update");
    KASSERT(cgroup_set_cpu_burst(control, 50001) == -22, "burst 超过配额未拒绝");
    KASSERT(cgroup_set_cpu_burst(control, 50000) == 0, "burst 写入失败");
    KASSERT(cpu_ctl->cpu_burst_us == 50000, "burst 回读错误");
    KASSERT(cgroup_set_cpu_limits(control, MINIOS_TESTS_CPU_LIMIT_QUOTA_US - 1, 0) < 0, "quota below burst");
    KASSERT(cpu_ctl->cpu_quota_us == MINIOS_TESTS_CPU_LIMIT_QUOTA_US, "failed quota update changed budget");
    KASSERT(!cgroup_set_cpu_limits(control, 0, 0), "unlimited single field");
    KASSERT(cpu_ctl->cpu_period_us == MINIOS_TESTS_CPU_LIMIT_PERIOD_US, "single field changed period");
    KASSERT(!cgroup_set_cpu_uclamp(control, true, 1234), "CPU clamp update");
    KASSERT(cpu_ctl->cpu_uclamp_min_percent == 1234, "uclamp 写入失败");
    cpu_ctl->cpu_epoch.fetch_add(1);
    cpu_ctl->cpu_epoch.fetch_add(1);
    KASSERT(cgroup_set_cpu_idle(control, 1) < 0 && !cpu_ctl->cpu_idle_request.load(), "stale CPU control");
    KASSERT(cgroup_set_cpu_limits(control, MINIOS_TESTS_CPU_LIMIT_QUOTA_US, 0) < 0, "stale CPU quota");
    KASSERT(!cpu_ctl->cpu_quota_ticks, "revoked write changed quota");
    delete cpu_ctl;
}

void check_cpuset_partitions() {
    using enum CpusetPartition;
    constexpr usize MINIOS_TESTS_CPUSET_NESTED_CPU = 2;
    lib::ScopedOwner<Cgroup> root(new Cgroup());
    lib::ScopedOwner<Cgroup> branch(new Cgroup());
    lib::ScopedOwner<Cgroup> leaf(new Cgroup());
    KASSERT(root && branch, "cpuset partition fixture");
    KASSERT(leaf, "cpuset leaf fixture");
    root->children.push_back(&branch->child_link);
    branch->parent = root.get();
    branch->children.push_back(&leaf->child_link);
    leaf->parent = branch.get();
    arch::CpuMask online{};
    online.add(0);
    online.add(1);
    online.add(MINIOS_TESTS_CPUSET_NESTED_CPU);
    branch->cpuset_cpus.add(1);
    branch->cpuset_cpus.add(MINIOS_TESTS_CPUSET_NESTED_CPU);
    branch->cpuset.status.mode = MINIOS_PROC_CONTAINER_CPUSET_ISOLATED_MODE;
    leaf->cpuset_cpus.add(MINIOS_TESTS_CPUSET_NESTED_CPU);
    leaf->cpuset.status.mode = MINIOS_PROC_CONTAINER_CPUSET_ROOT_MODE;
    const auto isolated = cpuset::rebuild(*root, online);
    KASSERT(isolated.contains(1) && !isolated.contains(MINIOS_TESTS_CPUSET_NESTED_CPU), "nested load balancing");
    KASSERT(root->cpuset.delegated == branch->cpuset_cpus, "root donation");
    KASSERT(branch->cpuset.delegated == leaf->cpuset_cpus, "nested donation");
    branch->cpuset_cpus = leaf->cpuset_cpus;
    const auto reduced = cpuset::rebuild(*root, online);
    KASSERT(leaf->cpuset.status.error && branch->cpuset.delegated.empty(), "partition lost its last CPU");
    KASSERT(reduced == leaf->cpuset_cpus, "invalid partition retained isolated CPUs");
    branch->cpuset.status.mode = MINIOS_PROC_CONTAINER_CPUSET_MEMBER_MODE;
    branch->cpuset.exclusive = leaf->cpuset_cpus;
    (void)cpuset::rebuild(*root, online);
    KASSERT(leaf->cpuset.status.error && root->cpuset.delegated.empty(), "unprivileged remote partition");
    leaf->cpuset.remote_allowed = true;
    (void)cpuset::rebuild(*root, online);
    KASSERT(leaf->cpuset.status.active() && root->cpuset.delegated == leaf->cpuset_cpus, "remote partition");
    branch->cpuset.exclusive = {};
    (void)cpuset::rebuild(*root, online);
    KASSERT(leaf->cpuset.status.error && root->cpuset.delegated.empty(), "remote grant persisted after revocation");
    leaf->child_link.unlink();
    branch->child_link.unlink();
}

void check_shared_hugetlb(Cgroup& group) {
    constexpr usize MINIOS_TESTS_HUGE_SHARED_BYTES = mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
    constexpr u32 MINIOS_TESTS_HUGE_SHARED_PROT = mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK;
    auto* const space = mm::mm_create();
    KASSERT(space && mm::bind_memory_group(space, &group), "shared huge fixture");
    mm::HugeMapRequest request{MINIOS_TESTS_HUGE_SHARED_BYTES + 1, MINIOS_TESTS_HUGE_SHARED_PROT, false};
    request.shared = true;
    const auto result = mm::mm_mmap_hugetlb(*space, request);
    KASSERT(result > 0 && !hugetlb_snapshot(group).reserved, "shared noreserve allocation");
    const auto start = static_cast<vaddr_t>(result);
    const auto second = start + MINIOS_TESTS_HUGE_SHARED_BYTES;
    auto* const child = mm::mm_clone_cow(space);
    KASSERT(child, "shared huge fork before fault");
    KASSERT(mm::do_page_fault(child, second, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE), "shared huge child fault");
    KASSERT(mm::mm_mprotect(space, second, MINIOS_TESTS_HUGE_SHARED_BYTES, mm::MINIOS_MM_VMA_READ_MASK),
            "shared huge split");
    KASSERT(mm::mm_munmap(space, start, MINIOS_TESTS_HUGE_SHARED_BYTES), "shared huge prefix release");
    KASSERT(mm::do_page_fault(space, second, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE), "shared huge parent fault");
    paddr_t parent_pa = 0;
    paddr_t child_pa = 0;
    KASSERT(mm::sv39::translate(space->page_table, second, parent_pa), "shared huge parent translation");
    KASSERT(mm::sv39::translate(child->page_table, second, child_pa), "shared huge child translation");
    KASSERT(parent_pa == child_pa && hugetlb_snapshot(group).current == 1, "shared huge charged twice");
    mm::mm_destroy(child);
    KASSERT(mm::mm_madvise_dontneed(space, second, MINIOS_TESTS_HUGE_SHARED_BYTES), "shared huge discard");
    KASSERT(!space->hugetlb_pages.load() && hugetlb_snapshot(group).current == 1, "discard lost shared backing");
    mm::mm_destroy(space);
    KASSERT(!hugetlb_snapshot(group).reserved && !hugetlb_snapshot(group).current, "shared huge cleanup");
}

void check_hugetlb_limits() {
    constexpr auto MINIOS_TESTS_CONTAINER_HUGETLB_BYTES = mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
    constexpr auto MINIOS_TESTS_CONTAINER_HUGETLB_PAGES = mm::sv39::MINIOS_MM_SV39_TABLE_ENTRIES;
    constexpr auto MINIOS_TESTS_CONTAINER_HUGETLB_PROT = mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK;
    auto* const parent = create_cgroup("huge-parent", 0, 0);
    auto* const child = cgroup_create_child(parent, "huge-child");
    auto* const space = mm::mm_create();
    KASSERT(parent && child, "hugetlb group fixture");
    KASSERT(space, "hugetlb address space fixture");
    const auto bound = mm::bind_memory_group(space, child);
    KASSERT(bound, "hugetlb memory group");
    const auto flags = cgroup_mount_flags();
    set_cgroup_mount_flags(flags | MINIOS_PROC_CONTAINER_MOUNT_MEMORY_HUGETLB_FLAG);
    set_hugetlb_limit(*parent, true, 1);
    const auto excess = mm::mm_mmap_hugetlb(*space, {MINIOS_TESTS_CONTAINER_HUGETLB_BYTES + 1,
                                                     MINIOS_TESTS_CONTAINER_HUGETLB_PROT, true});
    KASSERT(excess < 0 && !hugetlb_snapshot(*parent).reserved, "ancestor reservation rollback");
    KASSERT(!space->mappings.peak_virtual_pages, "failed reservation affected virtual peak");
    const auto selected = mm::mm_mmap_hugetlb(*space, {1, MINIOS_TESTS_CONTAINER_HUGETLB_PROT, true});
    KASSERT(selected > 0 && hugetlb_snapshot(*child).reserved == 1, "hugetlb reservation");
    const auto start = static_cast<vaddr_t>(selected);
    const auto replace = mm::mm_mmap_hugetlb(*space, {1, MINIOS_TESTS_CONTAINER_HUGETLB_PROT, true, start,
                                                      mm::HugePlacement::MINIOS_MM_HUGETLB_PLACEMENT_REPLACE});
    KASSERT(replace < 0 && hugetlb_snapshot(*child).reserved == 1, "failed replacement released prior reservation");
    const auto partial = mm::mm_munmap(space, start, mm::MINIOS_MM_PAGE_SIZE_BYTES);
    KASSERT(!partial && !hugetlb_snapshot(*child).current, "split untouched hugetlb reservation");
    set_hugetlb_limit(*parent, false, 0);
    u32 signal = 0;
    const auto denied = mm::do_page_fault(space, start, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE, &signal);
    KASSERT(!denied && signal == mm::MINIOS_MM_PAGE_FAULT_SIGBUS, "ancestor hugetlb limit");
    KASSERT(hugetlb_snapshot(*parent).events_local == 1 && !hugetlb_snapshot(*child).events, "hugetlb event owner");
    KASSERT(hugetlb_snapshot(*parent).reserved == 1 && !child->memory_current_pages, "fault lost reservation");
    set_hugetlb_limit(*parent, false, 1);
    child->memory_max_pages = 1;
    const auto over_memory = mm::do_page_fault(space, start, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE, &signal);
    KASSERT(!over_memory && signal == mm::MINIOS_MM_PAGE_FAULT_SIGBUS, "hugetlb bypassed memory.max");
    KASSERT(!hugetlb_snapshot(*child).current && !child->memory_current_pages, "failed fault charge");
    child->memory_max_pages = MINIOS_TESTS_CONTAINER_HUGETLB_PAGES;
    const auto mapped = mm::do_page_fault(space, start, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE);
    KASSERT(mapped && hugetlb_snapshot(*parent).current == 1, "hugetlb retry failed");
    KASSERT(child->memory_current_pages == MINIOS_TESTS_CONTAINER_HUGETLB_PAGES, "missing hugetlb memory charge");
    set_cgroup_mount_flags(flags & ~MINIOS_PROC_CONTAINER_MOUNT_MEMORY_HUGETLB_FLAG);
    const auto dropped = mm::mm_madvise_dontneed(space, start, MINIOS_TESTS_CONTAINER_HUGETLB_BYTES);
    KASSERT(dropped && !child->memory_current_pages, "hugetlb memory charge survived remount and discard");
    const auto restored = mm::do_page_fault(space, start, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    KASSERT(restored && !child->memory_current_pages, "hugetlb unexpectedly charged to memory");
    KASSERT(hugetlb_snapshot(*child).current == 1, "hugetlb discard refault");
    mm::mm_destroy(space);
    const auto original_pool = mm::buddy::hugetlb_pool();
    KASSERT(!original_pool.total && !original_pool.persistent, "unexpected initial huge pool");
    KASSERT(mm::buddy::set_hugetlb_persistent(1), "grow huge pool");
    KASSERT(mm::buddy::set_hugetlb_overcommit(0), "disable huge surplus");
    KASSERT(mm::buddy::hugetlb_pool().idle == 1, "persistent block missing");
    check_shared_hugetlb(*child);
    const auto recycled = mm::buddy::hugetlb_pool();
    KASSERT(recycled.idle == 1 && !recycled.resident, "huge page not recycled");
    KASSERT(mm::buddy::set_hugetlb_persistent(0), "shrink huge pool");
    KASSERT(mm::buddy::set_hugetlb_overcommit(original_pool.overcommit), "restore huge surplus");
    KASSERT(!mm::buddy::hugetlb_pool().total, "huge pool retained unused block");
    set_cgroup_mount_flags(flags);
    const auto state = hugetlb_snapshot(*parent);
    KASSERT(!state.reserved && !state.current, "hugetlb teardown leak");
    const auto removed = cgroup_remove_child(parent, "huge-child");
    KASSERT(removed, "hugetlb group still busy");
    destroy_cgroup(child);
    destroy_cgroup(parent);
}

void check_memory_limit() {
    auto* const group = create_cgroup("one-page", 1, 0);
    auto* const space = mm::mm_create();
    KASSERT(group && space, "memory group fixture");
    const auto bound = mm::bind_memory_group(space, group);
    KASSERT(bound, "bind memory group");
    const auto base = mm::mm_mmap_anon(space, 0, 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES, mm::MINIOS_MM_VMA_READ_MASK);
    KASSERT(base, "reserve anonymous pages");
    const auto first = mm::do_page_fault(space, base, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    const auto second =
        mm::do_page_fault(space, base + mm::MINIOS_MM_PAGE_SIZE_BYTES, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
    KASSERT(first && !second, "fault bypassed memory group");
    KASSERT(group->memory_peak_pages == 1 && group->memory_peak_local_pages == 1, "memory peak not recorded");
    auto* const clone = mm::mm_clone_cow(space);
    KASSERT(!clone && group->memory_current_pages == 1, "failed clone charge");
    const auto unmapped = mm::mm_munmap(space, base, mm::MINIOS_MM_PAGE_SIZE_BYTES);
    KASSERT(unmapped && group->memory_current_pages == 0, "unmap charge");
    KASSERT(group->memory_peak_pages == 1 && group->memory_peak_local_pages == 1, "memory peak lost on unmap");
    mm::mm_destroy(space);
    destroy_cgroup(group);
}
}  // namespace

void check_containers() {
    auto* const probe = sched::kthread_create("kernel-charge", check_kernel_charges);
    KASSERT(probe, "kernel charge worker");
    const auto probed = sched::wait_pid(probe->pid);
    KASSERT(!probed && group_count() == 1, "kernel charge cleanup");
    check_private_mounts();
    check_memory_limit();
    check_cpuset_partitions();
    check_hugetlb_limits();
    check_hierarchy_depth();
    check_dying_descendants();
    check_job_namespaces();
    check_io_limits();
    check_pressure_switch();
    check_cgroup_pressure_and_oom();
    check_cgroup_memory_hierarchy();
    check_kernel_memory_classes();
    check_cgroup_memory_protection();
    auto* const family = sched::kthread_create("family", check_family);
    KASSERT(family, "namespace init");
    const auto result = sched::wait_pid(family->pid);
    KASSERT(result == 0 && group_count() == 1, "family lifetime");
    lib::kprintf("[container] private mounts and kernel memory charges: PASS\n");
    check_cgroup_controls();
    const auto mem = run_container_demo("qa-mem", 0, 20, true);
    const auto cpu = run_container_demo("qa-cpu", 16, 0, true);
    KASSERT(mem && cpu, "unlimited cgroup rejected");
    bool ok = run_container_demo("ct-init", /*mem_limit_pages=*/16,
                                 /*cpu_quota_ticks=*/20, /*verbose=*/true);
    KASSERT(group_count() == 1, "容器退出后应仅保留根组");
    KASSERT(ok, "Topic C3 container isolation self-test failed!");
    lib::kprintf(
        "[topic-c] C3 Container (PID NS=1 + Mount NS /overlay + Cgroup v2 "
        "mem/cpu): PASS\n");
}
}  // namespace tests
