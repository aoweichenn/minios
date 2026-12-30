#include <arch/timer.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <proc/container.hpp>
#include <proc/ipc.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sched/task.hpp>

namespace proc {

static u64 pages_for(u64 bytes) {
    return bytes / mm::MINIOS_MM_PAGE_SIZE_BYTES + (bytes % mm::MINIOS_MM_PAGE_SIZE_BYTES != 0);
}

bool Cgroup::charge_kernel(u64 bytes) {
    sync::IrqLockGuard guard(this->lock);
    if (bytes > UINT64_MAX - this->kernel_bytes) {
        ++this->memory_oom_rejects;
        return false;
    }
    const auto next = this->kernel_bytes + bytes;
    const auto pages = pages_for(next) - pages_for(this->kernel_bytes);
    const auto limit = this->memory_max_pages ? this->memory_max_pages : UINT64_MAX;
    if (this->memory_current_pages > limit || pages > limit - this->memory_current_pages) {
        ++this->memory_oom_rejects;
        return false;
    }
    this->kernel_bytes = next;
    this->memory_current_pages += pages;
    this->refs.fetch_add(1);
    return true;
}

void Cgroup::release_kernel(u64 bytes) {
    {
        sync::IrqLockGuard guard(this->lock);
        KASSERT(bytes <= this->kernel_bytes, "unbalanced kernel charge");
        const auto next = this->kernel_bytes - bytes;
        this->memory_current_pages -= pages_for(this->kernel_bytes) - pages_for(next);
        this->kernel_bytes = next;
    }
    container::destroy_cgroup(this);
}

bool Cgroup::try_charge_memory(u64 pages) {
    sync::IrqLockGuard g(this->lock);
    const auto limit = this->memory_max_pages ? this->memory_max_pages : UINT64_MAX;
    if (this->memory_current_pages > limit || pages > limit - this->memory_current_pages) {
        ++this->memory_oom_rejects;
        return false;
    }
    this->memory_current_pages += pages;
    return true;
}

void Cgroup::uncharge_memory(u64 pages) {
    sync::IrqLockGuard g(this->lock);
    if (this->memory_current_pages >= pages) {
        this->memory_current_pages -= pages;
    } else {
        this->memory_current_pages = 0;
    }
}

bool Cgroup::account_cpu(u64 ticks) {
    sync::IrqLockGuard g(this->lock);
    const auto remaining = UINT64_MAX - this->cpu_used_ticks;
    this->cpu_used_ticks += ticks < remaining ? ticks : remaining;
    if (this->cpu_quota_ticks > 0 && this->cpu_used_ticks >= this->cpu_quota_ticks) {
        ++this->cpu_throttles;
        return false;  // Throttled!
    }
    return true;
}

u64 Cgroup::charge_tick(u64 now) {
    sync::IrqLockGuard guard(this->lock);
    const auto elapsed = now - this->period_start;
    if (elapsed >= this->cpu_period_ticks) {
        this->period_start = now;
        this->cpu_used_ticks = 0;
    }
    ++this->cpu_used_ticks;
    if (!this->cpu_quota_ticks || this->cpu_used_ticks < this->cpu_quota_ticks) {
        return 0;
    }
    ++this->cpu_throttles;
    return this->cpu_period_ticks - (now - this->period_start);
}

// 挂载命名空间共享同一棵视图树；只有创建私有 OverlayFS 时 owned 才在最后一个持有者退出时释放。
struct MountBacking {
    lib::Atomic<u32> refs{1};
    fs::Dentry* root = nullptr;
    fs::Superblock* upper = nullptr;
    bool owned = false;
};

namespace container {

Cgroup* allocation_group() {
    const auto* const task = sched::current();
    return task ? task->allocation_group : nullptr;
}

AllocationScope::AllocationScope(Cgroup* group) : previous_(allocation_group()) {
    sched::current()->allocation_group = group;
}

AllocationScope::~AllocationScope() {
    sched::current()->allocation_group = this->previous_;
}

namespace {

constexpr usize MINIOS_PROC_CONTAINER_CGROUP_LIMIT = 1024;
constexpr u64 MINIOS_PROC_CONTAINER_PID_NAMESPACE_FIRST_ID = 4026532000ULL;
constexpr u64 MINIOS_PROC_CONTAINER_NET_NAMESPACE_FIRST_ID = 4026532000ULL;
constexpr u64 MINIOS_PROC_CONTAINER_UTS_NAMESPACE_FIRST_ID = 4026532000ULL;
constexpr u64 MINIOS_PROC_CONTAINER_MNT_NAMESPACE_FIRST_ID = 4026532000ULL;
constexpr i64 MINIOS_PROC_CONTAINER_TIME_EACCES_CODE = -13;
constexpr i64 MINIOS_PROC_CONTAINER_TIME_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_CONTAINER_TIME_ERANGE_CODE = -34;
constexpr usize MINIOS_PROC_CONTAINER_TIME_OFFSETS_WRITE_LIMIT = 512;
constexpr u64 MINIOS_PROC_CONTAINER_TIME_MAX_OFFSET_SECONDS =
    MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS / MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND;

sync::IrqSpinLock g_ct_lock;
PidNamespace g_root_pid_ns{};
lib::Atomic<u64> g_next_pid_namespace_id{MINIOS_PROC_CONTAINER_PID_NAMESPACE_FIRST_ID};
lib::Atomic<u64> g_next_net_namespace_id{MINIOS_PROC_CONTAINER_NET_NAMESPACE_FIRST_ID};
lib::Atomic<u64> g_next_uts_namespace_id{MINIOS_PROC_CONTAINER_UTS_NAMESPACE_FIRST_ID};
lib::Atomic<u64> g_next_mnt_namespace_id{MINIOS_PROC_CONTAINER_MNT_NAMESPACE_FIRST_ID};
lib::Atomic<u64> g_next_time_namespace_id{MINIOS_PROC_CONTAINER_TIME_NAMESPACE_FIRST_ID};
lib::Atomic<u64> g_next_cgroup_namespace_id{MINIOS_PROC_CONTAINER_CGROUP_NAMESPACE_FIRST_ID};
NetworkNamespace g_root_net_ns{};
UtsNamespace g_root_uts_ns{};
TimeNamespace g_root_time_ns{};
MountNamespace g_root_mnt_ns{};
Cgroup g_root_cgroup{};
CgroupNamespace g_root_cgroup_namespace{};
Cgroup* g_cgroups[MINIOS_PROC_CONTAINER_CGROUP_LIMIT]{};
usize g_num_cgroups = 0;

}  // namespace

void init() {
    sync::IrqLockGuard registry(g_ct_lock);
    if (g_num_cgroups > 1) {
        return;
    }
    g_root_pid_ns.next_pid.store(1);
    g_root_pid_ns.task_count.store(0);
    sync::IrqLockGuard root(g_root_cgroup.lock);
    g_root_cgroup.memory_current_pages = 0;
    g_root_cgroup.memory_oom_rejects = 0;
    g_root_cgroup.cpu_used_ticks = 0;
    g_root_cgroup.cpu_throttles = 0;
    g_root_cgroup.period_start = 0;
    g_root_cgroup.nr_tasks = 0;
    strncpy(g_root_pid_ns.name, "root", sizeof(g_root_pid_ns.name) - 1);
    g_root_pid_ns.parent = nullptr;
    g_root_pid_ns.id = MINIOS_PROC_CONTAINER_ROOT_PID_NAMESPACE_ID;
    g_root_pid_ns.level = 0;
    strncpy(g_root_net_ns.name, "root", sizeof(g_root_net_ns.name) - 1);
    g_root_net_ns.id = MINIOS_PROC_CONTAINER_ROOT_NET_NAMESPACE_ID;
    g_root_net_ns.user_ns = nullptr;
    strncpy(g_root_mnt_ns.name, "root", sizeof(g_root_mnt_ns.name) - 1);
    strncpy(g_root_mnt_ns.root_path, "/", sizeof(g_root_mnt_ns.root_path) - 1);
    g_root_mnt_ns.id = MINIOS_PROC_CONTAINER_ROOT_MNT_NAMESPACE_ID;
    g_root_mnt_ns.user_ns = nullptr;
    g_root_mnt_ns.backing = nullptr;
    strncpy(g_root_uts_ns.name, "root", sizeof(g_root_uts_ns.name) - 1);
    strncpy(g_root_uts_ns.hostname, "minios", sizeof(g_root_uts_ns.hostname) - 1);
    strncpy(g_root_uts_ns.domainname, "(none)", sizeof(g_root_uts_ns.domainname) - 1);
    g_root_uts_ns.id = MINIOS_PROC_CONTAINER_ROOT_UTS_NAMESPACE_ID;
    g_root_uts_ns.user_ns = nullptr;
    strncpy(g_root_time_ns.name, "root", sizeof(g_root_time_ns.name) - 1);
    g_root_time_ns.id = MINIOS_PROC_CONTAINER_ROOT_TIME_NAMESPACE_ID;
    g_root_time_ns.user_ns = nullptr;
    g_root_time_ns.monotonic_offset_ns = 0;
    g_root_time_ns.boottime_offset_ns = 0;
    g_root_time_ns.sealed = false;
    strncpy(g_root_cgroup.name, "/", sizeof(g_root_cgroup.name) - 1);
    g_root_cgroup.memory_max_pages = 0;
    g_root_cgroup.cpu_quota_ticks = 0;
    strncpy(g_root_cgroup_namespace.name, "root", sizeof(g_root_cgroup_namespace.name) - 1);
    g_root_cgroup_namespace.id = MINIOS_PROC_CONTAINER_ROOT_CGROUP_NAMESPACE_ID;
    g_root_cgroup_namespace.user_ns = nullptr;
    g_root_cgroup_namespace.root = &g_root_cgroup;

    g_cgroups[0] = &g_root_cgroup;
    g_num_cgroups = 1;
}

PidNamespace* root_pid_namespace() {
    return &g_root_pid_ns;
}

PidNamespace* create_pid_ns(const char* name, PidNamespace* parent) {
    auto* ns = new PidNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const effective_parent = parent ? parent : &g_root_pid_ns;
    if (effective_parent->level >= sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT) {
        delete ns;
        return nullptr;
    }
    ns->parent = effective_parent;
    get_pid_ns(effective_parent);
    ns->level = effective_parent->level + 1;
    ns->id = g_next_pid_namespace_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    strncpy(ns->name, name ? name : "ns", sizeof(ns->name) - 1);
    ns->next_pid.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    ns->task_count.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return ns;
}

void get_pid_ns(PidNamespace* ns) {
    if (!ns || ns == &g_root_pid_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

NetworkNamespace* root_net_namespace() {
    return &g_root_net_ns;
}

NetworkNamespace* create_net_ns(const char* name, userns::UserNamespace* owner) {
    auto* const ns = new NetworkNamespace();
    if (!ns) {
        return nullptr;
    }
    strncpy(ns->name, name ? name : "net", sizeof(ns->name) - 1);
    ns->id = g_next_net_namespace_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (owner) {
        userns::get(owner);
        ns->user_ns = owner;
    }
    return ns;
}

void get_net_ns(NetworkNamespace* ns) {
    if (!ns || ns == &g_root_net_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put_net_ns(NetworkNamespace* ns) {
    if (!ns || ns == &g_root_net_ns) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs != 1) {
        return;
    }
    auto* const owner = ns->user_ns;
    delete ns;
    if (owner) {
        userns::put(owner);
    }
}

u64 net_namespace_id(const NetworkNamespace* ns) {
    return ns ? ns->id : MINIOS_PROC_CONTAINER_ROOT_NET_NAMESPACE_ID;
}

UtsNamespace* root_uts_namespace() {
    return &g_root_uts_ns;
}

UtsNamespace* clone_uts_ns(UtsNamespace* source, userns::UserNamespace* owner) {
    auto* const ns = new UtsNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const active = source && source != &g_root_uts_ns ? source : &g_root_uts_ns;
    {
        sync::IrqLockGuard guard(active->lock);
        memcpy(ns->hostname, active->hostname, sizeof(ns->hostname));
        memcpy(ns->domainname, active->domainname, sizeof(ns->domainname));
    }
    strncpy(ns->name, active->name, sizeof(ns->name) - 1);
    ns->id = g_next_uts_namespace_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (owner) {
        userns::get(owner);
        ns->user_ns = owner;
    }
    return ns;
}

void get_uts_ns(UtsNamespace* ns) {
    if (!ns || ns == &g_root_uts_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put_uts_ns(UtsNamespace* ns) {
    if (!ns || ns == &g_root_uts_ns) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs != 1) {
        return;
    }
    auto* const owner = ns->user_ns;
    delete ns;
    if (owner) {
        userns::put(owner);
    }
}

TimeNamespace* root_time_namespace() {
    return &g_root_time_ns;
}

TimeNamespace* clone_time_ns(TimeNamespace* source, userns::UserNamespace* owner) {
    auto* const ns = new TimeNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const active = source ? source : &g_root_time_ns;
    {
        sync::IrqLockGuard guard(active->lock);
        ns->monotonic_offset_ns = active->monotonic_offset_ns;
        ns->boottime_offset_ns = active->boottime_offset_ns;
    }
    strncpy(ns->name, active->name, sizeof(ns->name) - 1);
    ns->id = g_next_time_namespace_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (owner) {
        userns::get(owner);
        ns->user_ns = owner;
    }
    return ns;
}

void get_time_ns(TimeNamespace* ns) {
    if (!ns || ns == &g_root_time_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put_time_ns(TimeNamespace* ns) {
    if (!ns || ns == &g_root_time_ns) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs != 1) {
        return;
    }
    auto* const owner = ns->user_ns;
    delete ns;
    if (owner) {
        userns::put(owner);
    }
}

u64 time_namespace_id(const TimeNamespace* ns) {
    return ns ? ns->id : MINIOS_PROC_CONTAINER_ROOT_TIME_NAMESPACE_ID;
}

TimeNamespace* task_time_namespace(const sched::Task* task) {
    if (task && task->time_ns) {
        return task->time_ns;
    }
    return &g_root_time_ns;
}

TimeNamespace* task_time_for_children_namespace(const sched::Task* task) {
    if (task && task->time_for_children_ns) {
        return task->time_for_children_ns;
    }
    return task_time_namespace(task);
}

void seal_time_namespace(TimeNamespace* ns) {
    if (!ns || ns == &g_root_time_ns) {
        return;
    }
    sync::IrqLockGuard guard(ns->lock);
    ns->sealed = true;
}

i64 read_time_namespace_offsets(TimeNamespace* ns, bool boottime) {
    if (!ns || ns == &g_root_time_ns) {
        return 0;
    }
    sync::IrqLockGuard guard(ns->lock);
    return boottime ? ns->boottime_offset_ns : ns->monotonic_offset_ns;
}

u64 time_namespace_base_ns() {
    const auto ticks = arch::read_time();
    const auto hz = arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ;
    const auto per_tick = MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND / hz;
    return (ticks / hz) * MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND + (ticks % hz) * per_tick;
}

u64 time_namespace_apply_offset(u64 base_ns, i64 offset_ns) {
    if (offset_ns >= 0) {
        const auto add = static_cast<u64>(offset_ns);
        if (base_ns > UINT64_MAX - add) {
            return UINT64_MAX;
        }
        return base_ns + add;
    }
    const auto magnitude = static_cast<u64>(0) - static_cast<u64>(offset_ns);
    return magnitude >= base_ns ? 0 : base_ns - magnitude;
}

namespace {
bool time_parse_space(char value) {
    return value == ' ' || value == '\t';
}

bool time_parse_delimiter(char value) {
    if (time_parse_space(value)) {
        return true;
    }
    return value == '\n' || value == '\r';
}

bool time_parse_token(const char*& cursor, const char* end, const char*& start, usize& length) {
    while (cursor < end && time_parse_space(*cursor)) {
        ++cursor;
    }
    if (cursor >= end) {
        return false;
    }
    if (time_parse_delimiter(*cursor)) {
        return false;
    }
    start = cursor;
    while (cursor < end && !time_parse_delimiter(*cursor)) {
        ++cursor;
    }
    length = static_cast<usize>(cursor - start);
    return length != 0;
}

bool time_parse_i64(const char* start, usize length, i64& out) {
    if (!length) {
        return false;
    }
    usize index = 0;
    bool negative = false;
    if (start[index] == '+' || start[index] == '-') {
        negative = start[index] == '-';
        ++index;
    }
    if (index == length) {
        return false;
    }
    u64 value = 0;
    for (; index < length; ++index) {
        const auto ch = start[index];
        if (ch < '0' || ch > '9') {
            return false;
        }
        const auto digit = static_cast<u64>(ch - '0');
        if (value > (static_cast<u64>(INT64_MAX) - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    if (negative) {
        if (value > static_cast<u64>(INT64_MAX)) {
            return false;
        }
        out = -static_cast<i64>(value);
    } else {
        out = static_cast<i64>(value);
    }
    return true;
}

bool time_parse_u64(const char* start, usize length, u64& out) {
    if (!length) {
        return false;
    }
    u64 value = 0;
    for (usize i = 0; i < length; ++i) {
        const auto ch = start[i];
        if (ch < '0' || ch > '9') {
            return false;
        }
        const auto digit = static_cast<u64>(ch - '0');
        if (value > (UINT64_MAX - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    out = value;
    return true;
}

bool time_clock_kind(const char* start, usize length, bool& boottime) {
    if (length == 9 && memcmp(start, "monotonic", 9) == 0) {
        boottime = false;
        return true;
    }
    if (length == 1 && start[0] == '1') {
        boottime = false;
        return true;
    }
    if (length == 8 && memcmp(start, "boottime", 8) == 0) {
        boottime = true;
        return true;
    }
    if (length == 1 && start[0] == '7') {
        boottime = true;
        return true;
    }
    return false;
}

bool time_combine_offset(i64 seconds, u64 nanoseconds, i64& offset) {
    if (nanoseconds >= MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND) {
        return false;
    }
    if (seconds > static_cast<i64>(MINIOS_PROC_CONTAINER_TIME_MAX_OFFSET_SECONDS)) {
        return false;
    }
    if (seconds < -static_cast<i64>(MINIOS_PROC_CONTAINER_TIME_MAX_OFFSET_SECONDS)) {
        return false;
    }
    if (seconds >= 0) {
        const auto sec_ns = static_cast<u64>(seconds) * MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND;
        if (sec_ns > MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS - nanoseconds) {
            return false;
        }
        offset = static_cast<i64>(sec_ns + nanoseconds);
        return true;
    }
    const auto magnitude_seconds = static_cast<u64>(-(seconds + 1)) + 1;
    const auto magnitude_ns = magnitude_seconds * MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND;
    if (magnitude_ns < nanoseconds) {
        return false;
    }
    const auto result_magnitude = magnitude_ns - nanoseconds;
    if (result_magnitude > MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS) {
        return false;
    }
    offset = -static_cast<i64>(result_magnitude);
    return true;
}

bool time_offset_against_base(i64 offset, u64 base) {
    if (base > MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS) {
        return false;
    }
    if (offset >= 0) {
        return static_cast<u64>(offset) <= MINIOS_PROC_CONTAINER_TIME_MAX_CLOCK_NS - base;
    }
    const auto magnitude = static_cast<u64>(-(offset + 1)) + 1;
    return magnitude <= base;
}
}  // namespace

i64 write_time_namespace_offsets(TimeNamespace* ns, const sched::Process& writer, const char* text, usize length) {
    if (!ns || ns == &g_root_time_ns) {
        return MINIOS_PROC_CONTAINER_TIME_EACCES_CODE;
    }
    if (!userns::capable(writer, ns->user_ns, userns::MINIOS_PROC_USERNS_CAP_SYS_TIME)) {
        return MINIOS_PROC_CONTAINER_TIME_EPERM_CODE;
    }
    if (!text || !length) {
        return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
    }
    if (length >= MINIOS_PROC_CONTAINER_TIME_OFFSETS_WRITE_LIMIT) {
        return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
    }
    i64 monotonic = 0;
    i64 boottime = 0;
    bool has_monotonic = false;
    bool has_boottime = false;
    const char* cursor = text;
    const char* const end = text + length;
    while (cursor < end) {
        const char* clock_start = nullptr;
        usize clock_length = 0;
        if (!time_parse_token(cursor, end, clock_start, clock_length)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        bool is_boottime = false;
        if (!time_clock_kind(clock_start, clock_length, is_boottime)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        const char* seconds_start = nullptr;
        usize seconds_length = 0;
        if (!time_parse_token(cursor, end, seconds_start, seconds_length)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        const char* nanos_start = nullptr;
        usize nanos_length = 0;
        if (!time_parse_token(cursor, end, nanos_start, nanos_length)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        while (cursor < end && time_parse_space(*cursor)) {
            ++cursor;
        }
        if (cursor < end && *cursor != '\n') {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        if (cursor < end) {
            ++cursor;
        }
        i64 seconds = 0;
        u64 nanoseconds = 0;
        if (!time_parse_i64(seconds_start, seconds_length, seconds)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        if (!time_parse_u64(nanos_start, nanos_length, nanoseconds)) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        if (nanoseconds >= MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND) {
            return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
        }
        i64 offset = 0;
        if (!time_combine_offset(seconds, nanoseconds, offset)) {
            return MINIOS_PROC_CONTAINER_TIME_ERANGE_CODE;
        }
        if (is_boottime) {
            boottime = offset;
            has_boottime = true;
        } else {
            monotonic = offset;
            has_monotonic = true;
        }
    }
    if (!has_monotonic && !has_boottime) {
        return MINIOS_PROC_CONTAINER_TIME_EINVAL_CODE;
    }
    const auto base = time_namespace_base_ns();
    sync::IrqLockGuard guard(ns->lock);
    if (ns->sealed) {
        return MINIOS_PROC_CONTAINER_TIME_EACCES_CODE;
    }
    if (has_monotonic) {
        if (!time_offset_against_base(monotonic, base)) {
            return MINIOS_PROC_CONTAINER_TIME_ERANGE_CODE;
        }
        ns->monotonic_offset_ns = monotonic;
    }
    if (has_boottime) {
        if (!time_offset_against_base(boottime, base)) {
            return MINIOS_PROC_CONTAINER_TIME_ERANGE_CODE;
        }
        ns->boottime_offset_ns = boottime;
    }
    return 0;
}

MountNamespace* root_mnt_namespace() {
    return &g_root_mnt_ns;
}

MountNamespace* create_mnt_ns(const char* name, const char* root_path) {
    auto* const ns = new MountNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const backing = new MountBacking();
    if (!backing) {
        delete ns;
        return nullptr;
    }
    strncpy(ns->name, name ? name : "mnt", sizeof(ns->name) - 1);
    const auto* const path = root_path ? root_path : "/overlay";
    const auto bytes = strlen(path) + 1;
    if (bytes > sizeof(ns->root_path)) {
        delete backing;
        delete ns;
        return nullptr;
    }
    const auto root = fs::path_lookup(path);
    if (!root || !root->mount_root) {
        delete backing;
        delete ns;
        return nullptr;
    }
    ns->upper = fs::create_tmpfs();
    if (!ns->upper) {
        delete backing;
        delete ns;
        return nullptr;
    }
    // /overlay 的只读镜像位于 /lower。宿主自己的 /upper 不属于新容器。
    const auto* const image = !strcmp(path, "/overlay") ? "/lower" : path;
    auto* const view = fs::create_overlayfs(image, fs::MINIOS_FS_PRIVATE_UPPER_PATH, ns->upper);
    if (!view) {
        fs::release_private_mount(nullptr, ns->upper);
        delete backing;
        delete ns;
        return nullptr;
    }
    ns->upper->private_mount = true;
    view->private_mount = true;
    fs::mark_mount_root(ns->upper->root);
    ns->root = view->root;
    ns->root->parent = ns->root;
    fs::mark_mount_root(ns->root);
    memcpy(ns->root_path, path, bytes);
    ns->mount_table = fs::create_private_mount_table(ns->root);
    if (!ns->mount_table) {
        fs::release_private_mount(ns->root, ns->upper);
        delete backing;
        delete ns;
        return nullptr;
    }
    backing->root = ns->root;
    backing->upper = ns->upper;
    backing->owned = true;
    ns->backing = backing;
    ns->id = g_next_mnt_namespace_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    const auto* const task = sched::current();
    if (task) {
        if (task->process && task->process->user_ns) {
            userns::get(task->process->user_ns);
            ns->user_ns = task->process->user_ns;
        }
    }
    return ns;
}

MountNamespace* clone_mnt_ns(const MountNamespace* source, userns::UserNamespace* owner) {
    auto* const ns = new MountNamespace();
    if (!ns) {
        return nullptr;
    }
    const auto* const active = source && source != &g_root_mnt_ns ? source : nullptr;
    ns->mount_table = fs::clone_mount_table(active ? active->mount_table : nullptr);
    if (!ns->mount_table) {
        delete ns;
        return nullptr;
    }
    MountBacking* backing = nullptr;
    if (active && active->backing) {
        backing = active->backing;
        backing->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    } else {
        backing = new MountBacking();
        if (!backing) {
            fs::destroy_mount_table(ns->mount_table);
            delete ns;
            return nullptr;
        }
        backing->root = fs::root_dentry();
        backing->upper = nullptr;
        backing->owned = false;
    }
    ns->backing = backing;
    ns->root = backing->root;
    ns->upper = backing->upper;
    strncpy(ns->root_path, active ? active->root_path : g_root_mnt_ns.root_path, sizeof(ns->root_path) - 1);
    strncpy(ns->name, active ? active->name : g_root_mnt_ns.name, sizeof(ns->name) - 1);
    ns->id = g_next_mnt_namespace_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (owner) {
        userns::get(owner);
        ns->user_ns = owner;
    }
    return ns;
}

Cgroup* root_cgroup() {
    return &g_root_cgroup;
}

Cgroup* create_cgroup(const char* name, u64 mem_max_pages, u64 cpu_quota_ticks) {
    auto* cg = new Cgroup();
    if (!cg) {
        return nullptr;
    }
    strncpy(cg->name, name ? name : "cg", sizeof(cg->name) - 1);
    cg->memory_max_pages = mem_max_pages;
    cg->cpu_quota_ticks = cpu_quota_ticks;

    {
        sync::IrqLockGuard guard(g_ct_lock);
        if (g_num_cgroups < MINIOS_PROC_CONTAINER_CGROUP_LIMIT) {
            g_cgroups[g_num_cgroups++] = cg;
            return cg;
        }
    }
    delete cg;
    return nullptr;
}

void put_pid_ns(PidNamespace* ns) {
    if (!ns || ns == &g_root_pid_ns) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs == 1) {
        auto* const parent = ns->parent;
        ns->parent = nullptr;
        delete ns;
        put_pid_ns(parent);
    }
}

void get_mnt_ns(MountNamespace* ns) {
    if (!ns || ns == &g_root_mnt_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put_mnt_ns(MountNamespace* ns) {
    if (!ns || ns == &g_root_mnt_ns) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs != 1) {
        return;
    }
    auto* const backing = ns->backing;
    auto* const table = ns->mount_table;
    auto* const owner = ns->user_ns;
    delete ns;
    if (table) {
        fs::destroy_mount_table(table);
    }
    if (owner) {
        userns::put(owner);
    }
    if (!backing) {
        return;
    }
    const auto backing_refs = backing->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (backing_refs != 1) {
        return;
    }
    if (backing->owned) {
        fs::release_private_mount(backing->root, backing->upper);
    }
    delete backing;
}

namespace {
void attach_shared(sched::Task& task, MountNamespace* mount, Cgroup* group) {
    if (mount) {
        get_mnt_ns(mount);
        task.mnt_ns = mount;
    }
    if (group) {
        group->refs.fetch_add(1);
        task.cgroup = group;
        task.allocation_group = group;
        sync::IrqLockGuard guard(group->lock);
        ++group->nr_tasks;
    }
}

void attach_pid_namespace(sched::Task& task, PidNamespace& pid) {
    get_pid_ns(&pid);
    task.pid_ns = &pid;
    task.pid_by_level[0] = task.pid;
    for (auto* cursor = &pid; cursor && cursor != root_pid_namespace(); cursor = cursor->parent) {
        if (cursor->level > sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT) {
            break;
        }
        task.pid_by_level[cursor->level] =
            cursor->next_pid.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    task.ns_pid = task.pid_by_level[pid.level];
    pid.task_count.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}
}  // namespace

u32 pid_in_namespace(const sched::Task& task, const PidNamespace* ns) {
    if (!ns || ns == root_pid_namespace()) {
        return task.pid;
    }
    if (!task.pid_ns || task.pid_ns->level < ns->level) {
        return 0;
    }
    const auto* cursor = task.pid_ns;
    while (cursor && cursor->level > ns->level) {
        cursor = cursor->parent;
    }
    if (cursor != ns) {
        return 0;
    }
    if (ns->level > sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT) {
        return 0;
    }
    return task.pid_by_level[ns->level];
}

bool pid_namespace_descendant_of(const PidNamespace* child, const PidNamespace* ancestor) {
    if (!ancestor) {
        return true;
    }
    if (!child) {
        return false;
    }
    for (const auto* cursor = child; cursor; cursor = cursor->parent) {
        if (cursor == ancestor) {
            return true;
        }
    }
    return false;
}

void attach(sched::Task& task, PidNamespace& pid, MountNamespace& mount, Cgroup& group) {
    attach_pid_namespace(task, pid);
    attach_shared(task, &mount, &group);
}

void inherit(sched::Task& child, const sched::Task* parent) {
    if (!parent) {
        return;
    }
    PidNamespace* pending = nullptr;
    if (!child.leader && parent->process) {
        pending = parent->process->child_pid_ns;
    }
    if (pending) {
        if (pending != root_pid_namespace()) {
            attach_pid_namespace(child, *pending);
        }
        child.ns_ppid = 0;
    } else if (parent->pid_ns) {
        attach_pid_namespace(child, *parent->pid_ns);
        child.ns_ppid = parent->ns_pid;
    } else {
        child.ns_ppid = 0;
    }
    attach_shared(child, parent->mnt_ns, parent->cgroup);
    if (parent->uts_ns) {
        get_uts_ns(parent->uts_ns);
        child.uts_ns = parent->uts_ns;
    }
    if (parent->ipc_ns) {
        ipc::get(parent->ipc_ns);
        child.ipc_ns = parent->ipc_ns;
    }
    if (parent->net_ns) {
        get_net_ns(parent->net_ns);
        child.net_ns = parent->net_ns;
    }
    if (parent->cgroup_ns) {
        get_cgroup_namespace(parent->cgroup_ns);
        child.cgroup_ns = parent->cgroup_ns;
    }
    if (child.leader) {
        if (parent->time_ns) {
            get_time_ns(parent->time_ns);
            child.time_ns = parent->time_ns;
        }
        if (parent->time_for_children_ns) {
            get_time_ns(parent->time_for_children_ns);
            child.time_for_children_ns = parent->time_for_children_ns;
        }
    } else {
        auto* const child_time = task_time_for_children_namespace(parent);
        if (child_time != &g_root_time_ns) {
            get_time_ns(child_time);
            child.time_ns = child_time;
            seal_time_namespace(child_time);
        }
    }
}

void release_clone_namespaces(CloneNamespaces& namespaces) {
    if (namespaces.pid_ns) {
        put_pid_ns(namespaces.pid_ns);
        namespaces.pid_ns = nullptr;
    }
    if (namespaces.mnt_ns) {
        put_mnt_ns(namespaces.mnt_ns);
        namespaces.mnt_ns = nullptr;
    }
    if (namespaces.uts_ns) {
        put_uts_ns(namespaces.uts_ns);
        namespaces.uts_ns = nullptr;
    }
    if (namespaces.ipc_ns) {
        ipc::put(namespaces.ipc_ns);
        namespaces.ipc_ns = nullptr;
    }
    if (namespaces.net_ns) {
        put_net_ns(namespaces.net_ns);
        namespaces.net_ns = nullptr;
    }
    if (namespaces.time_ns) {
        put_time_ns(namespaces.time_ns);
        namespaces.time_ns = nullptr;
    }
    if (namespaces.cgroup_ns) {
        put_cgroup_namespace(namespaces.cgroup_ns);
        namespaces.cgroup_ns = nullptr;
    }
    if (namespaces.user_ns) {
        userns::put(namespaces.user_ns);
        namespaces.user_ns = nullptr;
    }
}

void attach_child_namespaces(sched::Task& child, CloneNamespaces& namespaces) {
    if (namespaces.pid_ns) {
        if (child.pid_ns) {
            child.pid_ns->task_count.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            put_pid_ns(child.pid_ns);
            child.pid_ns = nullptr;
        }
        attach_pid_namespace(child, *namespaces.pid_ns);
        put_pid_ns(namespaces.pid_ns);
        namespaces.pid_ns = nullptr;
        child.ns_ppid = 0;
    }
    if (namespaces.mnt_ns) {
        put_mnt_ns(child.mnt_ns);
        child.mnt_ns = namespaces.mnt_ns;
        namespaces.mnt_ns = nullptr;
    }
    if (namespaces.uts_ns) {
        put_uts_ns(child.uts_ns);
        child.uts_ns = namespaces.uts_ns;
        namespaces.uts_ns = nullptr;
    }
    if (namespaces.ipc_ns) {
        ipc::put(child.ipc_ns);
        child.ipc_ns = namespaces.ipc_ns;
        namespaces.ipc_ns = nullptr;
    }
    if (namespaces.net_ns) {
        put_net_ns(child.net_ns);
        child.net_ns = namespaces.net_ns;
        namespaces.net_ns = nullptr;
    }
    if (namespaces.cgroup_ns) {
        put_cgroup_namespace(child.cgroup_ns);
        child.cgroup_ns = namespaces.cgroup_ns;
        namespaces.cgroup_ns = nullptr;
    }
    if (namespaces.time_ns) {
        put_time_ns(child.time_ns);
        put_time_ns(child.time_for_children_ns);
        child.time_ns = namespaces.time_ns;
        child.time_for_children_ns = nullptr;
        namespaces.time_ns = nullptr;
        seal_time_namespace(child.time_ns);
    }
}

void detach(sched::Task& task) {
    if (task.pid_ns) {
        task.pid_ns->task_count.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        put_pid_ns(task.pid_ns);
        task.pid_ns = nullptr;
    }
    if (task.mnt_ns) {
        put_mnt_ns(task.mnt_ns);
        task.mnt_ns = nullptr;
    }
    if (task.uts_ns) {
        put_uts_ns(task.uts_ns);
        task.uts_ns = nullptr;
    }
    if (task.ipc_ns) {
        ipc::put(task.ipc_ns);
        task.ipc_ns = nullptr;
    }
    if (task.net_ns) {
        put_net_ns(task.net_ns);
        task.net_ns = nullptr;
    }
    if (task.time_ns) {
        put_time_ns(task.time_ns);
        task.time_ns = nullptr;
    }
    if (task.time_for_children_ns) {
        put_time_ns(task.time_for_children_ns);
        task.time_for_children_ns = nullptr;
    }
    if (task.cgroup_ns) {
        put_cgroup_namespace(task.cgroup_ns);
        task.cgroup_ns = nullptr;
    }
    if (task.cgroup) {
        {
            sync::IrqLockGuard guard(task.cgroup->lock);
            --task.cgroup->nr_tasks;
        }
        destroy_cgroup(task.cgroup);
        task.cgroup = nullptr;
    }
    task.allocation_group = nullptr;
}

void destroy_cgroup(Cgroup* group) {
    if (!group || group == &g_root_cgroup) {
        return;
    }
    const auto refs = group->refs.fetch_sub(1);
    if (refs != 1) {
        return;
    }
    {
        sync::IrqLockGuard guard(g_ct_lock);
        for (usize i = 1; i < g_num_cgroups; ++i) {
            if (g_cgroups[i] == group) {
                g_cgroups[i] = g_cgroups[--g_num_cgroups];
                g_cgroups[g_num_cgroups] = nullptr;
                break;
            }
        }
    }
    // 组本身可能由父组付费。释放它可以递归销毁父组，必须先退出注册表锁。
    delete group;
}

CgroupNamespace* root_cgroup_namespace() {
    return &g_root_cgroup_namespace;
}

CgroupNamespace* create_cgroup_namespace(Cgroup* root, userns::UserNamespace* owner) {
    auto* const ns = new CgroupNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const selected = root ? root : &g_root_cgroup;
    strncpy(ns->name, selected->name, sizeof(ns->name) - 1);
    ns->id = g_next_cgroup_namespace_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    ns->root = selected;
    if (selected != &g_root_cgroup) {
        selected->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    if (owner) {
        userns::get(owner);
        ns->user_ns = owner;
    }
    return ns;
}

void get_cgroup_namespace(CgroupNamespace* ns) {
    if (!ns || ns == &g_root_cgroup_namespace) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put_cgroup_namespace(CgroupNamespace* ns) {
    if (!ns || ns == &g_root_cgroup_namespace) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs != 1) {
        return;
    }
    auto* const root = ns->root;
    auto* const owner = ns->user_ns;
    delete ns;
    if (owner) {
        userns::put(owner);
    }
    if (root && root != &g_root_cgroup) {
        destroy_cgroup(root);
    }
}

u64 cgroup_namespace_id(const CgroupNamespace* ns) {
    return ns ? ns->id : MINIOS_PROC_CONTAINER_ROOT_CGROUP_NAMESPACE_ID;
}

CgroupNamespace* task_cgroup_namespace(const sched::Task* task) {
    if (task && task->cgroup_ns) {
        return task->cgroup_ns;
    }
    return &g_root_cgroup_namespace;
}

usize format_proc_pid_cgroup(const sched::Task* task, char* out, usize capacity) {
    auto* const ns = task_cgroup_namespace(task);
    auto* const root = ns && ns->root ? ns->root : &g_root_cgroup;
    auto* const group = task && task->cgroup ? task->cgroup : &g_root_cgroup;
    if (group == root) {
        return lib::ksnprintf(out, capacity, "0::/\n");
    }
    const auto* const name = group->name[0] ? group->name : "cgroup";
    return lib::ksnprintf(out, capacity, "0::/%s\n", name);
}

usize format_proc_cgroups(char* buf, usize cap) {
    usize pos = 0;
    pos += lib::ksnprintf(buf + pos, cap - pos,
                          "#subsys_name  mem_cur/max(pg)  oom_rej  cpu_used/quota  "
                          "throttles  tasks\n");
    sync::IrqLockGuard g(g_ct_lock);
    for (usize i = 0; i < g_num_cgroups && pos < cap; ++i) {
        Cgroup* cg = g_cgroups[i];
        sync::IrqLockGuard group_guard(cg->lock);
        pos += lib::ksnprintf(buf + pos, cap - pos, "%-12s  %4lu / %-8lu  %7lu  %6lu / %-6lu  %9lu  %5u\n", cg->name,
                              cg->memory_current_pages, cg->memory_max_pages, cg->memory_oom_rejects,
                              cg->cpu_used_ticks, cg->cpu_quota_ticks, cg->cpu_throttles, cg->nr_tasks);
    }
    return pos;
}

usize group_count() {
    sync::IrqLockGuard guard(g_ct_lock);
    return g_num_cgroups;
}

}  // namespace container
}  // namespace proc
