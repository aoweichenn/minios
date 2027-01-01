#include <arch/csr.hpp>
#include <arch/ecall.hpp>
#include <arch/trap.hpp>
#include <fs/keyring.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/vma.hpp>
#include <proc/container.hpp>
#include <proc/ipc.hpp>
#include <proc/ptrace.hpp>
#include <proc/seccomp.hpp>
#include <proc/userns.hpp>
#include <sched/detail/registry.hpp>
#include <sched/sched.hpp>

namespace sched {
i32 Task::oom_adjustment() const {
    return this->process ? this->process->oom_score_adj.load() : 0;
}

SyscallSnapshot Task::syscall_snapshot() const {
    SyscallSnapshot result{};
    sync::IrqLockGuard state(this->state_lock);
    if (this != current()) {
        if (this->on_cpu.load() || this->ptrace_busy) {
            return result;
        }
        if (this->state == TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
            result.running = false;
            return result;
        }
        if (this->state != TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE) {
            return result;
        }
    }
    // The switch-out publishes on_cpu=false after leaving the kernel
    // stack. Switch-in and wakeup both require state_lock. Never expose
    // an interrupted supervisor's registers, including nested interrupts.
    const auto* const frame = this->active_frame;
    if (!frame || (frame->sstatus & arch::MINIOS_ARCH_SSTATUS_SPP_MASK)) {
        return result;
    }
    result.running = false;
    result.instruction_pointer = frame->sepc;
    result.stack_pointer = frame->regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER];
    if (frame->scause == arch::MINIOS_ARCH_EXC_ECALL_USER_CODE) {
        result.number = static_cast<i32>(frame->regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER]);
        result.arguments[0] = frame->original_a0;
        static_assert(arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT + MINIOS_SCHED_SYSCALL_ARGUMENT_COUNT - 1 ==
                      arch::MINIOS_ARCH_ECALL_SIXTH_ARGUMENT);
        for (usize i = 1; i < MINIOS_SCHED_SYSCALL_ARGUMENT_COUNT; ++i) {
            result.arguments[i] = frame->regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT + i];
        }
    }
    return result;
}

ResourceUsage Task::resource_usage() const {
    constexpr u64 MINIOS_SCHED_USAGE_BLOCK_BYTES = 512;
    ResourceUsage usage{};
    usage.minor_faults = this->minor_faults.load();
    usage.major_faults = this->major_faults.load();
    usage.user_ticks = this->user_ticks.load();
    usage.system_ticks = this->system_ticks.load();
    {
        sync::IrqLockGuard guard(this->state_lock);
        // A traced worker can be waited for while its borrowed pointers are
        // being cleared. Its final peak was saved before publication.
        const auto peak = !this->ptrace_worker_zombie && this->mm ? this->mm->peak_rss_pages.load() : 0;
        usage.max_rss_pages = peak > this->previous_peak_rss_pages ? peak : this->previous_peak_rss_pages;
        usage.voluntary = this->schedule_stats.voluntary;
        usage.involuntary = this->schedule_stats.involuntary;
    }
    const auto io = this->io_snapshot();
    usage.input_blocks = io.read_bytes / MINIOS_SCHED_USAGE_BLOCK_BYTES;
    usage.output_blocks = io.write_bytes / MINIOS_SCHED_USAGE_BLOCK_BYTES;
    return usage;
}

ResourceUsage current_usage(UsageScope scope) {
    const auto& task = *current();
    if (scope == UsageScope::MINIOS_SCHED_USAGE_SCOPE_THREAD) {
        return task.resource_usage();
    }
    detail::Registry registry;
    if (scope == UsageScope::MINIOS_SCHED_USAGE_SCOPE_CHILDREN) {
        return task.process->children_usage;
    }
    return task.process->resource_usage_locked();
}

ProcessTimes current_times() {
    detail::Registry registry;
    const auto& process = *current()->process;
    const auto group = process.resource_usage_locked();
    const auto& children = process.children_usage;
    return {group.user_ticks, group.system_ticks, children.user_ticks, children.system_ticks};
}

void install_namespaces(proc::container::CloneNamespaces& prepared, NamespaceChange change) {
    auto& task = *current();
    proc::TimeNamespace* old_children = nullptr;
    {
        detail::Registry registry;
        // A null input means unselected. An explicit root becomes the
        // implicit task default except for pid_for_children.
        const auto replace = [](auto*& slot, auto*& incoming, const auto* root) {
            if (incoming) {
                auto* const old = slot;
                slot = incoming == root ? nullptr : incoming;
                incoming = old;
            }
        };
        if (prepared.user_ns) {
            sync::IrqLockGuard guard(task.credential_lock);
            auto* const previous = task.credentials.user_ns;
            task.credentials.enter_namespace(prepared.user_ns);
            prepared.user_ns = previous;
        }
        if (prepared.pid_ns) {
            auto* const previous = task.process->child_pid_ns;
            task.process->child_pid_ns = prepared.pid_ns;
            prepared.pid_ns = previous;
        }
        replace(task.mnt_ns, prepared.mnt_ns, proc::container::root_mnt_namespace());
        replace(task.uts_ns, prepared.uts_ns, proc::container::root_uts_namespace());
        replace(task.ipc_ns, prepared.ipc_ns, proc::ipc::root());
        replace(task.net_ns, prepared.net_ns, proc::container::root_net_namespace());
        replace(task.cgroup_ns, prepared.cgroup_ns, proc::container::root_cgroup_namespace());
        if (prepared.time_ns && change == NamespaceChange::kJoin) {
            proc::container::seal_time_namespace(prepared.time_ns);
            old_children = task.time_for_children_ns;
            task.time_for_children_ns = nullptr;
            replace(task.time_ns, prepared.time_ns, proc::container::root_time_namespace());
        } else {
            replace(task.time_for_children_ns, prepared.time_ns, proc::container::root_time_namespace());
        }
    }
    proc::container::put_time_ns(old_children);
    proc::container::release_clone_namespaces(prepared);
}

void install_process_contexts(FsContext* fs, SignalHandlers* handlers) {
    auto& process = *current()->process;
    FsContext* old_fs = nullptr;
    SignalHandlers* old_handlers = nullptr;
    {
        detail::Registry registry;
        if (fs) {
            old_fs = process.fs;
            process.fs = fs;
        }
        if (handlers) {
            old_handlers = process.handlers;
            process.handlers = handlers;
        }
    }
    put_fs_context(old_fs);
    put_signal_handlers(old_handlers);
}

ResourceUsage Process::resource_usage_locked() const {
    auto usage = this->retired_usage;
    if (this->owner) {
        usage.add(this->owner->resource_usage());
    }
    for (auto* link = this->members.next; link != &this->members; link = link->next) {
        usage.add(lib::container_of(link, &Task::member_link)->resource_usage());
    }
    return usage;
}

void JobId::assign(const Task& leader) {
    *this = {};
    this->numbers_[0] = leader.pid;
    for (auto* ns = leader.pid_ns; ns && ns->level; ns = ns->parent) {
        this->numbers_[ns->level] = leader.pid_by_level[ns->level];
        this->namespaces_[ns->level] = ns->id;
    }
}

u32 JobId::visible(const proc::PidNamespace* viewer) const {
    if (!viewer || !viewer->level) {
        return this->global();
    }
    if (viewer->level > MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT) {
        return 0;
    }
    return this->namespaces_[viewer->level] == viewer->id ? this->numbers_[viewer->level] : 0;
}

Process::Process()
        : fs(new FsContext()), handlers(new SignalHandlers()), io(new IoContext()), sem_undo(new SemUndoContext()) {
    this->changes.init("process");
}

u32 Process::exit_notification_locked() const {
    if (this->parent && this->parent_generation != this->parent->exec_generation) {
        return MINIOS_SCHED_SIGNAL_CHILD_NUMBER;
    }
    return this->exit_signal;
}

bool Process::auto_reap_locked() const {
    if (!this->parent || this->exit_notification_locked() != MINIOS_SCHED_SIGNAL_CHILD_NUMBER) {
        return false;
    }
    const auto& action = this->parent->handlers->actions[MINIOS_SCHED_SIGNAL_CHILD_NUMBER - 1];
    return action.handler == MINIOS_SCHED_SIGNAL_IGNORE_HANDLER || (action.flags & MINIOS_SCHED_SIGNAL_NOCHLDWAIT_FLAG);
}

Process::~Process() {
    fs::keyring_release_process(*this);
    put_sem_undo_context(this->sem_undo);
    this->sem_undo = nullptr;
    put_io_context(this->io);
    this->io = nullptr;
    put_signal_handlers(this->handlers);
    this->handlers = nullptr;
    put_fs_context(this->fs);
    this->fs = nullptr;
}

void get_sem_undo_context(SemUndoContext* context) {
    if (context) {
        context->object_refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void put_sem_undo_context(SemUndoContext* context) {
    if (!context) {
        return;
    }
    const auto previous = context->object_refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        delete context;
    }
}

void share_sem_undo_context(SemUndoContext* context) {
    if (context) {
        context->live_refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

bool detach_sem_undo_context(SemUndoContext* context) {
    if (!context) {
        return false;
    }
    const auto previous = context->live_refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    return previous == 1;
}

void get_io_context(IoContext* io) {
    if (io) {
        io->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void put_io_context(IoContext* io) {
    if (!io) {
        return;
    }
    const auto previous = io->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        delete io;
    }
}

void get_signal_handlers(SignalHandlers* handlers) {
    if (handlers) {
        handlers->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void put_signal_handlers(SignalHandlers* handlers) {
    if (!handlers) {
        return;
    }
    const auto previous = handlers->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        delete handlers;
    }
}

SignalHandlers* clone_signal_handlers(const SignalHandlers* handlers) {
    if (!handlers) {
        return nullptr;
    }
    auto* const copy = new SignalHandlers();
    if (!copy) {
        return nullptr;
    }
    memcpy(copy->actions, handlers->actions, sizeof(copy->actions));
    return copy;
}

void get_fs_context(FsContext* fs) {
    if (fs) {
        fs->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void put_fs_context(FsContext* fs) {
    if (!fs) {
        return;
    }
    const auto previous = fs->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        delete fs;
    }
}

FsContext* clone_fs_context(const FsContext* fs) {
    if (!fs) {
        return nullptr;
    }
    auto* const copy = new FsContext();
    if (!copy) {
        return nullptr;
    }
    copy->umask = fs->umask;
    memcpy(copy->cwd, fs->cwd, sizeof(copy->cwd));
    return copy;
}

Delivery default_delivery(Process& process, u32 number);
namespace {
constexpr i64 MINIOS_SCHED_JOB_EPERM_CODE = -1;
constexpr i64 MINIOS_SCHED_JOB_ESRCH_CODE = -3;
constexpr i64 MINIOS_SCHED_JOB_EINTR_CODE = -4;
constexpr i64 MINIOS_SCHED_JOB_EAGAIN_CODE = -11;
constexpr i64 MINIOS_SCHED_JOB_ECHILD_CODE = -10;
constexpr i64 MINIOS_SCHED_JOB_EACCES_CODE = -13;
constexpr i64 MINIOS_SCHED_JOB_EINVAL_CODE = -22;
constexpr i64 MINIOS_SCHED_PTRACE_EPERM_CODE = -1;
constexpr i64 MINIOS_SCHED_PTRACE_ESRCH_CODE = -3;
constexpr i64 MINIOS_SCHED_PTRACE_EINVAL_CODE = -22;
constexpr i64 MINIOS_SCHED_PTRACE_EBUSY_CODE = -16;
constexpr i64 MINIOS_SCHED_PTRACE_EIO_CODE = -5;
constexpr i64 MINIOS_SCHED_PTRACE_ENOSYS_CODE = -38;
constexpr u32 MINIOS_SCHED_PTRACE_PENDING_ATTACH = 1;
constexpr u32 MINIOS_SCHED_PTRACE_PENDING_INTERRUPT = 2;
constexpr u32 MINIOS_SCHED_PTRACE_PENDING_NOTIFY = 3;
constexpr u32 MINIOS_SCHED_PTRACE_EBREAK_INSN = 0x9002;
constexpr u32 MINIOS_SCHED_PTRACE_SYSCALL_ECALL_INSN = 0x00000073;
constexpr u32 MINIOS_SCHED_PTRACE_EBREAK_32_INSN = 0x00100073;
constexpr u32 MINIOS_SCHED_PTRACE_RV64_LEN_MASK = 3;
constexpr u32 MINIOS_SCHED_PTRACE_RV64_LEN32 = 3;
constexpr u32 MINIOS_SCHED_PTRACE_RV64_LEN16 = 2;
constexpr u32 MINIOS_SCHED_PTRACE_RV64_LEN64 = 4;
constexpr u32 MINIOS_SCHED_WAIT_EXIT_BYTE_MASK = 0xff;
constexpr u32 MINIOS_SCHED_WAIT_SIGNAL_MASK = 0x7f;
constexpr u32 MINIOS_SCHED_WAIT_TRACE_EVENT_SHIFT = 8;

bool default_stop(u32 sig) {
    if (sig == MINIOS_SCHED_SIGNAL_STOP_NUMBER) {
        return true;
    }
    return sig >= MINIOS_SCHED_SIGNAL_TSTP_NUMBER && sig <= MINIOS_SCHED_SIGNAL_TTOU_NUMBER;
}

bool ignored(u32 sig, const SignalAction& action) {
    if (action.handler) {
        return action.handler == MINIOS_SCHED_SIGNAL_IGNORE_HANDLER;
    }
    if (sig == MINIOS_SCHED_SIGNAL_CHILD_NUMBER || sig == MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER) {
        return true;
    }
    return sig == MINIOS_SCHED_SIGNAL_URG_NUMBER || sig == MINIOS_SCHED_SIGNAL_WINCH_NUMBER;
}

u32 pid_in_parent_namespace(const Process& parent, const Task& child_owner) {
    if (!parent.owner) {
        return child_owner.visible_pid();
    }
    return proc::container::pid_in_namespace(child_owner, parent.owner->pid_ns);
}

bool matches_pid(const Process& parent, const Process& candidate, i32 pid) {
    if (pid == -1) {
        return true;
    }
    if (!pid) {
        return candidate.pgid == parent.pgid;
    }
    if (pid < 0) {
        const auto* const ns = parent.owner ? parent.owner->pid_ns : nullptr;
        return candidate.pgid.visible(ns) == static_cast<u32>(-static_cast<i64>(pid));
    }
    return pid_in_parent_namespace(parent, *candidate.owner) == static_cast<u32>(pid);
}

bool process_has_tracer_locked(const Process& process) {
    if (process.owner && process.owner->ptrace_tracer) {
        return true;
    }
    auto& head = process.members;
    for (auto* link = head.next; link != &head; link = link->next) {
        auto* const member = lib::container_of(link, &Task::member_link);
        if (member->ptrace_tracer) {
            return true;
        }
    }
    return false;
}

bool matches_wait(const Process& parent, const Task& task, const WaitOptions& options) {
    const auto traced = task.ptrace_tracer == &parent;
    if (options.own_thread) {
        const auto owner = traced ? task.ptrace_wait_tid : task.process->parent_tid;
        if (owner != current()->pid) {
            return false;
        }
    }
    // Traced workers may already have released their process reference.
    if (!traced && !options.all_children) {
        const auto clone = task.process->exit_signal != MINIOS_SCHED_SIGNAL_CHILD_NUMBER;
        if (clone != options.clone_only) {
            return false;
        }
    }
    if (options.identity) {
        return options.identity == task.pid_identity;
    }
    const auto pid = options.pid;
    if (pid == -1 && !options.explicit_pgid) {
        return true;
    }
    if (!pid) {
        const auto global = task.ptrace_worker_zombie ? task.ptrace_zombie_global_pgid
                                                      : (task.process ? task.process->pgid.global() : 0);
        return global == parent.pgid.global();
    }
    if (pid < 0) {
        const auto* const ns = parent.owner ? parent.owner->pid_ns : nullptr;
        const auto pgid =
            task.ptrace_worker_zombie ? task.ptrace_zombie_pgid : (task.process ? task.process->pgid.visible(ns) : 0);
        const auto requested = options.explicit_pgid ? options.explicit_pgid : static_cast<u32>(-static_cast<i64>(pid));
        return pgid == requested;
    }
    const auto visible = task.ptrace_worker_zombie ? task.ptrace_zombie_pid : pid_in_parent_namespace(parent, task);
    return visible == static_cast<u32>(pid);
}

WaitEvent exit_event(i32 code, u32 dumped_signal) {
    using enum WaitCause;
    if (code >= 0) {
        return {MINIOS_SCHED_WAIT_CAUSE_EXITED,
                static_cast<i32>(static_cast<u32>(code) & MINIOS_SCHED_WAIT_EXIT_BYTE_MASK)};
    }
    const auto signal = static_cast<u32>(-static_cast<i64>(code)) & MINIOS_SCHED_WAIT_SIGNAL_MASK;
    const auto cause = signal == dumped_signal ? MINIOS_SCHED_WAIT_CAUSE_DUMPED : MINIOS_SCHED_WAIT_CAUSE_KILLED;
    return {cause, static_cast<i32>(signal)};
}

WaitEvent process_exit_event(const Task& task) {
    const auto group = task.group_exit.load();
    const auto code = group == MINIOS_SCHED_GROUP_RUNNING_STATUS ? task.exit_code : group;
    return exit_event(code, task.process->dumped_signal.load());
}

WaitEvent trace_event(const Task& task) {
    const auto stop = (task.ptrace_event << MINIOS_SCHED_WAIT_TRACE_EVENT_SHIFT) | task.ptrace_stop_signal;
    return {WaitCause::MINIOS_SCHED_WAIT_CAUSE_TRAPPED, static_cast<i32>(stop)};
}

// A separate tracer observes the exit first. Leave the zombie linked for
// the actual parent unless that parent requested automatic reaping.
void consume_exit(Process& waiter, Task& task, Task*& retired) {
    auto& child = *task.process;
    if (child.parent && child.parent != &waiter) {
        task.ptrace_tracer = nullptr;
        detail::notify_parent_locked(child, true);
        if (!child.auto_reap_locked()) {
            return;
        }
    }
    task.all_link.unlink();
    child.sibling.unlink();
    retired = &task;
}

bool select_event(Process& waiter, Task& task, const WaitOptions& options, WaitEvent& event, Task*& retired) {
    using enum WaitCause;
    auto& child = *task.process;
    const auto traced = task.ptrace_tracer == &waiter;
    const auto pending_trap = task.ptrace_stopped && !task.ptrace_stop_reported;
    if (traced && pending_trap) {
        event = trace_event(task);
        if (!options.keep) {
            task.ptrace_stop_reported = true;
        }
        return true;
    }
    if (options.exited && task.reap_ready) {
        event = process_exit_event(task);
        if (!options.keep) {
            consume_exit(waiter, task, retired);
        }
        return true;
    }
    const auto group_stop = options.stopped && child.stop_event;
    if (!traced && group_stop) {
        event = {MINIOS_SCHED_WAIT_CAUSE_STOPPED, static_cast<i32>(child.stop_event)};
        if (!options.keep) {
            child.stop_event = 0;
        }
        return true;
    }
    if (options.continued && child.continued) {
        event = {MINIOS_SCHED_WAIT_CAUSE_CONTINUED, MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER};
        if (!options.keep) {
            child.continued = false;
        }
        return true;
    }
    return false;
}

void snapshot_wait_usage(const Task& task, ResourceUsage* usage) {
    if (!usage) {
        return;
    }
    if (task.ptrace_worker_zombie || !task.process) {
        *usage = task.resource_usage();
        return;
    }
    *usage = task.process->resource_usage_locked();
    usage->add(task.process->children_usage);
}

u32 real_uid(const Task& task) {
    sync::IrqLockGuard guard(task.credential_lock);
    return task.credentials.uid;
}

// The registry protects both membership and the owner TID recorded at
// fork/attach. Never substitute a peer's credentials for a missing TID.
const Task* member_locked(const Process& process, u32 tid) {
    if (process.owner && process.owner->pid == tid) {
        return process.owner;
    }
    for (auto* node = process.members.next; node != &process.members; node = node->next) {
        const auto* const task = lib::container_of(node, &Task::member_link);
        if (task->pid == tid) {
            return task;
        }
    }
    return nullptr;
}

i64 report_wait(const Process& parent, const Task& task, const WaitOptions& options, WaitEvent& event) {
    const auto uid = task.ptrace_worker_zombie ? task.ptrace_zombie_uid : real_uid(task);
    event.uid = proc::userns::from_kernel_or_overflow(current()->credentials.user_ns, uid,
                                                      proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND);
    snapshot_wait_usage(task, options.usage);
    return task.ptrace_worker_zombie ? task.ptrace_zombie_pid : pid_in_parent_namespace(parent, task);
}

i64 collect_locked(Process& parent, lib::ListHead& tasks, lib::ListHead& zombies, const WaitOptions& options,
                   WaitEvent& event, Task*& retired) {
    bool found = false;
    for (auto* node = tasks.next; node != &tasks; node = node->next) {
        auto* const task = lib::container_of(node, &Task::all_link);
        if (!task->process) {
            continue;
        }
        if (task->ptrace_tracer != &parent) {
            continue;
        }
        if (task->ptrace_worker_zombie) {
            continue;
        }
        if (!matches_wait(parent, *task, options)) {
            continue;
        }
        if (select_event(parent, *task, options, event, retired)) {
            return report_wait(parent, *task, options, event);
        }
        found = found || !task->reap_ready;
    }
    auto* zombie_node = zombies.next;
    while (zombie_node != &zombies) {
        auto* const next = zombie_node->next;
        auto* const task = lib::container_of(zombie_node, &Task::ptrace_zombie_link);
        const auto trace_exit = options.exited && task->ptrace_tracer == &parent;
        if (trace_exit && matches_wait(parent, *task, options)) {
            event = exit_event(task->exit_code, 0);
            if (!options.keep) {
                zombie_node->unlink();
                task->all_link.init();
                retired = task;
            }
            return report_wait(parent, *task, options, event);
        }
        zombie_node = next;
    }
    auto& head = parent.children;
    for (auto* node = head.next; node != &head; node = node->next) {
        auto& child = *lib::container_of(node, &Process::sibling);
        if (!matches_wait(parent, *child.owner, options)) {
            continue;
        }
        if (child.owner->ptrace_tracer) {
            if (child.owner->ptrace_tracer != &parent) {
                found = true;
            }
            continue;
        }
        if (select_event(parent, *child.owner, options, event, retired)) {
            return report_wait(parent, *child.owner, options, event);
        }
        found = found || !child.owner->reap_ready;
    }
    return found ? 0 : MINIOS_SCHED_JOB_ECHILD_CODE;
}

Task* find_ptrace_target_locked(lib::ListHead& tasks, Task& caller, i32 pid) {
    if (!caller.process || pid <= 0) {
        return nullptr;
    }
    for (auto* node = tasks.next; node != &tasks; node = node->next) {
        auto* const task = lib::container_of(node, &Task::all_link);
        if (!task->process || task->reap_ready) {
            continue;
        }
        if (task->state == TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
            continue;
        }
        if (proc::container::pid_in_namespace(*task, caller.pid_ns) == static_cast<u32>(pid)) {
            return task;
        }
    }
    return nullptr;
}

void notify_child_event_locked(Process& receiver, const Task& task, WaitEvent event, bool exiting,
                               u32 number = MINIOS_SCHED_SIGNAL_CHILD_NUMBER);
bool post_locked(Task& target, const SignalRecord& record, bool directed);

void fill_signal_info_from_record(SignalInfo& info, const SignalRecord& record) {
    info = {};
    info.number = static_cast<i32>(record.number);
    info.code = record.code;
    if (record.custom_payload) {
        info = record.info;
        return;
    }
    info.payload[0] = static_cast<u64>(record.sender_pid) | (static_cast<u64>(record.sender_uid) << 32);
    info.payload[1] = record.value;
}

void save_ptrace_delivery(Task& task, const Delivery& delivery) {
    task.ptrace_pending_signal_valid = true;
    fill_signal_info(task.ptrace_signal_info, delivery);
    task.ptrace_siginfo_valid = true;
}

Delivery ptrace_injected_delivery(Task& task, Process& process, u32 signal) {
    auto delivery = default_delivery(process, signal);
    if (task.ptrace_tracer && task.ptrace_tracer->owner) {
        delivery.sender = proc::container::pid_in_namespace(*task.ptrace_tracer->owner, task.pid_ns);
        const auto* const sender = member_locked(*task.ptrace_tracer, task.ptrace_wait_tid);
        if (sender) {
            delivery.sender_uid = real_uid(*sender);
        }
    }
    return delivery;
}

Delivery restore_ptrace_delivery(Task& task, const Delivery& fallback, u32 injected) {
    if (!task.ptrace_pending_signal_valid) {
        return fallback;
    }
    if (static_cast<i32>(injected) != task.ptrace_signal_info.number) {
        return ptrace_injected_delivery(task, *task.process, injected);
    }
    Delivery delivery = fallback;
    delivery.number = injected;
    delivery.has_info = true;
    delivery.info = task.ptrace_signal_info;
    return delivery;
}

bool ptrace_restore_step_breakpoint(Task& task) {
    if (!task.ptrace_step_armed) {
        return true;
    }
    const auto address = task.ptrace_step_addr;
    const auto original = task.ptrace_step_original;
    task.ptrace_step_armed = false;
    task.ptrace_step_addr = 0;
    task.ptrace_step_original = 0;
    if (!task.mm) {
        return false;
    }
    const auto restored = mm::ptrace_write_memory(task.mm, address, &original, sizeof(original));
    if (restored) {
        asm volatile("fence.i" ::: "memory");
    }
    return restored;
}

void synthesize_ptrace_siginfo(Task& task, u32 stop_signal, u32 event) {
    auto& info = task.ptrace_signal_info;
    info = {};
    if (stop_signal == MINIOS_SCHED_SIGNAL_STOP_NUMBER && event == 0) {
        info.number = static_cast<i32>(MINIOS_SCHED_SIGNAL_STOP_NUMBER);
        info.code = MINIOS_SCHED_SIGNAL_KERNEL_CODE;
        task.ptrace_siginfo_valid = true;
        return;
    }
    if (event == proc::ptrace::MINIOS_PROC_PTRACE_EVENT_STOP && stop_signal != MINIOS_SCHED_SIGNAL_TRAP_NUMBER) {
        info.number = static_cast<i32>(stop_signal);
        info.code = static_cast<i32>(stop_signal | (event << 8));
        if (task.process) {
            info.payload[0] = static_cast<u64>(task.visible_pid()) | (static_cast<u64>(real_uid(task)) << 32);
        }
        task.ptrace_siginfo_valid = true;
        return;
    }
    info.number = static_cast<i32>(MINIOS_SCHED_SIGNAL_TRAP_NUMBER);
    info.code = static_cast<i32>(stop_signal | (event << 8));
    if (task.process) {
        info.payload[0] = static_cast<u64>(task.visible_pid()) | (static_cast<u64>(real_uid(task)) << 32);
    }
    task.ptrace_siginfo_valid = true;
}

bool ptrace_stop_task(Task& task, arch::trap::TrapFrame& frame, u32 stop_signal, u32 event, u64 message,
                      bool ignore_canceled = false) {
    if (!task.process) {
        return false;
    }
    (void)ptrace_restore_step_breakpoint(task);
    auto* const process = task.process;
    {
        detail::Registry registry;
        if (!task.ptrace_tracer) {
            return false;
        }
        if (!ignore_canceled && task.io_canceled.load()) {
            return false;
        }
        if (!task.ptrace_siginfo_valid) {
            synthesize_ptrace_siginfo(task, stop_signal, event);
        }
        task.ptrace_stopped = true;
        task.ptrace_stop_reported = false;
        task.ptrace_event = event;
        task.ptrace_stop_signal = stop_signal;
        task.ptrace_message = message;
        task.ptrace_frame = &frame;
        notify_child_event_locked(*task.ptrace_tracer, task, trace_event(task), false);
    }
    for (;;) {
        sleep_freezable_until(process->changes, [&] {
            if (task.ptrace_busy != 0) {
                return false;
            }
            if (ignore_canceled) {
                return !task.ptrace_stopped;
            }
            return !task.ptrace_stopped || task.io_canceled.load();
        });
        detail::Registry registry;
        if (task.ptrace_busy != 0) {
            continue;
        }
        if (task.ptrace_frame == &frame) {
            task.ptrace_frame = nullptr;
        }
        if (!ignore_canceled && task.io_canceled.load()) {
            task.ptrace_stopped = false;
            task.ptrace_stop_reported = false;
            task.ptrace_event = 0;
            task.ptrace_stop_signal = MINIOS_SCHED_SIGNAL_TRAP_NUMBER;
            task.ptrace_frame = nullptr;
            task.ptrace_siginfo_valid = false;
            return false;
        }
        if (!task.ptrace_stopped) {
            asm volatile("fence.i" ::: "memory");
            return true;
        }
    }
}

u32 ptrace_syscall_stop_signal(const Task& task) {
    if (task.ptrace_options & proc::ptrace::MINIOS_PROC_PTRACE_OPTION_TRACESYSGOOD) {
        return MINIOS_SCHED_SIGNAL_TRAP_NUMBER | proc::ptrace::MINIOS_PROC_PTRACE_SYSCALL_STOP_CODE;
    }
    return MINIOS_SCHED_SIGNAL_TRAP_NUMBER;
}

void copy_frame_to_ptrace_regs(const arch::trap::TrapFrame& frame, u64* regs) {
    regs[0] = frame.sepc;
    for (usize i = 1; i < proc::ptrace::MINIOS_PROC_PTRACE_REGISTER_COUNT; ++i) {
        regs[i] = frame.regs[i];
    }
}

void copy_ptrace_regs_to_frame(const u64* regs, arch::trap::TrapFrame& frame) {
    frame.sepc = regs[0];
    frame.regs[0] = 0;
    for (usize i = 1; i < proc::ptrace::MINIOS_PROC_PTRACE_REGISTER_COUNT; ++i) {
        frame.regs[i] = regs[i];
    }
}

u64 ptrace_register(const arch::trap::TrapFrame& frame, u32 index) {
    return index == 0 ? 0 : frame.regs[index];
}

u64 sign_extend_bits(u64 value, u32 bits) {
    const u32 shift = 64 - bits;
    return static_cast<u64>(static_cast<i64>(value << shift) >> shift);
}

bool ptrace_read_instruction(mm::MmStruct* mm, vaddr_t pc, u32& insn, u32& length) {
    u8 half_bytes[2]{};
    if (!mm::ptrace_read_memory(mm, pc, half_bytes, sizeof(half_bytes))) {
        return false;
    }
    u16 half = 0;
    memcpy(&half, half_bytes, sizeof(half));
    if ((half & MINIOS_SCHED_PTRACE_RV64_LEN_MASK) != MINIOS_SCHED_PTRACE_RV64_LEN32) {
        insn = half;
        length = MINIOS_SCHED_PTRACE_RV64_LEN16;
        return true;
    }
    u8 bytes[4]{};
    if (!mm::ptrace_read_memory(mm, pc, bytes, sizeof(bytes))) {
        return false;
    }
    memcpy(&insn, bytes, sizeof(insn));
    length = MINIOS_SCHED_PTRACE_RV64_LEN64;
    return true;
}

bool ptrace_compute_next_pc(const arch::trap::TrapFrame& frame, vaddr_t pc, u32 insn, u32 length, bool& ecall,
                            bool& ebreak, vaddr_t& next_pc) {
    ecall = false;
    ebreak = false;
    if (length == MINIOS_SCHED_PTRACE_RV64_LEN64) {
        if (insn == MINIOS_SCHED_PTRACE_SYSCALL_ECALL_INSN) {
            ecall = true;
            return true;
        }
        if (insn == MINIOS_SCHED_PTRACE_EBREAK_32_INSN) {
            ebreak = true;
            return true;
        }
        const auto opcode = insn & 0x7f;
        const auto funct3 = (insn >> 12) & 7;
        if (opcode == 0x6f) {
            const u64 raw = (((insn >> 31) & 1) << 20) | (((insn >> 12) & 0xff) << 12) | (((insn >> 20) & 1) << 11) |
                            (((insn >> 21) & 0x3ff) << 1);
            next_pc = pc + sign_extend_bits(raw, 21);
            return true;
        }
        if (opcode == 0x67) {
            const auto rs1 = (insn >> 15) & 0x1f;
            const u64 raw = (insn >> 20) & 0xfff;
            next_pc = (ptrace_register(frame, rs1) + sign_extend_bits(raw, 12)) & ~1ULL;
            return true;
        }
        if (opcode == 0x63) {
            const auto rs1 = (insn >> 15) & 0x1f;
            const auto rs2 = (insn >> 20) & 0x1f;
            const u64 raw = (((insn >> 31) & 1) << 12) | (((insn >> 7) & 1) << 11) | (((insn >> 25) & 0x3f) << 5) |
                            (((insn >> 8) & 0xf) << 1);
            const auto offset = sign_extend_bits(raw, 13);
            const auto left = ptrace_register(frame, rs1);
            const auto right = ptrace_register(frame, rs2);
            bool taken = false;
            switch (funct3) {
                case 0: {
                    taken = left == right;
                    break;
                }
                case 1: {
                    taken = left != right;
                    break;
                }
                case 4: {
                    taken = static_cast<i64>(left) < static_cast<i64>(right);
                    break;
                }
                case 5: {
                    taken = static_cast<i64>(left) >= static_cast<i64>(right);
                    break;
                }
                case 6: {
                    taken = left < right;
                    break;
                }
                case 7: {
                    taken = left >= right;
                    break;
                }
                default: {
                    return false;
                }
            }
            next_pc = taken ? pc + offset : pc + MINIOS_SCHED_PTRACE_RV64_LEN64;
            return true;
        }
        next_pc = pc + MINIOS_SCHED_PTRACE_RV64_LEN64;
        return true;
    }
    if (insn == MINIOS_SCHED_PTRACE_EBREAK_INSN) {
        ebreak = true;
        return true;
    }
    const auto quadrant = insn & 3;
    const auto funct3 = (insn >> 13) & 7;
    if (quadrant == 1) {
        if (funct3 < 5) {
            next_pc = pc + MINIOS_SCHED_PTRACE_RV64_LEN16;
            return true;
        }
        if (funct3 == 5) {
            const u64 raw = (((insn >> 12) & 1) << 11) | (((insn >> 11) & 1) << 4) | (((insn >> 9) & 3) << 8) |
                            (((insn >> 8) & 1) << 10) | (((insn >> 7) & 1) << 6) | (((insn >> 6) & 1) << 7) |
                            (((insn >> 3) & 7) << 1) | (((insn >> 2) & 1) << 5);
            next_pc = pc + sign_extend_bits(raw, 12);
            return true;
        }
        const auto rs1 = 8 + ((insn >> 7) & 7);
        const u64 raw = (((insn >> 12) & 1) << 8) | (((insn >> 11) & 3) << 3) | (((insn >> 5) & 3) << 6) |
                        (((insn >> 3) & 3) << 1) | (((insn >> 2) & 1) << 5);
        const auto offset = sign_extend_bits(raw, 9);
        const auto value = ptrace_register(frame, rs1);
        const bool taken = funct3 == 6 ? value == 0 : value != 0;
        next_pc = taken ? pc + offset : pc + MINIOS_SCHED_PTRACE_RV64_LEN16;
        return true;
    }
    if (quadrant == 2 && funct3 == 4) {
        const auto rs1 = 8 + ((insn >> 7) & 7);
        const auto rs2 = 8 + ((insn >> 2) & 7);
        if (((insn >> 12) & 1) == 0 && rs2 == 0) {
            if (rs1 == 0) {
                return false;
            }
            next_pc = ptrace_register(frame, rs1) & ~1ULL;
            return true;
        }
        if (((insn >> 12) & 1) != 0) {
            if (rs2 == 0 && rs1 != 0) {
                next_pc = ptrace_register(frame, rs1) & ~1ULL;
                return true;
            }
        }
    }
    next_pc = pc + MINIOS_SCHED_PTRACE_RV64_LEN16;
    return true;
}

bool ptrace_arm_step_breakpoint(mm::MmStruct* mm, const arch::trap::TrapFrame& frame, vaddr_t& address, u16& original,
                                bool& syscall_step) {
    syscall_step = false;
    if (!mm) {
        return false;
    }
    u32 insn = 0;
    u32 length = 0;
    const auto pc = frame.sepc;
    if (!ptrace_read_instruction(mm, pc, insn, length)) {
        return false;
    }
    bool ecall = false;
    bool ebreak = false;
    vaddr_t next_pc = 0;
    if (!ptrace_compute_next_pc(frame, pc, insn, length, ecall, ebreak, next_pc)) {
        return false;
    }
    if (ecall) {
        syscall_step = true;
        return true;
    }
    if (ebreak) {
        return true;
    }
    if (next_pc == pc) {
        return false;
    }
    u8 original_bytes[2]{};
    if (!mm::ptrace_read_memory(mm, next_pc, original_bytes, sizeof(original_bytes))) {
        return false;
    }
    memcpy(&original, original_bytes, sizeof(original));
    const auto breakpoint = static_cast<u16>(MINIOS_SCHED_PTRACE_EBREAK_INSN);
    if (!mm::ptrace_write_memory(mm, next_pc, &breakpoint, sizeof(breakpoint))) {
        return false;
    }
    address = next_pc;
    return true;
}

void interrupt(Task& task) {
    task.interrupted.store(true);
    wake_up_task(&task);
}

bool push_record(SignalQueue& queue, const SignalRecord& record) {
    if (queue.count == MINIOS_SCHED_SIGNAL_QUEUE_LIMIT) {
        return false;
    }
    queue.records[queue.count++] = record;
    return true;
}

bool pop_record(SignalQueue& queue, u32 number, SignalRecord& out) {
    for (usize i = 0; i < queue.count; ++i) {
        if (queue.records[i].number != number) {
            continue;
        }
        out = queue.records[i];
        for (usize j = i + 1; j < queue.count; ++j) {
            queue.records[j - 1] = queue.records[j];
        }
        --queue.count;
        return true;
    }
    return false;
}

bool has_record(const SignalQueue& queue, u32 number) {
    for (usize i = 0; i < queue.count; ++i) {
        if (queue.records[i].number == number) {
            return true;
        }
    }
    return false;
}

void drop_records(SignalQueue& queue, u32 number) {
    usize out = 0;
    for (usize i = 0; i < queue.count; ++i) {
        if (queue.records[i].number != number) {
            queue.records[out++] = queue.records[i];
        }
    }
    queue.count = out;
}

bool accepts_signal(const Task& task, u64 bit) {
    const auto& signals = *task.signals;
    return !(signals.signal_mask.load() & bit) || (signals.wait_mask.load() & bit);
}

Task* signal_recipient_locked(Process& process, u64 bit) {
    if (!process.leader_done && accepts_signal(*process.owner, bit)) {
        return process.owner;
    }
    auto& list = process.members;
    for (auto* link = list.next; link != &list; link = link->next) {
        auto* const member = lib::container_of(link, &Task::member_link);
        if (accepts_signal(*member, bit)) {
            return member;
        }
    }
    return nullptr;
}

bool queue_process_locked(Process& process, const SignalRecord& record) {
    const auto number = record.number;
    const auto bit = signal_bit(number);
    auto* const target = signal_recipient_locked(process, bit);
    const auto& action = process.handlers->actions[number - 1];
    // A default-ignored signal blocked by all members must remain pending
    // for sigwaitinfo. An active synchronous waiter also accepts it.
    const auto discard = target && !(target->signals->wait_mask.load() & bit);
    const auto skip_ignored = discard && ignored(number, action);
    if (skip_ignored && !process_has_tracer_locked(process)) {
        return true;
    }
    const auto pending = process.pending.load();
    const auto realtime = number >= MINIOS_SCHED_SIGNAL_REALTIME_FIRST;
    if (realtime || !(pending & bit)) {
        if (!push_record(process.queue, record)) {
            return false;
        }
    }
    if (!(pending & bit)) {
        process.senders[number - 1] = record.sender_pid;
        process.pending.store(pending | bit);
    }
    if (target) {
        interrupt(*target);
    }
    return true;
}

bool queue_thread_locked(Task& target, const SignalRecord& record) {
    const auto number = record.number;
    auto& p = *target.process;
    const auto bit = signal_bit(number);
    const auto discard = !(target.signals->signal_mask.load() & bit) && !(target.signals->wait_mask.load() & bit);
    const auto skip_ignored = discard && ignored(number, p.handlers->actions[number - 1]);
    if (skip_ignored && !target.ptrace_tracer) {
        return true;
    }
    const auto pending = target.signals->thread_pending.load();
    const auto realtime = number >= MINIOS_SCHED_SIGNAL_REALTIME_FIRST;
    if (realtime || !(pending & bit)) {
        if (!push_record(target.signals->thread_queue, record)) {
            return false;
        }
    }
    if (!(pending & bit)) {
        target.signals->thread_senders[number - 1] = record.sender_pid;
        target.signals->thread_pending.store(pending | bit);
    }
    if (accepts_signal(target, bit)) {
        interrupt(target);
    }
    return true;
}

void notify_child_event_locked(Process& receiver, const Task& task, WaitEvent event, bool exiting, u32 number) {
    constexpr u32 MINIOS_SCHED_CHILD_UID_SHIFT = 32;
    constexpr usize MINIOS_SCHED_CHILD_USER_TICKS_INDEX = 2;
    constexpr usize MINIOS_SCHED_CHILD_SYSTEM_TICKS_INDEX = 3;
    detail::notify_change_locked(receiver);
    if (!number || number > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return;
    }
    const auto& action = receiver.handlers->actions[number - 1];
    if (action.handler == MINIOS_SCHED_SIGNAL_IGNORE_HANDLER) {
        return;
    }
    if (!exiting && (action.flags & MINIOS_SCHED_SIGNAL_NOCHLDSTOP_FLAG)) {
        return;
    }
    const auto& child = *task.process;
    const auto pid = pid_in_parent_namespace(receiver, task);
    const auto uid = proc::userns::from_kernel_or_overflow(receiver.owner->credentials.user_ns, real_uid(task),
                                                           proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND);
    SignalRecord record{number, static_cast<i32>(event.cause), pid, uid};
    record.custom_payload = true;
    auto& info = record.info;
    info.number = static_cast<i32>(number);
    info.code = record.code;
    info.payload[0] = pid | (static_cast<u64>(uid) << MINIOS_SCHED_CHILD_UID_SHIFT);
    info.payload[1] = static_cast<u32>(event.status);
    const auto group_exit = exiting && child.owner == &task;
    info.payload[MINIOS_SCHED_CHILD_USER_TICKS_INDEX] =
        task.user_ticks.load() + (group_exit ? child.retired_usage.user_ticks : 0);
    info.payload[MINIOS_SCHED_CHILD_SYSTEM_TICKS_INDEX] =
        task.system_ticks.load() + (group_exit ? child.retired_usage.system_ticks : 0);
    (void)post_locked(*receiver.owner, record, false);
}

void transition_locked(Process& p, u32 number) {
    const auto stop = number != MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER;
    const auto previous = p.stopped.exchange(stop);
    if (previous == stop) {
        return;
    }
    p.stop_event = stop ? number : 0;
    p.continued = !stop;
    detail::notify_change_locked(p);
    if (p.parent) {
        detail::notify_parent_locked(p, false);
    }
}

void drop_locked(Process& p, u64 bits) {
    for (u32 number = 1; number <= MINIOS_SCHED_SIGNAL_NUMBER_LIMIT; ++number) {
        const auto bit = signal_bit(number);
        if (!(bits & bit)) {
            continue;
        }
        drop_records(p.queue, number);
        auto* const owner = p.owner;
        drop_records(owner->signals->thread_queue, number);
        owner->signals->thread_pending.store(owner->signals->thread_pending.load() & ~bit);
        auto& head = p.members;
        for (auto* link = head.next; link != &head; link = link->next) {
            auto& member = *lib::container_of(link, &Task::member_link);
            drop_records(member.signals->thread_queue, number);
            member.signals->thread_pending.store(member.signals->thread_pending.load() & ~bit);
        }
    }
    p.pending.store(p.pending.load() & ~bits);
}

bool ptrace_mark_async_notify(Task& task) {
    if (!task.ptrace_tracer || !task.ptrace_seized) {
        return false;
    }
    if (!task.ptrace_pending_stop) {
        task.ptrace_pending_stop = MINIOS_SCHED_PTRACE_PENDING_NOTIFY;
    }
    task.interrupted.store(true);
    wake_up_task(&task);
    return true;
}

bool ptrace_notify_seized_locked(Process& process, const Task* skip = nullptr) {
    bool marked = false;
    if (process.owner && process.owner != skip) {
        marked = ptrace_mark_async_notify(*process.owner);
    }
    auto& head = process.members;
    for (auto* link = head.next; link != &head; link = link->next) {
        auto* const member = lib::container_of(link, &Task::member_link);
        if (member == skip) {
            continue;
        }
        if (ptrace_mark_async_notify(*member)) {
            marked = true;
        }
    }
    return marked;
}

bool ptrace_wait_while_listening(Task& task, Process& process) {
    while (task.ptrace_listening) {
        if (task.ptrace_pending_stop != 0) {
            break;
        }
        if (task.io_canceled.load()) {
            return false;
        }
        sleep_freezable_until(process.changes, [&]() {
            if (!task.ptrace_listening) {
                return true;
            }
            if (task.ptrace_pending_stop != 0) {
                return true;
            }
            return task.io_canceled.load();
        });
    }
    if (task.io_canceled.load()) {
        return false;
    }
    task.ptrace_listening = false;
    return true;
}

bool post_locked(Task& target, const SignalRecord& record, bool directed) {
    auto& p = *target.process;
    const auto sig = record.number;
    if (!sig || p.owner->reap_ready) {
        return true;
    }
    if (sig == MINIOS_SCHED_SIGNAL_KILL_NUMBER) {
        p.owner->group_exit.store(-static_cast<i32>(sig));
        p.stopped.store(false);
        p.owner->io_canceled.store(true);
        wake_up_task(p.owner);
        auto& list = p.members;
        for (auto* link = list.next; link != &list; link = link->next) {
            auto* const member = lib::container_of(link, &Task::member_link);
            member->io_canceled.store(true);
            wake_up_task(member);
        }
        return true;
    }
    const auto traced = target.ptrace_tracer != nullptr || process_has_tracer_locked(p);
    if (sig == MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER) {
        for (u32 n = MINIOS_SCHED_SIGNAL_STOP_NUMBER; n <= MINIOS_SCHED_SIGNAL_TTOU_NUMBER; ++n) {
            drop_locked(p, signal_bit(n));
        }
        if (traced) {
            auto changed = false;
            if (p.stopped.exchange(false)) {
                p.stop_event = 0;
                p.continued = true;
                changed = true;
            }
            if (ptrace_notify_seized_locked(p)) {
                changed = true;
            }
            if (changed) {
                detail::notify_change_locked(p);
            }
            return directed ? queue_thread_locked(target, record) : queue_process_locked(p, record);
        }
        transition_locked(p, sig);
    }
    if (default_stop(sig)) {
        drop_locked(p, signal_bit(MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER));
        if (traced) {
            return directed ? queue_thread_locked(target, record) : queue_process_locked(p, record);
        }
        if (sig == MINIOS_SCHED_SIGNAL_STOP_NUMBER) {
            transition_locked(p, sig);
            return true;
        }
    }
    if (!directed) {
        return queue_process_locked(p, record);
    }
    return queue_thread_locked(target, record);
}

bool signal_target(Task& caller, Task& task, i32 pid, i32 tid) {
    if (!task.process) {
        return false;
    }
    const auto target_pid = proc::container::pid_in_namespace(task, caller.pid_ns);
    if (!target_pid) {
        return false;
    }
    if (tid) {
        if (target_pid != static_cast<u32>(tid)) {
            return false;
        }
        if (!pid) {
            return true;
        }
        const auto leader_pid = proc::container::pid_in_namespace(task.group_leader(), caller.pid_ns);
        return leader_pid == static_cast<u32>(pid);
    }
    if (pid > 0) {
        // kill(TID, ...) also delivers to the entire thread group.
        return target_pid == static_cast<u32>(pid);
    }
    if (task.leader) {
        return false;
    }
    if (pid == -1) {
        return target_pid > MINIOS_SCHED_JOB_INIT_PID && task.process != caller.process;
    }
    return matches_pid(*caller.process, *task.process, pid);
}

// Take the caller snapshot once for a broadcast. A running caller cannot
// change user namespace from another thread. Never nest credential locks.
struct SignalSender {
    Task& task;
    u32 uid;
    u32 euid;
    bool cap_kill;
};

SignalSender signal_sender(Task& caller) {
    const auto& cred = caller.credentials;
    return {caller, cred.uid, cred.euid, (cred.cap_effective & proc::userns::MINIOS_PROC_USERNS_CAP_KILL) != 0};
}

bool may_signal(const SignalSender& from, const Task& recipient, u32 number) {
    if (from.task.process == recipient.process) {
        return true;
    }
    if (number == MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER && from.task.process->sid == recipient.process->sid) {
        return true;
    }
    const auto& source = from.task.credentials;
    const auto& target = recipient.credentials;
    if (from.uid == target.uid || from.uid == target.suid) {
        return true;
    }
    if (from.euid == target.uid || from.euid == target.suid) {
        return true;
    }
    if (from.cap_kill && proc::userns::in_userns(source.user_ns, target.user_ns)) {
        return true;
    }
    // A namespace owner also has authority over its descendants.
    for (auto* ns = target.user_ns; ns; ns = ns->parent) {
        if (ns->parent == source.user_ns) {
            return ns->owner_uid == from.euid;
        }
    }
    return false;
}

bool restricted_sender(const SignalInfo* info) {
    return info && (info->code >= 0 || info->code == MINIOS_SCHED_SIGNAL_TKILL_CODE);
}

void project_signal_sender(const SignalSender& from, const Task& target, SignalRecord& record,
                           const SignalInfo* supplied) {
    constexpr u32 MINIOS_SCHED_SIGNAL_UID_SHIFT = 32;
    constexpr auto MINIOS_SCHED_SIGNAL_UID_KIND = proc::userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND;
    const auto* const ns = target.credentials.user_ns;
    const auto pid = proc::container::pid_in_namespace(from.task.group_leader(), target.pid_ns);
    record.sender_pid = pid;
    record.sender_uid = proc::userns::from_kernel_or_overflow(ns, from.uid, MINIOS_SCHED_SIGNAL_UID_KIND);
    if (!supplied) {
        return;
    }
    record.custom_payload = true;
    record.info = *supplied;
    record.info.number = static_cast<i32>(record.number);
    record.code = supplied->code;
    if (record.code != MINIOS_SCHED_SIGNAL_QUEUE_CODE) {
        return;
    }
    const auto* const sender_ns = from.task.credentials.user_ns;
    const auto sender_pid = pid ? static_cast<u32>(supplied->payload[0]) : 0;
    auto sender_uid = static_cast<u32>(supplied->payload[0] >> MINIOS_SCHED_SIGNAL_UID_SHIFT);
    if (sender_ns != ns) {
        u32 global = 0;
        const auto mapped = proc::userns::to_kernel(sender_ns, sender_uid, MINIOS_SCHED_SIGNAL_UID_KIND, global);
        sender_uid = mapped ? proc::userns::from_kernel_or_overflow(ns, global, MINIOS_SCHED_SIGNAL_UID_KIND)
                            : proc::userns::MINIOS_PROC_USERNS_OVERFLOW_ID;
    }
    record.info.payload[0] = sender_pid | (static_cast<u64>(sender_uid) << MINIOS_SCHED_SIGNAL_UID_SHIFT);
}

i64 post_user_signal(const SignalSender& sender, Task& task, u32 number, bool directed, const SignalInfo* info) {
    SignalRecord record{};
    record.number = number;
    record.code = directed ? MINIOS_SCHED_SIGNAL_TKILL_CODE : MINIOS_SCHED_SIGNAL_USER_CODE;
    {
        sync::IrqLockGuard guard(task.credential_lock);
        if (!may_signal(sender, task, number)) {
            return MINIOS_SCHED_JOB_EPERM_CODE;
        }
        if (!number || task.reap_ready) {
            return 0;
        }
        project_signal_sender(sender, task, record, info);
    }
    auto& target = directed ? task : task.group_leader();
    return post_locked(target, record, directed) ? 0 : MINIOS_SCHED_JOB_EAGAIN_CODE;
}

// A group send succeeds if at least one permitted member accepts it.
// A denied member must not suppress delivery to later members.
template<typename Match>
i64 signal_members(lib::ListHead& tasks, const SignalSender& sender, u32 number, const SignalInfo* info, Match match) {
    auto result = MINIOS_SCHED_JOB_ESRCH_CODE;
    for (auto* link = tasks.next; link != &tasks; link = link->next) {
        auto& task = *lib::container_of(link, &Task::all_link);
        if (!match(task)) {
            continue;
        }
        const auto sent = post_user_signal(sender, task, number, false, info);
        if (result == MINIOS_SCHED_JOB_ESRCH_CODE || result == MINIOS_SCHED_JOB_EPERM_CODE) {
            result = sent;
        } else if (!sent) {
            result = 0;
        }
    }
    return result;
}

Process* find_process(lib::ListHead& tasks, Task& caller, i32 pid) {
    if (pid == 0) {
        return caller.process;
    }
    for (auto* node = tasks.next; node != &tasks; node = node->next) {
        auto* const task = lib::container_of(node, &Task::all_link);
        if (!task->process) {
            continue;
        }
        if (proc::container::pid_in_namespace(*task, caller.pid_ns) == static_cast<u32>(pid)) {
            return task->process;
        }
    }
    return nullptr;
}

Process* session_group(lib::ListHead& tasks, Task& caller, u32 pgid) {
    for (auto* node = tasks.next; node != &tasks; node = node->next) {
        auto* const task = lib::container_of(node, &Task::all_link);
        if (!task->process) {
            continue;
        }
        if (proc::container::pid_in_namespace(*task, caller.pid_ns) == 0) {
            continue;
        }
        if (task->leader || task->reap_ready) {
            continue;
        }
        if (task->process->sid == caller.process->sid && task->process->pgid.visible(caller.pid_ns) == pgid) {
            return task->process;
        }
    }
    return nullptr;
}

void post_job_locked(Process& first, const SignalRecord& record) {
    auto* link = &first.job_link;
    do {
        auto* const member = lib::container_of(link, &Process::job_link);
        (void)post_locked(*member->owner, record, false);
        link = link->next;
    } while (link != &first.job_link);
}

bool external_parent(const Process& child) {
    const auto* const parent = child.parent;
    if (!parent || parent->sid != child.sid) {
        return false;
    }
    return parent->pgid != child.pgid;
}

// 只在刚失去一条同会话跨组父子关系时调用。仍有这种关系时，其他父进程仍可管理作业。
// 先向整组发 HUP，再向整组发 CONT。持有任务表锁，期间成员不会被摘走。
void resume_if_orphaned(Process& first, const Process* leaving) {
    bool stopped = false;
    auto* link = &first.job_link;
    do {
        auto* const member = lib::container_of(link, &Process::job_link);
        if (member->parent != leaving && external_parent(*member)) {
            return;
        }
        if (member->stopped.load()) {
            stopped = true;
        }
        link = link->next;
    } while (link != &first.job_link);
    if (stopped) {
        const SignalRecord hangup{MINIOS_SCHED_SIGNAL_HANGUP_NUMBER, MINIOS_SCHED_SIGNAL_USER_CODE, 0, 0, 0};
        post_job_locked(first, hangup);
        const SignalRecord resume{MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER, MINIOS_SCHED_SIGNAL_USER_CODE, 0, 0, 0};
        post_job_locked(first, resume);
    }
}

void leave_job_locked(Process& process) {
    auto& link = process.job_link;
    if (link.empty()) {
        return;
    }
    auto* const remaining = lib::container_of(link.next, &Process::job_link);
    link.unlink();
    if (external_parent(process)) {
        resume_if_orphaned(*remaining, nullptr);
    }
}
bool ptrace_resumable(const Task& target, bool exit_stop) {
    if (!target.ptrace_stopped) {
        return false;
    }
    if (exit_stop) {
        return true;
    }
    return !target.io_canceled.load();
}

}  // namespace

i64 ptrace_validate_options(Task& caller, u64 options) {
    if ((options & ~proc::ptrace::MINIOS_PROC_PTRACE_OPTION_SUPPORTED_MASK) != 0) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    if ((options & proc::ptrace::MINIOS_PROC_PTRACE_OPTION_SUSPEND_SECCOMP) == 0) {
        return 0;
    }
    if (!caller.process) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if (caller.credentials.user_ns) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if ((caller.credentials.cap_effective & proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN) == 0) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    u32 mode = 0;
    u32 count = 0;
    proc::seccomp::snapshot_status(caller.seccomp, mode, count);
    if (mode != proc::seccomp::MINIOS_PROC_SECCOMP_MODE_DISABLED) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if (!caller.ptrace_tracer) {
        return 0;
    }
    if ((caller.ptrace_options & proc::ptrace::MINIOS_PROC_PTRACE_OPTION_SUSPEND_SECCOMP) != 0) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    return 0;
}

bool ptrace_event_stop(Task& task, arch::trap::TrapFrame& frame, u32 event, u64 message) {
    if (!task.process || !task.ptrace_tracer) {
        return false;
    }
    if ((task.ptrace_options & (1U << event)) == 0) {
        return false;
    }
    return ptrace_stop_task(task, frame, MINIOS_SCHED_SIGNAL_TRAP_NUMBER, event, message);
}

void ptrace_exec_event(Task& task, arch::trap::TrapFrame& frame, u64 old_tid) {
    if (!task.process || !task.ptrace_tracer) {
        return;
    }
    if ((task.ptrace_options & (1U << proc::ptrace::MINIOS_PROC_PTRACE_EVENT_EXEC)) != 0) {
        (void)ptrace_stop_task(task, frame, MINIOS_SCHED_SIGNAL_TRAP_NUMBER,
                               proc::ptrace::MINIOS_PROC_PTRACE_EVENT_EXEC, old_tid);
        return;
    }
    if (!task.ptrace_seized) {
        (void)queue_synchronous_signal(task, MINIOS_SCHED_SIGNAL_TRAP_NUMBER, MINIOS_SCHED_SIGNAL_USER_CODE, 0, 0, 0);
    }
}

void ptrace_exit_event(Task& task, i32 exit_code) {
    if (!task.process || !task.ptrace_tracer) {
        return;
    }
    if (!task.active_frame) {
        return;
    }
    if ((task.ptrace_options & (1U << proc::ptrace::MINIOS_PROC_PTRACE_EVENT_EXIT)) == 0) {
        return;
    }
    const auto message =
        exit_code < 0 ? static_cast<u64>(-static_cast<i64>(exit_code)) : ((static_cast<u64>(exit_code) & 0xffULL) << 8);
    (void)ptrace_stop_task(task, *task.active_frame, MINIOS_SCHED_SIGNAL_TRAP_NUMBER,
                           proc::ptrace::MINIOS_PROC_PTRACE_EVENT_EXIT, message, true);
}

void ptrace_fork_enter(Task& task, arch::trap::TrapFrame& frame) {
    task.active_frame = &frame;
    if (!task.ptrace_initial_stop) {
        return;
    }
    task.ptrace_initial_stop = false;
    if (!task.ptrace_tracer) {
        return;
    }
    if (task.ptrace_seized) {
        (void)ptrace_stop_task(task, frame, MINIOS_SCHED_SIGNAL_TRAP_NUMBER,
                               proc::ptrace::MINIOS_PROC_PTRACE_EVENT_STOP, 0);
    } else {
        task.ptrace_signal_info = {};
        task.ptrace_signal_info.number = static_cast<i32>(MINIOS_SCHED_SIGNAL_STOP_NUMBER);
        task.ptrace_signal_info.code = MINIOS_SCHED_SIGNAL_USER_CODE;
        task.ptrace_siginfo_valid = true;
        (void)ptrace_stop_task(task, frame, MINIOS_SCHED_SIGNAL_STOP_NUMBER, 0, 0);
    }
    if (task.io_canceled.load()) {
        const auto status = task.group_leader().group_exit.load();
        exit_current(status != MINIOS_SCHED_GROUP_RUNNING_STATUS ? status
                                                                 : -static_cast<i32>(MINIOS_SCHED_SIGNAL_KILL_NUMBER));
    }
}

void fill_signal_info(SignalInfo& info, const Delivery& delivery) {
    if (delivery.has_info) {
        info = delivery.info;
        return;
    }
    info = {};
    info.number = static_cast<i32>(delivery.number);
    info.code = delivery.code;
    if (delivery.custom_payload) {
        info.error = delivery.error;
        info.payload[0] = delivery.payload0;
        info.payload[1] = delivery.payload1;
        return;
    }
    info.payload[0] = static_cast<u64>(delivery.sender) | (static_cast<u64>(delivery.sender_uid) << 32);
    info.payload[1] = delivery.value;
}

bool ptrace_handle_breakpoint(Task& task, arch::trap::TrapFrame& frame) {
    if (!task.ptrace_step_armed) {
        if (!task.ptrace_tracer) {
            return false;
        }
        (void)ptrace_stop_task(task, frame, MINIOS_SCHED_SIGNAL_TRAP_NUMBER, 0, 0);
        return true;
    }
    if (frame.sepc == task.ptrace_step_addr) {
        (void)ptrace_restore_step_breakpoint(task);
        if (!task.ptrace_tracer) {
            return true;
        }
        (void)ptrace_stop_task(task, frame, MINIOS_SCHED_SIGNAL_TRAP_NUMBER, 0, 0);
        return true;
    }
    (void)ptrace_restore_step_breakpoint(task);
    if (!task.ptrace_tracer) {
        return false;
    }
    (void)ptrace_stop_task(task, frame, MINIOS_SCHED_SIGNAL_TRAP_NUMBER, 0, 0);
    return true;
}

void ptrace_cancel_orphan_step(Task& task, arch::trap::TrapFrame& frame) {
    (void)frame;
    if (task.ptrace_step_armed && !task.ptrace_tracer) {
        (void)ptrace_restore_step_breakpoint(task);
    }
}

u32 ptrace_fault_stop(Task& task, arch::trap::TrapFrame& frame, u32 signal, Delivery& delivery) {
    if (!task.ptrace_tracer) {
        return signal;
    }
    task.ptrace_pending_signal_valid = true;
    task.ptrace_signal_info = {};
    task.ptrace_signal_info.number = static_cast<i32>(signal);
    task.ptrace_signal_info.code = 1;
    task.ptrace_signal_info.payload[0] = frame.stval;
    task.ptrace_siginfo_valid = true;
    const auto keep = ptrace_stop_task(task, frame, signal, 0, 0);
    if (!keep || task.io_canceled.load()) {
        task.ptrace_pending_signal_valid = false;
        return 0;
    }
    const auto injected = task.ptrace_resume_signal;
    task.ptrace_resume_signal = 0;
    task.ptrace_pending_signal_valid = false;
    if (injected == MINIOS_SCHED_SIGNAL_KILL_NUMBER) {
        task.io_canceled.store(true);
        task.group_leader().group_exit.store(-static_cast<i32>(injected));
        return 0;
    }
    if (!injected) {
        return 0;
    }
    if (static_cast<i32>(injected) == task.ptrace_signal_info.number) {
        delivery = {};
        delivery.number = injected;
        delivery.has_info = true;
        delivery.info = task.ptrace_signal_info;
    } else {
        delivery = ptrace_injected_delivery(task, *task.process, injected);
    }
    return injected;
}

void detail::leave_session_locked(Process& process) {
    leave_job_locked(process);
    auto& children = process.children;
    for (auto* node = children.next; node != &children; node = node->next) {
        auto* const child = lib::container_of(node, &Process::sibling);
        if (child->owner->reap_ready || !external_parent(*child)) {
            continue;
        }
        resume_if_orphaned(*child, &process);
    }
}

void detail::notify_change_locked(Process& process) {
    process.version.fetch_add(1);
    process.changes.wake_all();
}

void detail::notify_parent_locked(Process& child, bool exiting) {
    using enum WaitCause;
    WaitEvent event{};
    if (exiting) {
        event = process_exit_event(*child.owner);
    } else if (child.continued) {
        event = {MINIOS_SCHED_WAIT_CAUSE_CONTINUED, MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER};
    } else {
        event = {MINIOS_SCHED_WAIT_CAUSE_STOPPED, static_cast<i32>(child.stop_event)};
    }
    const auto number = exiting ? child.exit_notification_locked() : MINIOS_SCHED_SIGNAL_CHILD_NUMBER;
    notify_child_event_locked(*child.parent, *child.owner, event, exiting, number);
}

void detail::notify_tracer_exit_locked(Task& task) {
    const auto event = task.ptrace_worker_zombie ? exit_event(task.exit_code, 0) : process_exit_event(task);
    notify_child_event_locked(*task.ptrace_tracer, task, event, true);
}

i64 wait_process(const WaitOptions& options, WaitEvent& event) {
    auto& self = *current();
    auto& process = *self.process;
    for (;;) {
        const auto seen = process.version.load();
        Task* retired = nullptr;
        i64 result = 0;
        {
            detail::Registry registry;
            result = collect_locked(process, registry.tasks(), registry.ptrace_zombies(), options, event, retired);
            if (result > 0 && !options.keep) {
                detail::notify_change_locked(process);
            }
            // Only a final wait by the actual parent transfers usage. Ptrace
            // stops, continuations and worker zombies do not own a process.
            const auto reaped_leader = retired && !retired->ptrace_worker_zombie;
            const auto* const child = reaped_leader ? retired->process : nullptr;
            if (child && child->parent == &process) {
                process.collected_io.add(retired->process->collected_io);
                process.collected_io.add(retired->io_snapshot());
                if (options.usage) {
                    process.children_usage.add(*options.usage);
                } else {
                    process.children_usage.add(retired->process->resource_usage_locked());
                    process.children_usage.add(retired->process->children_usage);
                }
            }
        }
        if (retired) {
            detail::reap_child(retired);
        }
        if (result || options.nonblocking) {
            return result;
        }
        if (self.canceled()) {
            return MINIOS_SCHED_JOB_EINTR_CODE;
        }
        sleep_freezable_until(process.changes, [&] { return process.version.load() != seen || self.canceled(); });
    }
}

u32 parent_id() {
    detail::Registry registry;
    const auto& process = *current()->process;
    if (process.adopted) {
        return MINIOS_SCHED_JOB_INIT_PID;
    }
    if (process.parent) {
        return proc::container::pid_in_namespace(*process.parent->owner, process.owner->pid_ns);
    }
    return process.owner->visible_ppid();
}

i64 ptrace_traceme(Task& caller) {
    detail::Registry registry;
    if (!caller.process || !caller.process->parent) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    auto* const parent = caller.process->parent;
    if (!parent->owner || parent->owner->reap_ready) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if (caller.ptrace_tracer) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    const auto scope = proc::ptrace::yama_scope();
    if (scope == proc::ptrace::MINIOS_PROC_PTRACE_YAMA_SCOPE_NO_ATTACH) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if (scope == proc::ptrace::MINIOS_PROC_PTRACE_YAMA_SCOPE_CAPABILITY) {
        const auto* const thread = member_locked(*parent, caller.process->parent_tid);
        if (!thread) {
            return MINIOS_SCHED_PTRACE_EPERM_CODE;
        }
        sync::IrqLockGuard guard(thread->credential_lock);
        if (!proc::userns::capable(thread->credentials, caller.credentials.user_ns,
                                   proc::userns::MINIOS_PROC_USERNS_CAP_SYS_PTRACE)) {
            return MINIOS_SCHED_PTRACE_EPERM_CODE;
        }
    }
    caller.ptrace_tracer = parent;
    caller.ptrace_wait_tid = caller.process->parent_tid;
    parent->may_have_tracees = true;
    caller.ptrace_options = 0;
    caller.ptrace_seized = false;
    caller.ptrace_pending_stop = 0;
    return 0;
}

i64 ptrace_set_options(Task& caller, i32 pid, u64 options) {
    const auto validation = ptrace_validate_options(caller, options);
    if (validation != 0) {
        return validation;
    }
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_EBUSY_CODE;
    }
    target->ptrace_options = static_cast<u32>(options);
    return 0;
}

i64 ptrace_get_eventmsg(Task& caller, i32 pid, u64& message) {
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped || target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    message = target->ptrace_message;
    return 0;
}

i64 ptrace_get_siginfo(Task& caller, i32 pid, SignalInfo& info) {
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped || target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_siginfo_valid) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    info = target->ptrace_signal_info;
    return 0;
}

i64 ptrace_set_siginfo(Task& caller, i32 pid, const SignalInfo& info) {
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped || target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_siginfo_valid) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    target->ptrace_signal_info = info;
    return 0;
}

i64 ptrace_peek_siginfo(Task& caller, i32 pid, bool shared, u64 offset, SignalInfo& info, bool& found) {
    found = false;
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped || target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->signals || !target->process) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    const auto& queue = shared ? target->process->queue : target->signals->thread_queue;
    if (offset >= static_cast<u64>(queue.count)) {
        return 0;
    }
    fill_signal_info_from_record(info, queue.records[offset]);
    found = true;
    return 0;
}

i64 ptrace_get_sigmask(Task& caller, i32 pid, u64& mask) {
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped || target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->signals) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    const auto& signals = *target->signals;
    if (signals.signal_return.suspended) {
        mask = signals.signal_return.saved_mask;
    } else {
        mask = signals.signal_mask.load();
    }
    return 0;
}

i64 ptrace_set_sigmask(Task& caller, i32 pid, u64 mask) {
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped || target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->signals) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    constexpr u64 MINIOS_SCHED_PTRACE_UNBLOCKABLE_MASK =
        signal_bit(MINIOS_SCHED_SIGNAL_KILL_NUMBER) | signal_bit(MINIOS_SCHED_SIGNAL_STOP_NUMBER);
    auto& signals = *target->signals;
    signals.signal_mask.store(mask & ~MINIOS_SCHED_PTRACE_UNBLOCKABLE_MASK);
    signals.signal_return.suspended = false;
    signals.signal_return.saved_mask = 0;
    return 0;
}

i64 ptrace_get_syscall_info(Task& caller, i32 pid, proc::ptrace::SyscallInfo& info, usize& actual_size) {
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped || target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_frame) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    const auto& frame = *target->ptrace_frame;
    info = {};
    info.arch = proc::ptrace::MINIOS_PROC_PTRACE_AUDIT_ARCH_RISCV64;
    info.instruction_pointer = frame.sepc;
    info.stack_pointer = frame.regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER];
    actual_size = proc::ptrace::MINIOS_PROC_PTRACE_SYSCALL_INFO_NONE_BYTES;
    if (!target->ptrace_siginfo_valid) {
        return 0;
    }
    const auto code = target->ptrace_signal_info.code;
    const auto syscall_code = static_cast<i32>(MINIOS_SCHED_SIGNAL_TRAP_NUMBER) |
                              static_cast<i32>(proc::ptrace::MINIOS_PROC_PTRACE_SYSCALL_STOP_CODE);
    if (code == syscall_code) {
        if (target->ptrace_message == proc::ptrace::MINIOS_PROC_PTRACE_EVENTMSG_SYSCALL_ENTRY) {
            info.op = proc::ptrace::MINIOS_PROC_PTRACE_SYSCALL_INFO_ENTRY;
            info.entry.nr = frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER];
            info.entry.args[0] = frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
            info.entry.args[1] = frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT];
            info.entry.args[2] = frame.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT];
            info.entry.args[3] = frame.regs[arch::MINIOS_ARCH_ECALL_FOURTH_ARGUMENT];
            info.entry.args[4] = frame.regs[arch::MINIOS_ARCH_ECALL_FIFTH_ARGUMENT];
            info.entry.args[5] = frame.regs[arch::MINIOS_ARCH_ECALL_SIXTH_ARGUMENT];
            actual_size = proc::ptrace::MINIOS_PROC_PTRACE_SYSCALL_INFO_ENTRY_BYTES;
            return 0;
        }
        if (target->ptrace_message == proc::ptrace::MINIOS_PROC_PTRACE_EVENTMSG_SYSCALL_EXIT) {
            info.op = proc::ptrace::MINIOS_PROC_PTRACE_SYSCALL_INFO_EXIT;
            const auto value = static_cast<i64>(frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT]);
            info.exit.rval = value;
            const auto error = static_cast<u64>(value) >= (0ULL - proc::ptrace::MINIOS_PROC_PTRACE_MAX_ERRNO);
            info.exit.is_error = error ? 1 : 0;
            actual_size = proc::ptrace::MINIOS_PROC_PTRACE_SYSCALL_INFO_EXIT_BYTES;
            return 0;
        }
    }
    const auto seccomp_code = static_cast<i32>(MINIOS_SCHED_SIGNAL_TRAP_NUMBER) |
                              static_cast<i32>(proc::ptrace::MINIOS_PROC_PTRACE_EVENT_SECCOMP << 8);
    if (code == seccomp_code) {
        info.op = proc::ptrace::MINIOS_PROC_PTRACE_SYSCALL_INFO_SECCOMP;
        info.seccomp.nr = frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER];
        info.seccomp.args[0] = frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
        info.seccomp.args[1] = frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT];
        info.seccomp.args[2] = frame.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT];
        info.seccomp.args[3] = frame.regs[arch::MINIOS_ARCH_ECALL_FOURTH_ARGUMENT];
        info.seccomp.args[4] = frame.regs[arch::MINIOS_ARCH_ECALL_FIFTH_ARGUMENT];
        info.seccomp.args[5] = frame.regs[arch::MINIOS_ARCH_ECALL_SIXTH_ARGUMENT];
        info.seccomp.ret_data = static_cast<u32>(target->ptrace_message);
        actual_size = proc::ptrace::MINIOS_PROC_PTRACE_SYSCALL_INFO_SECCOMP_BYTES;
    }
    return 0;
}

i64 ptrace_get_seccomp_filter(Task& caller, i32 pid, u64 filter_off, proc::seccomp::Filter*& filter) {
    filter = nullptr;
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped || target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    i64 error = 0;
    filter = proc::seccomp::get_filter_for_ptrace(*target, filter_off, error);
    return filter ? 0 : error;
}

i64 ptrace_get_regs(Task& caller, i32 pid, u64* regs) {
    if (!regs) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_frame) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    copy_frame_to_ptrace_regs(*target->ptrace_frame, regs);
    return 0;
}

i64 ptrace_set_regs(Task& caller, i32 pid, const u64* regs) {
    if (!regs) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_frame) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    copy_ptrace_regs_to_frame(regs, *target->ptrace_frame);
    return 0;
}

i64 ptrace_get_fpregs(Task& caller, i32 pid, proc::ptrace::Fpregset& state) {
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_frame) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    state = {};
    for (usize i = 0; i < proc::ptrace::MINIOS_PROC_PTRACE_FP_REGISTER_COUNT; ++i) {
        state.f[i] = target->ptrace_frame->fp[i];
    }
    state.fcsr = static_cast<u32>(target->ptrace_frame->fcsr);
    return 0;
}

i64 ptrace_set_fpregs(Task& caller, i32 pid, const proc::ptrace::Fpregset& state) {
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_frame) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    for (usize i = 0; i < proc::ptrace::MINIOS_PROC_PTRACE_FP_REGISTER_COUNT; ++i) {
        target->ptrace_frame->fp[i] = state.f[i];
    }
    target->ptrace_frame->fcsr = state.fcsr;
    return 0;
}

i64 ptrace_peek(Task& caller, i32 pid, vaddr_t address, u64& value) {
    if (!caller.process) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    Task* target = nullptr;
    mm::MmStruct* mm = nullptr;
    {
        detail::Registry registry;
        target = find_ptrace_target_locked(registry.tasks(), caller, pid);
        if (!target) {
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (target->ptrace_tracer != caller.process) {
            return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (!target->ptrace_stopped || !target->mm) {
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (target->ptrace_busy) {
            return MINIOS_SCHED_PTRACE_EBUSY_CODE;
        }
        target->ptrace_busy = 1;
        mm = target->mm;
    }
    u64 result = 0;
    const auto ok = mm::ptrace_read_memory(mm, address, &result, sizeof(result));
    {
        detail::Registry registry;
        target->ptrace_busy = 0;
        if (target->process) {
            if (target->io_canceled.load() || !target->ptrace_stopped) {
                detail::notify_change_locked(*target->process);
            }
        }
    }
    if (!ok) {
        return MINIOS_SCHED_PTRACE_EIO_CODE;
    }
    value = result;
    return 0;
}

i64 ptrace_poke(Task& caller, i32 pid, vaddr_t address, u64 value) {
    if (!caller.process) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    Task* target = nullptr;
    mm::MmStruct* mm = nullptr;
    {
        detail::Registry registry;
        target = find_ptrace_target_locked(registry.tasks(), caller, pid);
        if (!target) {
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (target->ptrace_tracer != caller.process) {
            return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (!target->ptrace_stopped || !target->mm) {
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (target->ptrace_busy) {
            return MINIOS_SCHED_PTRACE_EBUSY_CODE;
        }
        target->ptrace_busy = 1;
        mm = target->mm;
    }
    const auto ok = mm::ptrace_write_memory(mm, address, &value, sizeof(value));
    {
        detail::Registry registry;
        target->ptrace_busy = 0;
        if (target->process) {
            if (target->io_canceled.load() || !target->ptrace_stopped) {
                detail::notify_change_locked(*target->process);
            }
        }
    }
    return ok ? 0 : MINIOS_SCHED_PTRACE_EIO_CODE;
}

i64 ptrace_attach(Task& caller, i32 pid, bool seize, u64 options, u64 address) {
    if (!caller.process) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    if (seize) {
        if (address != 0) {
            return MINIOS_SCHED_PTRACE_EIO_CODE;
        }
        if ((options & ~proc::ptrace::MINIOS_PROC_PTRACE_OPTION_SUPPORTED_MASK) != 0) {
            return MINIOS_SCHED_PTRACE_EIO_CODE;
        }
        const auto validation = ptrace_validate_options(caller, options);
        if (validation != 0) {
            return validation;
        }
    }
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->process == caller.process) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if (target->ptrace_tracer) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if (!proc::ptrace::ptrace_may_access(caller, *target, true, false)) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    target->ptrace_tracer = caller.process;
    target->ptrace_wait_tid = caller.pid;
    caller.process->may_have_tracees = true;
    target->ptrace_options = seize ? static_cast<u32>(options) : 0;
    target->ptrace_seized = seize;
    target->ptrace_syscall_trace = false;
    target->ptrace_syscall_active = false;
    target->ptrace_at_syscall_entry = false;
    target->ptrace_step_syscall = false;
    target->ptrace_pending_signal_valid = false;
    target->ptrace_siginfo_valid = false;
    target->ptrace_listening = false;
    target->ptrace_resume_signal = 0;
    if (seize) {
        target->ptrace_pending_stop = 0;
        if (target->process->stopped.load()) {
            target->ptrace_pending_stop = MINIOS_SCHED_PTRACE_PENDING_INTERRUPT;
            target->interrupted.store(true);
            wake_up_task(target);
        }
        return 0;
    }
    target->ptrace_pending_stop = MINIOS_SCHED_PTRACE_PENDING_ATTACH;
    if (target->process->stopped.load()) {
        target->process->stopped.store(false);
        target->process->stop_event = 0;
        detail::notify_change_locked(*target->process);
    }
    target->interrupted.store(true);
    wake_up_task(target);
    return 0;
}

i64 ptrace_detach(Task& caller, i32 pid, u32 signal) {
    if (!caller.process || signal > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return MINIOS_SCHED_PTRACE_EIO_CODE;
    }
    Task* target = nullptr;
    {
        detail::Registry registry;
        target = find_ptrace_target_locked(registry.tasks(), caller, pid);
        if (!target) {
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (target->ptrace_tracer != caller.process) {
            return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        const bool exit_stop = target->ptrace_event == proc::ptrace::MINIOS_PROC_PTRACE_EVENT_EXIT;
        if (!ptrace_resumable(*target, exit_stop)) {
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (target->ptrace_busy) {
            return MINIOS_SCHED_PTRACE_EBUSY_CODE;
        }
        target->ptrace_busy = 1;
    }
    if (target->ptrace_step_armed) {
        (void)ptrace_restore_step_breakpoint(*target);
    }
    {
        detail::Registry registry;
        target->ptrace_busy = 0;
        if (target->ptrace_tracer != caller.process) {
            if (target->process) {
                detail::notify_change_locked(*target->process);
            }
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        const bool exit_stop = target->ptrace_event == proc::ptrace::MINIOS_PROC_PTRACE_EVENT_EXIT;
        if (!ptrace_resumable(*target, exit_stop)) {
            if (target->process) {
                detail::notify_change_locked(*target->process);
            }
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        target->ptrace_tracer = nullptr;
        target->ptrace_options = 0;
        target->ptrace_seized = false;
        target->ptrace_syscall_trace = false;
        target->ptrace_syscall_active = false;
        target->ptrace_at_syscall_entry = false;
        target->ptrace_step_syscall = false;
        target->ptrace_pending_stop = 0;
        target->ptrace_resume_signal = signal;
        if (signal == MINIOS_SCHED_SIGNAL_KILL_NUMBER) {
            target->io_canceled.store(true);
            target->group_leader().group_exit.store(-static_cast<i32>(signal));
        }
        target->ptrace_stopped = false;
        target->ptrace_stop_reported = false;
        target->ptrace_event = 0;
        target->ptrace_stop_signal = MINIOS_SCHED_SIGNAL_TRAP_NUMBER;
        target->ptrace_message = 0;
        target->ptrace_frame = nullptr;
        target->ptrace_siginfo_valid = false;
        target->ptrace_listening = false;
        if (target->process) {
            detail::notify_change_locked(*target->process);
        }
    }
    return 0;
}

i64 ptrace_interrupt(Task& caller, i32 pid) {
    if (!caller.process) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_seized) {
        return MINIOS_SCHED_PTRACE_EIO_CODE;
    }
    if (target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_EBUSY_CODE;
    }
    target->ptrace_pending_stop = MINIOS_SCHED_PTRACE_PENDING_INTERRUPT;
    target->interrupted.store(true);
    wake_up_task(target);
    if (target->ptrace_listening && target->process) {
        detail::notify_change_locked(*target->process);
    }
    return 0;
}

i64 ptrace_listen(Task& caller, i32 pid) {
    if (!caller.process) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_stopped || target->ptrace_busy) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (!target->ptrace_seized || !target->ptrace_siginfo_valid) {
        return MINIOS_SCHED_PTRACE_EIO_CODE;
    }
    if ((target->ptrace_signal_info.code >> 8) != static_cast<i32>(proc::ptrace::MINIOS_PROC_PTRACE_EVENT_STOP)) {
        return MINIOS_SCHED_PTRACE_EIO_CODE;
    }
    target->ptrace_listening = true;
    target->ptrace_stopped = false;
    target->ptrace_stop_reported = false;
    target->ptrace_siginfo_valid = false;
    target->ptrace_frame = nullptr;
    if (target->process) {
        detail::notify_change_locked(*target->process);
    }
    return 0;
}

i64 ptrace_kill(Task& caller, i32 pid) {
    if (!caller.process) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    detail::Registry registry;
    auto* const target = find_ptrace_target_locked(registry.tasks(), caller, pid);
    if (!target) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (target->ptrace_tracer != caller.process) {
        return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    target->io_canceled.store(true);
    target->group_leader().group_exit.store(-static_cast<i32>(MINIOS_SCHED_SIGNAL_KILL_NUMBER));
    if (target->ptrace_stopped) {
        target->ptrace_stopped = false;
        target->ptrace_stop_reported = false;
        target->ptrace_event = 0;
        target->ptrace_frame = nullptr;
        target->ptrace_siginfo_valid = false;
        target->ptrace_listening = false;
    }
    if (target->process) {
        detail::notify_change_locked(*target->process);
    }
    wake_up_task(target);
    return 0;
}

i64 ptrace_resume(Task& caller, i32 pid, u32 signal, u32 mode) {
    if (!caller.process) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    if (signal > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return MINIOS_SCHED_PTRACE_EIO_CODE;
    }
    if (mode > proc::ptrace::MINIOS_PROC_PTRACE_RESUME_SINGLESTEP) {
        return MINIOS_SCHED_PTRACE_EIO_CODE;
    }
    Task* target = nullptr;
    mm::MmStruct* mm = nullptr;
    arch::trap::TrapFrame* frame = nullptr;
    bool at_entry = false;
    bool exit_stop = false;
    {
        detail::Registry registry;
        target = find_ptrace_target_locked(registry.tasks(), caller, pid);
        if (!target) {
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (target->ptrace_tracer != caller.process) {
            return target->ptrace_tracer ? MINIOS_SCHED_PTRACE_EPERM_CODE : MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        exit_stop = target->ptrace_event == proc::ptrace::MINIOS_PROC_PTRACE_EVENT_EXIT;
        if (!ptrace_resumable(*target, exit_stop)) {
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (!target->ptrace_frame) {
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (target->ptrace_busy) {
            return MINIOS_SCHED_PTRACE_EBUSY_CODE;
        }
        if (mode == proc::ptrace::MINIOS_PROC_PTRACE_RESUME_SINGLESTEP &&
            target->group_leader().active_members.load() > 1) {
            return MINIOS_SCHED_PTRACE_EIO_CODE;
        }
        target->ptrace_busy = 1;
        mm = target->mm;
        frame = target->ptrace_frame;
        at_entry = target->ptrace_at_syscall_entry;
    }
    if (target->ptrace_step_armed) {
        (void)ptrace_restore_step_breakpoint(*target);
    }
    bool step_syscall = false;
    vaddr_t step_addr = 0;
    u16 step_original = 0;
    bool arm_ok = true;
    if (mode == proc::ptrace::MINIOS_PROC_PTRACE_RESUME_SINGLESTEP) {
        if (at_entry) {
            step_syscall = true;
        } else {
            arm_ok = ptrace_arm_step_breakpoint(mm, *frame, step_addr, step_original, step_syscall);
        }
    }
    if (!arm_ok) {
        detail::Registry registry;
        target->ptrace_busy = 0;
        if (target->process) {
            detail::notify_change_locked(*target->process);
        }
        return MINIOS_SCHED_PTRACE_EIO_CODE;
    }
    const bool step_armed = mode == proc::ptrace::MINIOS_PROC_PTRACE_RESUME_SINGLESTEP && step_addr != 0;
    {
        detail::Registry registry;
        target->ptrace_busy = 0;
        if (target->ptrace_tracer != caller.process) {
            if (step_armed && mm) {
                (void)mm::ptrace_write_memory(mm, step_addr, &step_original, sizeof(step_original));
            }
            if (target->process) {
                detail::notify_change_locked(*target->process);
            }
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (!ptrace_resumable(*target, exit_stop)) {
            if (step_armed && mm) {
                (void)mm::ptrace_write_memory(mm, step_addr, &step_original, sizeof(step_original));
            }
            if (target->process) {
                detail::notify_change_locked(*target->process);
            }
            return MINIOS_SCHED_PTRACE_ESRCH_CODE;
        }
        if (step_armed) {
            target->ptrace_step_armed = true;
            target->ptrace_step_addr = step_addr;
            target->ptrace_step_original = step_original;
        }
        target->ptrace_resume_signal = signal;
        if (signal == MINIOS_SCHED_SIGNAL_KILL_NUMBER) {
            target->io_canceled.store(true);
            target->group_leader().group_exit.store(-static_cast<i32>(signal));
        }
        if (mode == proc::ptrace::MINIOS_PROC_PTRACE_RESUME_SYSCALL) {
            target->ptrace_syscall_trace = true;
            target->ptrace_syscall_active = at_entry;
        } else {
            target->ptrace_syscall_trace = false;
            target->ptrace_syscall_active = false;
        }
        target->ptrace_step_syscall = mode == proc::ptrace::MINIOS_PROC_PTRACE_RESUME_SINGLESTEP && step_syscall;
        target->ptrace_at_syscall_entry = false;
        target->ptrace_stopped = false;
        target->ptrace_stop_reported = false;
        target->ptrace_event = 0;
        target->ptrace_stop_signal = MINIOS_SCHED_SIGNAL_TRAP_NUMBER;
        target->ptrace_message = 0;
        target->ptrace_frame = nullptr;
        target->ptrace_siginfo_valid = false;
        target->ptrace_listening = false;
        if (target->process) {
            detail::notify_change_locked(*target->process);
        }
    }
    return 0;
}

i64 ptrace_continue(Task& caller, i32 pid, u32 signal) {
    return ptrace_resume(caller, pid, signal, proc::ptrace::MINIOS_PROC_PTRACE_RESUME_CONT);
}

PtraceSyscallEntry ptrace_syscall_entry(Task& task, arch::trap::TrapFrame& frame) {
    if (!task.process || !task.ptrace_tracer) {
        return {};
    }
    if (!task.ptrace_syscall_trace || task.ptrace_syscall_active) {
        return {};
    }
    task.ptrace_syscall_active = true;
    task.ptrace_at_syscall_entry = true;
    const auto stop_signal = ptrace_syscall_stop_signal(task);
    (void)ptrace_stop_task(task, frame, stop_signal, 0, proc::ptrace::MINIOS_PROC_PTRACE_EVENTMSG_SYSCALL_ENTRY);
    task.ptrace_at_syscall_entry = false;
    if (task.io_canceled.load()) {
        return {.skip = true, .result = MINIOS_SCHED_JOB_EINTR_CODE};
    }
    if (!task.ptrace_tracer) {
        return {};
    }
    if (static_cast<i64>(frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER]) < 0) {
        return {.skip = true, .result = MINIOS_SCHED_PTRACE_ENOSYS_CODE};
    }
    return {};
}

void ptrace_syscall_exit(Task& task, arch::trap::TrapFrame& frame) {
    if (!task.process || !task.ptrace_tracer) {
        return;
    }
    if (task.ptrace_step_syscall) {
        task.ptrace_step_syscall = false;
        (void)ptrace_stop_task(task, frame, MINIOS_SCHED_SIGNAL_TRAP_NUMBER, 0, 0);
        return;
    }
    if (task.ptrace_syscall_trace && task.ptrace_syscall_active) {
        if (task.ptrace_pending_stop == MINIOS_SCHED_PTRACE_PENDING_INTERRUPT) {
            task.ptrace_pending_stop = 0;
        }
        task.ptrace_syscall_active = false;
        const auto stop_signal = ptrace_syscall_stop_signal(task);
        (void)ptrace_stop_task(task, frame, stop_signal, 0, proc::ptrace::MINIOS_PROC_PTRACE_EVENTMSG_SYSCALL_EXIT);
    }
}

bool ptrace_seccomp_trace(Task& task, u32 data, arch::trap::TrapFrame& frame) {
    if (!task.process || !task.ptrace_tracer) {
        return false;
    }
    if ((task.ptrace_options & proc::ptrace::MINIOS_PROC_PTRACE_OPTION_TRACESECCOMP) == 0) {
        return false;
    }
    const auto keep = ptrace_stop_task(task, frame, MINIOS_SCHED_SIGNAL_TRAP_NUMBER,
                                       proc::ptrace::MINIOS_PROC_PTRACE_EVENT_SECCOMP, data);
    if (!keep) {
        return task.io_canceled.load();
    }
    if (!task.ptrace_tracer) {
        return false;
    }
    return true;
}

bool session_job(u32 pgid, JobId& out) {
    auto* const caller = current();
    if (!caller || !caller->process) {
        return false;
    }
    detail::Registry registry;
    const auto* const member = session_group(registry.tasks(), *caller, pgid);
    if (!member) {
        return false;
    }
    out = member->pgid;
    return true;
}

i64 send_job_signal(u32 global_pgid, u32 number) {
    if (!number || number > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return MINIOS_SCHED_JOB_EINVAL_CODE;
    }
    if (!global_pgid) {
        return MINIOS_SCHED_JOB_ESRCH_CODE;
    }
    const SignalRecord record{number, MINIOS_SCHED_SIGNAL_KERNEL_CODE};
    detail::Registry registry;
    auto& tasks = registry.tasks();
    bool delivered = false;
    for (auto* node = tasks.next; node != &tasks; node = node->next) {
        auto& task = *lib::container_of(node, &Task::all_link);
        if (task.leader || !task.process) {
            continue;
        }
        if (task.reap_ready || task.process->pgid.global() != global_pgid) {
            continue;
        }
        if (!post_locked(task, record, false)) {
            return MINIOS_SCHED_JOB_EAGAIN_CODE;
        }
        delivered = true;
    }
    return delivered ? 0 : MINIOS_SCHED_JOB_ESRCH_CODE;
}

void terminate_spawned_task(u32 global_pid) {
    detail::Registry registry;
    auto& tasks = registry.tasks();
    for (auto* link = tasks.next; link != &tasks; link = link->next) {
        auto& task = *lib::container_of(link, &Task::all_link);
        if (task.pid != global_pid || task.ppid != current()->pid) {
            continue;
        }
        if (task.process && !task.process->parent) {
            const SignalRecord record{MINIOS_SCHED_SIGNAL_KILL_NUMBER, MINIOS_SCHED_SIGNAL_KERNEL_CODE};
            (void)post_locked(task, record, false);
        }
        return;
    }
}

i64 group_operation(u64 operation, i32 pid, i32 pgid) {
    auto& caller = *current();
    detail::Registry registry;
    auto& tasks = registry.tasks();
    auto& own = *caller.process;
    if (operation == MINIOS_SCHED_JOB_SETSID_NUMBER) {
        const auto id = own.owner->visible_pid();
        if (own.pgid.global() == own.owner->pid) {
            return MINIOS_SCHED_JOB_EPERM_CODE;
        }
        if (session_group(tasks, caller, id)) {
            return MINIOS_SCHED_JOB_EPERM_CODE;
        }
        detail::leave_session_locked(own);
        {
            sync::IrqLockGuard guard(own.job_lock);
            own.sid.assign(*own.owner);
            own.pgid = own.sid;
            own.tty_index = MINIOS_PROC_TTY_NONE_INDEX;
            own.tty_generation = 0;
        }
        return id;
    }
    auto* const target = find_process(tasks, caller, pid);
    if (!target) {
        return MINIOS_SCHED_JOB_ESRCH_CODE;
    }
    if (operation == MINIOS_SCHED_JOB_GETPGID_NUMBER) {
        return target->pgid.visible(caller.pid_ns);
    }
    if (operation == MINIOS_SCHED_JOB_GETSID_NUMBER) {
        return target->sid.visible(caller.pid_ns);
    }
    if (pgid < 0) {
        return MINIOS_SCHED_JOB_EINVAL_CODE;
    }
    if (target != &own && target->parent != &own) {
        return MINIOS_SCHED_JOB_ESRCH_CODE;
    }
    if (target != &own && target->executed) {
        return MINIOS_SCHED_JOB_EACCES_CODE;
    }
    const auto id = proc::container::pid_in_namespace(*target->owner, caller.pid_ns);
    if (target->sid != own.sid || target->sid.global() == target->owner->pid) {
        return MINIOS_SCHED_JOB_EPERM_CODE;
    }
    const auto group = pgid ? static_cast<u32>(pgid) : id;
    if (target->owner->reap_ready) {
        return MINIOS_SCHED_JOB_ESRCH_CODE;
    }
    if (target->pgid.visible(caller.pid_ns) == group) {
        return 0;
    }
    auto* const member = session_group(tasks, caller, group);
    if (group != id && !member) {
        return MINIOS_SCHED_JOB_EPERM_CODE;
    }
    leave_job_locked(*target);
    {
        sync::IrqLockGuard guard(target->job_lock);
        if (member) {
            target->pgid = member->pgid;
        } else {
            target->pgid.assign(*target->owner);
        }
    }
    if (member) {
        member->job_link.push_back(&target->job_link);
        // 父进程加入子进程所在组时，也可能失去最后一条跨组关系。
        auto& children = target->children;
        for (auto* node = children.next; node != &children; node = node->next) {
            const auto* const child = lib::container_of(node, &Process::sibling);
            if (child->pgid == target->pgid && !child->owner->reap_ready) {
                resume_if_orphaned(*target, nullptr);
                break;
            }
        }
    }
    if (target->parent) {
        detail::notify_change_locked(*target->parent);
    }
    return 0;
}

i64 send_signal(i32 pid, u32 number, i32 tid, const SignalInfo* info) {
    if (number > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT || tid < 0) {
        return MINIOS_SCHED_JOB_EINVAL_CODE;
    }
    auto& caller = *current();
    if (!caller.process) {
        return MINIOS_SCHED_JOB_ESRCH_CODE;
    }
    const auto requested = tid ? tid : pid;
    if (restricted_sender(info) && requested != static_cast<i32>(caller.visible_pid())) {
        return MINIOS_SCHED_JOB_EPERM_CODE;
    }
    if (info && requested <= 0) {
        return MINIOS_SCHED_JOB_ESRCH_CODE;
    }
    detail::Registry registry;
    const auto sender = signal_sender(caller);
    auto& head = registry.tasks();
    if (requested <= 0) {
        return signal_members(head, sender, number, info,
                              [&](Task& task) { return signal_target(caller, task, pid, 0); });
    }
    for (auto* link = head.next; link != &head; link = link->next) {
        auto& task = *lib::container_of(link, &Task::all_link);
        if (signal_target(caller, task, pid, tid)) {
            return post_user_signal(sender, task, number, tid != 0, info);
        }
    }
    return MINIOS_SCHED_JOB_ESRCH_CODE;
}

i64 set_oom_adjustment(const PidIdentity& identity, i32 score, bool legacy) {
    if (score < -MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT || score > MINIOS_SCHED_OOM_ADJUSTMENT_LIMIT) {
        return MINIOS_SCHED_JOB_EINVAL_CODE;
    }
    const auto privileged =
        proc::userns::capable(current()->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_RESOURCE);
    const auto apply = [&](Process& process) {
        process.oom_score_adj.store(score);
        if (privileged && !legacy) {
            process.oom_score_adj_min = score;
        }
    };
    lib::ScopedOwner<mm::MmStruct, mm::mm_put> space(nullptr);
    detail::Registry registry;
    auto& head = registry.tasks();
    Task* leader = nullptr;
    for (auto* node = head.next; node != &head; node = node->next) {
        auto& task = *lib::container_of(node, &Task::all_link);
        if (task.pid_identity == &identity && task.process) {
            leader = &task.group_leader();
            break;
        }
    }
    if (!leader) {
        return MINIOS_SCHED_JOB_ESRCH_CODE;
    }
    auto& process = *leader->process;
    const auto minimum = legacy ? process.oom_score_adj.load() : process.oom_score_adj_min;
    if (score < minimum && !privileged) {
        return MINIOS_SCHED_JOB_EACCES_CODE;
    }
    apply(process);
    if (leader->vfork_parent || leader->reap_ready) {
        return 0;
    }
    {
        sync::IrqLockGuard state(leader->state_lock);
        mm::mm_get(leader->mm);
        space.reset(leader->mm);
    }
    if (!space) {
        return 0;
    }
    // Each non-thread CLONE_VM process has its own policy after exec.
    // Compare its current address space under the exec publication lock.
    for (auto* node = head.next; node != &head; node = node->next) {
        auto& peer = *lib::container_of(node, &Task::all_link);
        if (peer.leader || !peer.process) {
            continue;
        }
        if (peer.pid <= MINIOS_SCHED_JOB_INIT_PID || &peer == leader) {
            continue;
        }
        if (peer.vfork_parent || peer.reap_ready) {
            continue;
        }
        sync::IrqLockGuard state(peer.state_lock);
        if (peer.mm == space.get()) {
            apply(*peer.process);
        }
    }
    return 0;
}

i64 signal_pidfd(const PidIdentity& identity, PidSignalScope scope, u32 number, const SignalInfo* info) {
    using enum PidSignalScope;
    if (number > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return MINIOS_SCHED_JOB_EINVAL_CODE;
    }
    auto& caller = *current();
    detail::Registry registry;
    auto& head = registry.tasks();
    for (auto* link = head.next; link != &head; link = link->next) {
        auto& task = *lib::container_of(link, &Task::all_link);
        if (task.pid_identity != &identity || !task.process) {
            continue;
        }
        if (!proc::container::pid_in_namespace(task, caller.pid_ns)) {
            return MINIOS_SCHED_JOB_ESRCH_CODE;
        }
        const auto group = scope == MINIOS_SCHED_PID_SIGNAL_PROCESS_GROUP;
        const auto external = &task != &caller || group;
        if (restricted_sender(info) && external) {
            return MINIOS_SCHED_JOB_EPERM_CODE;
        }
        const auto sender = signal_sender(caller);
        if (group) {
            return signal_members(head, sender, number, info, [&](const Task& member) {
                if (member.leader || !member.process) {
                    return false;
                }
                return member.process->pgid == task.process->pgid &&
                       proc::container::pid_in_namespace(member, caller.pid_ns);
            });
        }
        const auto directed = scope == MINIOS_SCHED_PID_SIGNAL_THREAD;
        return post_user_signal(sender, task, number, directed, info);
    }
    return MINIOS_SCHED_JOB_ESRCH_CODE;
}

bool post_signal_siginfo(Process& process, u32 number, const SignalInfo& info) {
    if (!number || number > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return false;
    }
    if (!process.owner) {
        return false;
    }
    detail::Registry registry;
    SignalRecord record{};
    record.number = number;
    record.code = info.code;
    record.custom_payload = true;
    record.info = info;
    record.info.number = static_cast<i32>(number);
    return post_locked(*process.owner, record, false);
}

namespace {
Task* find_process_thread_locked(Process& process, u32 global_pid) {
    if (process.owner && process.owner->pid == global_pid) {
        return process.owner;
    }
    for (auto* link = process.members.next; link != &process.members; link = link->next) {
        auto* const task = lib::container_of(link, &Task::member_link);
        if (task->pid == global_pid && task->process == &process) {
            return task;
        }
    }
    return nullptr;
}
}  // namespace

bool post_thread_signal_siginfo(Process& process, u32 global_pid, u32 number, const SignalInfo& info) {
    if (!number || number > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return false;
    }
    if (!process.owner) {
        return false;
    }
    detail::Registry registry;
    Task* const target = find_process_thread_locked(process, global_pid);
    if (!target || target->reap_ready) {
        return false;
    }
    SignalRecord record{};
    record.number = number;
    record.code = info.code;
    record.custom_payload = true;
    record.info = info;
    record.info.number = static_cast<i32>(number);
    return post_locked(*target, record, true);
}

bool process_thread_runtime_ticks(Process& process, u32 global_pid, u64& ticks) {
    detail::Registry registry;
    Task* const target = find_process_thread_locked(process, global_pid);
    if (!target) {
        return false;
    }
    ticks = target->runtime_ticks();
    return true;
}

void queue_signal_locked(Process& target, u32 number, i32 code, u32 sender_pid, u32 sender_uid) {
    if (!number || number > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return;
    }
    const SignalRecord record{number, code, sender_pid, sender_uid, 0};
    (void)post_locked(*target.owner, record, false);
}

bool queue_synchronous_signal(Task& target, u32 number, i32 code, i32 error, u64 payload0, u64 payload1) {
    if (!target.process || !target.signals) {
        return false;
    }
    if (!number || number > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return false;
    }
    detail::Registry registry;
    SignalRecord record{number, code, 0, 0, 0, error, payload0, payload1, true};
    record.info.number = static_cast<i32>(number);
    record.info.error = error;
    record.info.code = code;
    record.info.payload[0] = payload0;
    record.info.payload[1] = payload1;
    auto& signals = *target.signals;
    if (!push_record(signals.thread_queue, record)) {
        return false;
    }
    const auto bit = signal_bit(number);
    signals.thread_senders[number - 1] = 0;
    signals.thread_pending.store(signals.thread_pending.load() | bit);
    return true;
}

void change_action(u32 number, const SignalAction* replacement, SignalAction& previous) {
    auto& p = *current()->process;
    detail::Registry registry;
    auto& action = p.handlers->actions[number - 1];
    previous = action;
    if (!replacement) {
        return;
    }
    action = *replacement;
    if (ignored(number, action)) {
        drop_locked(p, signal_bit(number));
    }
}

u64 pending_signals() {
    auto& task = *current();
    return task.signals->thread_pending.load() | task.process->pending.load();
}

static bool dequeue_locked(Task& task, u64 wanted, Delivery& out) {
    auto& p = *task.process;
    const auto local = task.signals->thread_pending.load() & wanted;
    auto& queue_mask = local ? task.signals->thread_pending : p.pending;
    const auto ready = queue_mask.load() & wanted;
    if (!ready) {
        return false;
    }
    const auto index = static_cast<u32>(__builtin_ctzll(ready));
    const auto number = index + 1;
    const auto bit = signal_bit(number);
    auto& queue = local ? task.signals->thread_queue : p.queue;
    SignalRecord record{number, local ? MINIOS_SCHED_SIGNAL_TKILL_CODE : MINIOS_SCHED_SIGNAL_USER_CODE,
                        local ? task.signals->thread_senders[index] : p.senders[index], 0, 0};
    (void)pop_record(queue, number, record);
    if (!has_record(queue, number)) {
        queue_mask.store(queue_mask.load() & ~bit);
    }
    out.action = p.handlers->actions[index];
    out.number = number;
    out.sender = record.sender_pid;
    out.sender_uid = record.sender_uid;
    out.code = record.code;
    out.value = record.value;
    out.directed = local != 0;
    out.error = record.error;
    out.payload0 = record.payload0;
    out.payload1 = record.payload1;
    out.custom_payload = record.custom_payload;
    out.has_info = record.custom_payload;
    if (record.custom_payload) {
        out.info = record.info;
    }
    return true;
}

bool take_signal(u64 wanted, Delivery& out) {
    detail::Registry registry;
    return dequeue_locked(*current(), wanted, out);
}

Delivery default_delivery(Process& process, u32 number) {
    Delivery delivery{};
    delivery.number = number;
    delivery.action = process.handlers->actions[number - 1];
    delivery.code = MINIOS_SCHED_SIGNAL_USER_CODE;
    return delivery;
}

bool kill_via_ptrace_injection(Task& task, u32 signal) {
    if (signal != MINIOS_SCHED_SIGNAL_KILL_NUMBER) {
        return false;
    }
    task.io_canceled.store(true);
    task.group_leader().group_exit.store(-static_cast<i32>(signal));
    return true;
}

bool next_signal(Delivery& out, arch::trap::TrapFrame* frame) {
    auto& task = *current();
    auto& p = *task.process;
    for (;;) {
        if (task.io_canceled.load()) {
            return false;
        }
        proc::container::throttle_io(task);
        proc::container::throttle_swap_high(task);
        if (task.io_canceled.load()) {
            return false;
        }
        proc::container::throttle_memory_high(task);
        if (task.io_canceled.load()) {
            return false;
        }
        bool have_delivery = false;
        const bool traced_with_frame = task.ptrace_tracer && frame;
        if (traced_with_frame && task.ptrace_pending_stop) {
            const auto kind = task.ptrace_pending_stop;
            task.ptrace_pending_stop = 0;
            const auto stop_signal = kind == MINIOS_SCHED_PTRACE_PENDING_ATTACH ? MINIOS_SCHED_SIGNAL_STOP_NUMBER
                                                                                : MINIOS_SCHED_SIGNAL_TRAP_NUMBER;
            const auto event =
                (kind == MINIOS_SCHED_PTRACE_PENDING_INTERRUPT || kind == MINIOS_SCHED_PTRACE_PENDING_NOTIFY)
                    ? proc::ptrace::MINIOS_PROC_PTRACE_EVENT_STOP
                    : 0;
            const auto keep = ptrace_stop_task(task, *frame, stop_signal, event, 0);
            if (!keep || task.io_canceled.load()) {
                return false;
            }
            if (task.ptrace_listening) {
                if (!ptrace_wait_while_listening(task, p)) {
                    return false;
                }
                continue;
            }
            if (task.ptrace_resume_signal) {
                const auto injected = task.ptrace_resume_signal;
                task.ptrace_resume_signal = 0;
                if (kill_via_ptrace_injection(task, injected)) {
                    return false;
                }
                out = default_delivery(p, injected);
                have_delivery = true;
            }
        } else if (task.ptrace_resume_signal) {
            const auto injected = task.ptrace_resume_signal;
            task.ptrace_resume_signal = 0;
            if (kill_via_ptrace_injection(task, injected)) {
                return false;
            }
            out = default_delivery(p, injected);
            have_delivery = true;
        } else {
            if (p.stopped.load()) {
                sleep_freezable_until(p.changes, [&] { return !p.stopped.load() || task.io_canceled.load(); });
            }
            if (task.io_canceled.load()) {
                return false;
            }
            if (task.interrupted.load()) {
                task.interrupted.store(false);
            }
            const auto blocked = task.signals->signal_mask.load();
            if (!(pending_signals() & ~blocked)) {
                return false;
            }
            bool found = false;
            {
                detail::Registry registry;
                found = dequeue_locked(task, ~blocked, out);
            }
            if (!found) {
                continue;
            }
            const bool signal_stop = traced_with_frame && out.number != MINIOS_SCHED_SIGNAL_KILL_NUMBER;
            if (!signal_stop) {
                have_delivery = true;
            } else {
                save_ptrace_delivery(task, out);
                const auto original = out.number;
                const auto keep = ptrace_stop_task(task, *frame, original, 0, 0);
                if (!keep || task.io_canceled.load()) {
                    task.ptrace_pending_signal_valid = false;
                    return false;
                }
                const auto injected = task.ptrace_resume_signal;
                task.ptrace_resume_signal = 0;
                if (!injected) {
                    task.ptrace_pending_signal_valid = false;
                    continue;
                }
                if (kill_via_ptrace_injection(task, injected)) {
                    task.ptrace_pending_signal_valid = false;
                    return false;
                }
                if (static_cast<i32>(injected) == task.ptrace_signal_info.number) {
                    out = restore_ptrace_delivery(task, out, injected);
                } else {
                    out = ptrace_injected_delivery(task, p, injected);
                }
                out.action = p.handlers->actions[out.number - 1];
                task.ptrace_pending_signal_valid = false;
                have_delivery = true;
            }
        }
        if (!have_delivery) {
            continue;
        }
        const auto number = out.number;
        auto& action = p.handlers->actions[number - 1];
        if (ignored(number, action)) {
            continue;
        }
        if (default_stop(number) && !action.handler) {
            bool seized = false;
            {
                detail::Registry registry;
                const auto was_stopped = p.stopped.load();
                transition_locked(p, number);
                seized = task.ptrace_seized;
                const auto notify = seized && !was_stopped;
                if (notify && ptrace_notify_seized_locked(p, &task)) {
                    detail::notify_change_locked(p);
                }
            }
            if (seized) {
                auto trap_signal = number;
                if (!p.stopped.load()) {
                    trap_signal = MINIOS_SCHED_SIGNAL_TRAP_NUMBER;
                }
                task.ptrace_pending_stop = 0;
                task.ptrace_siginfo_valid = false;
                const auto keep =
                    ptrace_stop_task(task, *frame, trap_signal, proc::ptrace::MINIOS_PROC_PTRACE_EVENT_STOP, 0);
                if (!keep || task.io_canceled.load()) {
                    return false;
                }
                if (task.ptrace_listening) {
                    if (!ptrace_wait_while_listening(task, p)) {
                        return false;
                    }
                }
            }
            continue;
        }
        if (action.flags & MINIOS_SCHED_SIGNAL_RESET_FLAG) {
            action = {};
        }
        return true;
    }
}
namespace {
void set_argument_block(char* destination, usize capacity, u32& destination_len, const char* const* values,
                        usize count) {
    usize used = 0;
    if (values) {
        for (usize i = 0; i < count; ++i) {
            const auto* const value = values[i];
            if (!value) {
                break;
            }
            const auto length = strlen(value);
            if (used + length + 1 > capacity) {
                break;
            }
            memcpy(destination + used, value, length);
            used += length;
            destination[used++] = '\0';
        }
    }
    destination_len = static_cast<u32>(used);
    if (used < capacity) {
        destination[used] = '\0';
    }
}
}  // namespace

void set_cmdline(Process& process, const char* const* values, usize count) {
    set_argument_block(process.cmdline, sizeof(process.cmdline), process.cmdline_len, values, count);
}

void set_environ(Process& process, const char* const* values, usize count) {
    set_argument_block(process.environ, sizeof(process.environ), process.environ_len, values, count);
}

}  // namespace sched

extern "C" void ptrace_fork_return(arch::trap::TrapFrame* frame) {
    auto* const task = sched::current();
    if (!task || !frame) {
        return;
    }
    sched::ptrace_fork_enter(*task, *frame);
    // A child placed directly in a frozen group must not execute even its
    // first user instruction. This trampoline bypasses normal trap return.
    sched::wait_for_cgroup_thaw();
    if (task->exec_canceled.load()) {
        sched::exit_current(0);
    }
    const auto status = task->group_leader().group_exit.load();
    if (status != sched::MINIOS_SCHED_GROUP_RUNNING_STATUS) {
        sched::exit_current(status);
    }
    if (task->oom_killed.load()) {
        sched::exit_current(-static_cast<i32>(sched::MINIOS_SCHED_SIGNAL_KILL_NUMBER));
    }
    task->active_frame = nullptr;
}

namespace proc::ptrace {
namespace {
constexpr i64 MINIOS_PROC_PTRACE_ERROR_EINVAL = -22;

lib::Atomic<i32> g_yama_ptrace_scope{MINIOS_PROC_PTRACE_YAMA_SCOPE_DISABLED};

bool yama_process_ancestor(const sched::Process* ancestor, const sched::Process* descendant) {
    for (const auto* cursor = descendant; cursor; cursor = cursor->parent) {
        if (cursor == ancestor) {
            return true;
        }
    }
    return false;
}

bool yama_exception_found(const sched::Task& caller, const sched::Task& target) {
    if (!caller.process || !target.process) {
        return false;
    }
    if (target.ptrace_tracer == caller.process) {
        return true;
    }
    const auto tracer_id = target.process->yama_ptracer_id.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!tracer_id) {
        return false;
    }
    if (tracer_id == MINIOS_PROC_PTRACE_YAMA_ANY_TRACER) {
        return true;
    }
    for (const auto* cursor = caller.process; cursor; cursor = cursor->parent) {
        if (cursor->owner && cursor->owner->pid == tracer_id) {
            return true;
        }
    }
    return false;
}

struct TracerSearch {
    const sched::Task* caller = nullptr;
    u32 pid = 0;
    u64 tracer_pid = 0;
};

void find_tracer_visible_task(sched::Task* task, void* raw) {
    auto& search = *static_cast<TracerSearch*>(raw);
    if (search.tracer_pid) {
        return;
    }
    if (!task || !task->process) {
        return;
    }
    if (task->reap_ready) {
        return;
    }
    if (task->state == sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
        return;
    }
    if (proc::container::pid_in_namespace(*task, search.caller ? search.caller->pid_ns : nullptr) != search.pid) {
        return;
    }
    search.tracer_pid = task->group_leader().pid;
}
}  // namespace

i32 yama_scope() {
    return g_yama_ptrace_scope.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

bool yama_set_scope(i32 scope) {
    if (scope < MINIOS_PROC_PTRACE_YAMA_SCOPE_DISABLED || scope > MINIOS_PROC_PTRACE_YAMA_SCOPE_NO_ATTACH) {
        return false;
    }
    const auto current = g_yama_ptrace_scope.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (current == MINIOS_PROC_PTRACE_YAMA_SCOPE_NO_ATTACH && scope != current) {
        return false;
    }
    g_yama_ptrace_scope.store(scope, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return true;
}

i64 yama_set_ptracer(sched::Task& task, u64 argument) {
    if (!task.process) {
        return MINIOS_PROC_PTRACE_ERROR_EINVAL;
    }
    auto& tracee = *task.process;
    if (!argument) {
        tracee.yama_ptracer_id.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        return 0;
    }
    if (argument == MINIOS_PROC_PTRACE_YAMA_ANY_TRACER || static_cast<i32>(argument) == -1) {
        tracee.yama_ptracer_id.store(MINIOS_PROC_PTRACE_YAMA_ANY_TRACER,
                                     lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        return 0;
    }
    const auto pid = static_cast<i32>(argument);
    if (pid <= 0) {
        return MINIOS_PROC_PTRACE_ERROR_EINVAL;
    }
    TracerSearch search{};
    search.caller = &task;
    search.pid = static_cast<u32>(pid);
    sched::for_each_task(find_tracer_visible_task, &search);
    if (!search.tracer_pid) {
        return MINIOS_PROC_PTRACE_ERROR_EINVAL;
    }
    tracee.yama_ptracer_id.store(search.tracer_pid, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return 0;
}

bool ptrace_may_access(const sched::Task& caller, const sched::Task& target, bool attach, bool fs_creds) {
    if (!caller.process || !target.process) {
        return false;
    }
    auto& caller_process = *caller.process;
    auto& target_process = *target.process;
    if (&caller_process == &target_process) {
        return true;
    }
    const auto caller_uid = fs_creds ? caller.credentials.fsuid : caller.credentials.uid;
    const auto caller_gid = fs_creds ? caller.credentials.fsgid : caller.credentials.gid;
    auto capable = false;
    {
        sync::IrqLockGuard guard(target.credential_lock);
        const auto& cred = target.credentials;
        const auto uid_matches = caller_uid == cred.uid && (caller_uid == cred.euid && caller_uid == cred.suid);
        const auto gid_matches = caller_gid == cred.gid && (caller_gid == cred.egid && caller_gid == cred.sgid);
        capable =
            proc::userns::capable(caller.credentials, cred.user_ns, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_PTRACE);
        const auto ids_match = uid_matches && gid_matches;
        const auto accessible = ids_match && target_process.dumpable.load();
        if (!accessible && !capable) {
            return false;
        }
        if (!capable && (!attach || fs_creds)) {
            const auto& source = caller.credentials;
            const auto capabilities = fs_creds ? source.cap_effective : source.cap_permitted;
            if (source.user_ns != cred.user_ns || (cred.cap_permitted & ~capabilities)) {
                return false;
            }
        }
    }
    if (!attach) {
        return true;
    }
    const auto scope = yama_scope();
    if (scope == MINIOS_PROC_PTRACE_YAMA_SCOPE_DISABLED) {
        return true;
    }
    if (scope == MINIOS_PROC_PTRACE_YAMA_SCOPE_CAPABILITY) {
        return capable;
    }
    if (scope == MINIOS_PROC_PTRACE_YAMA_SCOPE_NO_ATTACH) {
        return false;
    }
    if (yama_process_ancestor(&caller_process, &target_process)) {
        return true;
    }
    if (yama_exception_found(caller, target)) {
        return true;
    }
    return capable;
}
}  // namespace proc::ptrace
