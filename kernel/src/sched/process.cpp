#include <arch/ecall.hpp>
#include <arch/trap.hpp>
#include <lib/string.hpp>
#include <proc/container.hpp>
#include <proc/ptrace.hpp>
#include <sched/detail/registry.hpp>
#include <sched/sched.hpp>

namespace sched {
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
constexpr i32 MINIOS_SCHED_JOB_STOP_STATUS = 0x7f;
constexpr i32 MINIOS_SCHED_JOB_CONTINUED_STATUS = 0xffff;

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
        return candidate.pgid == static_cast<u32>(-static_cast<i64>(pid));
    }
    return pid_in_parent_namespace(parent, *candidate.owner) == static_cast<u32>(pid);
}

bool consume_status(Process& parent, Process& child, WaitOptions options, i32& status, Task*& retired) {
    auto& task = *child.owner;
    if (task.reap_ready) {
        const auto group = task.group_exit.load();
        const auto code = group == MINIOS_SCHED_GROUP_RUNNING_STATUS ? task.exit_code : group;
        if (code < 0) {
            status = static_cast<i32>(-static_cast<i64>(code) & 127);
        } else {
            status = (code & 255) << 8;
        }
        task.all_link.unlink();
        child.sibling.unlink();
        retired = &task;
        return true;
    }
    if (child.ptrace_stopped && child.tracer == &parent) {
        if (child.ptrace_stop_reported) {
            return false;
        }
        const auto event = static_cast<i32>((child.ptrace_event << 8) | MINIOS_SCHED_SIGNAL_TRAP_NUMBER);
        status = (event << 8) | MINIOS_SCHED_JOB_STOP_STATUS;
        child.ptrace_stop_reported = true;
        return true;
    }
    if (options.stopped && child.stop_event) {
        status = static_cast<i32>(child.stop_event << 8) | MINIOS_SCHED_JOB_STOP_STATUS;
        child.stop_event = 0;
        return true;
    }
    if (options.continued && child.continued) {
        status = MINIOS_SCHED_JOB_CONTINUED_STATUS;
        child.continued = false;
        return true;
    }
    return false;
}

i64 collect_locked(Process& parent, WaitOptions options, i32& status, Task*& retired) {
    auto& head = parent.children;
    bool found = false;
    for (auto* node = head.next; node != &head; node = node->next) {
        auto& child = *lib::container_of(node, &Process::sibling);
        if (!matches_pid(parent, child, options.pid)) {
            continue;
        }
        found = true;
        const auto consumed = consume_status(parent, child, options, status, retired);
        if (consumed) {
            return pid_in_parent_namespace(parent, *child.owner);
        }
    }
    return found ? 0 : MINIOS_SCHED_JOB_ECHILD_CODE;
}

Process* find_ptrace_child_locked(Task& caller, i32 pid) {
    if (!caller.process || pid <= 0) {
        return nullptr;
    }
    auto& children = caller.process->children;
    for (auto* node = children.next; node != &children; node = node->next) {
        auto* const child = lib::container_of(node, &Process::sibling);
        if (!child->owner || child->owner->reap_ready) {
            continue;
        }
        if (proc::container::pid_in_namespace(*child->owner, caller.pid_ns) != static_cast<u32>(pid)) {
            continue;
        }
        return child;
    }
    return nullptr;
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

bool queue_process_locked(Process& process, const SignalRecord& record) {
    const auto number = record.number;
    const auto& action = process.actions[number - 1];
    if (ignored(number, action)) {
        return true;
    }
    const auto bit = signal_bit(number);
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
    auto& owner = *process.owner;
    if (!process.leader_done && !(owner.signals->signal_mask.load() & bit)) {
        interrupt(owner);
        return true;
    }
    // 组长屏蔽时寻找同组未屏蔽线程。若无人可接收，保持组级 pending，解屏蔽时再投递。
    if (owner.workers.load()) {
        auto& list = process.members;
        for (auto* link = list.next; link != &list; link = link->next) {
            auto& candidate = *lib::container_of(link, &Task::member_link);
            if (!(candidate.signals->signal_mask.load() & bit)) {
                interrupt(candidate);
                return true;
            }
        }
    }
    return true;
}

bool queue_thread_locked(Task& target, const SignalRecord& record) {
    const auto number = record.number;
    auto& p = *target.process;
    if (ignored(number, p.actions[number - 1])) {
        return true;
    }
    const auto bit = signal_bit(number);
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
    if (!(target.signals->signal_mask.load() & bit)) {
        interrupt(target);
    }
    return true;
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
    if (sig == MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER) {
        for (u32 n = MINIOS_SCHED_SIGNAL_STOP_NUMBER; n <= MINIOS_SCHED_SIGNAL_TTOU_NUMBER; ++n) {
            drop_locked(p, signal_bit(n));
        }
        transition_locked(p, sig);
    }
    if (default_stop(sig)) {
        drop_locked(p, signal_bit(MINIOS_SCHED_SIGNAL_CONTINUE_NUMBER));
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
    if (task.leader) {
        return false;
    }
    if (pid == -1 && task.process == caller.process) {
        return false;
    }
    return matches_pid(*caller.process, *task.process, pid);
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
        if (task->process->sid == caller.process->sid && task->process->pgid == pgid) {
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
}  // namespace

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
    auto& parent = *child.parent;
    detail::notify_change_locked(parent);
    const auto flags = parent.actions[MINIOS_SCHED_SIGNAL_CHILD_NUMBER - 1].flags;
    if (!exiting && (flags & MINIOS_SCHED_SIGNAL_NOCHLDSTOP_FLAG)) {
        return;
    }
    const auto sender_pid =
        proc::container::pid_in_namespace(*child.owner, parent.owner ? parent.owner->pid_ns : nullptr);
    const SignalRecord record{MINIOS_SCHED_SIGNAL_CHILD_NUMBER, MINIOS_SCHED_SIGNAL_USER_CODE, sender_pid, 0, 0};
    (void)queue_process_locked(parent, record);
}

i64 wait_process(WaitOptions options, i32& status) {
    auto& self = *current();
    auto& process = *self.process;
    for (;;) {
        const auto seen = process.version.load();
        Task* retired = nullptr;
        i64 result = 0;
        {
            detail::Registry registry;
            result = collect_locked(process, options, status, retired);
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
        sleep_until(process.changes, [&] { return process.version.load() != seen || self.canceled(); });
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
    if (caller.process->tracer) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    caller.process->tracer = parent;
    return 0;
}

i64 ptrace_set_options(Task& caller, i32 pid, u64 options) {
    if ((options & ~proc::ptrace::MINIOS_PROC_PTRACE_OPTION_SUPPORTED_MASK) != 0) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    detail::Registry registry;
    auto* const child = find_ptrace_child_locked(caller, pid);
    if (!child) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (child->tracer != caller.process) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if (!child->ptrace_stopped && !child->stopped.load()) {
        return MINIOS_SCHED_PTRACE_EBUSY_CODE;
    }
    child->trace_options = static_cast<u32>(options);
    return 0;
}

i64 ptrace_get_eventmsg(Task& caller, i32 pid, u64& message) {
    detail::Registry registry;
    auto* const child = find_ptrace_child_locked(caller, pid);
    if (!child) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (child->tracer != caller.process) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if (!child->ptrace_stopped) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    message = child->ptrace_message;
    return 0;
}

i64 ptrace_get_regs(Task& caller, i32 pid, u64* regs) {
    if (!regs) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    detail::Registry registry;
    auto* const child = find_ptrace_child_locked(caller, pid);
    if (!child) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (child->tracer != caller.process) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if (!child->ptrace_stopped || !child->ptrace_frame) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    copy_frame_to_ptrace_regs(*child->ptrace_frame, regs);
    return 0;
}

i64 ptrace_set_regs(Task& caller, i32 pid, const u64* regs) {
    if (!regs) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    detail::Registry registry;
    auto* const child = find_ptrace_child_locked(caller, pid);
    if (!child) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (child->tracer != caller.process) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    if (!child->ptrace_stopped || !child->ptrace_frame) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    copy_ptrace_regs_to_frame(regs, *child->ptrace_frame);
    return 0;
}

i64 ptrace_continue(Task& caller, i32 pid, u32 signal) {
    detail::Registry registry;
    auto* const child = find_ptrace_child_locked(caller, pid);
    if (!child) {
        return MINIOS_SCHED_PTRACE_ESRCH_CODE;
    }
    if (child->tracer != caller.process) {
        return MINIOS_SCHED_PTRACE_EPERM_CODE;
    }
    bool stopped = false;
    if (child->ptrace_stopped) {
        child->ptrace_stopped = false;
        child->ptrace_stop_reported = false;
        child->ptrace_event = 0;
        child->ptrace_frame = nullptr;
        stopped = true;
    }
    if (child->stopped.load()) {
        child->stopped.store(false);
        child->stop_event = 0;
        stopped = true;
    }
    if (!stopped) {
        return MINIOS_SCHED_PTRACE_EINVAL_CODE;
    }
    detail::notify_change_locked(*child);
    if (signal) {
        const SignalRecord record{signal, MINIOS_SCHED_SIGNAL_USER_CODE, caller.group_leader().visible_pid(),
                                  caller.process ? caller.process->uid : 0, 0};
        if (!post_locked(*child->owner, record, false)) {
            return MINIOS_SCHED_JOB_EAGAIN_CODE;
        }
    }
    return 0;
}

bool ptrace_seccomp_trace(Task& task, u32 data, arch::trap::TrapFrame& frame) {
    if (!task.process) {
        return false;
    }
    auto& process = *task.process;
    {
        detail::Registry registry;
        auto* const tracer = process.tracer;
        if (!tracer || !tracer->owner) {
            return false;
        }
        if (tracer->owner->reap_ready) {
            return false;
        }
        if ((process.trace_options & proc::ptrace::MINIOS_PROC_PTRACE_OPTION_TRACESECCOMP) == 0) {
            return false;
        }
        process.ptrace_stopped = true;
        process.ptrace_stop_reported = false;
        process.ptrace_event = proc::ptrace::MINIOS_PROC_PTRACE_EVENT_SECCOMP;
        process.ptrace_message = data;
        process.ptrace_frame = &frame;
        detail::notify_change_locked(process);
        if (process.parent) {
            detail::notify_parent_locked(process, false);
        }
    }
    sleep_until(process.changes, [&] { return !process.ptrace_stopped || task.io_canceled.load(); });
    detail::Registry registry;
    if (process.ptrace_frame == &frame) {
        process.ptrace_frame = nullptr;
    }
    if (task.io_canceled.load()) {
        process.ptrace_stopped = false;
        process.ptrace_stop_reported = false;
        process.ptrace_event = 0;
        frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER] = static_cast<u64>(-1);
    }
    return true;
}

i64 group_operation(u64 operation, i32 pid, i32 pgid) {
    auto& caller = *current();
    detail::Registry registry;
    auto& tasks = registry.tasks();
    auto& own = *caller.process;
    if (operation == MINIOS_SCHED_JOB_SETSID_NUMBER) {
        const auto id = own.owner->visible_pid();
        if (own.pgid == id) {
            return MINIOS_SCHED_JOB_EPERM_CODE;
        }
        if (session_group(tasks, caller, id)) {
            return MINIOS_SCHED_JOB_EPERM_CODE;
        }
        detail::leave_session_locked(own);
        own.sid = id;
        own.pgid = id;
        own.tty_index = MINIOS_PROC_TTY_NONE_INDEX;
        own.tty_generation = 0;
        return id;
    }
    auto* const target = find_process(tasks, caller, pid);
    if (!target) {
        return MINIOS_SCHED_JOB_ESRCH_CODE;
    }
    if (operation == MINIOS_SCHED_JOB_GETPGID_NUMBER) {
        return target->pgid;
    }
    if (operation == MINIOS_SCHED_JOB_GETSID_NUMBER) {
        return target->sid;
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
    const auto id = target->owner->visible_pid();
    if (target->sid != own.sid || target->sid == id) {
        return MINIOS_SCHED_JOB_EPERM_CODE;
    }
    const auto group = pgid ? static_cast<u32>(pgid) : id;
    if (target->owner->reap_ready) {
        return MINIOS_SCHED_JOB_ESRCH_CODE;
    }
    if (target->pgid == group) {
        return 0;
    }
    auto* const member = session_group(tasks, caller, group);
    if (group != id && !member) {
        return MINIOS_SCHED_JOB_EPERM_CODE;
    }
    leave_job_locked(*target);
    target->pgid = group;
    if (member) {
        member->job_link.push_back(&target->job_link);
        // 父进程加入子进程所在组时，也可能失去最后一条跨组关系。
        auto& children = target->children;
        for (auto* node = children.next; node != &children; node = node->next) {
            const auto* const child = lib::container_of(node, &Process::sibling);
            if (child->pgid == group && !child->owner->reap_ready) {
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

i64 send_signal_info(i32 pid, u32 number, i32 tid, i32 code, u32 sender_uid, u64 value) {
    if (!number) {
        return MINIOS_SCHED_JOB_EINVAL_CODE;
    }
    if (number > MINIOS_SCHED_SIGNAL_NUMBER_LIMIT || tid < 0) {
        return MINIOS_SCHED_JOB_EINVAL_CODE;
    }
    auto& caller = *current();
    detail::Registry registry;
    const SignalRecord record{number, code, caller.group_leader().visible_pid(), sender_uid, value};
    if (!pid && !tid) {
        (void)post_job_locked(*caller.process, record);
        return 0;
    }
    auto& head = registry.tasks();
    bool found = false;
    for (auto* link = head.next; link != &head; link = link->next) {
        auto& task = *lib::container_of(link, &Task::all_link);
        if (!signal_target(caller, task, pid, tid)) {
            continue;
        }
        const auto posted = post_locked(task, record, tid != 0);
        if (!posted) {
            return MINIOS_SCHED_JOB_EAGAIN_CODE;
        }
        found = true;
        if (pid > 0 || tid) {
            break;
        }
    }
    return found ? 0 : MINIOS_SCHED_JOB_ESRCH_CODE;
}

i64 send_signal(i32 pid, u32 number, i32 tid) {
    const auto code = tid ? MINIOS_SCHED_SIGNAL_TKILL_CODE : MINIOS_SCHED_SIGNAL_USER_CODE;
    auto& caller = *current();
    const auto uid = caller.process ? caller.process->uid : 0;
    return send_signal_info(pid, number, tid, code, uid, 0);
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
    const SignalRecord record{number, code, 0, 0, 0, error, payload0, payload1, true};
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
    auto& action = p.actions[number - 1];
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
    out.action = p.actions[index];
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
    return true;
}

bool take_signal(u64 wanted, Delivery& out) {
    detail::Registry registry;
    return dequeue_locked(*current(), wanted, out);
}

bool next_signal(Delivery& out) {
    auto& task = *current();
    auto& p = *task.process;
    for (;;) {
        if (p.stopped.load()) {
            sleep_until(p.changes, [&] { return !p.stopped.load() || task.io_canceled.load(); });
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
        detail::Registry registry;
        const auto found = dequeue_locked(task, ~blocked, out);
        if (!found) {
            continue;
        }
        const auto number = out.number;
        auto& action = p.actions[number - 1];
        if (ignored(number, action)) {
            continue;
        }
        if (default_stop(number) && !action.handler) {
            transition_locked(p, number);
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
