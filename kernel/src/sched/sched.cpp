#include <arch/address.hpp>
#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/ecall.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <drivers/random.hpp>
#include <fs/keyring.hpp>
#include <fs/output.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <proc/container.hpp>
#include <proc/detail/linux_ipc.hpp>
#include <proc/detail/linux_lock.hpp>
#include <proc/detail/linux_timer.hpp>
#include <proc/linux_abi.hpp>
#include <proc/seccomp.hpp>
#include <proc/syscall.hpp>
#include <proc/userns.hpp>
#include <sched/detail/fair_queue.hpp>
#include <sched/detail/registry.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

extern "C" {
void context_switch(sched::CalleeContext* prev, sched::CalleeContext* next);
void kthread_trampoline();
void ret_from_fork_trampoline();
}

namespace sched {

namespace {

// Per-CPU RunQueue (cache-line aligned to avoid cross-core false sharing)
struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) RunQueue {
    sync::TicketSpinLock lock;
    detail::FairQueue ready;
    // runnable 只计排队者，独立记录正在运行的非 idle 任务。只作选核提示。
    lib::Atomic<bool> busy{false};
    Task* idle_task = nullptr;
    Task* prev_to_finish = nullptr;
    lib::Atomic<u64> switches{0};
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    lib::Atomic<u64> yields{0};
    lib::Atomic<u64> steals{0};
    lib::Atomic<u64> attempts{0};
#endif
};

// The boot idle task runs for the lifetime of the kernel and is never reaped.
Task g_boot_idle;
alignas(mm::MINIOS_MM_PAGE_SIZE_BYTES) u8 g_boot_idle_stack[MINIOS_SCHED_STACK_SIZE_BYTES];

RunQueue g_rqs[arch::MINIOS_ARCH_SMP_CPU_LIMIT];
Task g_boot_tasks[arch::MINIOS_ARCH_SMP_CPU_LIMIT];  // PID 1 (init) on boot hart + idle tasks on
                                                     // secondary harts

sync::IrqSpinLock g_all_tasks_lock;
lib::ListHead g_all_tasks;
lib::ListHead g_ptrace_zombies;
WaitQueueHead g_child_wait;
WaitQueueHead g_cgroup_freeze_wait;
// Membership lock precedes activity. Never wake waiters while holding
// either lock. Watch links are pinned by open files, pending links by a
// separate reference that lasts until the last callback has returned.
sync::IrqSpinLock g_activity_lock;
lib::ListHead g_activity_watches;
lib::ListHead g_activity_pending;
bool change_live_user(Task& task, bool live);
void notify_activity();
lib::Atomic<u64> g_child_events{0};

sync::IrqSpinLock g_sleep_lock;
lib::ListHead g_sleep_list;

lib::Atomic<bool> g_sched_ready{false};
lib::Atomic<u32> g_secondaries_in_sched{0};

// 目的数组推导容量，最后一格必须留给字符串结束符。
template<usize Capacity>
    requires(Capacity > 0)
void copy_name(char (&dst)[Capacity], const char* src) {
    if (!src) {
        dst[0] = '\0';
        return;
    }
    const auto length = strlen(src);
    const auto bytes = length < Capacity ? length : Capacity - 1;
    memcpy(dst, src, bytes);
    dst[bytes] = '\0';
}

// Cross-CPU work stealing: if local RQ is empty, try stealing 1 task from the
// busiest peer CPU
Task* try_steal_task(u32 self_cpu, bool occupied) {
    u32 ncpus = arch::smp::online_cpus();
    if (ncpus <= 1) {
        return nullptr;
    }

#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    g_rqs[self_cpu].attempts.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
#endif
    u32 busiest = self_cpu;
    // 本核仍有一个可执行的任务时，迁走其他核唯一的候选只会造成来回窃取。
    u64 max_nr = occupied ? 1 : 0;
    for (u32 c = 0; c < ncpus; ++c) {
        if (c == self_cpu || !arch::smp::is_online(c)) {
            continue;
        }
        u64 nr = g_rqs[c].ready.load_hint();
        if (nr > max_nr) {
            max_nr = nr;
            busiest = c;
        }
    }

    if (busiest == self_cpu || max_nr == 0) {
        return nullptr;
    }

    RunQueue& peer = g_rqs[busiest];
    if (!peer.lock.try_lock()) {
        return nullptr;
    }
    auto* stolen = peer.ready.steal_tail(self_cpu);
    peer.lock.unlock();
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    if (stolen) {
        g_rqs[self_cpu].steals.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
#endif
    return stolen;
}

// 仅用于不拥有地址空间和文件表的线程。调用者已经摘除任务或尚未发布。
void release_thread_resources(Task* task) {
    fs::keyring_release_thread(*task);
    proc::userns::put(task->credentials.user_ns);
    task->credentials.user_ns = nullptr;
    delete task->signals;
    task->signals = nullptr;
    proc::seccomp::put(task->seccomp.filter);
    task->seccomp.filter = nullptr;
    fs::close(task->command_output);
    task->command_output = nullptr;
    proc::container::detach(*task);
    if (task->kstack_base) {
        mm::buddy::free_pages(task->kstack_base, MINIOS_SCHED_STACK_PAGE_ORDER);
        task->kstack_base = 0;
    }
}

void release_thread(Task* task) {
    release_thread_resources(task);
    PidIdentity::put(task->pid_identity);
    delete task;
}

bool process_is_alive_locked(const Process& process) {
    if (!process.owner) {
        return false;
    }
    if (!process.leader_done) {
        return true;
    }
    return process.owner->workers.load() != 0;
}

Process* nearest_subreaper_locked(Process* parent) {
    if (!parent) {
        return nullptr;
    }
    auto* candidate = parent->parent;
    while (candidate) {
        if (process_is_alive_locked(*candidate) && candidate->child_subreaper) {
            return candidate;
        }
        candidate = candidate->parent;
    }
    return nullptr;
}

bool child_exit_ready(const Process& child) {
    return child.owner && child.owner->reap_ready;
}

Task* remaining_parent_locked(Process& process, const Task* exiting) {
    if (process.owner != exiting && !process.leader_done) {
        return process.owner;
    }
    auto& list = process.members;
    for (auto* node = list.next; node != &list; node = node->next) {
        auto* const member = lib::container_of(node, &Task::member_link);
        if (member != exiting) {
            return member;
        }
    }
    return nullptr;
}

void transfer_children_locked(Task& exiting, Task& replacement) {
    auto& parent = *exiting.process;
    auto& list = parent.children;
    for (auto* node = list.next; node != &list; node = node->next) {
        auto& child = *lib::container_of(node, &Process::sibling);
        if (child.parent_tid != exiting.pid) {
            continue;
        }
        child.parent_tid = replacement.pid;
        const auto signal = child.owner->pdeath_signal.load();
        if (signal && !child.owner->reap_ready) {
            const auto sender = proc::container::pid_in_namespace(*parent.owner, child.owner->pid_ns);
            queue_signal_locked(child, signal, MINIOS_SCHED_SIGNAL_USER_CODE, sender, exiting.credentials.uid);
        }
    }
    detail::notify_change_locked(parent);
}

void reparent_child_locked(Process& child, Process& reaper) {
    child.parent = &reaper;
    const auto* const thread = remaining_parent_locked(reaper, nullptr);
    child.parent_tid = thread ? thread->pid : reaper.owner->pid;
    child.parent_generation = reaper.exec_generation;
    child.exit_signal = MINIOS_SCHED_SIGNAL_CHILD_NUMBER;
    child.adopted = false;
    if (child.owner) {
        child.owner->ppid = reaper.owner->pid;
        child.owner->ns_ppid = proc::container::pid_in_namespace(*reaper.owner, child.owner->pid_ns);
    }
    auto& members = child.members;
    for (auto* node = members.next; node != &members; node = node->next) {
        auto* const member = lib::container_of(node, &Task::member_link);
        member->ppid = reaper.owner->pid;
        member->ns_ppid = proc::container::pid_in_namespace(*reaper.owner, member->pid_ns);
    }
}

// 末线程离开后，孤儿优先转交给最近的存活 subreaper；否则交给内核 init 自动收割。
void adopt_locked(Process& parent, lib::ListHead& retired) {
    const auto sender_pid = parent.owner ? parent.owner->visible_pid() : 0;
    auto* const reaper = nearest_subreaper_locked(&parent);
    while (!parent.children.empty()) {
        auto* const child = lib::container_of(parent.children.pop_front(), &Process::sibling);
        if (child->owner && child->owner->ptrace_tracer) {
            child->parent = nullptr;
            child->adopted = true;
            continue;
        }
        const auto signal = child->owner ? child->owner->pdeath_signal.load() : 0;
        if (signal) {
            queue_signal_locked(*child, signal, MINIOS_SCHED_SIGNAL_USER_CODE, sender_pid,
                                parent.owner->credentials.uid);
        }
        if (reaper && reaper != &parent) {
            reparent_child_locked(*child, *reaper);
            if (child_exit_ready(*child) && child->auto_reap_locked()) {
                child->owner->all_link.unlink();
                retired.push_back(&child->owner->all_link);
                continue;
            }
            reaper->children.push_back(&child->sibling);
            if (child_exit_ready(*child)) {
                detail::notify_parent_locked(*child, true);
            }
            continue;
        }
        child->parent = nullptr;
        child->adopted = true;
        if (child_exit_ready(*child)) {
            child->owner->all_link.unlink();
            retired.push_back(&child->owner->all_link);
        }
    }
}

void terminate_pid_namespace_locked(Task& pid1_task) {
    auto* const ns = pid1_task.pid_ns;
    if (!ns || !ns->level) {
        return;
    }
    ns->closed = true;
    const auto kill_status = -static_cast<i32>(MINIOS_SCHED_SIGNAL_KILL_NUMBER);
    for (auto* link = g_all_tasks.next; link != &g_all_tasks; link = link->next) {
        auto* const task = lib::container_of(link, &Task::all_link);
        if (!task->process) {
            continue;
        }
        if (task->process == pid1_task.process) {
            continue;
        }
        if (!proc::container::pid_namespace_descendant_of(task->pid_ns, ns)) {
            continue;
        }
        auto* const process = task->process;
        auto* const owner = process->owner;
        if (!owner || owner->reap_ready) {
            continue;
        }
        owner->group_exit.store(kill_status);
        process->stopped.store(false);
        owner->io_canceled.store(true);
        task->io_canceled.store(true);
        wake_up_task(task);
        if (owner != task) {
            wake_up_task(owner);
        }
    }
}

// Detach only the exiting tracer thread's targets. A zero TID selects all
// remaining bindings during final process cleanup.
void release_ptrace_tracer_locked(Process& tracer, lib::ListHead& retired, u32 tid = 0) {
    if (!tracer.may_have_tracees) {
        return;
    }
    for (auto* link = g_all_tasks.next; link != &g_all_tasks;) {
        auto* const task = lib::container_of(link, &Task::all_link);
        link = link->next;
        if (task->ptrace_tracer != &tracer) {
            continue;
        }
        if (tid && task->ptrace_wait_tid != tid) {
            continue;
        }
        const auto exitkill = (task->ptrace_options & proc::ptrace::MINIOS_PROC_PTRACE_OPTION_EXITKILL) != 0;
        task->ptrace_tracer = nullptr;
        task->ptrace_options = 0;
        task->ptrace_seized = false;
        task->ptrace_syscall_trace = false;
        task->ptrace_syscall_active = false;
        task->ptrace_at_syscall_entry = false;
        task->ptrace_step_syscall = false;
        task->ptrace_pending_stop = 0;
        const auto was_stopped = task->ptrace_stopped;
        const auto was_listening = task->ptrace_listening;
        task->ptrace_stopped = false;
        task->ptrace_listening = false;
        task->ptrace_stop_reported = false;
        task->ptrace_event = 0;
        task->ptrace_stop_signal = MINIOS_SCHED_SIGNAL_TRAP_NUMBER;
        task->ptrace_frame = nullptr;
        task->ptrace_siginfo_valid = false;
        if (task->reap_ready && task->process) {
            auto& child = *task->process;
            if (child.parent && child.parent != &tracer) {
                detail::notify_parent_locked(child, true);
            }
            const auto automatic = child.parent ? child.auto_reap_locked() : child.adopted;
            if (automatic) {
                child.sibling.unlink();
                task->all_link.unlink();
                retired.push_back(&task->all_link);
            }
            continue;
        }
        if (exitkill) {
            task->io_canceled.store(true);
            task->group_leader().group_exit.store(-static_cast<i32>(MINIOS_SCHED_SIGNAL_KILL_NUMBER));
            wake_up_task(task);
        } else if (was_stopped || was_listening) {
            task->ptrace_resume_signal =
                task->ptrace_pending_signal_valid ? static_cast<u32>(task->ptrace_signal_info.number) : 0;
        }
        if (task->process) {
            detail::notify_change_locked(*task->process);
        }
    }
    auto* node = g_ptrace_zombies.next;
    while (node != &g_ptrace_zombies) {
        auto* const next = node->next;
        auto* const task = lib::container_of(node, &Task::ptrace_zombie_link);
        const auto owned = !tid || task->ptrace_wait_tid == tid;
        if (owned && task->ptrace_tracer == &tracer) {
            node->unlink();
            task->ptrace_tracer = nullptr;
            task->all_link.init();
            retired.push_back(&task->all_link);
        }
        node = next;
    }
}

void release_wait_owner_locked(Task& task, lib::ListHead& retired) {
    auto* const process = task.process;
    if (!process) {
        return;
    }
    auto* const replacement = remaining_parent_locked(*process, &task);
    if (!replacement) {
        return;
    }
    release_ptrace_tracer_locked(*process, retired, task.pid);
    if (!process->children.empty()) {
        transfer_children_locked(task, *replacement);
    }
}

// All peers have left. Children and tracees follow the sole survivor as
// it takes the group leader's TID. No parent-death signal for a renumbering.
void rename_wait_owner_locked(Process& process, u32 tid) {
    auto& children = process.children;
    for (auto* node = children.next; node != &children; node = node->next) {
        lib::container_of(node, &Process::sibling)->parent_tid = tid;
    }
    if (!process.may_have_tracees) {
        return;
    }
    const auto rename = [&](lib::ListHead& list, auto member) {
        for (auto* node = list.next; node != &list; node = node->next) {
            auto* const target = lib::container_of(node, member);
            if (target->ptrace_tracer == &process) {
                target->ptrace_wait_tid = tid;
            }
        }
    };
    rename(g_all_tasks, &Task::all_link);
    rename(g_ptrace_zombies, &Task::ptrace_zombie_link);
}

bool finalize_locked(Task& task, bool worker, lib::ListHead& retired) {
    if (worker) {
        task.workers.fetch_sub(1);
    }
    auto* const p = task.process;
    if (!p) {
        task.reap_ready = true;
        return true;
    }
    if (!worker) {
        p->leader_done = true;
    }
    if (p->executing) {
        detail::notify_change_locked(*p);
    }
    if (!p->leader_done || task.workers.load()) {
        return false;
    }
    release_ptrace_tracer_locked(*p, retired);
    detail::leave_session_locked(*p);
    adopt_locked(*p, retired);
    if (p->owner && p->owner->pid_ns) {
        if (p->owner->visible_pid() == MINIOS_SCHED_JOB_INIT_PID) {
            terminate_pid_namespace_locked(*p->owner);
        }
    }
    task.reap_ready = true;
    if (task.ptrace_tracer) {
        detail::notify_tracer_exit_locked(task);
        return false;
    }
    if (p->parent) {
        detail::notify_parent_locked(*p, true);
        if (!p->auto_reap_locked()) {
            return false;
        }
    } else if (!p->adopted) {
        return true;
    }
    p->sibling.unlink();
    task.all_link.unlink();
    retired.push_back(&task.all_link);
    return false;
}

void put_traced_worker(Task* worker) {
    const auto previous = worker->ptrace_zombie_refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    KASSERT(previous, "unbalanced traced worker release");
    if (previous == 1) {
        proc::container::put_pid_ns(worker->ptrace_zombie_ns);
        PidIdentity::put(worker->pid_identity);
        delete worker;
    }
}

void finish_exit(Task* prev, Task* leader) {
    lib::ListHead retired;
    if (change_live_user(*prev, false)) {
        notify_activity();
    }
    if (leader) {
        bool traced_zombie = false;
        {
            sync::IrqLockGuard registry(g_all_tasks_lock);
            release_wait_owner_locked(*prev, retired);
            auto* const tracer = prev->ptrace_tracer;
            traced_zombie = tracer != nullptr;
            const auto usage = prev->resource_usage();
            if (prev->process) {
                prev->process->collected_io.add(prev->io_snapshot());
                prev->process->retired_usage.add(usage);
            }
            prev->member_link.unlink();
            prev->all_link.unlink();
            if (prev->pid_identity) {
                prev->pid_identity->changes.wake_all();
            }
            if (traced_zombie) {
                constexpr u32 MINIOS_SCHED_PTRACE_ZOMBIE_INITIAL_REFS = 2;
                prev->ptrace_zombie_refs.store(MINIOS_SCHED_PTRACE_ZOMBIE_INITIAL_REFS);
                prev->previous_peak_rss_pages = usage.max_rss_pages;
                prev->ptrace_worker_zombie = true;
                prev->ptrace_zombie_ns = prev->pid_ns;
                proc::container::get_pid_ns(prev->ptrace_zombie_ns);
                prev->ptrace_zombie_pid = tracer->owner
                                              ? proc::container::pid_in_namespace(*prev, tracer->owner->pid_ns)
                                              : prev->visible_pid();
                if (prev->process) {
                    prev->ptrace_zombie_uid = prev->credentials.uid;
                    prev->ptrace_zombie_global_pgid = prev->process->pgid.global();
                    prev->ptrace_zombie_pgid =
                        prev->process->pgid.visible(tracer->owner ? tracer->owner->pid_ns : nullptr);
                }
                prev->reap_ready = true;
                prev->ptrace_stopped = false;
                prev->ptrace_stop_reported = false;
                prev->ptrace_zombie_link.init();
                g_ptrace_zombies.push_back(&prev->ptrace_zombie_link);
                detail::notify_tracer_exit_locked(*prev);
            }
        }
        if (traced_zombie) {
            release_thread_resources(prev);
            prev->process = nullptr;
            prev->mm = nullptr;
            prev->fd_table = nullptr;
            put_traced_worker(prev);
        } else {
            release_thread(prev);
        }
    }
    bool kernel_waiter = false;
    {
        sync::IrqLockGuard registry(g_all_tasks_lock);
        auto* const owner = leader ? leader : prev;
        if (!leader) {
            release_wait_owner_locked(*prev, retired);
        }
        kernel_waiter = finalize_locked(*owner, leader != nullptr, retired);
        if (owner->pid_identity && (!leader || owner->reap_ready)) {
            owner->pid_identity->changes.wake_all();
        }
        if (owner->process) {
            detail::notify_change_locked(*owner->process);
        }
    }
    while (!retired.empty()) {
        auto* const child = lib::container_of(retired.pop_front(), &Task::all_link);
        detail::reap_child(child);
    }
    if (kernel_waiter) {
        g_child_events.fetch_add(1);
        g_child_wait.wake_all();
    }
}

u32 select_cpu(const Task& task, i32 preferred_cpu);

// Queue selection reads only atomic deadlines under the membership lock.
// No cgroup lock, registry walk or retained group pointer while queued.
bool cpu_budget_available(const Task& task) {
    if (task.io_canceled.load() || task.oom_killed.load()) {
        return true;
    }
    sync::IrqLockGuard membership(task.cgroup_membership_lock);
    return !task.cgroup || !task.cgroup->cpu_throttled(arch::timer::ticks());
}

bool sample_cpu_budget(Task& task) {
    const auto allowed = cpu_budget_available(task);
    if (!allowed && !task.cpu_blocked_since_us) {
        task.cpu_blocked_since_us = arch::timer::microseconds();
    } else if (allowed && task.cpu_blocked_since_us) {
        const auto now = arch::timer::microseconds();
        if (now > task.cpu_blocked_since_us) {
            task.cpu_blocked_wait_us += now - task.cpu_blocked_since_us;
        }
        task.cpu_blocked_since_us = 0;
    }
    return allowed;
}

bool can_idle(RunQueue& rq) {
    if (!rq.ready.load_hint()) {
        return true;
    }
    sync::SpinLockGuard guard(rq.lock);
    return !rq.ready.has_ready();
}

// Caller owns the detached runnable entry and has interrupts disabled.
// Never acquire a second run queue lock while redirecting a restricted task.
void queue_on_cpu(Task* task, u32 target) {
    {
        sync::SpinLockGuard guard(g_rqs[target].lock);
        g_rqs[target].ready.enqueue(task);
    }
    if (target != arch::current_cpu().cpu_index) {
        arch::smp::send_ipi(target);
    }
}

// Called right after `context_switch` finishes (on `next`'s stack) so `prev`
// can be safely re-enqueued without any two cores ever running on `prev`'s
// stack simultaneously!
void finish_task_switch() {
    u32 cpu = static_cast<u32>(arch::current_cpu().cpu_index);
    RunQueue& rq = g_rqs[cpu];
    Task* prev = rq.prev_to_finish;
    rq.prev_to_finish = nullptr;

    if (prev != nullptr) {
        bool need_enqueue = false;
        Task* leader = nullptr;
        bool stopped = false;
        {
            sync::IrqLockGuard g(prev->state_lock);
            prev->on_cpu.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
            if (prev->state == TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
                stopped = true;
                leader = prev->leader;
            }
            const auto needs_queue = !prev->is_idle && !prev->on_rq;
            if (prev->state == TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE && needs_queue) {
                prev->on_rq = true;
                if (!prev->psi_ready_since_us) {
                    prev->psi_ready_since_us = arch::timer::microseconds();
                }
                need_enqueue = true;
            }
        }
        if (stopped) {
            finish_exit(prev, leader);
            return;
        }
        if (need_enqueue) {
            const auto target = prev->cpu_allowed(cpu) ? cpu : select_cpu(*prev, static_cast<i32>(cpu));
            queue_on_cpu(prev, target);
        }
    }
}

// Core context switch routine. Caller MUST enter with local IRQs disabled.
void schedule_irqoff(bool prev_stays_runnable) {
    arch::PerCpu& pcpu = arch::current_cpu();
    u32 cpu = static_cast<u32>(pcpu.cpu_index);
    RunQueue& rq = g_rqs[cpu];
    Task* prev = static_cast<Task*>(pcpu.current_task);

    pcpu.need_resched = false;

    if (prev_stays_runnable) {
        sync::IrqLockGuard g(prev->state_lock);
        if (prev->state == TaskState::MINIOS_SCHED_TASK_RUNNING_STATE) {
            prev->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
        }
    }

    Task* next = nullptr;
    // An already queued task may have been moved to another cpuset. Drain
    // stale placements before selecting a local task; bound work per switch.
    auto remaining = rq.ready.load_hint() + 1;
    while (remaining) {
        --remaining;
        rq.lock.lock();
        next = rq.ready.pick_next();
        rq.lock.unlock();
        if (!next || next->cpu_allowed(cpu)) {
            break;
        }
        queue_on_cpu(next, select_cpu(*next, static_cast<i32>(cpu)));
        next = nullptr;
    }

    if (!next) {
        const auto local = !prev->is_idle && prev->cpu_allowed(cpu);
        const auto eligible = local && cpu_budget_available(*prev);
        next = try_steal_task(cpu, prev_stays_runnable && eligible);
        // Stay on prev if it's still runnable (or was just woken up!) and not
        // idle
        bool keep_prev = false;
        if (!next && eligible) {
            sync::IrqLockGuard g(prev->state_lock);
            if (prev->state == TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE) {
                prev->state = TaskState::MINIOS_SCHED_TASK_RUNNING_STATE;
                keep_prev = true;
            }
        }
        if (keep_prev) {
            prev->slice_remaining = prev->slice_ticks;
            return;
        }
        if (!next) {
            next = rq.idle_task;
        }
    }

    if (next == prev) {
        {
            sync::IrqLockGuard g(prev->state_lock);
            prev->state = TaskState::MINIOS_SCHED_TASK_RUNNING_STATE;
        }
        prev->slice_remaining = prev->slice_ticks;
        return;
    }

    // Spin briefly if `next` is still finishing its switch-out on another CPU
    // (work stealing edge)
    while (next->on_cpu.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        arch::cpu_relax();
    }

    u64 switched_us = 0;
    {
        sync::IrqLockGuard g(prev->state_lock);
        switched_us = arch::timer::microseconds();
        prev->schedule_stats.leave(switched_us, prev_stays_runnable);
    }
    u64 ready_since_us = 0;
    {
        sync::IrqLockGuard g(next->state_lock);
        next->on_rq = false;
        next->on_cpu.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        next->state = TaskState::MINIOS_SCHED_TASK_RUNNING_STATE;
        next->last_cpu = cpu;
        ready_since_us = next->psi_ready_since_us;
        next->psi_ready_since_us = 0;
        next->schedule_stats.enter(switched_us, ready_since_us);
    }
    next->slice_remaining = next->slice_ticks;
    const auto throttled_us = next->cpu_blocked_wait_us;
    next->cpu_blocked_wait_us = 0;
    if (ready_since_us && switched_us > ready_since_us) {
        const auto waited_us = switched_us - ready_since_us;
        proc::container::cgroup_note_pressure(*next, proc::PressureResource::MINIOS_PROC_CONTAINER_PSI_CPU_RESOURCE,
                                              waited_us, throttled_us < waited_us ? throttled_us : waited_us);
    }

    if (prev->is_idle != next->is_idle) {
        rq.busy.store(!next->is_idle, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    pcpu.current_task = next;
    pcpu.kernel_sp = next->kstack_top;
    pcpu.stack_bytes = next->kstack_base ? MINIOS_SCHED_STACK_SIZE_BYTES : MINIOS_ARCH_BOOT_STACK_BYTES;
    rq.prev_to_finish = prev;
    rq.switches.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);

    // Switch address space if moving between kernel/user tasks & record
    // mm_cpumask
    if (next->mm != nullptr) {
        next->mm->cpu_mask.add(cpu);
    }
    u64 target_satp = (next->mm != nullptr) ? mm::sv39::make_satp(next->mm->page_table) : mm::sv39::kernel_satp();
    if (arch::read_satp() != target_satp) {
        arch::write_satp(target_satp);
        arch::sfence_vma();
    }

    context_switch(&prev->ctx, &next->ctx);

    // Resumed later as `prev` (now current again): finish the task that
    // switched out to us!
    finish_task_switch();
}

// Secondary CPU scheduler idle loop (launched via smp::dispatch_to_secondaries)
void secondary_sched_loop(u64 cpu_index) {
    arch::PerCpu& pcpu = arch::current_cpu();
    RunQueue& rq = g_rqs[cpu_index];

    Task* idle = &g_boot_tasks[cpu_index];
    idle->pid = 0;
    copy_name(idle->name, "idle");
    idle->state = TaskState::MINIOS_SCHED_TASK_RUNNING_STATE;
    idle->is_idle = true;
    idle->last_cpu = static_cast<u32>(cpu_index);
    idle->kstack_top = pcpu.boot_stack_top;
    idle->on_cpu.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    idle->schedule_stats.enter(arch::timer::microseconds(), 0);

    rq.idle_task = idle;
    pcpu.current_task = idle;
    pcpu.kernel_sp = idle->kstack_top;

    // Start local 100 Hz timer on every secondary CPU for preemptive multi-core
    // scheduling!
    arch::timer::init();
    arch::enable_irq();

    g_secondaries_in_sched.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);

    for (;;) {
        arch::disable_irq();
        schedule_irqoff(/*prev_stays_runnable=*/false);
        // 全局中断关闭时 WFI 仍会被本地使能的挂起中断唤醒。
        // 检查空队列和休眠之间不能先服务 IPI，否则会等到下一次定时器中断。
        if (can_idle(rq)) {
            arch::wfi();
        }
        arch::enable_irq();
    }
}

}  // namespace

usize Task::snapshot_name(char* out, usize capacity) const {
    if (!capacity) {
        return 0;
    }
    memset(out, 0, capacity);
    sync::IrqLockGuard guard(this->state_lock);
    const auto length = strlen(this->name);
    const auto count = length < capacity ? length : capacity - 1;
    memcpy(out, this->name, count);
    return count;
}

void Task::set_comm(const char* text, usize length) {
    constexpr auto MINIOS_SCHED_TASK_COMM_LIMIT = MINIOS_SCHED_TASK_COMM_BYTES - 1;
    const auto limit = length < MINIOS_SCHED_TASK_COMM_LIMIT ? length : MINIOS_SCHED_TASK_COMM_LIMIT;
    usize count = 0;
    while (count < limit && text[count]) {
        ++count;
    }
    sync::IrqLockGuard guard(this->state_lock);
    memset(this->name, 0, sizeof(this->name));
    memcpy(this->name, text, count);
}

extern "C" void finish_task_switch_c() {
    finish_task_switch();
}

extern "C" void kthread_start_wrapper(Task* self) {
    // First thing every brand-new thread must do: finalize the switch from
    // `prev` and enable IRQs!
    finish_task_switch();
    arch::enable_irq();

    if (self->entry_fn != nullptr) {
        self->entry_fn(self->entry_arg);
    }
    exit_current(0);
}

// ---------------------------------------------------------------------------
// WaitQueueHead implementation
// ---------------------------------------------------------------------------

void WaitQueueHead::add(WaitEntry* entry) {
    sync::IrqLockGuard g(this->lock);
    this->waiters.push_back(&entry->link);
}

void WaitQueueHead::remove(WaitEntry* entry) {
    sync::IrqLockGuard g(this->lock);
    entry->link.unlink();
}

// 在队列锁内先摘除等待项再唤醒，返回后不再访问等待者的内核栈。
static void wake_waiter(WaitQueueHead& queue, WaitEntry& entry, bool on_current_cpu) {
    entry.link.unlink();
    const auto changed = on_current_cpu ? wake_up_task_on_current_cpu(entry.task) : wake_up_task(entry.task);
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    if (changed) {
        ++queue.wakeups;
    }
#else
    (void)queue;
    (void)changed;
#endif
}

void WaitQueueHead::wake_one(u32 events) {
    sync::IrqLockGuard guard(this->lock);
    if (this->waiters.empty()) {
        return;
    }
    auto* const entry = lib::container_of(this->waiters.next, &WaitEntry::link);
    if (entry->callback) {
        entry->callback(entry, events);
        return;
    }
    wake_waiter(*this, *entry, false);
}

void WaitQueueHead::wake_all(u32 events) {
    // 按等待队列、任务状态、运行队列的顺序加锁。唤醒路径不睡眠。
    // 在队列锁内完成通知，防止栈上的等待项先被移除，也不需要固定容量的中转数组。
    sync::IrqLockGuard guard(this->lock);
    for (auto* node = this->waiters.next; node != &this->waiters;) {
        auto* const entry = lib::container_of(node, &WaitEntry::link);
        node = node->next;
        if (entry->callback != nullptr) {
            entry->callback(entry, events);
        } else {
            wake_waiter(*this, *entry, false);
        }
    }
}

void WaitQueueHead::wake_all_on_current_cpu(u32 events) {
    sync::IrqLockGuard guard(this->lock);
    for (auto* node = this->waiters.next; node != &this->waiters;) {
        auto* const entry = lib::container_of(node, &WaitEntry::link);
        node = node->next;
        if (entry->callback != nullptr) {
            entry->callback(entry, events);
        } else {
            wake_waiter(*this, *entry, true);
        }
    }
}

// ---------------------------------------------------------------------------
// Public Scheduler API
// ---------------------------------------------------------------------------

void init() {
    g_all_tasks.init();
    g_child_wait.init("wait_child");
    g_cgroup_freeze_wait.init("cgroup_freeze");
    g_activity_watches.init();
    g_activity_pending.init();
    g_sleep_list.init();

    for (usize c = 0; c < arch::MINIOS_ARCH_SMP_CPU_LIMIT; ++c) {
        g_rqs[c].ready.init(sample_cpu_budget);
        g_rqs[c].idle_task = nullptr;
        g_rqs[c].prev_to_finish = nullptr;
        g_rqs[c].switches.store(0);
    }

    arch::PerCpu& pcpu = arch::current_cpu();
    u32 boot_cpu = static_cast<u32>(pcpu.cpu_index);

    // Wrap the boot hart's execution context as PID 1 ("init")
    Task* init_task = &g_boot_tasks[boot_cpu];
    init_task->pid = MINIOS_SCHED_JOB_INIT_PID;
    proc::container::root_pid_namespace()->next_pid = init_task->pid + 1;
    init_task->pid_by_level[0] = init_task->pid;
    init_task->ppid = 0;
    copy_name(init_task->name, "init");
    init_task->state = TaskState::MINIOS_SCHED_TASK_RUNNING_STATE;
    init_task->is_idle = false;
    init_task->last_cpu = boot_cpu;
    init_task->weight.store(MINIOS_SCHED_TASK_NICE0_WEIGHT);
    init_task->kstack_top = pcpu.boot_stack_top;
    init_task->on_cpu.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    init_task->schedule_stats.enter(arch::timer::microseconds(), 0);
    init_task->rq_link.init();
    init_task->all_link.init();
    init_task->sleep_link.init();

    // Also create a dedicated idle task for the boot CPU (with its own kernel
    // stack)
    auto* const boot_idle = &g_boot_idle;
    boot_idle->pid = 0;
    copy_name(boot_idle->name, "idle/boot");
    boot_idle->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    boot_idle->is_idle = true;
    boot_idle->last_cpu = boot_cpu;
    boot_idle->kstack_base = arch::physical_address(g_boot_idle_stack);
    boot_idle->kstack_top = arch::direct_address(boot_idle->kstack_base) + MINIOS_SCHED_STACK_SIZE_BYTES;
    boot_idle->entry_fn = [](void*) {
        for (;;) {
            arch::disable_irq();
            auto& rq = g_rqs[arch::current_cpu().cpu_index];
            if (can_idle(rq)) {
                arch::wfi();
            }
            arch::enable_irq();
            yield();
        }
    };
    boot_idle->ctx.ra = reinterpret_cast<u64>(&kthread_trampoline);
    boot_idle->ctx.sp = boot_idle->kstack_top;
    boot_idle->ctx.s0 = reinterpret_cast<u64>(boot_idle);

    g_rqs[boot_cpu].idle_task = boot_idle;
    g_rqs[boot_cpu].busy.store(true);
    pcpu.current_task = init_task;
    pcpu.kernel_sp = init_task->kstack_top;

    {
        sync::IrqLockGuard g(g_all_tasks_lock);
        g_all_tasks.push_back(&init_task->all_link);
    }

    // Start local timer on boot CPU and mark scheduler active
    arch::timer::init();
    g_sched_ready.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    arch::enable_irq();

    // Launch scheduler loop on all secondary SMP CPUs!
    u32 ncpus = arch::smp::online_cpus();
    if (ncpus > 1) {
        g_secondaries_in_sched.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        arch::smp::dispatch_to_secondaries(secondary_sched_loop);
        while (g_secondaries_in_sched.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) < ncpus - 1) {
            arch::cpu_relax();
        }
    }

    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf("[sched] Multi-Core EEVDF/CFS Scheduler online (%u CPUs, 100 Hz)\n", ncpus);
    lib::kprintf("------------------------------------------------------------\n");
}

detail::Registry::Registry() : guard_(g_all_tasks_lock) {}
lib::ListHead& detail::Registry::tasks() const {
    return g_all_tasks;
}

lib::ListHead& detail::Registry::ptrace_zombies() const {
    return g_ptrace_zombies;
}

Task* current() {
    return static_cast<Task*>(arch::current_cpu().current_task);
}

namespace {
u64 load_hint(u32 cpu) {
    const auto& rq = g_rqs[cpu];
    return rq.ready.load_hint() + rq.busy.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

// 同负载优先复用热缓存。新建任务从当前核的下一个核开始，发现空闲核立即停止。
u32 select_cpu(const Task& task, i32 preferred_cpu) {
    const auto count = arch::smp::online_cpus();
    auto target = static_cast<u32>(preferred_cpu);
    if (target >= count || !arch::smp::is_online(target)) {
        target = static_cast<u32>(arch::current_cpu().cpu_index);
    }
    // Isolated partitions preserve locality and do not actively balance
    // queues. An excluded preferred CPU still requires a legal replacement.
    const auto isolated = task.cpuset_isolated.load();
    if (isolated && task.cpu_allowed(target)) {
        return target;
    }
    auto best = task.cpu_allowed(target) ? load_hint(target) : UINT64_MAX;
    auto cpu = target;
    for (u32 checked = 1; checked < count && best; ++checked) {
        ++cpu;
        if (cpu == count) {
            cpu = 0;
        }
        if (!arch::smp::is_online(cpu) || !task.cpu_allowed(cpu)) {
            continue;
        }
        if (isolated) {
            return cpu;
        }
        const auto load = load_hint(cpu);
        if (load < best) {
            target = cpu;
            best = load;
        }
    }
    return target;
}
}  // namespace

void enqueue_task(Task* task, i32 preferred_cpu) {
    // Refresh after task registry publication, closing the fork-vs-update gap.
    proc::container::refresh_task_cpus(*task);
    const auto target = select_cpu(*task, preferred_cpu);
    {
        sync::IrqLockGuard g(task->state_lock);
        if (task->state != TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE) {
            return;
        }
        if (task->on_rq || task->on_cpu.load()) {
            return;
        }
        task->last_cpu = target;
        task->on_rq = true;
        if (!task->psi_ready_since_us) {
            task->psi_ready_since_us = arch::timer::microseconds();
        }
    }
    {
        arch::IrqGuard irq;
        queue_on_cpu(task, target);
    }
}

#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
namespace {
lib::Atomic<bool> g_fail_kthread_stack{false};
}
void fail_next_kthread_stack() {
    g_fail_kthread_stack.store(true);
}
#endif

static paddr_t allocate_kthread_stack() {
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
    const auto fail = g_fail_kthread_stack.exchange(false);
    if (fail) {
        return 0;
    }
#endif
    return mm::buddy::alloc_kernel_pages(MINIOS_SCHED_STACK_PAGE_ORDER, true,
                                         mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_STACK);
}

namespace {
constexpr i64 MINIOS_SCHED_FORK_RETRY_ERROR = -11;
constexpr i64 MINIOS_SCHED_FORK_MEMORY_ERROR = -12;
constexpr i64 MINIOS_SCHED_PID_EXISTS_ERROR = -17;
constexpr i64 MINIOS_SCHED_PID_INVALID_ERROR = -22;
constexpr u32 MINIOS_SCHED_PID_FIRST_REUSE = MINIOS_SCHED_JOB_INIT_PID + 1;

// All PID decisions, including automatic ones, are serialized by the
// registry. A waitable exit retains its number until removal from the list.
bool pid_busy_locked(const proc::PidNamespace& ns, u32 number) {
    for (auto* link = g_all_tasks.next; link != &g_all_tasks; link = link->next) {
        const auto* const task = lib::container_of(link, &Task::all_link);
        if (proc::container::pid_in_namespace(*task, &ns) == number) {
            return true;
        }
        const auto* const process = task->process;
        if (!process || task->leader) {
            continue;
        }
        if (process->pgid.visible(&ns) == number || process->sid.visible(&ns) == number) {
            return true;
        }
    }
    for (auto* link = g_ptrace_zombies.next; link != &g_ptrace_zombies; link = link->next) {
        const auto* const task = lib::container_of(link, &Task::ptrace_zombie_link);
        if (task->pid_by_level[ns.level] != number) {
            continue;
        }
        if (!ns.level || proc::container::pid_namespace_descendant_of(task->ptrace_zombie_ns, &ns)) {
            return true;
        }
    }
    return false;
}

u32 following_pid(u32 number) {
    return number + 1 == MINIOS_SCHED_PID_NUMBER_LIMIT ? MINIOS_SCHED_PID_FIRST_REUSE : number + 1;
}

i64 select_pid_locked(const proc::PidNamespace& ns, u32 requested, u32& number) {
    if (ns.closed) {
        return MINIOS_SCHED_FORK_MEMORY_ERROR;
    }
    if (requested) {
        if (requested >= MINIOS_SCHED_PID_NUMBER_LIMIT) {
            return MINIOS_SCHED_PID_INVALID_ERROR;
        }
        if (ns.next_pid == MINIOS_SCHED_JOB_INIT_PID && requested != MINIOS_SCHED_JOB_INIT_PID) {
            return MINIOS_SCHED_PID_INVALID_ERROR;
        }
        if (pid_busy_locked(ns, requested)) {
            return MINIOS_SCHED_PID_EXISTS_ERROR;
        }
        number = requested;
        return 0;
    }
    // Until the first wrap the cursor is above every number issued so far.
    number = ns.next_pid;
    if (ns.wrapped) {
        while (pid_busy_locked(ns, number)) {
            number = following_pid(number);
            if (number == ns.next_pid) {
                return MINIOS_SCHED_FORK_RETRY_ERROR;
            }
        }
    }
    return 0;
}

proc::PidNamespace* task_pid_namespace(const Task& task) {
    return task.pid_ns ? task.pid_ns : proc::container::root_pid_namespace();
}

bool may_restore_pid(const Credentials& caller, const proc::PidNamespace& ns) {
    constexpr u64 MINIOS_SCHED_PID_RESTORE_CAPABILITIES =
        proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN | proc::userns::MINIOS_PROC_USERNS_CAP_CHECKPOINT_RESTORE;
    if (proc::userns::capable(caller, ns.user_ns, MINIOS_SCHED_PID_RESTORE_CAPABILITIES)) {
        return true;
    }
    // A namespace's owner in its immediate parent also has authority in
    // that namespace and its descendants, including a newly cloned owner.
    for (auto* owner = ns.user_ns; owner; owner = owner->parent) {
        if (owner->parent == caller.user_ns) {
            return owner->owner_uid == caller.euid;
        }
    }
    return false;
}

i64 select_pids_locked(Task& child, const PidRequest* request) {
    constexpr i64 MINIOS_SCHED_PID_PERMISSION_ERROR = -1;
    const auto* const target = task_pid_namespace(child);
    const auto count = request ? request->count : 0;
    if (count > target->level + 1 || (count && !request->values)) {
        return MINIOS_SCHED_PID_INVALID_ERROR;
    }
    for (const auto* ns = target; ns; ns = ns->parent) {
        const auto index = target->level - ns->level;
        const auto value = index < count ? request->values[index] : 0;
        if (index < count && !value) {
            return MINIOS_SCHED_PID_INVALID_ERROR;
        }
        if (value && !may_restore_pid(current()->credentials, *ns)) {
            return MINIOS_SCHED_PID_PERMISSION_ERROR;
        }
        const auto error = select_pid_locked(*ns, value, child.pid_by_level[ns->level]);
        if (error) {
            return error;
        }
    }
    child.pid = child.pid_by_level[0];
    child.ns_pid = child.pid_by_level[target->level];
    return 0;
}

void commit_pids_locked(const Task& child) {
    for (auto* ns = task_pid_namespace(child); ns; ns = ns->parent) {
        const auto number = child.pid_by_level[ns->level];
        if (number >= ns->next_pid || ns->wrapped) {
            ns->next_pid = following_pid(number);
            if (ns->next_pid < number) {
                ns->wrapped = true;
            }
        }
    }
}

bool publish_initial_task(Task& task) {
    bool changed = false;
    {
        sync::IrqLockGuard guard(g_all_tasks_lock);
        if (select_pids_locked(task, nullptr)) {
            return false;
        }
        commit_pids_locked(task);
        if (task.process) {
            task.process->pgid.assign(task);
            task.process->sid = task.process->pgid;
        }
        g_all_tasks.push_back(&task.all_link);
        if (task.is_user) {
            changed = change_live_user(task, true);
        }
    }
    if (changed) {
        notify_activity();
    }
    enqueue_task(&task);
    return true;
}
}  // namespace

Task* kthread_create(const char* name, ThreadEntryFn fn, void* arg, u64 weight) {
    auto* task = new Task();
    if (!task) {
        return nullptr;
    }
    task->kstack_base = allocate_kthread_stack();
    if (!task->kstack_base) {
        delete task;
        return nullptr;
    }

    task->ppid = current() ? current()->pid : 0;
    task->start_tick = arch::timer::ticks();
    copy_name(task->name, name);
    task->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    task->base_weight = weight;
    task->weight.store(weight);
    task->slice_ticks = MINIOS_SCHED_TASK_SLICE_TICKS;
    task->slice_remaining = MINIOS_SCHED_TASK_SLICE_TICKS;
    task->entry_fn = fn;
    task->entry_arg = arg;

    task->kstack_top = arch::direct_address(task->kstack_base) + MINIOS_SCHED_STACK_SIZE_BYTES;

    task->ctx.ra = reinterpret_cast<u64>(&kthread_trampoline);
    task->ctx.sp = task->kstack_top;
    task->ctx.s0 = reinterpret_cast<u64>(task);  // Passed to kthread_start_wrapper(Task*)

    task->rq_link.init();
    task->all_link.init();
    task->sleep_link.init();
    if (proc::container::inherit(*task, current()) || !publish_initial_task(*task)) {
        detail::reap_child(task);
        return nullptr;
    }
    return task;
}

Task* spawn_user_task(const char* name, mm::MmStruct* mm, vaddr_t entry_pc, vaddr_t user_sp, const char* const* cmdline,
                      usize cmdline_count, fs::File* stdin_file, u32 session_keyring_serial, bool core_pipe) {
    auto* task = new Task();
    if (!task) {
        return nullptr;
    }

    task->ppid = current() ? current()->pid : 0;
    task->start_tick = arch::timer::ticks();
    copy_name(task->name, name);
    task->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    task->is_user = true;
    task->weight.store(MINIOS_SCHED_TASK_NICE0_WEIGHT);
    task->slice_ticks = MINIOS_SCHED_TASK_SLICE_TICKS;
    task->slice_remaining = MINIOS_SCHED_TASK_SLICE_TICKS;
    task->mm = mm;

    task->kstack_base = mm::buddy::alloc_kernel_pages(MINIOS_SCHED_STACK_PAGE_ORDER, true,
                                                      mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_STACK);
    if (!task->kstack_base) {
        delete task;
        return nullptr;
    }
    auto* const parent = current();
    const auto charged = mm::bind_memory_group(mm, parent ? parent->allocation_group : nullptr);
    if (!charged) {
        mm::buddy::free_pages(task->kstack_base, MINIOS_SCHED_STACK_PAGE_ORDER);
        delete task;
        return nullptr;
    }
    task->kstack_top = arch::direct_address(task->kstack_base) + MINIOS_SCHED_STACK_SIZE_BYTES;

    // Place initial U-Mode TrapFrame at the top of the task's kernel stack
    auto* tf = reinterpret_cast<arch::trap::TrapFrame*>(task->kstack_top - sizeof(arch::trap::TrapFrame));
    memset(tf, 0, sizeof(*tf));
    tf->regs[2] = user_sp;  // U-Mode stack pointer
    tf->sepc = entry_pc;    // ELF entry point
    tf->sstatus = arch::MINIOS_ARCH_SSTATUS_SPIE_MASK;
    if (mm->linux_abi) {
        task->name[MINIOS_SCHED_TASK_COMM_BYTES - 1] = '\0';
        task->fd_table = proc::linux_abi::standard_files();
        task->process = new Process();
        task->signals = new ThreadSignals();
        const auto context =
            task->signals && task->process && task->process->fs && task->process->handlers && task->process->io;
        if (!task->fd_table || !context) {
            delete task->signals;
            delete task->process;
            fs::fd_table_put(task->fd_table);
            mm::buddy::free_pages(task->kstack_base, MINIOS_SCHED_STACK_PAGE_ORDER);
            delete task;
            return nullptr;
        }
        task->process->owner = task;
        if (core_pipe) {
            task->process->limits.core = {1, 1};
        }
        if (stdin_file) {
            (void)task->fd_table->close(0);
            fs::file_get(stdin_file);
            if (task->fd_table->alloc_fd_from(stdin_file, 0, false) != 0) {
                fs::file_put(stdin_file);
                delete task->signals;
                delete task->process;
                fs::fd_table_put(task->fd_table);
                mm::buddy::free_pages(task->kstack_base, MINIOS_SCHED_STACK_PAGE_ORDER);
                delete task;
                return nullptr;
            }
            task->process->dumpable.store(false);
        }
        if (cmdline_count && cmdline) {
            if (cmdline[0]) {
                strncpy(task->process->exe_path, cmdline[0], sizeof(task->process->exe_path) - 1);
            }
        }
        if (session_keyring_serial && !fs::keyring_attach_initial_session(*task->process, session_keyring_serial)) {
            delete task->signals;
            delete task->process;
            fs::fd_table_put(task->fd_table);
            mm::buddy::free_pages(task->kstack_base, MINIOS_SCHED_STACK_PAGE_ORDER);
            delete task;
            return nullptr;
        }
        tf->sstatus |= arch::MINIOS_ARCH_SSTATUS_FS_INITIAL;
    }  // SPP=0 (U-Mode), SPIE=1 (IRQs enabled on sret)

    task->ctx.ra = reinterpret_cast<u64>(&ret_from_fork_trampoline);
    task->ctx.sp = reinterpret_cast<u64>(tf);

    task->rq_link.init();
    task->all_link.init();
    task->sleep_link.init();
    if (proc::container::inherit(*task, current()) || !publish_initial_task(*task)) {
        task->mm = nullptr;  // Ownership transfers only on success.
        detail::reap_child(task);
        return nullptr;
    }
    return task;
}

namespace {
void discard_unpublished_child(Task* child) {
    if (child->leader) {
        release_thread(child);
    } else {
        detail::reap_child(child);
    }
}

bool prepare_child_process(Task& child, Task& parent) {
    if (!parent.process) {
        return true;
    }
    child.signals = new ThreadSignals();
    if (!child.signals) {
        return false;
    }
    child.signals->signal_mask.store(parent.signals->signal_mask.load());
    if (child.leader) {
        child.process = parent.process;
        return true;
    }
    child.signals->alt_stack = parent.signals->alt_stack;
    child.signals->alt_size = parent.signals->alt_size;
    child.process = new Process();
    if (!child.process || !child.process->fs) {
        return false;
    }
    if (!child.process->handlers || !child.process->io) {
        return false;
    }
    if (!child.process->sem_undo) {
        return false;
    }
    fs::keyring_process_forked(*parent.process, *child.process);
    return true;
}

bool prepare_child_resources(Task& child, Task& parent, proc::Cgroup* target, const ForkOptions& options) {
    if (child.leader) {
        child.mm = parent.mm;
        child.fd_table = parent.fd_table;
        return true;
    }
    if (options.share_vm) {
        child.mm = parent.mm;
        mm::mm_get(child.mm);
    } else {
        auto* const domain = child.allocation_group ? child.allocation_group : proc::container::root_cgroup();
        child.mm = mm::mm_clone_cow(parent.mm, target ? domain : nullptr);
    }
    if (!child.mm) {
        return false;
    }
    if (!parent.fd_table) {
        return true;
    }
    if (options.share_files) {
        child.fd_table = parent.fd_table;
        fs::fd_table_get(child.fd_table);
    } else {
        child.fd_table = parent.fd_table->clone();
    }
    return child.fd_table != nullptr;
}

Task* prepare_user_child(const arch::trap::TrapFrame* parent_tf, bool thread, proc::Cgroup* target_cgroup,
                         const ForkOptions& options, i64& error) {
    error = MINIOS_SCHED_FORK_RETRY_ERROR;
    auto* const parent = current();
    if (!parent || !parent->mm) {
        return nullptr;
    }
    lib::ScopedOwner<Task, discard_unpublished_child> child(new Task());
    if (!child) {
        return nullptr;
    }
    child->ppid = parent->group_leader().pid;
    child->start_tick = arch::timer::ticks();
    (void)parent->snapshot_name(child->name, sizeof(child->name));
    child->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    child->is_user = true;
    child->no_new_privs = parent->no_new_privs;
    child->personality.store(parent->personality.load());
    child->io_flusher = parent->io_flusher;
    child->timer_slack_ns.store(parent->timer_slack_ns.load());

    child->base_weight = parent->base_weight;
    child->weight.store(child->base_weight);
    child->slice_ticks = parent->slice_ticks;
    child->slice_remaining = parent->slice_ticks;
    if (thread) {
        child->leader = &parent->group_leader();
        child->ppid = child->leader->ppid;
    }
    if (!prepare_child_process(*child, *parent)) {
        return nullptr;
    }
    const auto inherited = proc::container::inherit(*child, parent, target_cgroup, true);
    if (inherited) {
        error = inherited;
        return nullptr;
    }
    if (!prepare_child_resources(*child, *parent, target_cgroup, options)) {
        error = target_cgroup ? MINIOS_SCHED_FORK_MEMORY_ERROR : MINIOS_SCHED_FORK_RETRY_ERROR;
        return nullptr;
    }
    child->kstack_base = mm::buddy::alloc_kernel_pages(MINIOS_SCHED_STACK_PAGE_ORDER, true,
                                                       mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_STACK);
    if (child->kstack_base == 0) {
        return nullptr;
    }
    child->kstack_top = arch::direct_address(child->kstack_base) + MINIOS_SCHED_STACK_SIZE_BYTES;

    // Duplicate parent's TrapFrame; fork() returns 0 in child (a0 = regs[10] =
    // 0)
    auto* child_tf = reinterpret_cast<arch::trap::TrapFrame*>(child->kstack_top - sizeof(arch::trap::TrapFrame));
    memcpy(child_tf, parent_tf, sizeof(*child_tf));
    child_tf->regs[10] = 0;  // Child return value = 0
    if (options.user_stack) {
        child_tf->regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER] = options.user_stack;
    }

    child->ctx.ra = reinterpret_cast<u64>(&ret_from_fork_trampoline);
    child->ctx.sp = reinterpret_cast<u64>(child_tf);

    child->rq_link.init();
    child->all_link.init();
    child->sleep_link.init();
    child->command_output = parent->command_output;
    fs::file_get(child->command_output);
    child->inherited_output = child->command_output != nullptr;
    {
        sync::IrqLockGuard guard(proc::seccomp::state_lock());
        child->seccomp.mode = parent->seccomp.mode;
        child->seccomp.filter_count = parent->seccomp.filter_count;
        child->seccomp.filter = parent->seccomp.filter;
        if (child->seccomp.filter) {
            proc::seccomp::get(child->seccomp.filter);
        }
    }
    return child.release();
}

constexpr i64 MINIOS_SCHED_FORK_OUTPUT_ERROR = -14;
struct ChildPublication {
    const PidRequest* request;
    const ThreadStart* thread = nullptr;
    u32 pid = 0;
    u64 message = 0;
};

i64 prepare_publication_locked(Task& child, const Task& parent, const PidfdOutput& output, ChildPublication& result) {
    const auto error = select_pids_locked(child, result.request);
    if (error) {
        return error;
    }
    result.pid = proc::container::pid_in_namespace(child, parent.pid_ns);
    if (!result.pid) {
        return MINIOS_SCHED_PID_INVALID_ERROR;
    }
    const auto* const tracer = parent.ptrace_tracer;
    result.message =
        tracer && tracer->owner ? proc::container::pid_in_namespace(child, tracer->owner->pid_ns) : result.pid;
    const auto* const start = result.thread;
    if (start || output.identity) {
        const proc::syscall::UserWord words[] = {{start ? start->parent_tid : 0, result.pid},
                                                 {start ? start->child_tid : 0, result.pid},
                                                 {output.identity ? output.address : 0, output.descriptor}};
        if (!proc::syscall::store_present_words(words, sizeof(words) / sizeof(words[0]))) {
            return MINIOS_SCHED_FORK_OUTPUT_ERROR;
        }
    }
    commit_pids_locked(child);
    return 0;
}

i64 try_publish_child(Task* child, proc::userns::UserNamespace* new_user_ns, bool new_pid_namespace, u32 ptrace_event,
                      const ForkOptions& options, bool explicit_group, ChildPublication& result) {
    const auto& output = options.pidfd;
    bool changed = false;
    {
        sync::IrqLockGuard registry(g_all_tasks_lock);
        auto* const parent_task = current();
        if (!parent_task) {
            return MINIOS_SCHED_FORK_RETRY_ERROR;
        }
        auto* const parent = parent_task->process;
        // A concurrent migration may have completed after reservation.
        // Do not publish an inherited child in a now unrelated subtree.
        if (!explicit_group && child->cgroup != parent_task->cgroup) {
            return MINIOS_SCHED_FORK_RETRY_ERROR;
        }
        if (explicit_group) {
            const auto error = proc::container::check_child_placement(*parent_task, *child);
            if (error) {
                return error;
            }
        }
        auto* actual_parent = parent;
        if (parent) {
            if (parent->executing || parent->owner->group_exit.load() != MINIOS_SCHED_GROUP_RUNNING_STATUS) {
                return MINIOS_SCHED_FORK_RETRY_ERROR;
            }
            if (options.same_parent) {
                actual_parent = parent->parent;
                if (!actual_parent) {
                    return MINIOS_SCHED_FORK_RETRY_ERROR;
                }
            }
        }
        const auto error = prepare_publication_locked(*child, *parent_task, output, result);
        if (error) {
            return error;
        }
        if (options.vfork) {
            parent_task->vfork_completed.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            child->vfork_parent = parent_task;
        }
        if (parent) {
            // No failures below this point. Copy the calling thread's
            // credentials, including when a worker creates a new process.
            child->credentials = parent_task->credentials;
            if (new_user_ns) {
                child->credentials.enter_namespace(new_user_ns);
            } else {
                proc::userns::get(child->credentials.user_ns);
            }
            if (child->leader) {
                child->leader->active_members.fetch_add(1);
                child->leader->workers.fetch_add(1);
                parent->members.push_back(&child->member_link);
            } else {
                auto& process = *child->process;
                if (options.share_vm) {
                    child->mm->live_processes.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
                }
                process.owner = child;
                process.parent = actual_parent;
                process.parent_tid = options.same_parent ? parent->parent_tid : parent_task->pid;
                process.parent_generation = options.same_parent ? parent->parent_generation : parent->exec_generation;
                process.exit_signal = options.same_parent ? parent->exit_signal : options.exit_signal;
                parent->job_link.push_back(&process.job_link);
                process.pgid = parent->pgid;
                process.sid = parent->sid;
                if (options.share_fs) {
                    get_fs_context(parent->fs);
                    put_fs_context(process.fs);
                    process.fs = parent->fs;
                } else {
                    process.fs->umask = parent->fs->umask;
                    memcpy(process.fs->cwd, parent->fs->cwd, sizeof(process.fs->cwd));
                }
                process.request_key_default_keyring = parent->request_key_default_keyring;
                process.dumpable.store(parent->dumpable.load());
                process.coredump_filter.store(parent->coredump_filter.load());
                process.limits = parent->resource_limits();
                if (!new_pid_namespace) {
                    process.child_pid_ns = parent->child_pid_ns;
                    proc::container::get_pid_ns(process.child_pid_ns);
                }
                process.tty_index = parent->tty_index;
                process.tty_generation = parent->tty_generation;
                memcpy(process.exe_path, parent->exe_path, sizeof(process.exe_path));
                process.oom_score_adj.store(parent->oom_score_adj.load());
                process.oom_score_adj_min = parent->oom_score_adj_min;
                if (options.share_io) {
                    get_io_context(parent->io);
                    put_io_context(process.io);
                    process.io = parent->io;
                }
                if (options.share_sysvsem && parent->sem_undo) {
                    get_sem_undo_context(parent->sem_undo);
                    share_sem_undo_context(parent->sem_undo);
                    put_sem_undo_context(process.sem_undo);
                    process.sem_undo = parent->sem_undo;
                }
                if (options.share_sighand) {
                    get_signal_handlers(parent->handlers);
                    put_signal_handlers(process.handlers);
                    process.handlers = parent->handlers;
                } else if (options.clear_sighand) {
                    memcpy(process.handlers->actions, parent->handlers->actions, sizeof(process.handlers->actions));
                    for (auto& action : process.handlers->actions) {
                        if (action.handler != MINIOS_SCHED_SIGNAL_IGNORE_HANDLER) {
                            action = {};
                        }
                    }
                } else {
                    memcpy(process.handlers->actions, parent->handlers->actions, sizeof(process.handlers->actions));
                }
                actual_parent->children.push_back(&process.sibling);
                if (actual_parent->owner) {
                    child->ppid = actual_parent->owner->pid;
                    if (child->pid_ns == actual_parent->owner->pid_ns) {
                        child->ns_ppid = actual_parent->owner->ns_pid;
                    }
                }
            }
            bool event_trace = false;
            if (ptrace_event != 0 && parent_task->ptrace_tracer) {
                event_trace = !options.untraced;
            }
            if (event_trace && (parent_task->ptrace_options & (1U << ptrace_event)) == 0) {
                event_trace = false;
            }
            if (options.inherit_ptrace || event_trace) {
                if (parent_task->ptrace_tracer) {
                    child->ptrace_tracer = parent_task->ptrace_tracer;
                    child->ptrace_wait_tid = parent_task->ptrace_wait_tid;
                    child->ptrace_options = parent_task->ptrace_options;
                    child->ptrace_seized = parent_task->ptrace_seized;
                    child->ptrace_initial_stop = true;
                }
            }
        }
        if (output.identity) {
            child->pid_identity = output.identity->retain();
        }
        g_all_tasks.push_back(&child->all_link);
        changed = change_live_user(*child, true);
    }
    if (changed) {
        notify_activity();
    }
    enqueue_task(child);
    return 0;
}

i64 publish_child(Task* child, proc::userns::UserNamespace* new_user_ns, bool new_pid_namespace, u32 ptrace_event,
                  const ForkOptions& options, bool explicit_group, ChildPublication& result) {
    // A sibling can fork between preparation and publication, write-protecting
    // the outputs again. Fault them in outside the registry, then retry the
    // whole decision. Bound retries if another thread keeps remapping them.
    constexpr usize MINIOS_SCHED_FORK_OUTPUT_ATTEMPTS = 4;
    const auto* const start = result.thread;
    const vaddr_t outputs[] = {start ? start->parent_tid : 0, start ? start->child_tid : 0,
                               options.pidfd.identity ? options.pidfd.address : 0};
    for (usize attempt = 0; attempt < MINIOS_SCHED_FORK_OUTPUT_ATTEMPTS; ++attempt) {
        for (const auto address : outputs) {
            if (address && !proc::syscall::prepare_user_write(address, sizeof(u32))) {
                return MINIOS_SCHED_FORK_OUTPUT_ERROR;
            }
        }
        const auto error =
            try_publish_child(child, new_user_ns, new_pid_namespace, ptrace_event, options, explicit_group, result);
        if (error != MINIOS_SCHED_FORK_OUTPUT_ERROR) {
            return error;
        }
    }
    return MINIOS_SCHED_FORK_OUTPUT_ERROR;
}

}  // namespace

void complete_vfork(Task& child) {
    sync::IrqLockGuard registry(g_all_tasks_lock);
    auto* const waiter = child.vfork_parent;
    if (!waiter) {
        return;
    }
    child.vfork_parent = nullptr;
    waiter->vfork_completed.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    if (waiter->process) {
        detail::notify_change_locked(*waiter->process);
    }
}

void cancel_vfork_wait(Task& parent) {
    sync::IrqLockGuard registry(g_all_tasks_lock);
    for (auto* node = g_all_tasks.next; node != &g_all_tasks; node = node->next) {
        auto* const task = lib::container_of(node, &Task::all_link);
        if (task->vfork_parent == &parent) {
            task->vfork_parent = nullptr;
        }
    }
    parent.vfork_completed.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void dispatch_fork_ptrace_events(Task& parent, arch::trap::TrapFrame* parent_tf, u32 ptrace_event, u64 message,
                                 const ForkOptions& options) {
    if (!parent_tf && !options.vfork) {
        return;
    }
    if (parent_tf && !options.untraced) {
        (void)ptrace_event_stop(parent, *parent_tf, ptrace_event, message);
    }
    if (!options.vfork) {
        return;
    }
    while (!parent.vfork_completed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        if (parent.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            cancel_vfork_wait(parent);
            return;
        }
        sleep_freezable_until(parent.process->changes, [&] {
            const auto completed = parent.vfork_completed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
            return completed || parent.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        });
    }
    parent.vfork_completed.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (parent.io_canceled.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }
    if (parent_tf) {
        (void)ptrace_event_stop(parent, *parent_tf, proc::ptrace::MINIOS_PROC_PTRACE_EVENT_VFORK_DONE, message);
    }
}

i64 fork_current_task(arch::trap::TrapFrame* parent_tf, bool new_user_ns, proc::Cgroup* cgroup,
                      const PidRequest* requested_pids, u32 ptrace_event, ForkOptions options) {
    auto* const parent_task = current();
    i64 error = 0;
    auto* const child = prepare_user_child(parent_tf, false, cgroup, options, error);
    if (!child) {
        return error;
    }
    proc::userns::UserNamespace* namespace_created = nullptr;
    if (new_user_ns) {
        auto* const parent = current();
        if (!parent || !parent->process) {
            detail::reap_child(child);
            return MINIOS_SCHED_FORK_RETRY_ERROR;
        }
        const auto& cred = parent->credentials;
        const auto can_setfcap = (cred.cap_effective & proc::userns::MINIOS_PROC_USERNS_CAP_SETFCAP) != 0;
        namespace_created = proc::userns::create(cred.user_ns, cred.euid, cred.egid, can_setfcap,
                                                 parent->process->resource_limits().memlock.soft_bytes);
        if (!namespace_created) {
            detail::reap_child(child);
            return MINIOS_SCHED_FORK_RETRY_ERROR;
        }
    }
    ChildPublication result{requested_pids};
    const auto publish_error =
        publish_child(child, namespace_created, false, ptrace_event, options, cgroup != nullptr, result);
    if (publish_error) {
        if (namespace_created) {
            proc::userns::put(namespace_created);
        }
        detail::reap_child(child);
        return publish_error;
    }
    if (parent_task && parent_task->process) {
        dispatch_fork_ptrace_events(*parent_task, parent_tf, ptrace_event, result.message, options);
    }
    return result.pid;
}

i64 fork_current_task_with_namespaces(arch::trap::TrapFrame* parent_tf, proc::container::CloneNamespaces& namespaces,
                                      proc::Cgroup* cgroup, const PidRequest* requested_pids, u32 ptrace_event,
                                      ForkOptions options) {
    auto* const parent_task = current();
    i64 error = 0;
    auto* const child = prepare_user_child(parent_tf, false, cgroup, options, error);
    if (!child) {
        return error;
    }
    const auto new_pid_namespace = namespaces.pid_ns != nullptr;
    proc::container::attach_child_namespaces(*child, namespaces);
    ChildPublication result{requested_pids};
    const auto publish_error =
        publish_child(child, namespaces.user_ns, new_pid_namespace, ptrace_event, options, cgroup != nullptr, result);
    if (publish_error) {
        if (namespaces.user_ns) {
            proc::userns::put(namespaces.user_ns);
            namespaces.user_ns = nullptr;
        }
        detail::reap_child(child);
        return publish_error;
    }
    namespaces.user_ns = nullptr;
    if (parent_task && parent_task->process) {
        dispatch_fork_ptrace_events(*parent_task, parent_tf, ptrace_event, result.message, options);
    }
    return result.pid;
}

i64 spawn_user_thread(arch::trap::TrapFrame& frame, const ThreadStart& start) {
    auto* const parent_task = current();
    if (parent_task && parent_task->process) {
        const auto* const pending = parent_task->process->child_pid_ns;
        if (pending && pending != task_pid_namespace(*parent_task)) {
            return MINIOS_SCHED_PID_INVALID_ERROR;
        }
    }
    const ForkOptions options{.pidfd = start.pidfd};
    i64 error = 0;
    auto* const child = prepare_user_child(&frame, true, start.cgroup, options, error);
    if (!child) {
        return error;
    }
    auto* const registers = reinterpret_cast<arch::trap::TrapFrame*>(child->ctx.sp);
    registers->regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER] = start.stack;
    registers->regs[arch::MINIOS_ARCH_ECALL_TLS_REGISTER] = start.tls;
    child->clear_child_tid = start.clear_tid;
    child->ns_ppid = child->leader->ns_ppid;
    ChildPublication result{start.requested_pids, &start};
    // 发布后子线程可以立即退出，不再解引用 child。
    const auto publish_error = publish_child(child, nullptr, false, proc::ptrace::MINIOS_PROC_PTRACE_EVENT_CLONE,
                                             options, start.cgroup != nullptr, result);
    if (publish_error) {
        release_thread(child);
        return publish_error;
    }
    if (parent_task && parent_task->process) {
        (void)ptrace_event_stop(*parent_task, frame, proc::ptrace::MINIOS_PROC_PTRACE_EVENT_CLONE, result.message);
    }
    return result.pid;
}

// 所有未退出的同组线程都借用原映像。先禁止新成员，再等待其栈和借用全部归还。
bool begin_exec() {
    auto* const self = current();
    auto& p = *self->process;
    {
        sync::IrqLockGuard registry(g_all_tasks_lock);
        if (p.executing || p.owner->group_exit.load() != MINIOS_SCHED_GROUP_RUNNING_STATUS) {
            return false;
        }
        p.executing = self;
        for (auto* node = g_all_tasks.next; node != &g_all_tasks; node = node->next) {
            auto* const peer = lib::container_of(node, &Task::all_link);
            if (peer == self || peer->process != &p) {
                continue;
            }
            peer->exec_canceled.store(true);
            peer->io_canceled.store(true);
            wake_up_task(peer);
        }
    }
    Task* retired = nullptr;
    for (;;) {
        const auto seen = p.version.load();
        {
            sync::IrqLockGuard registry(g_all_tasks_lock);
            auto* const owner = p.owner;
            const auto caller_is_worker = self != owner;
            const auto detached = !caller_is_worker || p.leader_done;
            if (detached && owner->workers.load() == static_cast<u32>(caller_is_worker)) {
                if (caller_is_worker) {
                    p.collected_io.add(owner->io_snapshot());
                    p.retired_usage.add(owner->resource_usage());
                    owner->all_link.unlink();
                    // The worker's former TID disappears. Transfer its
                    // reference to the retired task for release outside the lock.
                    auto* const old_tid = self->pid_identity;
                    self->pid_identity = owner->pid_identity;
                    owner->pid_identity = old_tid;
                    if (old_tid) {
                        old_tid->changes.wake_all();
                    }
                    rename_wait_owner_locked(p, owner->pid);
                    self->pid = owner->pid;
                    self->ns_pid = owner->ns_pid;
                    self->ns_ppid = owner->ns_ppid;
                    self->ppid = owner->ppid;
                    self->pid_ns = owner->pid_ns;
                    memcpy(self->pid_by_level, owner->pid_by_level, sizeof(self->pid_by_level));
                    self->member_link.unlink();
                    self->leader = nullptr;
                    self->group_exit.store(owner->group_exit.load());
                    p.owner = self;
                    p.leader_done = false;
                    retired = owner;
                }
                break;
            }
        }
        sleep_until(p.changes, [&] { return p.version.load() != seen; });
    }
    if (retired) {
        release_thread(retired);
    }
    return true;
}

void finish_exec() {
    auto& p = *current()->process;
    sync::IrqLockGuard registry(g_all_tasks_lock);
    for (auto& action : p.handlers->actions) {
        if (action.handler != MINIOS_SCHED_SIGNAL_IGNORE_HANDLER) {
            action = {};
        }
    }
    p.executing = nullptr;
    p.executed = true;
    ++p.exec_generation;
    p.exit_signal = MINIOS_SCHED_SIGNAL_CHILD_NUMBER;
    p.owner->signals->alt_stack = 0;
    p.owner->signals->alt_size = 0;
}

void terminate_group(i32 status) {
    auto& leader = current()->group_leader();
    sync::IrqLockGuard registry(g_all_tasks_lock);
    if (leader.group_exit.load() != MINIOS_SCHED_GROUP_RUNNING_STATUS) {
        return;
    }
    leader.group_exit.store(status);
    for (auto* link = g_all_tasks.next; link != &g_all_tasks; link = link->next) {
        auto* const task = lib::container_of(link, &Task::all_link);
        if (&task->group_leader() == &leader) {
            task->io_canceled.store(true);
            wake_up_task(task);
        }
    }
}

void stop_other_threads_for_coredump(Task& current, i32 status) {
    auto* const process = current.process;
    if (!process) {
        return;
    }
    auto& leader = current.group_leader();
    {
        sync::IrqLockGuard registry(g_all_tasks_lock);
        if (leader.group_exit.load() == MINIOS_SCHED_GROUP_RUNNING_STATUS) {
            leader.group_exit.store(status);
        }
        for (auto* link = g_all_tasks.next; link != &g_all_tasks; link = link->next) {
            auto* const task = lib::container_of(link, &Task::all_link);
            if (task == &current) {
                continue;
            }
            if (task->process != process) {
                continue;
            }
            task->io_canceled.store(true);
            wake_up_task(task);
        }
    }
    if (!g_sched_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }
    const auto deadline = arch::timer::ticks() + MINIOS_SCHED_COREDUMP_STOP_TIMEOUT_TICKS;
    const auto irq_was_enabled = arch::irq_enabled();
    if (!irq_was_enabled) {
        arch::enable_irq();
    }
    while (leader.active_members.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) > 1) {
        if (arch::timer::ticks() >= deadline) {
            break;
        }
        yield();
    }
    if (!irq_was_enabled) {
        arch::disable_irq();
    }
}

namespace {
constexpr i64 MINIOS_SCHED_SECCOMP_ESRCH_CODE = -3;
constexpr i64 MINIOS_SCHED_SECCOMP_EINVAL_CODE = -22;

bool seccomp_filter_is_ancestor(const proc::seccomp::Filter* ancestor, const proc::seccomp::Filter* child) {
    if (!ancestor) {
        return true;
    }
    for (auto* cursor = child; cursor; cursor = cursor->next) {
        if (cursor == ancestor) {
            return true;
        }
    }
    return false;
}

bool seccomp_thread_live(const Task& task) {
    if (task.reap_ready) {
        return false;
    }
    return task.state != TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE;
}
}  // namespace

i64 seccomp_attach_filter(Task& caller, proc::seccomp::Filter* filter, bool tsync, bool tsync_esrch) {
    if (!filter || !caller.process) {
        return MINIOS_SCHED_SECCOMP_EINVAL_CODE;
    }
    sync::IrqLockGuard registry(g_all_tasks_lock);
    sync::IrqLockGuard seccomp_guard(proc::seccomp::state_lock());
    if (caller.seccomp.mode == proc::seccomp::MINIOS_PROC_SECCOMP_MODE_STRICT) {
        return MINIOS_SCHED_SECCOMP_EINVAL_CODE;
    }
    if (caller.seccomp.filter_count >= proc::seccomp::MINIOS_PROC_SECCOMP_MAX_FILTERS) {
        return MINIOS_SCHED_SECCOMP_EINVAL_CODE;
    }
    if (tsync) {
        for (auto* node = g_all_tasks.next; node != &g_all_tasks; node = node->next) {
            auto* const task = lib::container_of(node, &Task::all_link);
            if (task == &caller) {
                continue;
            }
            if (!task->process) {
                continue;
            }
            if (task->process != caller.process) {
                continue;
            }
            if (!seccomp_thread_live(*task)) {
                continue;
            }
            if (task->seccomp.mode == proc::seccomp::MINIOS_PROC_SECCOMP_MODE_DISABLED) {
                continue;
            }
            const auto filter_mode = task->seccomp.mode == proc::seccomp::MINIOS_PROC_SECCOMP_MODE_FILTER;
            if (filter_mode && seccomp_filter_is_ancestor(task->seccomp.filter, caller.seccomp.filter)) {
                continue;
            }
            if (tsync_esrch) {
                return MINIOS_SCHED_SECCOMP_ESRCH_CODE;
            }
            const auto tid = proc::container::pid_in_namespace(*task, caller.pid_ns);
            return tid ? static_cast<i64>(tid) : MINIOS_SCHED_SECCOMP_ESRCH_CODE;
        }
    }
    auto* const previous = caller.seccomp.filter;
    filter->next = previous;
    if (previous) {
        proc::seccomp::get(previous);
    }
    caller.seccomp.filter = filter;
    caller.seccomp.mode = proc::seccomp::MINIOS_PROC_SECCOMP_MODE_FILTER;
    ++caller.seccomp.filter_count;
    if (previous) {
        proc::seccomp::put(previous);
    }
    if (!tsync) {
        return 0;
    }
    for (auto* node = g_all_tasks.next; node != &g_all_tasks; node = node->next) {
        auto* const task = lib::container_of(node, &Task::all_link);
        if (task == &caller) {
            continue;
        }
        if (!task->process) {
            continue;
        }
        if (task->process != caller.process) {
            continue;
        }
        if (!seccomp_thread_live(*task)) {
            continue;
        }
        auto* const old = task->seccomp.filter;
        proc::seccomp::get(filter);
        task->seccomp.filter = filter;
        task->seccomp.mode = proc::seccomp::MINIOS_PROC_SECCOMP_MODE_FILTER;
        task->seccomp.filter_count = caller.seccomp.filter_count;
        if (old) {
            proc::seccomp::put(old);
        }
        if (caller.no_new_privs) {
            task->no_new_privs = true;
        }
    }
    return 0;
}

#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
YieldSample take_yield_sample() {
    YieldSample result{};
    for (auto& rq : g_rqs) {
        const auto count = rq.yields.exchange(0);
        result.calls += count;
        if (count) {
            ++result.cpus;
        }
        if (count > result.peak) {
            result.peak = count;
        }
        result.steals += rq.steals.exchange(0);
        result.attempts += rq.attempts.exchange(0);
    }
    return result;
}
#endif
void yield() {
    if (!g_sched_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }
    arch::IrqGuard irq;
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    if (current()->process) {
        g_rqs[arch::current_cpu().cpu_index].yields.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
#endif
    schedule_irqoff(/*prev_stays_runnable=*/true);
}

void sleep_ticks(u64 ticks) {
    if (ticks == 0) {
        yield();
        return;
    }
    Task* self = current();
    u64 wake_at = arch::timer::ticks() + ticks;

    arch::IrqGuard irq;
    {
        sync::IrqLockGuard g(g_sleep_lock);
        self->wake_tick = wake_at;
        {
            sync::IrqLockGuard sg(self->state_lock);
            self->state = TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE;
            self->wait_channel = "sleep_ticks";
        }
        g_sleep_list.push_back(&self->sleep_link);
    }
    schedule_irqoff(/*prev_stays_runnable=*/false);
}

void sleep_on(WaitQueueHead& wq) {
    WaitEntry entry{};
    prepare_to_wait(wq, &entry);
    schedule_sleep();
    finish_wait(wq, &entry);
}

void prepare_to_wait(WaitQueueHead& wq, WaitEntry* entry) {
    Task* self = current();
    entry->task = self;
    entry->callback = nullptr;
    entry->link.init();
    sync::IrqLockGuard g(wq.lock);
    {
        sync::IrqLockGuard sg(self->state_lock);
        self->state = TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE;
        self->wait_channel = wq.name ? wq.name : "wait_queue";
    }
    wq.waiters.push_back(&entry->link);
}

void finish_wait(WaitQueueHead& wq, WaitEntry* entry) {
    Task* self = current();
    {
        sync::IrqLockGuard g(wq.lock);
        if (!entry->link.empty()) {
            entry->link.unlink();
        }
    }
    {
        sync::IrqLockGuard sg(self->state_lock);
        self->wait_channel = nullptr;
        if (self->state == TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE ||
            self->state == TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE) {
            self->state = TaskState::MINIOS_SCHED_TASK_RUNNING_STATE;
        }
    }
}

void schedule_sleep() {
    arch::IrqGuard irq;
    Task* self = current();
    bool still_sleeping = false;
    {
        sync::IrqLockGuard sg(self->state_lock);
        if (self->state == TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE) {
            still_sleeping = true;
        } else {
            self->state = TaskState::MINIOS_SCHED_TASK_RUNNING_STATE;
            self->wait_channel = nullptr;
        }
    }
    if (still_sleeping) {
        schedule_irqoff(/*prev_stays_runnable=*/false);
    }
}

void schedule_sleep_until(u64 deadline) {
    auto* const self = current();
    {
        sync::IrqLockGuard guard(g_sleep_lock);
        if (arch::timer::ticks() >= deadline) {
            return;
        }
        self->wake_tick = deadline;
        g_sleep_list.push_back(&self->sleep_link);
    }
    // A concurrent event may have set Runnable before registration.
    // schedule_sleep rechecks state without resetting it to Sleeping.
    schedule_sleep();
    sync::IrqLockGuard guard(g_sleep_lock);
    if (!self->sleep_link.empty()) {
        self->sleep_link.unlink();
    }
}

namespace {
bool wake_up_task_impl(Task* task, bool on_current_cpu) {
    if (!task) {
        return false;
    }
    bool should_enqueue = false;
    u32 target = 0;
    {
        sync::IrqLockGuard sg(task->state_lock);
        if (task->state != TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE) {
            return false;
        }
        task->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
        task->wait_channel = nullptr;
        // If `task` is still on a CPU (hasn't finished context switching out
        // yet), do NOT enqueue it here: either `schedule_sleep()` will notice
        // `Runnable` and abort sleeping, or `finish_task_switch()` will enqueue
        // it exactly once!
        if (!task->on_cpu.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) && !task->on_rq) {
            task->on_rq = true;
            if (!task->psi_ready_since_us) {
                task->psi_ready_since_us = arch::timer::microseconds();
            }
            should_enqueue = true;
            if (on_current_cpu) {
                target = static_cast<u32>(arch::current_cpu().cpu_index);
                task->last_cpu = target;
            }
        }
    }
    if (should_enqueue) {
        if (!on_current_cpu || !task->cpu_allowed(target)) {
            target = select_cpu(*task, static_cast<i32>(task->last_cpu));
        }
        arch::IrqGuard irq;
        queue_on_cpu(task, target);
    }
    return true;
}
}  // namespace

bool wake_up_task(Task* task) {
    return wake_up_task_impl(task, false);
}

bool wake_up_task_on_current_cpu(Task* task) {
    return wake_up_task_impl(task, true);
}

namespace {
[[noreturn]] void exit_current_impl(i32 exit_code, bool terminate_process) {
    Task* self = current();
    if (self->mm && self->mm->linux_abi) {
        if (terminate_process && exit_code < 0) {
            terminate_group(exit_code);
        }
        ptrace_exit_event(*self, exit_code);
        complete_vfork(*self);
        if (self->clear_child_tid) {
            proc::linux_abi::clear_tid(self->clear_child_tid);
        }
        proc::linux_abi::release_pipe_page();
        auto& leader = self->group_leader();
        const auto members = leader.active_members.fetch_sub(1);
        if (members == 1) {
            mm::mm_leave_process(*self->mm);
            proc::linux_abi::detail::release_process_locks(self->process);
            proc::linux_abi::detail::release_process_sysvipc(self->process);
            proc::linux_abi::detail::release_process_timers(self->process);
            fs::fd_table_put(leader.exchange_fd_table(nullptr));
        }
    }
    arch::disable_irq();
    self->exit_code = exit_code;
    {
        sync::IrqLockGuard sg(self->state_lock);
        self->wait_channel = nullptr;
        self->state = TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE;
    }
    schedule_irqoff(/*prev_stays_runnable=*/false);
    KPANIC("Zombie task unexpectedly resumed!");
}
}  // namespace

[[noreturn]] void exit_current(i32 exit_code) {
    exit_current_impl(exit_code, true);
}

[[noreturn]] void exit_current_thread(i32 exit_code) {
    exit_current_impl(exit_code, false);
}

static bool matches_child(const Task& parent, const Task& task, u32 requested) {
    if (task.process && task.process->adopted) {
        return false;
    }
    if (task.leader || &task == &parent) {
        return false;
    }
    if (parent.is_user || parent.pid_ns) {
        if (task.ppid != parent.pid) {
            return false;
        }
    }
    if (parent.pid_ns && task.pid_ns != parent.pid_ns) {
        return false;
    }
    const auto pid = parent.pid_ns ? task.ns_pid : task.pid;
    return !requested || pid == requested;
}

void detail::reap_child(Task* target) {
    if (target->ptrace_worker_zombie) {
        put_traced_worker(target);
        return;
    }
    if (target->pid_identity) {
        target->pid_identity->changes.wake_all();
        PidIdentity::put(target->pid_identity);
    }
    delete target->signals;
    proc::seccomp::put(target->seccomp.filter);
    target->seccomp.filter = nullptr;
    proc::userns::put(target->credentials.user_ns);
    if (target->process) {
        proc::container::put_pid_ns(target->process->child_pid_ns);
    }
    delete target->process;
    fs::close(target->command_output);
    fs::fd_table_put(target->fd_table);
    target->fd_table = nullptr;
    if (target->mm) {
        mm::mm_put(target->mm);
    }
    if (target->kstack_base) {
        mm::buddy::free_pages(target->kstack_base, MINIOS_SCHED_STACK_PAGE_ORDER);
    }
    proc::container::detach(*target);
    delete target;
}

i64 wait_child(u32 pid, bool nonblocking, i32& status) {
    auto* const self = current();
    const auto& parent = self->group_leader();
    for (;;) {
        const auto observed = g_child_events.load();
        Task* target = nullptr;
        bool found = false;
        {
            sync::IrqLockGuard registry(g_all_tasks_lock);
            for (auto* link = g_all_tasks.next; link != &g_all_tasks; link = link->next) {
                auto* const task = lib::container_of(link, &Task::all_link);
                if (!matches_child(parent, *task, pid)) {
                    continue;
                }
                found = true;
                sync::IrqLockGuard state(task->state_lock);
                if (task->state != TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
                    continue;
                }
                if (!task->reap_ready) {
                    continue;
                }
                target = task;
                target->all_link.unlink();
                break;
            }
        }
        if (!found) {
            return -1;
        }
        if (target) {
            const auto id = parent.pid_ns ? target->ns_pid : target->pid;
            const auto group_code = target->group_exit.load();
            status = group_code == MINIOS_SCHED_GROUP_RUNNING_STATUS ? target->exit_code : group_code;
            detail::reap_child(target);
            return id;
        }
        if (nonblocking) {
            return 0;
        }
        sleep_until(g_child_wait, [&] { return g_child_events.load() != observed || self->io_canceled.load(); });
        if (self->io_canceled.load()) {
            return -4;
        }
    }
}

i32 wait_pid(u32 pid) {
    if (!pid) {
        return -1;
    }
    i32 status = 0;
    const auto result = wait_child(pid, false, status);
    return result < 0 ? -1 : status;
}

i64 wait_spawned_task(u32 pid, bool nonblocking, i32& status) {
    auto* const self = current();
    for (;;) {
        const auto observed = g_child_events.load();
        Task* target = nullptr;
        bool found = false;
        {
            sync::IrqLockGuard registry(g_all_tasks_lock);
            for (auto* link = g_all_tasks.next; link != &g_all_tasks; link = link->next) {
                auto* const task = lib::container_of(link, &Task::all_link);
                if (task->pid != pid) {
                    continue;
                }
                if (!task->process) {
                    continue;
                }
                if (task->leader) {
                    continue;
                }
                found = true;
                sync::IrqLockGuard state(task->state_lock);
                if (task->state != TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE) {
                    continue;
                }
                if (!task->reap_ready) {
                    continue;
                }
                target = task;
                target->all_link.unlink();
                break;
            }
        }
        if (!found) {
            return -1;
        }
        if (target) {
            const auto group_code = target->group_exit.load();
            status = group_code == MINIOS_SCHED_GROUP_RUNNING_STATUS ? target->exit_code : group_code;
            detail::reap_child(target);
            return static_cast<i64>(pid);
        }
        if (nonblocking) {
            return 0;
        }
        sleep_until(g_child_wait, [&] { return g_child_events.load() != observed || self->io_canceled.load(); });
        if (self->io_canceled.load()) {
            return -4;
        }
    }
}

void on_timer_tick() {
    if (!g_sched_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }

    // 1. Wake any sleeping tasks whose deadline has elapsed
    u64 now_ticks = arch::timer::ticks();
    constexpr usize MINIOS_SCHED_TIMER_WAKE_LIMIT = 16;
    usize nwoke = 0;
    {
        sync::IrqLockGuard g(g_sleep_lock);
        lib::ListHead* cur = g_sleep_list.next;
        while (cur != &g_sleep_list && nwoke < MINIOS_SCHED_TIMER_WAKE_LIMIT) {
            lib::ListHead* next = cur->next;
            Task* t = lib::container_of(cur, &Task::sleep_link);
            if (t->wake_tick <= now_ticks) {
                cur->unlink();
                // Finish notification under the timer lock. A second wake
                // cannot race cancellation or spill into a subsequent wait.
                wake_up_task(t);
                ++nwoke;
            }
            cur = next;
        }
    }

    proc::linux_abi::detail::timer_tick();

    // 2. Account vruntime & trigger preemption if slice expired
    arch::PerCpu& pcpu = arch::current_cpu();
    if (pcpu.cpu_index == 0) {
        drivers::random::tick(now_ticks);
        fs::cgroup_pressure_tick();
    }
    Task* cur = static_cast<Task*>(pcpu.current_task);
    if (cur && !cur->is_idle) {
        const auto* const frame = cur->active_frame;
        const auto user = frame && !(frame->sstatus & arch::MINIOS_ARCH_SSTATUS_SPP_MASK);
        {
            sync::IrqLockGuard membership(cur->cgroup_membership_lock);
            auto* const owner = cur->cgroup ? cur->cgroup : proc::container::root_cgroup();
            const auto delay = owner->charge_tick(now_ticks, user);
            if (delay) {
                pcpu.need_resched = true;
            }
        }
        auto& ticks = user ? cur->user_ticks : cur->system_ticks;
        ticks.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        if (cur->process) {
            cur->process->cpu_ticks.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
        cur->vruntime += detail::virtual_delta(1, cur->weight.load());
        if (cur->slice_remaining > 0) {
            --cur->slice_remaining;
        }
        if (cur->slice_remaining == 0) {
            pcpu.need_resched = true;
        }
    } else if (cur && cur->is_idle) {
        pcpu.need_resched = true;
    }
}

void preempt_schedule() {
    if (!g_sched_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }
    arch::PerCpu& pcpu = arch::current_cpu();
    if (!pcpu.need_resched) {
        return;
    }
    arch::IrqGuard irq;
    schedule_irqoff(/*prev_stays_runnable=*/true);
}

u64 total_tasks() {
    u64 count = 0;
    sync::IrqLockGuard g(g_all_tasks_lock);
    for (lib::ListHead* cur = g_all_tasks.next; cur != &g_all_tasks; cur = cur->next) {
        ++count;
    }
    return count;
}

u64 total_switches() {
    u64 sum = 0;
    u32 n = arch::smp::online_cpus();
    for (u32 c = 0; c < n; ++c) {
        sum += g_rqs[c].switches.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
    return sum;
}

void dump_ps() {
    fs::output::print("  PID  PPID  CPU  STATE     WEIGHT  TICKS  NAME\n");
    sync::IrqLockGuard g(g_all_tasks_lock);
    for (lib::ListHead* cur = g_all_tasks.next; cur != &g_all_tasks; cur = cur->next) {
        Task* t = lib::container_of(cur, &Task::all_link);
        const auto* const viewer = current();
        const auto* const viewer_ns = viewer ? viewer->pid_ns : nullptr;
        const auto pid = proc::container::pid_in_namespace(*t, viewer_ns);
        if (!pid) {
            continue;
        }
        auto ppid = viewer_ns ? t->ns_ppid : t->ppid;
        if (t->process && t->process->parent) {
            ppid = proc::container::pid_in_namespace(*t->process->parent->owner, viewer_ns);
        }
        if (t->process && t->process->adopted) {
            ppid = MINIOS_SCHED_JOB_INIT_PID;
        }
        const char* st = (t->state == TaskState::MINIOS_SCHED_TASK_RUNNING_STATE)    ? "RUNNING "
                         : (t->state == TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE) ? "RUNNABLE"
                         : (t->state == TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE) ? "SLEEPING"
                                                                                     : "ZOMBIE  ";
        char name[MINIOS_SCHED_TASK_NAME_BYTES]{};
        (void)t->snapshot_name(name, sizeof(name));
        fs::output::print("  %3u  %4u  %3u  %s  %6lu  %5lu  %s\n", pid, ppid, t->last_cpu, st, t->weight.load(),
                          t->runtime_ticks(), name);
    }
}

namespace {
bool freeze_requested(const proc::Cgroup* group) {
    // The immutable chain is pinned even during removal. A task's membership
    // lock protects the first pointer against concurrent migration.
    for (auto* cursor = group; cursor; cursor = cursor->memory_parent) {
        if (cursor->freeze_request.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return true;
        }
    }
    return false;
}

CgroupEvents activity_locked(const proc::Cgroup& group) {
    const auto parked = group.live_users == group.parked_users;
    return {group.live_users != 0, parked && freeze_requested(&group), group.event_version.load()};
}

void publish_activity_locked(proc::Cgroup& group) {
    if (!group.event_observers || group.events_revoked.load()) {
        return;
    }
    const auto events = activity_locked(group);
    if (group.published_populated == events.populated && group.published_frozen == events.frozen) {
        return;
    }
    group.published_populated = events.populated;
    group.published_frozen = events.frozen;
    group.event_version.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    if (group.event_pending_link.empty()) {
        proc::container::get_cgroup(&group);
        g_activity_pending.push_back(&group.event_pending_link);
    }
}

void notify_activity() {
    for (;;) {
        proc::Cgroup* group = nullptr;
        {
            sync::IrqLockGuard guard(g_activity_lock);
            auto* const link = g_activity_pending.pop_front();
            if (!link) {
                return;
            }
            group = lib::container_of(link, &proc::Cgroup::event_pending_link);
        }
        group->event_waiters.wake_all();
        proc::container::destroy_cgroup(group);
    }
}

void adjust_path_locked(proc::Cgroup* group, bool adding, bool live, bool parked) {
    for (auto* cursor = group; cursor; cursor = cursor->memory_parent) {
        if (adding) {
            cursor->live_users += live;
            cursor->parked_users += parked;
        } else {
            KASSERT(cursor->live_users >= live && cursor->parked_users >= parked, "unbalanced cgroup activity");
            cursor->live_users -= live;
            cursor->parked_users -= parked;
        }
        KASSERT(cursor->parked_users <= cursor->live_users, "invalid cgroup freeze count");
    }
}

void publish_path_locked(proc::Cgroup* group) {
    for (auto* cursor = group; cursor; cursor = cursor->memory_parent) {
        publish_activity_locked(*cursor);
    }
}

proc::Cgroup* activity_group(proc::Cgroup* group) {
    return group ? group : proc::container::root_cgroup();
}

bool change_live_user(Task& task, bool live) {
    if (!task.is_user) {
        return false;
    }
    sync::IrqLockGuard membership(task.cgroup_membership_lock);
    if (task.counted_in_subtree == live) {
        return false;
    }
    sync::IrqLockGuard guard(g_activity_lock);
    task.counted_in_subtree = live;
    auto* const group = activity_group(task.cgroup);
    adjust_path_locked(group, live, true, task.at_freeze_point);
    publish_path_locked(group);
    return !g_activity_pending.empty();
}

// Return true while the task must remain parked. A freezable sleep is
// already a freeze point even if no ancestor has requested a freeze yet.
bool update_freeze_point(Task& task, bool sleeping) {
    bool parked = false;
    bool changed = false;
    {
        sync::IrqLockGuard membership(task.cgroup_membership_lock);
        const auto running = !sleeping && !task.at_freeze_point;
        if (running && !freeze_requested(task.cgroup)) {
            return false;
        }
        sync::IrqLockGuard guard(g_activity_lock);
        const auto leaving = task.io_canceled.load() || task.oom_killed.load();
        parked = sleeping || (!leaving && freeze_requested(task.cgroup));
        if (parked == task.at_freeze_point) {
            return parked;
        }
        task.at_freeze_point = parked;
        if (task.counted_in_subtree) {
            auto* const group = activity_group(task.cgroup);
            adjust_path_locked(group, parked, false, true);
            publish_path_locked(group);
            changed = !g_activity_pending.empty();
        }
    }
    if (changed) {
        notify_activity();
    }
    return parked;
}
}  // namespace

void move_cgroup_membership(Task& task, proc::Cgroup* target, proc::Cgroup* allocation) {
    bool changed = false;
    {
        sync::IrqLockGuard membership(task.cgroup_membership_lock);
        auto* const old = activity_group(task.cgroup);
        task.cgroup = target;
        task.allocation_group = allocation;
        if (!task.counted_in_subtree) {
            return;
        }
        sync::IrqLockGuard guard(g_activity_lock);
        auto* const next = activity_group(target);
        // Evaluate common ancestors only after both paths have changed.
        adjust_path_locked(old, false, true, task.at_freeze_point);
        adjust_path_locked(next, true, true, task.at_freeze_point);
        publish_path_locked(old);
        publish_path_locked(next);
        changed = !g_activity_pending.empty();
    }
    if (changed) {
        notify_activity();
    }
}

FreezableWait::FreezableWait() {
    auto& task = *current();
    if (task.is_user) {
        (void)update_freeze_point(task, true);
    }
}

FreezableWait::~FreezableWait() {
    wait_for_cgroup_thaw();
}

void wait_for_cgroup_thaw() {
    auto& task = *current();
    if (!task.is_user) {
        return;
    }
    sleep_until(g_cgroup_freeze_wait, [&] { return !update_freeze_point(task, false); });
}

void set_cgroup_freeze(proc::Cgroup& group, bool frozen) {
    if (&group == proc::container::root_cgroup()) {
        return;
    }
    {
        sync::IrqLockGuard guard(g_activity_lock);
        if (group.events_revoked.load() || group.freeze_request.exchange(frozen) == frozen) {
            return;
        }
        // Empty descendants inherit requests too. Only groups with open
        // descriptions need a new generation or a wakeup.
        for (auto* link = g_activity_watches.next; link != &g_activity_watches; link = link->next) {
            publish_activity_locked(*lib::container_of(link, &proc::Cgroup::event_watch_link));
        }
    }
    notify_activity();
    if (!frozen) {
        wake_cgroup_freeze_waiters();
    }
}

void wake_cgroup_freeze_waiters() {
    g_cgroup_freeze_wait.wake_all();
}

namespace {
bool task_in_cgroup_tree(const Task& task, const proc::Cgroup* group) {
    const auto* cursor = task.cgroup;
    usize depth = 0;
    while (cursor && depth <= proc::MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT) {
        if (cursor == group) {
            return true;
        }
        cursor = cursor->parent;
        ++depth;
    }
    return false;
}
}  // namespace

CgroupEvents cgroup_events(const proc::Cgroup& group) {
    sync::IrqLockGuard guard(g_activity_lock);
    return activity_locked(group);
}

bool watch_cgroup_events(proc::Cgroup& group, u64& version) {
    sync::IrqLockGuard guard(g_activity_lock);
    if (group.events_revoked.load()) {
        return false;
    }
    const auto events = activity_locked(group);
    if (!group.event_observers) {
        group.published_populated = events.populated;
        group.published_frozen = events.frozen;
        g_activity_watches.push_back(&group.event_watch_link);
    }
    ++group.event_observers;
    version = events.version;
    return true;
}

void unwatch_cgroup_events(proc::Cgroup& group) {
    sync::IrqLockGuard guard(g_activity_lock);
    KASSERT(group.event_observers, "unbalanced cgroup event watch");
    --group.event_observers;
    if (!group.event_observers) {
        group.event_watch_link.unlink();
    }
}

void revoke_cgroup_events(proc::Cgroup& group) {
    {
        sync::IrqLockGuard guard(g_activity_lock);
        group.events_revoked.store(true);
        group.event_watch_link.unlink();
    }
    group.event_waiters.wake_all();
}

u64 kill_cgroup_tasks(const proc::Cgroup* group) {
    if (!group) {
        return 0;
    }
    u64 killed = 0;
    sync::IrqLockGuard registry(g_all_tasks_lock);
    for (auto* cur = g_all_tasks.next; cur != &g_all_tasks; cur = cur->next) {
        auto* const task = lib::container_of(cur, &Task::all_link);
        if (!task->process || !task->process->owner) {
            continue;
        }
        if (task->process->owner->reap_ready) {
            continue;
        }
        if (!task_in_cgroup_tree(*task, group)) {
            continue;
        }
        queue_signal_locked(*task->process, MINIOS_SCHED_SIGNAL_KILL_NUMBER, MINIOS_SCHED_SIGNAL_KERNEL_CODE, 0, 0);
        ++killed;
    }
    return killed;
}

void for_each_task(void (*fn)(Task* task, void* ctx), void* ctx, void (*finish)(void*)) {
    if (!fn) {
        return;
    }
    sync::IrqLockGuard g(g_all_tasks_lock);
    for (lib::ListHead* cur = g_all_tasks.next; cur != &g_all_tasks; cur = cur->next) {
        Task* t = lib::container_of(cur, &Task::all_link);
        fn(t, ctx);
    }
    if (finish) {
        finish(ctx);
    }
}

void for_each_group_member(u32 tid, void (*fn)(Task*, void*), void* context) {
    if (!tid || !fn) {
        return;
    }
    const auto* const viewer = current();
    const auto* const ns = viewer ? viewer->pid_ns : nullptr;
    sync::IrqLockGuard registry(g_all_tasks_lock);
    for (auto* node = g_all_tasks.next; node != &g_all_tasks; node = node->next) {
        auto* const task = lib::container_of(node, &Task::all_link);
        if (proc::container::pid_in_namespace(*task, ns) != tid) {
            continue;
        }
        auto& leader = task->group_leader();
        fn(&leader, context);
        if (!leader.process) {
            return;
        }
        auto& members = leader.process->members;
        for (auto* link = members.next; link != &members; link = link->next) {
            fn(lib::container_of(link, &Task::member_link), context);
        }
        return;
    }
}

}  // namespace sched
