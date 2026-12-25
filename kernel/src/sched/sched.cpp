#include <arch/address.hpp>
#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <sched/sched.hpp>
#include <sync/pi_mutex.hpp>
#include <sync/rcu.hpp>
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
    lib::ListHead runnable;
    Task* idle_task = nullptr;
    Task* prev_to_finish = nullptr;
    u64 nr_running = 0;
    u64 min_vruntime = 0;
    u64 switches = 0;
};

RunQueue g_rqs[arch::MINIOS_ARCH_SMP_CPU_LIMIT];
Task g_boot_tasks[arch::MINIOS_ARCH_SMP_CPU_LIMIT];  // PID 1 (init) on boot hart + idle tasks on
                                                     // secondary harts

sync::IrqSpinLock g_all_tasks_lock;
lib::ListHead g_all_tasks;

sync::IrqSpinLock g_sleep_lock;
lib::ListHead g_sleep_list;

lib::Atomic<u32> g_next_pid{1};
lib::Atomic<bool> g_sched_ready{false};
lib::Atomic<u32> g_secondaries_in_sched{0};

void copy_name(char dst[32], const char* src) {
    usize i = 0;
    while (i < 31 && src && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

// Compute virtual time delta scaled by weight (EEVDF / CFS core formula)
inline u64 calc_vdelta(u64 real_ticks, u64 weight) {
    if (weight == 0) {
        weight = MINIOS_SCHED_TASK_NICE0_WEIGHT;
    }
    return (real_ticks * 1024ULL * MINIOS_SCHED_TASK_NICE0_WEIGHT) / weight;
}

void enqueue_locked(RunQueue& rq, Task* task) {
    if (task->vruntime < rq.min_vruntime) {
        task->vruntime = rq.min_vruntime;
    }
    task->vdeadline = task->vruntime + calc_vdelta(task->slice_ticks, task->weight);
    task->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    rq.runnable.push_back(&task->rq_link);
    ++rq.nr_running;
}

// Pick eligible task with earliest virtual deadline (Linux 6.6+ EEVDF:
// compute weighted avg_vruntime -> entity_eligible(lag >= 0) -> min vdeadline)
Task* pick_next_eevdf_locked(RunQueue& rq) {
    if (rq.runnable.empty()) {
        return nullptr;
    }

    // 1. Find minimum vruntime & weighted sum to compute EEVDF avg_vruntime
    u64 min_vr = ~0ULL;
    for (lib::ListHead* cur = rq.runnable.next; cur != &rq.runnable; cur = cur->next) {
        Task* t = lib::container_of(cur, &Task::rq_link);
        if (t->vruntime < min_vr) {
            min_vr = t->vruntime;
        }
    }
    if (min_vr > rq.min_vruntime) {
        rq.min_vruntime = min_vr;
    }

    u64 weighted_delta_sum = 0;
    u64 total_weight = 0;
    for (lib::ListHead* cur = rq.runnable.next; cur != &rq.runnable; cur = cur->next) {
        Task* t = lib::container_of(cur, &Task::rq_link);
        u64 w = t->weight ? t->weight : MINIOS_SCHED_TASK_NICE0_WEIGHT;
        weighted_delta_sum += (t->vruntime - min_vr) * w;
        total_weight += w;
    }
    u64 avg_vruntime = min_vr + (total_weight > 0 ? (weighted_delta_sum / total_weight) : 0);

    // 2. Pick eligible task (lag = avg_vruntime - vruntime >= 0) with earliest
    // virtual deadline!
    Task* best = nullptr;
    for (lib::ListHead* cur = rq.runnable.next; cur != &rq.runnable; cur = cur->next) {
        Task* t = lib::container_of(cur, &Task::rq_link);
        bool eligible = (t->vruntime <= avg_vruntime);
        if (eligible) {
            if (!best || t->vdeadline < best->vdeadline) {
                best = t;
            }
        }
    }

    // Fallback: pick task with smallest vruntime
    if (!best) {
        for (lib::ListHead* cur = rq.runnable.next; cur != &rq.runnable; cur = cur->next) {
            Task* t = lib::container_of(cur, &Task::rq_link);
            if (!best || t->vruntime < best->vruntime) {
                best = t;
            }
        }
    }

    if (best) {
        best->rq_link.unlink();
        --rq.nr_running;
    }
    return best;
}

// Cross-CPU work stealing: if local RQ is empty, try stealing 1 task from the
// busiest peer CPU
Task* try_steal_task(u32 self_cpu) {
    u32 ncpus = arch::smp::online_cpus();
    if (ncpus <= 1) {
        return nullptr;
    }

    u32 busiest = self_cpu;
    u64 max_nr = 0;
    for (u32 c = 0; c < ncpus; ++c) {
        if (c == self_cpu || !arch::smp::is_online(c)) {
            continue;
        }
        u64 nr = g_rqs[c].nr_running;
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
    Task* stolen = nullptr;
    if (!peer.runnable.empty()) {
        // Steal from the back to preserve hot-cache tasks on peer
        lib::ListHead* node = peer.runnable.prev;
        stolen = lib::container_of(node, &Task::rq_link);
        stolen->rq_link.unlink();
        --peer.nr_running;
        stolen->last_cpu = self_cpu;
    }
    peer.lock.unlock();
    return stolen;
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
        {
            sync::IrqLockGuard g(prev->state_lock);
            prev->on_cpu.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
            if (prev->state == TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE && !prev->is_idle && !prev->on_rq) {
                prev->on_rq = true;
                need_enqueue = true;
            }
        }
        if (need_enqueue) {
            rq.lock.lock();
            enqueue_locked(rq, prev);
            rq.lock.unlock();
        }
    }

    sync::rcu::note_quiescent_state();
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

    rq.lock.lock();
    Task* next = pick_next_eevdf_locked(rq);
    rq.lock.unlock();

    if (!next) {
        next = try_steal_task(cpu);
    }
    if (!next) {
        // Stay on prev if it's still runnable (or was just woken up!) and not
        // idle
        bool keep_prev = false;
        if (!prev->is_idle) {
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
        next = rq.idle_task;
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

    {
        sync::IrqLockGuard g(next->state_lock);
        next->on_rq = false;
        next->on_cpu.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        next->state = TaskState::MINIOS_SCHED_TASK_RUNNING_STATE;
    }
    next->last_cpu = cpu;
    next->slice_remaining = next->slice_ticks;

    pcpu.current_task = next;
    pcpu.kernel_sp = next->kstack_top;
    rq.prev_to_finish = prev;
    ++rq.switches;

    // Switch address space if moving between kernel/user tasks & record
    // mm_cpumask
    if (next->mm != nullptr) {
        next->mm->cpu_mask.fetch_or(1ULL << cpu, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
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
        arch::enable_irq();
        sync::rcu::note_quiescent_state();
        arch::wfi();
    }
}

}  // namespace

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

void WaitQueueHead::wake_one(u32 events) {
    Task* to_wake = nullptr;
    {
        sync::IrqLockGuard g(this->lock);
        if (!this->waiters.empty()) {
            lib::ListHead* node = this->waiters.next;
            WaitEntry* entry = lib::container_of(node, &WaitEntry::link);
            if (entry->callback != nullptr) {
                // Invoke callback while holding wq.lock (like Linux
                // __wake_up_common) so concurrent WaitQueueHead::remove()
                // cannot free the entry mid-callback!
                entry->callback(entry, events);
            } else {
                node->unlink();
                to_wake = entry->task;
            }
        }
    }
    if (to_wake != nullptr) {
        wake_up_task(to_wake);
    }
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
            entry->link.unlink();
            wake_up_task(entry->task);
        }
    }
}

// ---------------------------------------------------------------------------
// Public Scheduler API
// ---------------------------------------------------------------------------

void init() {
    g_all_tasks.init();
    g_sleep_list.init();

    for (usize c = 0; c < arch::MINIOS_ARCH_SMP_CPU_LIMIT; ++c) {
        g_rqs[c].runnable.init();
        g_rqs[c].idle_task = nullptr;
        g_rqs[c].prev_to_finish = nullptr;
        g_rqs[c].nr_running = 0;
        g_rqs[c].min_vruntime = 0;
        g_rqs[c].switches = 0;
    }

    arch::PerCpu& pcpu = arch::current_cpu();
    u32 boot_cpu = static_cast<u32>(pcpu.cpu_index);

    // Wrap the boot hart's execution context as PID 1 ("init")
    Task* init_task = &g_boot_tasks[boot_cpu];
    init_task->pid = g_next_pid.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);  // PID 1
    init_task->ppid = 0;
    copy_name(init_task->name, "init");
    init_task->state = TaskState::MINIOS_SCHED_TASK_RUNNING_STATE;
    init_task->is_idle = false;
    init_task->last_cpu = boot_cpu;
    init_task->weight = MINIOS_SCHED_TASK_NICE0_WEIGHT;
    init_task->kstack_top = pcpu.boot_stack_top;
    init_task->on_cpu.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    init_task->rq_link.init();
    init_task->all_link.init();
    init_task->sleep_link.init();

    // Also create a dedicated idle task for the boot CPU (with its own kernel
    // stack)
    Task* boot_idle = new Task();
    boot_idle->pid = 0;
    copy_name(boot_idle->name, "idle/boot");
    boot_idle->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    boot_idle->is_idle = true;
    boot_idle->last_cpu = boot_cpu;
    boot_idle->kstack_base = mm::buddy::alloc_pages(MINIOS_SCHED_STACK_PAGE_ORDER, /*zeroed=*/true);
    boot_idle->kstack_top = arch::direct_address(boot_idle->kstack_base) + MINIOS_SCHED_STACK_SIZE_BYTES;
    boot_idle->entry_fn = [](void*) {
        for (;;) {
            arch::wfi();
            yield();
        }
    };
    boot_idle->ctx.ra = reinterpret_cast<u64>(&kthread_trampoline);
    boot_idle->ctx.sp = boot_idle->kstack_top;
    boot_idle->ctx.s0 = reinterpret_cast<u64>(boot_idle);

    g_rqs[boot_cpu].idle_task = boot_idle;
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

Task* current() {
    return static_cast<Task*>(arch::current_cpu().current_task);
}

void enqueue_task(Task* task, i32 preferred_cpu) {
    u32 ncpus = arch::smp::online_cpus();
    u32 target = 0;

    if (preferred_cpu >= 0 && static_cast<u32>(preferred_cpu) < ncpus &&
        arch::smp::is_online(static_cast<u32>(preferred_cpu))) {
        target = static_cast<u32>(preferred_cpu);
    } else {
        // Least-loaded CPU selection
        u64 best_load = ~0ULL;
        for (u32 c = 0; c < ncpus; ++c) {
            if (!arch::smp::is_online(c)) {
                continue;
            }
            u64 load = g_rqs[c].nr_running;
            if (load < best_load) {
                best_load = load;
                target = c;
            }
        }
    }

    task->last_cpu = target;
    {
        sync::IrqLockGuard g(task->state_lock);
        task->on_rq = true;
    }
    {
        arch::IrqGuard irq;
        g_rqs[target].lock.lock();
        enqueue_locked(g_rqs[target], task);
        g_rqs[target].lock.unlock();
    }

    // Wake target CPU immediately via IPI if it's another core (might be parked
    // in `wfi`)
    if (target != arch::current_cpu().cpu_index) {
        arch::smp::send_ipi(target);
    }
}

Task* kthread_create(const char* name, ThreadEntryFn fn, void* arg, u64 weight) {
    auto* task = new Task();
    KASSERT(task != nullptr, "kthread_create OOM");

    task->pid = g_next_pid.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    task->ppid = current() ? current()->pid : 0;
    copy_name(task->name, name);
    task->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    task->base_weight = weight;
    task->weight = weight;
    task->slice_ticks = MINIOS_SCHED_TASK_SLICE_TICKS;
    task->slice_remaining = MINIOS_SCHED_TASK_SLICE_TICKS;
    task->entry_fn = fn;
    task->entry_arg = arg;

    task->kstack_base = mm::buddy::alloc_pages(MINIOS_SCHED_STACK_PAGE_ORDER, /*zeroed=*/true);
    KASSERT(task->kstack_base != 0, "kthread_create stack OOM");
    task->kstack_top = arch::direct_address(task->kstack_base) + MINIOS_SCHED_STACK_SIZE_BYTES;

    task->ctx.ra = reinterpret_cast<u64>(&kthread_trampoline);
    task->ctx.sp = task->kstack_top;
    task->ctx.s0 = reinterpret_cast<u64>(task);  // Passed to kthread_start_wrapper(Task*)

    task->rq_link.init();
    task->all_link.init();
    task->sleep_link.init();

    {
        sync::IrqLockGuard g(g_all_tasks_lock);
        g_all_tasks.push_back(&task->all_link);
    }

    enqueue_task(task);
    return task;
}

Task* spawn_user_task(const char* name, mm::MmStruct* mm, vaddr_t entry_pc, vaddr_t user_sp) {
    auto* task = new Task();
    KASSERT(task != nullptr, "spawn_user_task OOM");

    task->pid = g_next_pid.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    task->ppid = current() ? current()->pid : 0;
    copy_name(task->name, name);
    task->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    task->is_user = true;
    task->weight = MINIOS_SCHED_TASK_NICE0_WEIGHT;
    task->slice_ticks = MINIOS_SCHED_TASK_SLICE_TICKS;
    task->slice_remaining = MINIOS_SCHED_TASK_SLICE_TICKS;
    task->mm = mm;

    task->kstack_base = mm::buddy::alloc_pages(MINIOS_SCHED_STACK_PAGE_ORDER, /*zeroed=*/true);
    KASSERT(task->kstack_base != 0, "spawn_user_task stack OOM");
    task->kstack_top = arch::direct_address(task->kstack_base) + MINIOS_SCHED_STACK_SIZE_BYTES;

    // Place initial U-Mode TrapFrame at the top of the task's kernel stack
    auto* tf = reinterpret_cast<arch::trap::TrapFrame*>(task->kstack_top - sizeof(arch::trap::TrapFrame));
    memset(tf, 0, sizeof(*tf));
    tf->regs[2] = user_sp;                              // U-Mode stack pointer
    tf->sepc = entry_pc;                                // ELF entry point
    tf->sstatus = arch::MINIOS_ARCH_SSTATUS_SPIE_MASK;  // SPP=0 (U-Mode), SPIE=1 (IRQs enabled on sret)

    task->ctx.ra = reinterpret_cast<u64>(&ret_from_fork_trampoline);
    task->ctx.sp = reinterpret_cast<u64>(tf);

    task->rq_link.init();
    task->all_link.init();
    task->sleep_link.init();

    {
        sync::IrqLockGuard g(g_all_tasks_lock);
        g_all_tasks.push_back(&task->all_link);
    }

    enqueue_task(task);
    return task;
}

Task* fork_current_task(const arch::trap::TrapFrame* parent_tf) {
    Task* parent = current();
    if (!parent || !parent->mm) {
        return nullptr;
    }

    mm::MmStruct* child_mm = mm::mm_clone_cow(parent->mm);
    if (!child_mm) {
        return nullptr;
    }

    auto* child = new Task();
    if (!child) {
        mm::mm_destroy(child_mm);
        return nullptr;
    }

    child->pid = g_next_pid.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    child->ppid = parent->pid;
    copy_name(child->name, parent->name);
    child->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    child->is_user = true;
    child->weight = parent->weight;
    child->slice_ticks = parent->slice_ticks;
    child->slice_remaining = parent->slice_ticks;
    child->mm = child_mm;
    if (parent->fd_table != nullptr) {
        child->fd_table = parent->fd_table->clone();
    }

    child->kstack_base = mm::buddy::alloc_pages(MINIOS_SCHED_STACK_PAGE_ORDER, /*zeroed=*/true);
    if (child->kstack_base == 0) {
        mm::mm_destroy(child_mm);
        delete child;
        return nullptr;
    }
    child->kstack_top = arch::direct_address(child->kstack_base) + MINIOS_SCHED_STACK_SIZE_BYTES;

    // Duplicate parent's TrapFrame; fork() returns 0 in child (a0 = regs[10] =
    // 0)
    auto* child_tf = reinterpret_cast<arch::trap::TrapFrame*>(child->kstack_top - sizeof(arch::trap::TrapFrame));
    memcpy(child_tf, parent_tf, sizeof(*child_tf));
    child_tf->regs[10] = 0;  // Child return value = 0

    child->ctx.ra = reinterpret_cast<u64>(&ret_from_fork_trampoline);
    child->ctx.sp = reinterpret_cast<u64>(child_tf);

    child->rq_link.init();
    child->all_link.init();
    child->sleep_link.init();

    {
        sync::IrqLockGuard g(g_all_tasks_lock);
        g_all_tasks.push_back(&child->all_link);
    }

    enqueue_task(child);
    return child;
}

void yield() {
    if (!g_sched_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }
    arch::IrqGuard irq;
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
        }
    }
    if (still_sleeping) {
        schedule_irqoff(/*prev_stays_runnable=*/false);
    }
}

void wake_up_task(Task* task) {
    if (!task) {
        return;
    }
    bool should_enqueue = false;
    {
        sync::IrqLockGuard sg(task->state_lock);
        if (task->state != TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE) {
            return;
        }
        task->state = TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
        // If `task` is still on a CPU (hasn't finished context switching out
        // yet), do NOT enqueue it here: either `schedule_sleep()` will notice
        // `Runnable` and abort sleeping, or `finish_task_switch()` will enqueue
        // it exactly once!
        if (!task->on_cpu.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) && !task->on_rq) {
            task->on_rq = true;
            should_enqueue = true;
        }
    }
    if (should_enqueue) {
        u32 target = task->last_cpu;
        u32 ncpus = arch::smp::online_cpus();
        if (target >= ncpus || !arch::smp::is_online(target)) {
            target = 0;
        }
        {
            arch::IrqGuard irq;
            g_rqs[target].lock.lock();
            enqueue_locked(g_rqs[target], task);
            g_rqs[target].lock.unlock();
        }
        if (target != arch::current_cpu().cpu_index) {
            arch::smp::send_ipi(target);
        }
    }
}

[[noreturn]] void exit_current(i32 exit_code) {
    Task* self = current();
    arch::disable_irq();
    self->exit_code = exit_code;
    {
        sync::IrqLockGuard sg(self->state_lock);
        self->state = TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE;
    }
    schedule_irqoff(/*prev_stays_runnable=*/false);
    KPANIC("Zombie task unexpectedly resumed!");
}

i32 wait_pid(u32 pid) {
    for (;;) {
        Task* target = nullptr;
        {
            sync::IrqLockGuard g(g_all_tasks_lock);
            for (lib::ListHead* cur = g_all_tasks.next; cur != &g_all_tasks; cur = cur->next) {
                Task* t = lib::container_of(cur, &Task::all_link);
                if (t->pid == pid) {
                    target = t;
                    break;
                }
            }
        }

        if (!target) {
            return -1;
        }

        if (target->state == TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE &&
            !target->on_cpu.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            i32 code = target->exit_code;
            {
                sync::IrqLockGuard g(g_all_tasks_lock);
                target->all_link.unlink();
            }
            if (target->fd_table != nullptr) {
                target->fd_table->close_all();
                delete target->fd_table;
                target->fd_table = nullptr;
            }
            if (target->mm != nullptr) {
                mm::mm_destroy(target->mm);
                target->mm = nullptr;
            }
            if (target->kstack_base != 0) {
                mm::buddy::free_pages(target->kstack_base, MINIOS_SCHED_STACK_PAGE_ORDER);
            }
            delete target;
            return code;
        }

        yield();
    }
}

void on_timer_tick() {
    sync::rcu::note_quiescent_state();

    if (!g_sched_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }

    // 1. Wake any sleeping tasks whose deadline has elapsed
    u64 now_ticks = arch::timer::ticks();
    Task* wake_batch[16];
    usize nwoke = 0;
    {
        sync::IrqLockGuard g(g_sleep_lock);
        lib::ListHead* cur = g_sleep_list.next;
        while (cur != &g_sleep_list && nwoke < 16) {
            lib::ListHead* next = cur->next;
            Task* t = lib::container_of(cur, &Task::sleep_link);
            if (t->wake_tick <= now_ticks) {
                cur->unlink();
                wake_batch[nwoke++] = t;
            }
            cur = next;
        }
    }
    for (usize i = 0; i < nwoke; ++i) {
        wake_up_task(wake_batch[i]);
    }

    // 2. Account vruntime & trigger preemption if slice expired
    arch::PerCpu& pcpu = arch::current_cpu();
    Task* cur = static_cast<Task*>(pcpu.current_task);
    if (cur && !cur->is_idle) {
        ++cur->runtime_ticks;
        cur->vruntime += calc_vdelta(1, cur->weight);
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
        sum += g_rqs[c].switches;
    }
    return sum;
}

void dump_ps() {
    lib::kprintf("  PID  PPID  CPU  STATE     WEIGHT  TICKS  NAME\n");
    sync::IrqLockGuard g(g_all_tasks_lock);
    for (lib::ListHead* cur = g_all_tasks.next; cur != &g_all_tasks; cur = cur->next) {
        Task* t = lib::container_of(cur, &Task::all_link);
        const char* st = (t->state == TaskState::MINIOS_SCHED_TASK_RUNNING_STATE)    ? "RUNNING "
                         : (t->state == TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE) ? "RUNNABLE"
                         : (t->state == TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE) ? "SLEEPING"
                                                                                     : "ZOMBIE  ";
        lib::kprintf("  %3u  %4u  %3u  %s  %6lu  %5lu  %s\n", t->pid, t->ppid, t->last_cpu, st, t->weight,
                     t->runtime_ticks, t->name);
    }
}

void for_each_task(void (*fn)(Task* task, void* ctx), void* ctx) {
    if (!fn) {
        return;
    }
    sync::IrqLockGuard g(g_all_tasks_lock);
    for (lib::ListHead* cur = g_all_tasks.next; cur != &g_all_tasks; cur = cur->next) {
        Task* t = lib::container_of(cur, &Task::all_link);
        fn(t, ctx);
    }
}

// ---------------------------------------------------------------------------
// Phase 4 Multi-Core Scheduler & WaitQueue Self-Tests
// ---------------------------------------------------------------------------

namespace {

lib::Atomic<u64> g_cpu_seen_mask{0};
lib::Atomic<u64> g_worker_sum{0};
WaitQueueHead g_test_wq;
lib::Atomic<bool> g_wq_ready{false};
lib::Atomic<u32> g_wq_woken{0};

void cpu_worker(void* arg) {
    u64 id = reinterpret_cast<u64>(arg);
    for (i32 round = 0; round < 5; ++round) {
        u64 cpu = arch::current_cpu().cpu_index;
        g_cpu_seen_mask.fetch_or(1ULL << cpu, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        // Busy work (tests real timer preemption even without calling yield()!)
        volatile u64 acc = 0;
        for (u64 i = 0; i < 40'000; ++i) {
            acc = acc + i;
        }
        g_worker_sum.fetch_add(id + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        yield();
    }
    exit_current(static_cast<i32>(100 + id));
}

void wq_waiter(void*) {
    sleep_until(g_test_wq, []() { return g_wq_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER); });
    g_wq_woken.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    exit_current(42);
}

void sleeper_worker(void*) {
    sleep_ticks(3);
    exit_current(77);
}

// Topic C1: Priority-Inheritance Mutex verification (prevents Priority
// Inversion)
sync::PiMutex g_pi_mtx;
lib::Atomic<bool> g_pi_low_locked{false};
lib::Atomic<bool> g_pi_release{false};
lib::Atomic<u64> g_pi_observed_boost{0};
lib::Atomic<u64> g_pi_observed_restored{0};

void pi_low_worker(void*) {
    g_pi_mtx.lock();
    g_pi_low_locked.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    while (!g_pi_release.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        u64 cur_w = current()->weight;
        if (cur_w > g_pi_observed_boost.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER)) {
            g_pi_observed_boost.store(cur_w, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        }
        yield();
    }
    g_pi_mtx.unlock();
    g_pi_observed_restored.store(current()->weight, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    exit_current(0);
}

void pi_high_worker(void*) {
    while (!g_pi_low_locked.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        yield();
    }
    g_pi_mtx.lock();
    g_pi_mtx.unlock();
    exit_current(0);
}

}  // namespace

static void test_wake_all() {
    // 模拟已登记、还未切出 CPU 的睡眠任务，避免用时间猜测入队顺序。
    constexpr usize MINIOS_SCHED_TEST_WAITER_COUNT = 65;
    auto* tasks = new Task[MINIOS_SCHED_TEST_WAITER_COUNT]();
    auto* entries = new WaitEntry[MINIOS_SCHED_TEST_WAITER_COUNT]();
    KASSERT(tasks && entries, "等待队列边界测试分配失败");
    WaitQueueHead queue{};
    queue.init();
    WaitEntry callback{};
    usize calls = 0;
    callback.priv = &calls;
    callback.callback = [](WaitEntry* entry, u32) { ++*static_cast<usize*>(entry->priv); };
    queue.add(&callback);
    for (usize i = 0; i < MINIOS_SCHED_TEST_WAITER_COUNT; ++i) {
        tasks[i].state = TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE;
        tasks[i].on_cpu.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        entries[i].task = &tasks[i];
        queue.add(&entries[i]);
    }
    queue.wake_all();
    queue.remove(&callback);
    KASSERT(calls == 1 && queue.waiters.empty(), "重复回调或遗留等待项");
    for (usize i = 0; i < MINIOS_SCHED_TEST_WAITER_COUNT; ++i) {
        KASSERT(tasks[i].state == TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE, "wake_all 遗漏等待任务");
    }
    delete[] entries;
    delete[] tasks;
    lib::kprintf("[limits] wake_all 65 + callback: PASS\n");
}

void run_selftests() {
    test_wake_all();
    g_cpu_seen_mask.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_worker_sum.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    g_test_wq.init();
    g_wq_ready.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_wq_woken.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);

    // 1. Spawn 6 CPU workers with mixed weights (EEVDF/CFS weighted fairness +
    // SMP distribution)
    constexpr usize MINIOS_SCHED_TEST_WORKER_COUNT = 6;
    u32 worker_pids[MINIOS_SCHED_TEST_WORKER_COUNT]{};
    for (usize i = 0; i < MINIOS_SCHED_TEST_WORKER_COUNT; ++i) {
        u64 w = (i % 2 == 0) ? (MINIOS_SCHED_TASK_NICE0_WEIGHT * 2) : (MINIOS_SCHED_TASK_NICE0_WEIGHT / 2);
        Task* t = kthread_create("worker", cpu_worker, reinterpret_cast<void*>(i), w);
        worker_pids[i] = t->pid;
    }

    // 2. Spawn 2 WaitQueue waiters + 1 timer sleeper
    Task* w1 = kthread_create("wq-wait1", wq_waiter);
    Task* w2 = kthread_create("wq-wait2", wq_waiter);
    Task* sl = kthread_create("sleeper", sleeper_worker);

    // Let waiters enter sleep_on(), then wake them all!
    sleep_ticks(2);
    g_wq_ready.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_test_wq.wake_all();

    // 3. Reap every thread and verify exact exit codes
    for (usize i = 0; i < MINIOS_SCHED_TEST_WORKER_COUNT; ++i) {
        i32 code = wait_pid(worker_pids[i]);
        KASSERT(code == static_cast<i32>(100 + i), "Worker exit code mismatch");
    }
    KASSERT(wait_pid(w1->pid) == 42 && wait_pid(w2->pid) == 42, "WaitQueue waiter exit mismatch");
    KASSERT(wait_pid(sl->pid) == 77, "Sleeper exit mismatch");

    // Expected worker_sum: sum_{i=0..5} 5 * (i + 1) = 5 * 21 = 105
    KASSERT(g_worker_sum.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 105, "Worker sum mismatch");
    KASSERT(g_wq_woken.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 2,
            "WaitQueue wake_all count mismatch");

    u64 mask = g_cpu_seen_mask.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    u32 distinct_cpus = 0;
    for (u32 c = 0; c < arch::MINIOS_ARCH_SMP_CPU_LIMIT; ++c) {
        if ((mask & (1ULL << c)) != 0) {
            ++distinct_cpus;
        }
    }

    lib::kprintf(
        "[phase4] Multi-core EEVDF/CFS scheduling: PASS (cpus_used=%u, "
        "switches=%lu)\n",
        distinct_cpus, total_switches());
    lib::kprintf("[phase4] WaitQueue wake_all & sleep_ticks: PASS (woken=%u)\n",
                 g_wq_woken.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER));

    // Topic C1: Priority Inheritance Mutex test (Low=256 boosted to High=4096,
    // then restored to 256!)
    g_pi_mtx.init();
    g_pi_low_locked.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_pi_release.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_pi_observed_boost.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    g_pi_observed_restored.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    Task* t_low = kthread_create("pi-low", pi_low_worker, nullptr, 256ULL);
    while (!g_pi_low_locked.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        yield();
    }
    Task* t_high = kthread_create("pi-high", pi_high_worker, nullptr, 4096ULL);
    // Wait briefly for t_high to block on g_pi_mtx and boost t_low!
    u64 deadline = arch::read_time() + arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ / 2ULL;
    while (g_pi_observed_boost.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) < 4096ULL &&
           arch::read_time() < deadline) {
        yield();
    }
    g_pi_release.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    KASSERT(wait_pid(t_low->pid) == 0 && wait_pid(t_high->pid) == 0, "Topic C1 PI Mutex worker failed");
    KASSERT(g_pi_observed_boost.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 4096ULL,
            "Topic C1 PI Mutex failed to boost low-priority holder!");
    KASSERT(g_pi_observed_restored.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == 256ULL,
            "Topic C1 PI Mutex failed to restore holder's base weight!");
    lib::kprintf(
        "[topic-c] C1 EEVDF (weighted avg_vruntime lag) + PI Mutex "
        "(256->4096->256, boosts=%lu): PASS\n",
        g_pi_mtx.boost_count());
}

}  // namespace sched
