#include "arch/trap.hpp"
#include "arch/sbi.hpp"

// Included at the end of sched.cpp, in a disposable single-hart kernel.
namespace sched::book {
static_assert(offsetof(CalleeContext, ra) == 0 && offsetof(CalleeContext, sp) == 8);
static_assert(offsetof(CalleeContext, s0) == 16 && offsetof(CalleeContext, s11) == 104);
static bool watch;
static u32 steps;
static u64 resume;
static u64 timer_done;
static arch::trap::TrapFrame* suspended;

static void landing(Task* old) {
    if (!watch) return;
    Task* now = current();
    u64 sp;
    asm volatile("mv %0, sp" : "=r"(sp));
    KASSERT(old && old->on_cpu.load() && now->on_cpu.load(), "handoff");
    KASSERT((sp & 15) == 0 && (old->ctx.sp & 15) == 0, "alignment");
    if (now->kstack_base) {
        KASSERT(sp >= now->kstack_base && sp < now->kstack_top, "new stack");
    }
    if (old->kstack_base) {
        KASSERT(old->ctx.sp >= old->kstack_base && old->ctx.sp < old->kstack_top, "old stack");
    }
    ++steps;
    if (steps == 1) resume = old->ctx.ra;
    KASSERT(old->ctx.ra == resume, "different call site");
    kprintf("[land] %u>%u save=%lx ra=%lx live=%lx old_state=%u busy=1,1\n",
            old->pid, now->pid, old->ctx.sp, old->ctx.ra, sp, static_cast<u32>(old->state));
}

static void child(void* arg) {
    KASSERT(current() == arg, "self pointer");
    volatile u64 token = 0x38;
    kprintf("[local] addr=%lx value=%lu\n", reinterpret_cast<u64>(&token), token);
    yield();
    KASSERT(token == 0x38, "stack contents");
    exit_current(73);
}

static void cooperate() {
    Task* a = current();
    u64 n = total_tasks();
    u64 c = total_switches();
    yield();
    KASSERT(total_switches() == c && a == current(), "no peer");
    auto* b = kthread_create("B", child);
    b->entry_arg = b;
    KASSERT(b->ctx.s0 == reinterpret_cast<u64>(b) && b->ctx.sp == b->kstack_top &&
            b->ctx.ra == reinterpret_cast<u64>(&kthread_trampoline), "new context");
    kprintf("[fresh] a=%u b=%u base=%lx end=%lx ra=%lx s0=%lx\n", a->pid, b->pid,
            b->kstack_base, b->kstack_top, b->ctx.ra, b->ctx.s0);
    watch = true;
    yield();
    KASSERT(!b->on_cpu.load() && !b->rq_link.empty(), "parked");
    yield();
    watch = false;
    KASSERT(steps == 4 && b->state == TaskState::Zombie && !b->on_cpu.load(), "post-exit");
    u32 pid = b->pid;
    i32 code = wait_pid(pid);
    i32 again = wait_pid(pid);
    KASSERT(code == 73 && again == -1 && total_tasks() == n, "reap");
    kprintf("[join] switches=%lu code=%d again=%d tasks=%lu\n", total_switches()-c,
            code, again, total_tasks());
}

static void inspector(void* arg) {
    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);
    auto* a = static_cast<Task*>(arg);
    auto* f = suspended;
    u64 slot = reinterpret_cast<u64>(f);
    KASSERT(f && slot + sizeof(*f) == f->regs[2] && a->ctx.sp < slot, "trap geometry");
    KASSERT(f->regs[13] == 0x135 && f->regs[7] == 0x246 && !a->on_cpu.load(), "sentinels");
    kprintf("[freeze] before=%lx frame=%lx saved=%lx sepc=%lx ra=%lx a3=%lx t2=%lx\n",
            f->regs[2], slot, a->ctx.sp, f->sepc, a->ctx.ra, f->regs[13], f->regs[7]);
    timer_done = 1;
}

static void preempt() {
    Task* a = current();
    Task* b = kthread_create("observer", inspector, a);
    a->slice_remaining = 2;
    u64 before = a->runtime_ticks;
    u64 v = a->vruntime;
    u64 wall = arch::timer::ticks();
    u64 x, y;
    sbi::set_timer(arch::read_time() + arch::timer::TICK_INTERVAL);
    asm volatile("li a3, 0x135\nli t2, 0x246\ncsrs sie, %2\n"
                 "1: ld t0, 0(%3)\nbeqz t0, 1b\nmv %0, a3\nmv %1, t2"
                 : "=r"(x), "=r"(y) : "r"(arch::SIE_STIE), "r"(&timer_done)
                 : "a3", "t2", "t0", "memory");
    KASSERT(x == 0x135 && y == 0x246 && a->runtime_ticks-before == 2, "resume");
    kprintf("[back] ticks=%lu dv=%lu wall=%lu a3=%lx t2=%lx\n", a->runtime_ticks-before,
            a->vruntime-v, arch::timer::ticks()-wall, x, y);
    KASSERT(wait_pid(b->pid) == 0, "inspector");
    suspended = nullptr;
}
} // namespace sched::book

extern "C" void book_trap(arch::trap::TrapFrame* tf) {
    if (tf->scause == (arch::SCAUSE_INTERRUPT_MASK | arch::IRQ_S_TIMER)) {
        sched::book::suspended = tf;
    }
}
void book_landing(sched::Task* old) { sched::book::landing(old); }
