#include <arch/timer.hpp>
#include <mm/vma.hpp>
namespace proc::container {
static void work(void *arg) {
    auto *cg = static_cast<Cgroup *>(arg);
    auto *t = sched::current();
    t->cgroup = cg;
    auto *m = mm::mm_create();
    KASSERT(m, "book: mm");
    auto p = mm::mm_mmap_anon(m, 0, 8192, mm::VM_READ | mm::VM_WRITE);
    KASSERT(p && mm::do_page_fault(m, p, 15) &&
                mm::do_page_fault(m, p + 4096, 15),
            "faults");
    auto start = t->runtime_ticks;
    auto end = arch::timer::ticks() + 7;
    while (arch::timer::ticks() < end)
        arch::cpu_relax();
    kprintf("[con] faults=%lu runtime=%lu auto=%lu/%lu\n", m->demand_faults,
            t->runtime_ticks - start, cg->memory_current_pages,
            cg->cpu_used_ticks);
    bool m1 = cg->try_charge_memory(1), m2 = cg->try_charge_memory(1);
    bool c = cg->account_cpu(7);
    kprintf("[con] manual=%d/%d/%d now=%lu/%lu rejects=%lu throttles=%lu\n", m1,
            m2, c, cg->memory_current_pages, cg->cpu_used_ticks,
            cg->memory_oom_rejects, cg->cpu_throttles);
    cg->uncharge_memory(1);
    mm::mm_destroy(m);
    t->cgroup = nullptr;
}
extern "C" void book_probe() {
    auto *g = create_cgroup("two", 1, 2);
    auto *t = sched::kthread_create("work", work, g);
    KASSERT(t && sched::wait_pid(t->pid) == 0, "book: worker");
}
} // namespace proc::container
