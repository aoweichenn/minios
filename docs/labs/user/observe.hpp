#include "arch/timer.hpp"
#include "arch/sbi.hpp"
#include "arch/percpu.hpp"
#include "mm/buddy.hpp"

namespace trace {
using namespace mm;
u64 leaf(MmStruct* m, u64 va) {
    auto* p = sv39::lookup_pte(m->page_table, va);
    return p ? *p : 0;
}
u32 refs(u64 entry) {
    return entry ? buddy::pa_to_page(sv39::pte_to_pa(entry))->refcount.load() : 0;
}
void inspect(MmStruct* m) {
    for (auto* n = m->vmas.next; n != &m->vmas; n = n->next) {
        auto* v = lib::container_of(n, &VmArea::link);
        u32 pages = 0;
        for (u64 va=v->start; va<v->end; va+=PAGE_SIZE) if (leaf(m, va)) ++pages;
        kprintf("[vma] lo=%lx hi=%lx flags=%x resident=%u\n", v->start,v->end,v->flags,pages);
    }
    kprintf("[image] root=%lx brk=%lx\n", reinterpret_cast<u64>(m->page_table), m->brk);
}
void initial(sched::Task* t) {
    auto* f = reinterpret_cast<arch::trap::TrapFrame*>(t->ctx.sp);
    KASSERT(t->ctx.sp + sizeof(*f) == t->kstack_top, "initial kernel sp");
    kprintf("[launch] pid=%u top=%lx frame=%lx jump=%lx sepc=%lx status=%lx usp=%lx\n",
            t->pid,t->kstack_top,t->ctx.sp,t->ctx.ra,f->sepc,f->sstatus,f->regs[2]);
}
void forked(arch::trap::TrapFrame* parent, sched::Task* child) {
    KASSERT(child, "fork");
    auto* f = reinterpret_cast<arch::trap::TrapFrame*>(child->ctx.sp);
    auto* a = sched::current()->mm;
    auto* b = child->mm;
    auto pte = leaf(a, USER_MMAP_BASE);
    KASSERT(a->page_table != b->page_table && pte == leaf(b, USER_MMAP_BASE), "child root");
    KASSERT(parent->sepc == f->sepc && !f->regs[10] && f != parent, "fork frames");
    kprintf("[fork] pid=%u frame=%lx pc=%lx a0=%lu root=%lx first=%lx refs=%u second=%lx\n",
            child->pid,child->ctx.sp,f->sepc,f->regs[10],reinterpret_cast<u64>(b->page_table),
            pte,refs(pte),leaf(b,USER_MMAP_BASE+PAGE_SIZE));
}
u64 scratch() {
    u64 r;
    asm volatile("csrr %0, sscratch" : "=r"(r));
    return r;
}
}

extern "C" void trace_trap(arch::trap::TrapFrame* f, bool before) {
    auto* t = sched::current();
    if (!t || !t->mm || (f->scause & arch::SCAUSE_INTERRUPT_MASK)) return;
    auto& c = arch::current_cpu();
    u64 fp = reinterpret_cast<u64>(f);
    bool s = f->sstatus & arch::SSTATUS_SPP;
    KASSERT(!trace::scratch() && arch::read_satp() == mm::sv39::make_satp(t->mm->page_table),
            "scratch or satp");
    KASSERT(fp >= t->kstack_base && fp+sizeof(*f) <= t->kstack_top, "frame bounds");
    if (!s) KASSERT(fp+sizeof(*f) == t->kstack_top && (!before || c.user_sp == f->regs[2]), "U frame");
    else KASSERT(fp+sizeof(*f) == f->regs[2], "S frame");
    if (f->scause == arch::EXC_ECALL_U) {
        if (before) {
            kprintf("[in] pid=%u nr=%lu pc=%lx a0=%lx a1=%lx a2=%lx fp=%lx depth=%lu\n",
                    t->pid,f->regs[17],f->sepc,f->regs[10],f->regs[11],f->regs[12],fp,c.irq_depth);
            if (f->regs[17] == proc::syscall::SYS_GETPID) {
                kprintf("[swap] tp=%lx saved=%lx scratch=%lu usp=%lx ksp=%lx satp=%lx\n",
                        arch::read_tp(),f->regs[4],trace::scratch(),f->regs[2],c.kernel_sp,
                        arch::read_satp());
            }
        } else {
            kprintf("[out] pid=%u nr=%lu pc=%lx ret=%ld depth=%lu\n",
                    t->pid,f->regs[17],f->sepc,static_cast<i64>(f->regs[10]),c.irq_depth);
        }
    } else {
        auto leaf = trace::leaf(t->mm, f->stval);
        kprintf("[pf%u] pid=%u cause=%lu s=%u sum=%u depth=%lu pc=%lx va=%lx "
                "fp=%lx sp=%lx pte=%lx refs=%u\n",before ? 0U : 1U,t->pid,f->scause,
                static_cast<u32>(s),static_cast<u32>(!!(f->sstatus & arch::SSTATUS_SUM)),
                c.irq_depth,f->sepc,f->stval,fp,f->regs[2],leaf,trace::refs(leaf));
    }
}
