#include <arch/trap.hpp>

#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <drivers/plic.hpp>
#include <drivers/uart.hpp>
#include <drivers/virtio_net.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <mm/vma.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>

extern "C" void kernel_trap_entry();

namespace arch::trap {

namespace {

u64 g_breakpoint_count = 0;

// Determine RISC-V instruction length (2 bytes for compressed RVC, 4 bytes for
// standard 32-bit).
inline u64 riscv_insn_len(vaddr_t pc) {
    u16 half = *reinterpret_cast<const u16 *>(pc);
    return (half & 0x3U) == 0x3U ? 4ULL : 2ULL;
}

} // namespace

const char *cause_name(u64 scause) {
    bool is_irq = (scause & SCAUSE_INTERRUPT_MASK) != 0;
    u64 code = scause & SCAUSE_CODE_MASK;
    if (is_irq) {
        switch (code) {
        case IRQ_S_SOFT:
            return "Supervisor Software Interrupt";
        case IRQ_S_TIMER:
            return "Supervisor Timer Interrupt";
        case IRQ_S_EXT:
            return "Supervisor External Interrupt";
        default:
            return "Unknown Interrupt";
        }
    }
    switch (code) {
    case EXC_INST_MISALIGNED:
        return "Instruction Address Misaligned";
    case EXC_INST_ACCESS:
        return "Instruction Access Fault";
    case EXC_ILLEGAL_INST:
        return "Illegal Instruction";
    case EXC_BREAKPOINT:
        return "Breakpoint (ebreak)";
    case EXC_LOAD_MISALIGNED:
        return "Load Address Misaligned";
    case EXC_LOAD_ACCESS:
        return "Load Access Fault";
    case EXC_STORE_MISALIGNED:
        return "Store Address Misaligned";
    case EXC_STORE_ACCESS:
        return "Store Access Fault";
    case EXC_ECALL_U:
        return "Environment Call from U-Mode";
    case EXC_ECALL_S:
        return "Environment Call from S-Mode";
    case EXC_INST_PAGE_FAULT:
        return "Instruction Page Fault";
    case EXC_LOAD_PAGE_FAULT:
        return "Load Page Fault";
    case EXC_STORE_PAGE_FAULT:
        return "Store Page Fault";
    default:
        return "Unknown Exception";
    }
}

u64 breakpoint_count() { return g_breakpoint_count; }

void init() {
    u64 entry_addr = reinterpret_cast<u64>(&kernel_trap_entry);
    KASSERT((entry_addr & 0x3ULL) == 0,
            "kernel_trap_entry must be 4-byte aligned");
    asm volatile("csrw sscratch, zero");
    arch::write_stvec(entry_addr); // Direct mode (low 2 bits = 00)
}

} // namespace arch::trap

extern "C" void trap_dispatch(arch::trap::TrapFrame *tf) {
    using namespace arch;

    PerCpu &cpu = current_cpu();
    ++cpu.irq_depth;

    bool is_irq = (tf->scause & SCAUSE_INTERRUPT_MASK) != 0;
    u64 code = tf->scause & SCAUSE_CODE_MASK;

    if (is_irq) {
        switch (code) {
        case IRQ_S_SOFT:
            arch::smp::on_ipi();
            break;
        case IRQ_S_TIMER:
            arch::timer::on_tick();
            break;
        case IRQ_S_EXT: {
            u32 irq = drivers::plic::claim(cpu.hartid);
            if (irq != 0) {
                if (irq == drivers::plic::IRQ_UART0) {
                    drivers::uart::on_irq();
                } else if (irq == drivers::virtio_net::irq_num() && irq != 0) {
                    drivers::virtio_net::on_irq();
                } else {
                    kprintf("[plic] External IRQ %u claimed on hart %lu\n", irq,
                            cpu.hartid);
                }
                drivers::plic::complete(cpu.hartid, irq);
            }
            break;
        }
        default:
            kprintf("[trap] Unhandled interrupt: %s (code=%lu)\n",
                    arch::trap::cause_name(tf->scause), code);
            break;
        }
    } else {
        switch (code) {
        case EXC_ECALL_U: {
            // Enable interrupts while servicing blocking syscalls
            // (wait/sleep/read)
            arch::enable_irq();
            proc::syscall::dispatch(tf);
            arch::disable_irq();
            break;
        }
        case EXC_INST_PAGE_FAULT:
        case EXC_LOAD_PAGE_FAULT:
        case EXC_STORE_PAGE_FAULT: {
            sched::Task *cur = sched::current();
            bool from_user = (tf->sstatus & SSTATUS_SPP) == 0;
            if (cur && cur->mm &&
                mm::do_page_fault(cur->mm, tf->stval, tf->scause)) {
                break;
            }
            if (from_user) {
                kprintf("[sigsegv] pid=%u fault at va=0x%016lx sepc=0x%016lx "
                        "(%s)\n",
                        cur ? cur->pid : 0, tf->stval, tf->sepc,
                        arch::trap::cause_name(tf->scause));
                sched::exit_current(-11);
            }
            KPANIC("Kernel page fault: %s (scause=0x%016lx, sepc=0x%016lx, "
                   "stval=0x%016lx)",
                   arch::trap::cause_name(tf->scause), tf->scause, tf->sepc,
                   tf->stval);
        }
        case EXC_BREAKPOINT: {
            u64 insn_len = arch::trap::riscv_insn_len(tf->sepc);
            kprintf("[trap] Breakpoint handled at sepc=0x%016lx (insn_len=%lu "
                    "bytes)\n",
                    tf->sepc, insn_len);
            tf->sepc += insn_len;
            ++arch::trap::g_breakpoint_count;
            break;
        }
        default:
            KPANIC("Unhandled trap: %s (scause=0x%016lx, sepc=0x%016lx, "
                   "stval=0x%016lx)",
                   arch::trap::cause_name(tf->scause), tf->scause, tf->sepc,
                   tf->stval);
        }
    }

    --cpu.irq_depth;

    // Deliver fatal OOM SIGKILL on return to U-Mode (Linux fatal_signal_pending
    // check)
    if ((tf->sstatus & SSTATUS_SPP) == 0 && cpu.irq_depth == 0) {
        sched::Task *cur = sched::current();
        if (cur && cur->oom_killed.load(lib::MemoryOrder::Acquire)) {
            kprintf("[oom-killer] Terminating pid=%u (%s) with SIGKILL (-9)\n",
                    cur->pid, cur->name);
            sched::exit_current(-9);
        }
    }

    // Preempt safely on exit of outermost interrupt if timer slice expired
    if (is_irq && cpu.irq_depth == 0 && cpu.need_resched) {
        sched::preempt_schedule();
    }
}
