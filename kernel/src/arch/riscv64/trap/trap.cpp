#include <arch/csr.hpp>
#include <arch/ecall.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <arch/trap.hpp>
#include <arch/trap_instruction.hpp>
#include <drivers/plic.hpp>
#include <drivers/uart.hpp>
#include <drivers/virtio_net.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <proc/container.hpp>
#include <proc/linux_abi.hpp>
#include <proc/syscall.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

extern "C" void kernel_trap_entry();

namespace arch::trap {

constexpr u32 MINIOS_ARCH_TRAP_SIGNAL_TRAP = 5;

namespace {

u64 g_breakpoint_count = 0;

}  // namespace

const char* cause_name(u64 scause) {
    bool is_irq = (scause & MINIOS_ARCH_SCAUSE_INTERRUPT_MASK) != 0;
    u64 code = scause & MINIOS_ARCH_SCAUSE_CODE_MASK;
    if (is_irq) {
        switch (code) {
            case MINIOS_ARCH_IRQ_SOFTWARE_CODE: {
                return "Supervisor Software Interrupt";
            }
            case MINIOS_ARCH_IRQ_TIMER_CODE: {
                return "Supervisor Timer Interrupt";
            }
            case MINIOS_ARCH_IRQ_EXTERNAL_CODE: {
                return "Supervisor External Interrupt";
            }
            default: {
                return "Unknown Interrupt";
            }
        }
    }
    switch (code) {
        case MINIOS_ARCH_EXC_INST_MISALIGNED_CODE: {
            return "Instruction Address Misaligned";
        }
        case MINIOS_ARCH_EXC_INST_ACCESS_CODE: {
            return "Instruction Access Fault";
        }
        case MINIOS_ARCH_EXC_ILLEGAL_INST_CODE: {
            return "Illegal Instruction";
        }
        case MINIOS_ARCH_EXC_BREAKPOINT_CODE: {
            return "Breakpoint (ebreak)";
        }
        case MINIOS_ARCH_EXC_LOAD_MISALIGNED_CODE: {
            return "Load Address Misaligned";
        }
        case MINIOS_ARCH_EXC_LOAD_ACCESS_CODE: {
            return "Load Access Fault";
        }
        case MINIOS_ARCH_EXC_STORE_MISALIGNED_CODE: {
            return "Store Address Misaligned";
        }
        case MINIOS_ARCH_EXC_STORE_ACCESS_CODE: {
            return "Store Access Fault";
        }
        case MINIOS_ARCH_EXC_ECALL_USER_CODE: {
            return "Environment Call from U-Mode";
        }
        case MINIOS_ARCH_EXC_ECALL_SUPERVISOR_CODE: {
            return "Environment Call from S-Mode";
        }
        case MINIOS_ARCH_EXC_INST_PAGE_FAULT_CODE: {
            return "Instruction Page Fault";
        }
        case MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE: {
            return "Load Page Fault";
        }
        case MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE: {
            return "Store Page Fault";
        }
        default: {
            return "Unknown Exception";
        }
    }
}

u64 breakpoint_count() {
    return g_breakpoint_count;
}

void init() {
    u64 entry_addr = reinterpret_cast<u64>(&kernel_trap_entry);
    KASSERT((entry_addr & MINIOS_ARCH_STVEC_MODE_MASK) == MINIOS_ARCH_STVEC_DIRECT_MODE,
            "kernel_trap_entry must be 4-byte aligned");
    asm volatile("csrw sscratch, zero");
    arch::write_stvec(entry_addr);  // Direct mode (low 2 bits = 00)
}

}  // namespace arch::trap

namespace {
void handle_fault_oom(sched::Task& task, proc::Cgroup* limiting) {
    const auto action = proc::container::cgroup_handle_oom(task, limiting);
    if (action != proc::container::OomAction::kRetry) {
        sched::exit_current(-static_cast<i32>(sched::MINIOS_SCHED_SIGNAL_KILL_NUMBER));
    }
    // No page-table or cgroup locks are held. Leave sepc unchanged, and
    // pass through normal signal delivery before retrying the instruction.
    if (!task.canceled()) {
        sched::sleep_ticks(1);
    }
}
}  // namespace

extern "C" void trap_dispatch(arch::trap::TrapFrame* tf) {
    using namespace arch;

    auto* const dispatch_task = sched::current();
    arch::trap::TrapFrame* const previous_frame = dispatch_task ? dispatch_task->active_frame : nullptr;
    if (dispatch_task) {
        dispatch_task->active_frame = tf;
    }
    if (tf->scause == MINIOS_ARCH_EXC_ECALL_USER_CODE) {
        tf->original_a0 = tf->regs[MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
    }

    bool is_irq = (tf->scause & MINIOS_ARCH_SCAUSE_INTERRUPT_MASK) != 0;
    u64 code = tf->scause & MINIOS_ARCH_SCAUSE_CODE_MASK;

    if (is_irq) {
        // 只有硬件中断不能睡眠或迁核。系统调用和用户异常可以直接退出任务。
        auto& cpu = current_cpu();
        const auto interrupted_task = dispatch_task && !dispatch_task->is_idle;
        const auto measure_irq = interrupted_task && cpu.irq_depth == 0;
        const auto started_us = measure_irq ? arch::timer::microseconds() : 0;
        ++cpu.irq_depth;
        switch (code) {
            case MINIOS_ARCH_IRQ_SOFTWARE_CODE: {
                arch::smp::on_ipi();
                break;
            }
            case MINIOS_ARCH_IRQ_TIMER_CODE: {
                arch::timer::on_tick();
                break;
            }
            case MINIOS_ARCH_IRQ_EXTERNAL_CODE: {
                u32 irq = drivers::plic::claim(cpu.hartid);
                if (irq != 0) {
                    if (irq == drivers::plic::MINIOS_DRIVERS_PLIC_UART0_IRQ) {
                        drivers::uart::on_irq();
                    } else if (irq == drivers::virtio_net::irq_num() && irq != 0) {
                        drivers::virtio_net::on_irq();
                    } else {
                        lib::kprintf("[plic] External IRQ %u claimed on hart %lu\n", irq, cpu.hartid);
                    }
                    drivers::plic::complete(cpu.hartid, irq);
                }
                break;
            }
            default: {
                lib::kprintf("[trap] Unhandled interrupt: %s (code=%lu)\n", arch::trap::cause_name(tf->scause), code);
                break;
            }
        }
        if (measure_irq) {
            const auto elapsed_us = arch::timer::microseconds() - started_us;
            proc::container::cgroup_note_pressure(
                *dispatch_task, proc::PressureResource::MINIOS_PROC_CONTAINER_PSI_IRQ_RESOURCE, 0, elapsed_us);
        }
        --cpu.irq_depth;
    } else {
        sched::Task* const user_task = sched::current();
        if (user_task && user_task->process) {
            const bool from_user = (tf->sstatus & MINIOS_ARCH_SSTATUS_SPP_MASK) == 0;
            if (from_user && code != MINIOS_ARCH_EXC_BREAKPOINT_CODE) {
                sched::ptrace_cancel_orphan_step(*user_task, *tf);
            }
        }
        switch (code) {
            case MINIOS_ARCH_EXC_ECALL_USER_CODE: {
                // Enable interrupts while servicing blocking syscalls
                // (wait/sleep/read)
                arch::enable_irq();
                proc::syscall::dispatch(tf);
                arch::disable_irq();
                break;
            }
            case MINIOS_ARCH_EXC_INST_PAGE_FAULT_CODE: {
                [[fallthrough]];
            }
            case MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE: {
                [[fallthrough]];
            }
            case MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE: {
                sched::Task* cur = sched::current();
                bool from_user = (tf->sstatus & MINIOS_ARCH_SSTATUS_SPP_MASK) == 0;
                u32 fault_signal = mm::MINIOS_MM_PAGE_FAULT_SIGSEGV;
                if (cur && cur->mm) {
                    if (from_user) {
                        const auto available = mm::vmscan::prepare_user_page();
                        if (!available) {
                            handle_fault_oom(*cur, nullptr);
                            break;
                        }
                    }
                    proc::Cgroup* refused = nullptr;
                    const auto resolved = from_user ? mm::vmscan::resolve_user_fault(*cur->mm, tf->stval, tf->scause,
                                                                                     fault_signal, refused)
                                                    : mm::do_page_fault(cur->mm, tf->stval, tf->scause, &fault_signal);
                    if (resolved) {
                        break;
                    }
                    if (from_user && refused) {
                        handle_fault_oom(*cur, refused);
                        break;
                    }
                }
                if (from_user && !cur) {
                    KPANIC("User page fault without a current task");
                }
                if (from_user && cur->process) {
                    proc::linux_abi::fault(*tf, fault_signal);
                    break;
                }
                if (from_user) {
                    lib::kprintf(
                        "[sigsegv] pid=%u fault at va=0x%016lx sepc=0x%016lx "
                        "(%s)\n",
                        cur ? cur->pid : 0, tf->stval, tf->sepc, arch::trap::cause_name(tf->scause));
                    sched::exit_current(-11);
                }
                KPANIC(
                    "Kernel page fault: %s (scause=0x%016lx, sepc=0x%016lx, "
                    "stval=0x%016lx)",
                    arch::trap::cause_name(tf->scause), tf->scause, tf->sepc, tf->stval);
            }
            case MINIOS_ARCH_EXC_BREAKPOINT_CODE: {
                const auto user = (tf->sstatus & MINIOS_ARCH_SSTATUS_SPP_MASK) == 0;
                if (user) {
                    auto* const cur = sched::current();
                    if (cur && cur->process) {
                        if (sched::ptrace_handle_breakpoint(*cur, *tf)) {
                            break;
                        }
                        proc::linux_abi::fault(*tf, arch::trap::MINIOS_ARCH_TRAP_SIGNAL_TRAP);
                        break;
                    }
                }
                u16 first{};
                if (user) {
                    const auto loaded = proc::syscall::copy_from_user(&first, tf->sepc, sizeof(first));
                    if (!loaded) {
                        sched::exit_current(-11);
                    }
                } else {
                    first = *reinterpret_cast<const u16*>(tf->sepc);
                }
                const auto insn_len = static_cast<u64>(arch::trap::breakpoint_bytes(first));
                lib::kprintf(
                    "[trap] Breakpoint handled at sepc=0x%016lx (insn_len=%lu "
                    "bytes)\n",
                    tf->sepc, insn_len);
                tf->sepc += insn_len;
                ++arch::trap::g_breakpoint_count;
                break;
            }
            default: {
                if ((tf->sstatus & MINIOS_ARCH_SSTATUS_SPP_MASK) == 0) {
                    if (sched::current()->process) {
                        proc::linux_abi::fault(*tf, code == MINIOS_ARCH_EXC_ILLEGAL_INST_CODE ? 4 : 11);
                        break;
                    }
                    lib::kprintf("[user] unhandled exception code=%lu pc=%lx\n", code, tf->sepc);
                    sched::exit_current(code == MINIOS_ARCH_EXC_ILLEGAL_INST_CODE ? -4 : -11);
                }
                KPANIC(
                    "Unhandled trap: %s (scause=0x%016lx, sepc=0x%016lx, "
                    "stval=0x%016lx)",
                    arch::trap::cause_name(tf->scause), tf->scause, tf->sepc, tf->stval);
            }
        }
    }

    auto& cpu = current_cpu();

    // Deliver fatal OOM SIGKILL on return to U-Mode (Linux fatal_signal_pending
    // check)
    if ((tf->sstatus & MINIOS_ARCH_SSTATUS_SPP_MASK) == 0 && cpu.irq_depth == 0) {
        sched::Task* cur = sched::current();
        if (cur) {
            sched::wait_for_cgroup_thaw();
        }
        if (cur && cur->process) {
            if (cur->exec_canceled.load()) {
                sched::exit_current(0);
            }
            proc::linux_abi::deliver(*tf);
            if (cur->exec_canceled.load()) {
                sched::exit_current(0);
            }
        }
        if (cur) {
            const auto status = cur->group_leader().group_exit.load();
            if (status != sched::MINIOS_SCHED_GROUP_RUNNING_STATUS) {
                sched::exit_current(status);
            }
        }
        if (cur && cur->oom_killed.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            char name[sched::MINIOS_SCHED_TASK_NAME_BYTES]{};
            (void)cur->snapshot_name(name, sizeof(name));
            lib::kprintf("[oom-killer] Terminating pid=%u (%s) with SIGKILL (-9)\n", cur->pid, name);
            sched::exit_current(-9);
        }
    }

    // Preempt safely on exit of outermost interrupt if timer slice expired
    const auto leaving_interrupt = is_irq && cpu.irq_depth == 0;
    if (leaving_interrupt && cpu.need_resched) {
        sched::preempt_schedule();
    }
    if (dispatch_task) {
        dispatch_task->active_frame = previous_frame;
        // A cpuset change can exclude the running CPU during a syscall or
        // while this task is handling a reschedule IPI.
        if ((tf->sstatus & MINIOS_ARCH_SSTATUS_SPP_MASK) == 0) {
            if (!dispatch_task->cpu_allowed(current_cpu().cpu_index)) {
                sched::yield();
            }
        }
    }
}
