#include <arch/csr.hpp>
#include <arch/ecall.hpp>
#include <arch/timer.hpp>
#include <lib/string.hpp>
#include <mm/vma.hpp>
#include <proc/coredump.hpp>
#include <proc/detail/linux_io.hpp>
#include <proc/detail/linux_threads.hpp>
#include <proc/elf.hpp>
#include <proc/linux_abi.hpp>
#include <proc/syscall.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace proc::linux_abi {
namespace {
constexpr u64 MINIOS_PROC_LINUX_TKILL_NUMBER = 130;
constexpr u64 MINIOS_PROC_LINUX_TGKILL_NUMBER = 131;
constexpr u64 MINIOS_PROC_LINUX_ALTSTACK_NUMBER = 132;
constexpr u64 MINIOS_PROC_LINUX_SUSPEND_NUMBER = 133;
constexpr u64 MINIOS_PROC_LINUX_TIMEDWAIT_NUMBER = 137;
constexpr u64 MINIOS_PROC_LINUX_SIGQUEUEINFO_NUMBER = 138;
constexpr i64 MINIOS_PROC_SIGNAL_INTERRUPTED_ERROR = -4;
constexpr i64 MINIOS_PROC_SIGNAL_AGAIN_ERROR = -11;
constexpr u64 MINIOS_PROC_LINUX_SIGACTION_NUMBER = 134;
constexpr u64 MINIOS_PROC_LINUX_SIGMASK_NUMBER = 135;
constexpr u64 MINIOS_PROC_LINUX_SIGPENDING_NUMBER = 136;
constexpr i64 MINIOS_PROC_SIGNAL_UNSUPPORTED_ERROR = -38;
constexpr i64 MINIOS_PROC_SIGNAL_PERMISSION_ERROR = -1;
constexpr u32 MINIOS_PROC_SIGNAL_PIPE_NUMBER = 13;
constexpr u32 MINIOS_PROC_SIGNAL_SEGMENT_NUMBER = 11;
constexpr u64 MINIOS_PROC_SIGNAL_ALTSTACK_FLAG = 0x08000000;
constexpr i32 MINIOS_PROC_STACK_DISABLED_FLAG = 2;
constexpr i32 MINIOS_PROC_STACK_ACTIVE_FLAG = 1;
constexpr usize MINIOS_PROC_STACK_MINIMUM_BYTES = 2048;
constexpr usize MINIOS_PROC_SIGNAL_RETURN_REGISTER = 1;
constexpr u64 MINIOS_PROC_SIGNAL_FCSR_MASK = 0xff;
constexpr usize MINIOS_PROC_SIGNAL_STACK_ALIGNMENT = 16;

struct SignalInfo {
    i32 number;
    i32 error;
    i32 code;
    u32 padding;
    u64 payload[14];
};
struct AltStack {
    vaddr_t base;
    i32 flags;
    u32 padding;
    usize size;
};
// RV64 ucontext 的信号掩码区保留 128 字节。FP 联合体按最大的 Q 扩展布局对齐。
// 保存的是用户 PC、整数和 D 扩展寄存器。内核栈、sstatus 和异常原因绝不交给用户恢复。
struct alignas(MINIOS_PROC_SIGNAL_STACK_ALIGNMENT) MachineContext {
    u64 gpr[32];
    u64 fp[32];
    u32 fcsr;
    u8 reserved[268];
};
struct UserContext {
    u64 flags;
    u64 link;
    AltStack stack;
    u64 mask[16];
    MachineContext machine;
};
struct SignalFrame {
    SignalInfo info;
    UserContext context;
};
static_assert(sizeof(sched::SignalAction) == 24);
static_assert(sizeof(SignalInfo) == 128);
static_assert(offsetof(UserContext, machine) == 176);
static_assert(sizeof(MachineContext) == 784);

void fill_signal_info(SignalInfo& info, const sched::Delivery& delivery) {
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

bool valid_user_address(vaddr_t address) {
    return address >= mm::MINIOS_MM_USER_SPACE_START && address < mm::MINIOS_MM_USER_SPACE_END;
}

bool on_stack(const sched::Task& task, vaddr_t sp) {
    return sp >= task.signals->alt_stack && sp - task.signals->alt_stack < task.signals->alt_size;
}

AltStack describe_stack(const sched::Task& task, vaddr_t sp) {
    i32 flags = 0;
    if (!task.signals->alt_size) {
        flags = MINIOS_PROC_STACK_DISABLED_FLAG;
    } else if (on_stack(task, sp)) {
        flags = MINIOS_PROC_STACK_ACTIVE_FLAG;
    }
    return {task.signals->alt_stack, flags, 0, task.signals->alt_size};
}

bool valid_stack(const AltStack& stack) {
    if (stack.size < MINIOS_PROC_STACK_MINIMUM_BYTES) {
        return false;
    }
    if (!valid_user_address(stack.base)) {
        return false;
    }
    return stack.size <= mm::MINIOS_MM_USER_SPACE_END - stack.base;
}

i64 alt_stack(vaddr_t input, vaddr_t output, vaddr_t sp) {
    auto& task = *sched::current();
    const auto old = describe_stack(task, sp);
    AltStack next{};
    if (input) {
        if (on_stack(task, sp)) {
            return MINIOS_PROC_SIGNAL_PERMISSION_ERROR;
        }
        const auto loaded = syscall::copy_from_user(&next, input, sizeof(next));
        if (!loaded) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (next.flags == MINIOS_PROC_STACK_DISABLED_FLAG) {
            next = {};
        } else {
            if (next.flags) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            if (!valid_stack(next)) {
                return MINIOS_PROC_LINUX_ENOMEM_CODE;
            }
        }
    }
    if (output) {
        const auto copied = syscall::copy_to_user(output, &old, sizeof(old));
        if (!copied) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    if (input) {
        task.signals->alt_stack = next.base;
        task.signals->alt_size = next.size;
    }
    return 0;
}

i64 action(u64 signal, vaddr_t input, vaddr_t output, u64 size) {
    if (!signal || signal > sched::MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (size != sizeof(u64)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    sched::SignalAction next{};
    if (input) {
        if (sched::signal_bit(signal) & sched::MINIOS_SCHED_SIGNAL_FIXED_MASK) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        const auto loaded = syscall::copy_from_user(&next, input, sizeof(next));
        if (!loaded) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        next.mask &= ~sched::MINIOS_SCHED_SIGNAL_FIXED_MASK;
    }
    if (output) {
        const auto prepared = syscall::prepare_user_write(output, sizeof(next));
        if (!prepared) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    sched::SignalAction previous{};
    sched::change_action(signal, input ? &next : nullptr, previous);
    if (output) {
        const auto stored = syscall::copy_to_present_user(output, &previous, sizeof(previous));
        if (!stored) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    return 0;
}

void maybe_dump_core(sched::Task& task, u32 signal, arch::trap::TrapFrame& frame) {
    if (!task.process || !proc::coredump::signal_dumps_core(signal)) {
        return;
    }
    const auto irq_was_enabled = arch::irq_enabled();
    if (!irq_was_enabled) {
        arch::enable_irq();
    }
    proc::coredump::dump(task, signal, &frame);
    if (!irq_was_enabled) {
        arch::disable_irq();
    }
}

void install(arch::trap::TrapFrame& regs, const sched::Delivery& delivery, bool synchronous) {
    auto& task = *sched::current();
    const auto handler = delivery.action.handler;
    if (!handler) {
        maybe_dump_core(task, delivery.number, regs);
        sched::exit_current(-static_cast<i32>(delivery.number));
    }
    if (!valid_user_address(handler) || (handler & 1)) {
        sched::exit_current(-static_cast<i32>(MINIOS_PROC_SIGNAL_SEGMENT_NUMBER));
    }
    auto sp = regs.regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER];
    SignalFrame frame{};
    if (synchronous) {
        frame.info.number = static_cast<i32>(delivery.number);
        frame.info.code = 1;
        frame.info.payload[0] = regs.stval;
    } else {
        fill_signal_info(frame.info, delivery);
    }
    auto& context = frame.context;
    const auto current_mask = task.signals->signal_mask.load();
    context.mask[0] = task.signals->signal_return.suspended ? task.signals->signal_return.saved_mask : current_mask;
    task.signals->signal_return.suspended = false;
    context.stack = describe_stack(task, sp);
    auto& cpu = context.machine;
    memcpy(cpu.gpr, regs.regs, sizeof(cpu.gpr));
    cpu.gpr[0] = regs.sepc;
    memcpy(cpu.fp, regs.fp, sizeof(cpu.fp));
    cpu.fcsr = regs.fcsr;
    if ((delivery.action.flags & MINIOS_PROC_SIGNAL_ALTSTACK_FLAG) && !context.stack.flags) {
        sp = task.signals->alt_stack + task.signals->alt_size;
    }
    if (sp < sizeof(frame)) {
        sched::exit_current(-static_cast<i32>(MINIOS_PROC_SIGNAL_SEGMENT_NUMBER));
    }
    sp = (sp - sizeof(frame)) & ~(MINIOS_PROC_SIGNAL_STACK_ALIGNMENT - 1);
    const auto copied = syscall::copy_to_user(sp, &frame, sizeof(frame));
    if (!copied) {
        sched::exit_current(-static_cast<i32>(MINIOS_PROC_SIGNAL_SEGMENT_NUMBER));
    }
    auto mask = current_mask | delivery.action.mask;
    if (!(delivery.action.flags & sched::MINIOS_SCHED_SIGNAL_NODEFER_FLAG)) {
        mask |= sched::signal_bit(delivery.number);
    }
    task.signals->signal_mask.store(mask);
    regs.regs[MINIOS_PROC_SIGNAL_RETURN_REGISTER] = elf::MINIOS_PROC_ELF_SIGRETURN_PAGE;
    regs.regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER] = sp;
    regs.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT] = delivery.number;
    regs.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT] = sp;
    regs.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT] = sp + offsetof(SignalFrame, context);
    regs.sepc = handler;
}

i64 restore(arch::trap::TrapFrame& regs) {
    const auto sp = regs.regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER];
    SignalFrame frame{};
    const auto copied = syscall::copy_from_user(&frame, sp, sizeof(frame));
    if (!copied || sp % MINIOS_PROC_SIGNAL_STACK_ALIGNMENT) {
        sched::exit_current(-static_cast<i32>(MINIOS_PROC_SIGNAL_SEGMENT_NUMBER));
    }
    const auto& context = frame.context;
    const auto& saved = context.machine;
    const auto pc = saved.gpr[0];
    if (!valid_user_address(pc) || (pc & 1)) {
        sched::exit_current(-static_cast<i32>(MINIOS_PROC_SIGNAL_SEGMENT_NUMBER));
    }
    auto& task = *sched::current();
    task.signals->signal_mask.store(context.mask[0] & ~sched::MINIOS_SCHED_SIGNAL_FIXED_MASK);
    if (context.stack.flags == MINIOS_PROC_STACK_DISABLED_FLAG) {
        task.signals->alt_size = 0;
        task.signals->alt_stack = 0;
    } else if (valid_stack(context.stack)) {
        task.signals->alt_stack = context.stack.base;
        task.signals->alt_size = context.stack.size;
    }
    memcpy(regs.regs, saved.gpr, sizeof(regs.regs));
    regs.regs[0] = 0;
    regs.sepc = pc;
    memcpy(regs.fp, saved.fp, sizeof(regs.fp));
    regs.fcsr = saved.fcsr & MINIOS_PROC_SIGNAL_FCSR_MASK;
    return static_cast<i64>(regs.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT]);
}
}  // namespace

void deliver(arch::trap::TrapFrame& frame) {
    sched::Delivery delivery;
    const auto available = sched::next_signal(delivery, &frame);
    auto& task = *sched::current();
    auto& pending = task.signals->signal_return;
    if (pending.restart) {
        const auto restart_no_interrupt = pending.restart_no_interrupt;
        pending.restart = false;
        pending.restart_no_interrupt = false;
        const auto restart_action =
            !available || (delivery.action.flags & sched::MINIOS_SCHED_SIGNAL_RESTART_FLAG) != 0;
        if (restart_no_interrupt || restart_action) {
            frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT] = pending.argument;
            frame.sepc -= arch::MINIOS_ARCH_ECALL_INSTRUCTION_BYTES;
        }
    }
    if (!available && pending.suspended) {
        task.signals->signal_mask.store(pending.saved_mask);
        pending.suspended = false;
    }
    if (available) {
        install(frame, delivery, false);
    }
}

void fault(arch::trap::TrapFrame& frame, u32 number) {
    auto& task = *sched::current();
    if (task.ptrace_tracer) {
        const auto injected = sched::ptrace_fault_stop(task, frame, number);
        if (task.io_canceled.load() ||
            task.group_leader().group_exit.load() != sched::MINIOS_SCHED_GROUP_RUNNING_STATUS) {
            return;
        }
        if (!injected) {
            return;
        }
        number = injected;
    }
    if (task.signals->signal_mask.load() & sched::signal_bit(number)) {
        maybe_dump_core(task, number, frame);
        sched::exit_current(-static_cast<i32>(number));
    }
    sched::SignalAction handler;
    sched::change_action(number, nullptr, handler);
    if (handler.handler <= sched::MINIOS_SCHED_SIGNAL_IGNORE_HANDLER) {
        if (handler.handler == 0) {
            maybe_dump_core(task, number, frame);
        }
        sched::exit_current(-static_cast<i32>(number));
    }
    install(frame, {handler, number}, true);
}

namespace detail {
void broken_pipe() {
    auto& task = *sched::current();
    (void)sched::send_signal(task.group_leader().visible_pid(), MINIOS_PROC_SIGNAL_PIPE_NUMBER, task.visible_pid());
}

static i64 suspend(vaddr_t set, u64 size) {
    if (size != sizeof(u64)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    u64 mask = 0;
    const auto loaded = syscall::copy_from_user(&mask, set, size);
    if (!loaded) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    mask &= ~sched::MINIOS_SCHED_SIGNAL_FIXED_MASK;
    auto& task = *sched::current();
    task.signals->signal_return.saved_mask = task.signals->signal_mask.exchange(mask);
    task.signals->signal_return.suspended = true;
    sched::sleep_until(task.process->changes,
                       [&] { return (sched::pending_signals() & ~mask) || task.io_canceled.load(); });
    return MINIOS_PROC_SIGNAL_INTERRUPTED_ERROR;
}

static i64 await_signal(u64 wanted, u64 deadline, sched::Delivery& delivery) {
    auto& task = *sched::current();
    auto& queue = task.process->changes;
    for (;;) {
        const auto received = sched::take_signal(wanted, delivery);
        if (received) {
            return delivery.number;
        }
        if (task.canceled()) {
            return MINIOS_PROC_SIGNAL_INTERRUPTED_ERROR;
        }
        if (arch::timer::ticks() >= deadline) {
            return MINIOS_PROC_SIGNAL_AGAIN_ERROR;
        }
        sched::WaitEntry entry{};
        sched::prepare_to_wait(queue, &entry);
        if (!(sched::pending_signals() & wanted) && !task.canceled()) {
            if (deadline == UINT64_MAX) {
                sched::schedule_sleep();
            } else {
                sched::schedule_sleep_until(deadline);
            }
        }
        sched::finish_wait(queue, &entry);
    }
}

static i64 timed_wait(vaddr_t set, vaddr_t dst, vaddr_t timeout, u64 size) {
    if (size != sizeof(u64)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    u64 wanted = 0;
    const auto loaded = syscall::copy_from_user(&wanted, set, size);
    if (!loaded) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    wanted &= ~sched::MINIOS_SCHED_SIGNAL_FIXED_MASK;
    u64 deadline = UINT64_MAX;
    if (timeout) {
        const auto checked = relative_deadline(timeout, deadline);
        if (checked) {
            return checked;
        }
    }
    if (dst) {
        const auto prepared = syscall::prepare_user_write(dst, sizeof(SignalInfo));
        if (!prepared) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    auto& mask = sched::current()->signals->signal_mask;
    const auto old = mask.load();
    mask.store(old & ~wanted);
    sched::Delivery delivery;
    const auto result = await_signal(wanted, deadline, delivery);
    mask.store(old);
    if (result < 0 || !dst) {
        return result;
    }
    SignalInfo info{};
    fill_signal_info(info, delivery);
    const auto copied = syscall::copy_to_present_user(dst, &info, sizeof(info));
    if (!copied) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return result;
}

i64 queue_signal_info(i32 pid, i32 tid, u64 signal, vaddr_t address) {
    if (!signal || signal > sched::MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    SignalInfo info{};
    const auto loaded = syscall::copy_from_user(&info, address, sizeof(info));
    if (!loaded) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (info.number != static_cast<i32>(signal)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    auto& caller = *sched::current();
    const auto uid = caller.process ? caller.process->uid : 0;
    return sched::send_signal_info(pid, static_cast<u32>(signal), tid, info.code, uid, info.payload[1]);
}

i64 signal_call(arch::trap::TrapFrame& frame) {
    const auto nr = frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER];
    const auto a = frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
    const auto b = frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT];
    const auto c = frame.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT];
    const auto d = frame.regs[arch::MINIOS_ARCH_ECALL_FOURTH_ARGUMENT];
    switch (nr) {
        case MINIOS_PROC_LINUX_KILL_NUMBER: {
            return sched::send_signal(static_cast<i32>(a), static_cast<u32>(b));
        }
        case MINIOS_PROC_LINUX_TKILL_NUMBER: {
            if (static_cast<i32>(a) <= 0) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            return sched::send_signal(0, static_cast<u32>(b), static_cast<i32>(a));
        }
        case MINIOS_PROC_LINUX_TGKILL_NUMBER: {
            if (static_cast<i32>(a) <= 0 || static_cast<i32>(b) <= 0) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            return sched::send_signal(static_cast<i32>(a), static_cast<u32>(c), static_cast<i32>(b));
        }
        case MINIOS_PROC_LINUX_ALTSTACK_NUMBER: {
            return alt_stack(a, b, frame.regs[arch::MINIOS_ARCH_ECALL_STACK_REGISTER]);
        }
        case MINIOS_PROC_LINUX_SIGACTION_NUMBER: {
            return action(a, b, c, d);
        }
        case MINIOS_PROC_LINUX_SUSPEND_NUMBER: {
            return suspend(a, b);
        }
        case MINIOS_PROC_LINUX_TIMEDWAIT_NUMBER: {
            return timed_wait(a, b, c, d);
        }
        case MINIOS_PROC_LINUX_SIGQUEUEINFO_NUMBER: {
            return queue_signal_info(static_cast<i32>(a), 0, b, c);
        }
        case MINIOS_PROC_LINUX_TGSIGQUEUEINFO_NUMBER: {
            if (static_cast<i32>(a) <= 0 || static_cast<i32>(b) <= 0) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            return queue_signal_info(static_cast<i32>(a), static_cast<i32>(b), c, d);
        }
        case MINIOS_PROC_LINUX_SIGMASK_NUMBER: {
            return signal_mask(a, b, c, d);
        }
        case MINIOS_PROC_LINUX_SIGPENDING_NUMBER: {
            if (b != sizeof(u64)) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            const auto pending = sched::pending_signals() & sched::current()->signals->signal_mask.load();
            const auto stored = syscall::copy_to_user(a, &pending, sizeof(pending));
            if (!stored) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            return 0;
        }
        case MINIOS_PROC_LINUX_SIGRETURN_NUMBER: {
            return restore(frame);
        }
        default: {
            return MINIOS_PROC_SIGNAL_UNSUPPORTED_ERROR;
        }
    }
}
}  // namespace detail
}  // namespace proc::linux_abi
