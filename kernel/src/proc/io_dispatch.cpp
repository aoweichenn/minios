#include <arch/csr.hpp>
#include <arch/timer.hpp>
#include <drivers/virtio_blk.hpp>
#include <lib/panic.hpp>
#include <proc/container.hpp>
#include <proc/detail/io_dispatch.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace proc::container {
namespace {
using Ticket = detail::IoTicket<MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT>;
constinit detail::IoDispatchQueue<MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT> g_dispatch;
constinit sync::TicketSpinLock g_dispatch_lock;
constinit IoShare g_root_io{};

// Migration cannot remove the current owner while we assemble the path.
// Its reference then pins every ancestor until the synchronous call ends.
Cgroup* prepare_ticket(Ticket& request) {
    auto* const task = sched::current();
    if (!task) {
        return nullptr;
    }
    sync::IrqLockGuard guard(task->cgroup_membership_lock);
    auto* owner = task->cgroup;
    while (owner && owner != root_cgroup()) {
        if (cgroup_available_controllers(owner) & MINIOS_PROC_CONTAINER_CGROUP_CONTROL_IO_BIT) {
            break;
        }
        owner = owner->parent;
    }
    get_cgroup(owner);
    for (auto* cursor = owner; cursor && cursor != root_cgroup(); cursor = cursor->parent) {
        KASSERT(request.levels < MINIOS_PROC_CONTAINER_CGROUP_DEPTH_LIMIT, "I/O hierarchy too deep");
        ++request.levels;
    }
    auto* cursor = owner;
    for (auto i = request.levels; i; --i) {
        request.path[i - 1] = &cursor->io_share;
        cursor = cursor->parent;
    }
    return owner;
}

void* enter_device(u64 block, bool flush, u64& queued_us) {
    Ticket request{};
    request.block = block;
    request.barrier = flush;
    auto* const owner = prepare_ticket(request);
    if (!request.levels) {
        request.path[0] = &g_root_io;
        request.levels = 1;
    }
    {
        sync::SpinLockGuard guard(g_dispatch_lock);
        g_dispatch.submit(request, arch::timer::microseconds());
    }
    while (!request.granted.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        arch::cpu_relax();
    }
    queued_us = request.queued_us;
    return owner;
}

void leave_device(void* cookie) {
    {
        sync::SpinLockGuard guard(g_dispatch_lock);
        g_dispatch.complete(arch::timer::microseconds());
    }
    destroy_cgroup(static_cast<Cgroup*>(cookie));
}
constexpr drivers::virtio_blk::DispatchHooks MINIOS_PROC_IO_DISPATCH_HOOKS{enter_device, leave_device};
}  // namespace

void init_io_dispatch() {
    if (drivers::virtio_blk::is_real_virtio()) {
        drivers::virtio_blk::set_dispatch_hooks(MINIOS_PROC_IO_DISPATCH_HOOKS);
    }
}
}  // namespace proc::container
