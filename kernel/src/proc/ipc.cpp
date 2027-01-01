#include <arch/timer.hpp>
#include <fs/vfs.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <proc/ipc.hpp>
#include <proc/userns.hpp>
#include <sched/sched.hpp>

namespace proc {
u32 IpcShmSegment::status_mode() const {
    constexpr u32 MINIOS_PROC_IPC_SHM_DEST_MODE = 01000;
    constexpr u32 MINIOS_PROC_IPC_SHM_LOCKED_MODE = 02000;
    const auto locked = this->file && this->file->inode->shm_locked;
    return this->mode | (this->removed ? MINIOS_PROC_IPC_SHM_DEST_MODE : 0) |
           (locked ? MINIOS_PROC_IPC_SHM_LOCKED_MODE : 0);
}

fs::File* IpcShmSegment::retire_locked() {
    if (!this->removed || this->pending_attaches) {
        return nullptr;
    }
    if (this->attachments) {
        return nullptr;
    }
    auto* const retired = this->file;
    retired->inode->shm_owner = nullptr;
    *this = {};
    return retired;
}

void IpcShmSegment::open_mapping() {
    auto* const ns = this->owner;
    ipc::get(ns);
    sync::IrqLockGuard guard(ns->lock);
    ++this->attachments;
    this->atime = arch::timer::ticks() / arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
    this->lpid.assign(sched::current()->group_leader());
}

void IpcShmSegment::close_mapping(bool record_detach) {
    auto* const ns = this->owner;
    fs::File* retired = nullptr;
    {
        sync::IrqLockGuard guard(ns->lock);
        KASSERT(this->attachments, "shared memory attachment underflow");
        --this->attachments;
        if (record_detach) {
            this->dtime = arch::timer::ticks() / arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
            this->lpid.assign(sched::current()->group_leader());
        }
        retired = this->retire_locked();
    }
    fs::close(retired);
    ipc::put(ns);
}

usize IpcShmSegment::resident_pages() const {
    static_assert(MINIOS_PROC_IPC_SHM_MAX_PAGES <= sizeof(u64) * __CHAR_BIT__);
    return this->file && this->file->inode ? fs::shm_resident_pages(*this->file->inode) : 0;
}

namespace ipc {
namespace {
lib::Atomic<u64> g_next_ipc_namespace_id{MINIOS_PROC_IPC_NAMESPACE_FIRST_ID};
IpcNamespace g_root_ipc_ns{};
}  // namespace

void init() {
    strncpy(g_root_ipc_ns.name, "root", sizeof(g_root_ipc_ns.name) - 1);
    g_root_ipc_ns.id = MINIOS_PROC_IPC_ROOT_NAMESPACE_ID;
    g_root_ipc_ns.user_ns = nullptr;
}

IpcNamespace* root() {
    return &g_root_ipc_ns;
}

IpcNamespace* clone(IpcNamespace* source, userns::UserNamespace* owner) {
    auto* const ns = new IpcNamespace();
    if (!ns) {
        return nullptr;
    }
    auto* const parent = source ? source : &g_root_ipc_ns;
    strncpy(ns->name, parent->name, sizeof(ns->name) - 1);
    ns->id = g_next_ipc_namespace_id.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (owner) {
        userns::get(owner);
        ns->user_ns = owner;
    }
    return ns;
}

void get(IpcNamespace* ns) {
    if (!ns || ns == &g_root_ipc_ns) {
        return;
    }
    ns->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void put(IpcNamespace* ns) {
    if (!ns || ns == &g_root_ipc_ns) {
        return;
    }
    const auto refs = ns->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (refs != 1) {
        return;
    }
    auto* const owner = ns->user_ns;
    for (auto& segment : ns->shm_segments) {
        if (segment.used && segment.file) {
            KASSERT(!segment.attachments && !segment.pending_attaches, "destroying a pinned shared segment");
            segment.file->inode->shm_owner = nullptr;
            fs::close(segment.file);
            segment.file = nullptr;
        }
    }
    delete ns;
    if (owner) {
        userns::put(owner);
    }
}

u64 namespace_id(const IpcNamespace* ns) {
    return ns ? ns->id : MINIOS_PROC_IPC_ROOT_NAMESPACE_ID;
}

}  // namespace ipc
}  // namespace proc
