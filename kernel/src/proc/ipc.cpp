#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <proc/container.hpp>
#include <proc/ipc.hpp>
#include <proc/userns.hpp>
#include <sched/sched.hpp>

namespace proc {
namespace {
constexpr usize MINIOS_PROC_IPC_MEMLOCK_ACCOUNT_LIMIT = 128;
struct LockAccount {
    const userns::UserNamespace* ns = nullptr;
    u32 uid = 0;
    u64 bytes = 0;
};

sync::IrqSpinLock g_memlock_lock;
LockAccount g_memlock_accounts[MINIOS_PROC_IPC_MEMLOCK_ACCOUNT_LIMIT]{};

// Namespace identity is pinned by the charging segment, including parents.
LockAccount* find_lock_account(const userns::UserNamespace* ns, u32 uid) {
    LockAccount* empty = nullptr;
    for (auto& account : g_memlock_accounts) {
        if (!account.bytes) {
            empty = &account;
        } else if (account.ns == ns && account.uid == uid) {
            return &account;
        }
    }
    return empty;
}

void release_lock_accounts(const userns::UserNamespace* ns, u32 uid, u64 bytes, usize count) {
    while (count) {
        auto* const account = find_lock_account(ns, uid);
        KASSERT(account && account->bytes >= bytes, "shared memory lock accounting underflow");
        account->bytes -= bytes;
        if (!account->bytes) {
            *account = {};
        }
        if (!ns) {
            break;
        }
        uid = ns->owner_uid;
        ns = ns->parent;
        --count;
    }
}

bool charge_lock_accounts(const userns::UserNamespace* leaf, u32 real_uid, u64 bytes, u64 limit_bytes,
                          bool privileged) {
    const auto* ns = leaf;
    auto uid = real_uid;
    usize charged = 0;
    sync::IrqLockGuard guard(g_memlock_lock);
    for (;;) {
        auto* const account = find_lock_account(ns, uid);
        const auto fits = account && bytes <= UINT64_MAX - account->bytes;
        const auto allowed = fits && (privileged || account->bytes + bytes <= limit_bytes);
        if (!allowed) {
            release_lock_accounts(leaf, real_uid, bytes, charged);
            return false;
        }
        account->ns = ns;
        account->uid = uid;
        account->bytes += bytes;
        ++charged;
        if (!ns) {
            return true;
        }
        limit_bytes = ns->parent_memlock_bytes;
        uid = ns->owner_uid;
        ns = ns->parent;
    }
}
}  // namespace

bool IpcShmSegment::lock_memory(const sched::Credentials& caller, u64 limit_bytes) {
    auto& inode = *this->file->inode;
    if (inode.shm_locked) {
        return true;
    }
    const auto privileged = userns::capable(caller, nullptr, userns::MINIOS_PROC_USERNS_CAP_IPC_LOCK);
    const auto uid = caller.uid;
    auto* const ns = caller.user_ns;
    if (!charge_lock_accounts(ns, uid, this->mapping_bytes, limit_bytes, privileged)) {
        return false;
    }
    this->locker_uid = uid;
    this->locker_ns = ns;
    userns::get(this->locker_ns);
    fs::page_cache::set_shm_locked(inode, true);
    return true;
}

void IpcShmSegment::unlock_memory() {
    auto& inode = *this->file->inode;
    if (!inode.shm_locked) {
        return;
    }
    fs::page_cache::set_shm_locked(inode, false);
    {
        sync::IrqLockGuard guard(g_memlock_lock);
        release_lock_accounts(this->locker_ns, this->locker_uid, this->mapping_bytes,
                              MINIOS_PROC_IPC_MEMLOCK_ACCOUNT_LIMIT);
    }
    userns::put(this->locker_ns);
    this->locker_ns = nullptr;
    this->locker_uid = 0;
}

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
    this->unlock_memory();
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
    this->atime = ipc::realtime_seconds();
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
            this->dtime = ipc::realtime_seconds();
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

u64 realtime_seconds() {
    return container::realtime_clock_ns() / MINIOS_PROC_CONTAINER_TIME_NSEC_PER_SECOND;
}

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
            segment.unlock_memory();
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
