#include <arch/timer.hpp>
#include <fs/vfs.hpp>
#include <lib/new.hpp>
#include <lib/string.hpp>
#include <mm/vma.hpp>
#include <proc/detail/linux_ipc.hpp>
#include <proc/ipc.hpp>
#include <proc/syscall.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace proc::linux_abi::detail {
namespace {

constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_ENOENT_CODE = -2;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_EINTR_CODE = -4;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_E2BIG_CODE = -7;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_EAGAIN_CODE = -11;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_ENOMEM_CODE = -12;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE = -13;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE = -14;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_EEXIST_CODE = -17;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE = -22;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_EFBIG_CODE = -27;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_ENOSPC_CODE = -28;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_ERANGE_CODE = -34;
constexpr i64 MINIOS_PROC_LINUX_SYSVIPC_EIDRM_CODE = -43;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_CREATE_FLAG = 01000;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_EXCL_FLAG = 02000;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_NOWAIT_FLAG = 04000;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_UNDO_FLAG = 0x1000;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_RMID_COMMAND = 0;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SET_COMMAND = 1;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_STAT_COMMAND = 2;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_INFO_COMMAND = 3;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_STAT_COMMAND = 18;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_INFO_COMMAND = 19;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_STAT_ANY_COMMAND = 20;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SHM_LOCK_COMMAND = 11;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SHM_UNLOCK_COMMAND = 12;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SHM_STAT_COMMAND = 13;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SHM_INFO_COMMAND = 14;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SHM_STAT_ANY_COMMAND = 15;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SHM_LOCKED_MODE = 02000;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_GETPID_COMMAND = 11;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_GETVAL_COMMAND = 12;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_GETALL_COMMAND = 13;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_GETNCNT_COMMAND = 14;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_GETZCNT_COMMAND = 15;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_SETVAL_COMMAND = 16;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SEM_SETALL_COMMAND = 17;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_IPC_64_FLAG = 0x100;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SHM_RDONLY_FLAG = 010000;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SHM_RND_FLAG = 020000;
constexpr i32 MINIOS_PROC_LINUX_SYSVIPC_SHM_DEST_MODE = 01000;
constexpr u32 MINIOS_PROC_LINUX_SYSVIPC_MODE_MASK = 0777;
constexpr u32 MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION = 4;
constexpr u32 MINIOS_PROC_LINUX_SYSVIPC_WRITE_PERMISSION = 2;
constexpr u64 MINIOS_PROC_LINUX_SYSVIPC_TIMER_HZ = 100;
constexpr u64 MINIOS_PROC_LINUX_SYSVIPC_NS_PER_SECOND = 1000000000ULL;
constexpr u64 MINIOS_PROC_LINUX_SYSVIPC_NS_PER_TICK =
    MINIOS_PROC_LINUX_SYSVIPC_NS_PER_SECOND / MINIOS_PROC_LINUX_SYSVIPC_TIMER_HZ;
constexpr usize MINIOS_PROC_LINUX_SYSVIPC_UNDO_LIMIT = 64;

struct LinuxIpcPerm {
    i32 key = 0;
    u32 uid = 0;
    u32 gid = 0;
    u32 cuid = 0;
    u32 cgid = 0;
    u32 mode = 0;
    i32 seq = 0;
    i64 pad1 = 0;
    i64 pad2 = 0;
};
static_assert(sizeof(LinuxIpcPerm) == 48);

struct LinuxSemIdDs {
    LinuxIpcPerm sem_perm{};
    i64 sem_otime = 0;
    i64 sem_ctime = 0;
    u16 sem_nsems = 0;
    u8 sem_nsems_pad[6]{};
    i64 unused3 = 0;
    i64 unused4 = 0;
};
static_assert(sizeof(LinuxSemIdDs) == 88);

struct LinuxShmIdDs {
    LinuxIpcPerm shm_perm{};
    u64 shm_segsz = 0;
    i64 shm_atime = 0;
    i64 shm_dtime = 0;
    i64 shm_ctime = 0;
    i32 shm_cpid = 0;
    i32 shm_lpid = 0;
    u64 shm_nattch = 0;
    u64 pad1 = 0;
    u64 pad2 = 0;
};
static_assert(sizeof(LinuxShmIdDs) == 112);

struct LinuxSembuf {
    u16 sem_num = 0;
    i16 sem_op = 0;
    i16 sem_flg = 0;
};
static_assert(sizeof(LinuxSembuf) == 6);

struct LinuxSemInfo {
    i32 semmap = 0;
    i32 semmni = 0;
    i32 semmns = 0;
    i32 semmnu = 0;
    i32 semmsl = 0;
    i32 semopm = 0;
    i32 semume = 0;
    i32 semusz = 0;
    i32 semvmx = 0;
    i32 semaem = 0;
};
static_assert(sizeof(LinuxSemInfo) == 40);

struct LinuxShmInfo {
    i32 used_ids = 0;
    u32 used_ids_pad = 0;
    u64 shm_tot = 0;
    u64 shm_rss = 0;
    u64 shm_swp = 0;
    u64 swap_attempts = 0;
    u64 swap_successes = 0;
};
static_assert(sizeof(LinuxShmInfo) == 48);

struct LinuxShmControlInfo {
    u64 shmmax = 0;
    u64 shmmin = 0;
    u64 shmmni = 0;
    u64 shmseg = 0;
    u64 shmall = 0;
    u64 unused[4]{};
};
static_assert(sizeof(LinuxShmControlInfo) == 72);

struct LinuxTimespec {
    i64 seconds = 0;
    i64 nanoseconds = 0;
};

enum class SemBlockKind : u8 {
    MINIOS_PROC_SYSVIPC_SEM_BLOCK_NONE,
    MINIOS_PROC_SYSVIPC_SEM_BLOCK_INCREASE,
    MINIOS_PROC_SYSVIPC_SEM_BLOCK_ZERO,
};

enum class SemEvaluationResult : u8 {
    MINIOS_PROC_SYSVIPC_SEM_READY,
    MINIOS_PROC_SYSVIPC_SEM_BLOCKED,
    MINIOS_PROC_SYSVIPC_SEM_FLAGS,
    MINIOS_PROC_SYSVIPC_SEM_INVALID,
    MINIOS_PROC_SYSVIPC_SEM_RANGE,
};

struct SemEvaluation {
    SemEvaluationResult result = SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_READY;
    SemBlockKind block = SemBlockKind::MINIOS_PROC_SYSVIPC_SEM_BLOCK_NONE;
    usize sem_index = 0;
    usize operation_index = 0;
};

struct SemUndoRecord {
    bool used = false;
    sched::SemUndoContext* owner = nullptr;
    IpcNamespace* ns = nullptr;
    u32 semid = 0;
    u16 index = 0;
    i32 adjustment = 0;
};

struct SemPlan {
    i32 values[MINIOS_PROC_IPC_SEM_COUNT_LIMIT]{};
    i32 adjustments[MINIOS_PROC_IPC_SEM_COUNT_LIMIT]{};
    bool touched[MINIOS_PROC_IPC_SEM_COUNT_LIMIT]{};
    bool uses_undo = false;
};

SemUndoRecord g_sem_undo[MINIOS_PROC_LINUX_SYSVIPC_UNDO_LIMIT]{};
sync::IrqSpinLock g_sem_undo_lock;

u64 ipc_seconds() {
    return arch::timer::ticks() / MINIOS_PROC_LINUX_SYSVIPC_TIMER_HZ;
}

bool ipc_allowed_set(const IpcNamespace& ns, const IpcSemSet& set, const sched::Process& process, u32 need) {
    return ipc_access_allowed(process, ns.user_ns, {set.uid, set.cuid, set.gid, set.cgid, set.mode}, need);
}

bool ipc_allowed_segment(const IpcNamespace& ns, const IpcShmSegment& segment, const sched::Process& process,
                         u32 need) {
    return ipc_access_allowed(process, ns.user_ns, {segment.uid, segment.cuid, segment.gid, segment.cgid, segment.mode},
                              need);
}

// Both the initial lookup and the recheck after reserving a backing
// file must use the same error precedence and permission calculation.
i64 existing_shm_id(const IpcNamespace& ns, const IpcShmSegment& segment, const sched::Process& process, usize size,
                    u32 mode, bool exclusive_create) {
    if (exclusive_create) {
        return MINIOS_PROC_LINUX_SYSVIPC_EEXIST_CODE;
    }
    if (size > segment.size) {
        return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
    }
    if (!ipc_allowed_segment(ns, segment, process, mode)) {
        return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
    }
    return static_cast<i64>(segment.id);
}

bool ipc_is_owner_or_admin(const IpcNamespace& ns, u32 uid, u32 cuid, const sched::Process& process) {
    if (process.euid == uid || process.euid == cuid) {
        return true;
    }
    return proc::userns::capable(process, ns.user_ns, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
}

IpcSemSet* find_sem_set_locked(IpcNamespace& ns, i32 semid) {
    if (semid < 0) {
        return nullptr;
    }
    const auto wanted = static_cast<u32>(semid);
    for (auto& set : ns.sem_sets) {
        if (set.used && set.id == wanted) {
            return &set;
        }
    }
    return nullptr;
}

IpcSemSet* find_sem_key_locked(IpcNamespace& ns, i32 key) {
    for (auto& set : ns.sem_sets) {
        if (set.used && set.key == key) {
            return &set;
        }
    }
    return nullptr;
}

IpcSemSet* sem_at_locked(IpcNamespace& ns, usize index) {
    if (index >= MINIOS_PROC_IPC_SEM_SET_LIMIT) {
        return nullptr;
    }
    auto& set = ns.sem_sets[index];
    return set.used ? &set : nullptr;
}

i64 highest_sem_index_locked(const IpcNamespace& ns) {
    i64 highest = 0;
    for (usize i = 0; i < MINIOS_PROC_IPC_SEM_SET_LIMIT; ++i) {
        if (ns.sem_sets[i].used) {
            highest = static_cast<i64>(i);
        }
    }
    return highest;
}

void fill_sem_info(const IpcNamespace& ns, LinuxSemInfo& info, bool active_counts) {
    i32 active = 0;
    i32 members = 0;
    for (const auto& set : ns.sem_sets) {
        if (set.used) {
            ++active;
            members += static_cast<i32>(set.nsems);
        }
    }
    info.semmap = static_cast<i32>(MINIOS_PROC_IPC_SEM_SET_LIMIT);
    info.semmni = static_cast<i32>(MINIOS_PROC_IPC_SEM_SET_LIMIT);
    info.semmns = static_cast<i32>(MINIOS_PROC_IPC_SEM_SET_LIMIT * MINIOS_PROC_IPC_SEM_COUNT_LIMIT);
    info.semmnu = static_cast<i32>(MINIOS_PROC_LINUX_SYSVIPC_UNDO_LIMIT);
    info.semmsl = static_cast<i32>(MINIOS_PROC_IPC_SEM_COUNT_LIMIT);
    info.semopm = static_cast<i32>(MINIOS_PROC_IPC_SEM_OP_LIMIT);
    info.semume = static_cast<i32>(MINIOS_PROC_LINUX_SYSVIPC_UNDO_LIMIT);
    info.semusz = active_counts ? active : static_cast<i32>(sizeof(SemUndoRecord));
    info.semvmx = MINIOS_PROC_IPC_SEM_VALUE_LIMIT;
    info.semaem = active_counts ? members : MINIOS_PROC_IPC_SEM_VALUE_LIMIT;
}

IpcShmSegment* shm_at_locked(IpcNamespace& ns, usize index) {
    if (index >= MINIOS_PROC_IPC_SHM_SEGMENT_LIMIT) {
        return nullptr;
    }
    auto& segment = ns.shm_segments[index];
    return segment.used ? &segment : nullptr;
}

i64 highest_shm_index_locked(const IpcNamespace& ns) {
    i64 highest = 0;
    for (usize i = 0; i < MINIOS_PROC_IPC_SHM_SEGMENT_LIMIT; ++i) {
        if (ns.shm_segments[i].used) {
            highest = static_cast<i64>(i);
        }
    }
    return highest;
}

void fill_shm_info(const IpcNamespace& ns, LinuxShmInfo& info) {
    static_assert(MINIOS_PROC_IPC_SHM_MAX_PAGES <= sizeof(u64) * __CHAR_BIT__);
    for (const auto& segment : ns.shm_segments) {
        if (!segment.used) {
            continue;
        }
        ++info.used_ids;
        info.shm_tot += segment.mapping_bytes / mm::MINIOS_MM_PAGE_SIZE_BYTES;
        if (segment.file && segment.file->inode) {
            info.shm_rss += fs::shm_resident_pages(*segment.file->inode);
        }
    }
}

IpcSemSet* free_sem_slot_locked(IpcNamespace& ns) {
    for (auto& set : ns.sem_sets) {
        if (!set.used) {
            return &set;
        }
    }
    return nullptr;
}

IpcSemSet* create_sem_set_locked(IpcNamespace& ns, i32 key, u32 count, u32 mode, const sched::Process& process) {
    auto* const set = free_sem_slot_locked(ns);
    if (!set) {
        return nullptr;
    }
    new (set) IpcSemSet{};
    set->used = true;
    set->key = key;
    set->id = ns.next_sem_id++;
    set->uid = process.euid;
    set->gid = process.egid;
    set->cuid = process.euid;
    set->cgid = process.egid;
    set->mode = mode & MINIOS_PROC_LINUX_SYSVIPC_MODE_MASK;
    set->ctime = ipc_seconds();
    set->nsems = count;
    return set;
}

IpcShmSegment* find_shm_segment_locked(IpcNamespace& ns, i32 shmid) {
    if (shmid < 0) {
        return nullptr;
    }
    const auto wanted = static_cast<u32>(shmid);
    for (auto& segment : ns.shm_segments) {
        if (segment.used && segment.id == wanted) {
            return &segment;
        }
    }
    return nullptr;
}

IpcShmSegment* find_shm_key_locked(IpcNamespace& ns, i32 key) {
    for (auto& segment : ns.shm_segments) {
        if (!segment.used || segment.removed) {
            continue;
        }
        if (segment.key == key) {
            return &segment;
        }
    }
    return nullptr;
}

IpcShmSegment* free_shm_slot_locked(IpcNamespace& ns) {
    for (auto& segment : ns.shm_segments) {
        if (!segment.used) {
            return &segment;
        }
    }
    return nullptr;
}

usize shm_nattch(const IpcShmSegment& segment) {
    if (!segment.file || !segment.file->inode) {
        return 0;
    }
    return mm::mm_count_shared_mappings(segment.file->inode);
}

// 调用者不持 ns->lock。关闭在删除标记置位且最后一个映射解除后的段文件。
void reap_removed_shm(IpcNamespace& ns) {
    fs::File* files[MINIOS_PROC_IPC_SHM_SEGMENT_LIMIT]{};
    usize count = 0;
    {
        sync::IrqLockGuard guard(ns.lock);
        for (auto& segment : ns.shm_segments) {
            if (!segment.used || !segment.removed) {
                continue;
            }
            if (!segment.file) {
                continue;
            }
            if (shm_nattch(segment) != 0) {
                continue;
            }
            files[count++] = segment.file;
            segment = IpcShmSegment{};
        }
    }
    for (usize i = 0; i < count; ++i) {
        fs::close(files[i]);
    }
}

void fill_sem_status(const IpcSemSet& set, LinuxSemIdDs& status) {
    status.sem_perm.key = set.key;
    status.sem_perm.uid = set.uid;
    status.sem_perm.gid = set.gid;
    status.sem_perm.cuid = set.cuid;
    status.sem_perm.cgid = set.cgid;
    status.sem_perm.mode = set.mode;
    status.sem_otime = static_cast<i64>(set.otime);
    status.sem_ctime = static_cast<i64>(set.ctime);
    status.sem_nsems = static_cast<u16>(set.nsems);
}

void fill_shm_status(const IpcShmSegment& segment, usize attach_count, const PidNamespace* viewer,
                     LinuxShmIdDs& status) {
    status.shm_perm.key = segment.key;
    status.shm_perm.uid = segment.uid;
    status.shm_perm.gid = segment.gid;
    status.shm_perm.cuid = segment.cuid;
    status.shm_perm.cgid = segment.cgid;
    status.shm_perm.mode = segment.mode | (segment.removed ? MINIOS_PROC_LINUX_SYSVIPC_SHM_DEST_MODE : 0) |
                           (segment.locked ? MINIOS_PROC_LINUX_SYSVIPC_SHM_LOCKED_MODE : 0);
    status.shm_segsz = segment.size;
    status.shm_atime = static_cast<i64>(segment.atime);
    status.shm_dtime = static_cast<i64>(segment.dtime);
    status.shm_ctime = static_cast<i64>(segment.ctime);
    status.shm_cpid = static_cast<i32>(segment.cpid.visible(viewer));
    status.shm_lpid = static_cast<i32>(segment.lpid.visible(viewer));
    status.shm_nattch = attach_count;
}

bool belongs_to(const SemUndoRecord& record, const sched::SemUndoContext* owner, const IpcNamespace& ns, u32 id) {
    const auto same_set = record.ns == &ns && record.semid == id;
    const auto owned = record.used && record.owner == owner;
    return owned && same_set;
}

// All changes for a live set hold ns.lock first. Snapshotting the adjustments
// is therefore sufficient until commit, including for CLONE_SYSVSEM users.
SemEvaluation evaluate_sem_operations(const IpcNamespace& ns, const IpcSemSet& set, const sched::SemUndoContext* owner,
                                      const LinuxSembuf* operations, usize count, SemPlan& plan) {
    SemEvaluation evaluation{};
    for (usize i = 0; i < count; ++i) {
        const auto flags = static_cast<i32>(operations[i].sem_flg);
        const auto allowed = MINIOS_PROC_LINUX_SYSVIPC_NOWAIT_FLAG | MINIOS_PROC_LINUX_SYSVIPC_SEM_UNDO_FLAG;
        if ((flags & ~allowed) != 0) {
            evaluation.result = SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_FLAGS;
            return evaluation;
        }
        if (operations[i].sem_num >= set.nsems) {
            evaluation.result = SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_INVALID;
            return evaluation;
        }
        plan.touched[operations[i].sem_num] = true;
        if ((flags & MINIOS_PROC_LINUX_SYSVIPC_SEM_UNDO_FLAG) && operations[i].sem_op) {
            plan.uses_undo = true;
        }
    }
    if (plan.uses_undo) {
        sync::IrqLockGuard guard(g_sem_undo_lock);
        for (const auto& record : g_sem_undo) {
            if (belongs_to(record, owner, ns, set.id)) {
                plan.adjustments[record.index] = record.adjustment;
            }
        }
    }
    for (usize i = 0; i < set.nsems; ++i) {
        plan.values[i] = set.values[i];
    }
    for (usize i = 0; i < count; ++i) {
        const auto& operation = operations[i];
        const auto sem_index = static_cast<usize>(operation.sem_num);
        const auto operation_value = static_cast<i32>(operation.sem_op);
        const auto updated = plan.values[sem_index] + operation_value;
        const auto waiting_zero = !operation_value && updated != 0;
        if (updated < 0 || waiting_zero) {
            evaluation.result = SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_BLOCKED;
            evaluation.block = waiting_zero ? SemBlockKind::MINIOS_PROC_SYSVIPC_SEM_BLOCK_ZERO
                                            : SemBlockKind::MINIOS_PROC_SYSVIPC_SEM_BLOCK_INCREASE;
            evaluation.sem_index = sem_index;
            evaluation.operation_index = i;
            return evaluation;
        }
        if (updated > MINIOS_PROC_IPC_SEM_VALUE_LIMIT) {
            evaluation.result = SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_RANGE;
            return evaluation;
        }
        if (operation.sem_flg & MINIOS_PROC_LINUX_SYSVIPC_SEM_UNDO_FLAG) {
            auto& adjustment = plan.adjustments[sem_index];
            adjustment -= operation_value;
            if (adjustment < -MINIOS_PROC_IPC_SEM_VALUE_LIMIT - 1 || adjustment > MINIOS_PROC_IPC_SEM_VALUE_LIMIT) {
                evaluation.result = SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_RANGE;
                return evaluation;
            }
        }
        plan.values[sem_index] = updated;
    }
    evaluation.result = SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_READY;
    return evaluation;
}

// ns.lock excludes readers of the set. Check global capacity and replace the
// whole adjustment vector under one lock, reusing entries that cancel to zero.
bool commit_sem_undo_locked(sched::SemUndoContext* owner, IpcNamespace& ns, const IpcSemSet& set, const SemPlan& plan) {
    if (!plan.uses_undo) {
        return true;
    }
    usize needed = 0;
    for (usize i = 0; i < set.nsems; ++i) {
        needed += plan.adjustments[i] != 0;
    }
    usize previous = 0;
    {
        sync::IrqLockGuard guard(g_sem_undo_lock);
        usize available = 0;
        for (const auto& record : g_sem_undo) {
            if (belongs_to(record, owner, ns, set.id)) {
                ++previous;
            } else if (!record.used) {
                ++available;
            }
        }
        if (needed > available + previous) {
            return false;
        }
        for (auto i = previous; i < needed; ++i) {
            proc::ipc::get(&ns);
        }
        u16 member = 0;
        for (auto& record : g_sem_undo) {
            if (record.used && !belongs_to(record, owner, ns, set.id)) {
                continue;
            }
            while (member < set.nsems && !plan.adjustments[member]) {
                ++member;
            }
            if (member == set.nsems) {
                record = {};
                continue;
            }
            record = {.used = true,
                      .owner = owner,
                      .ns = &ns,
                      .semid = set.id,
                      .index = member,
                      .adjustment = plan.adjustments[member]};
            ++member;
        }
    }
    // The calling task still holds a namespace reference.
    for (auto i = needed; i < previous; ++i) {
        proc::ipc::put(&ns);
    }
    return true;
}

void drop_sem_undo_for_set(IpcNamespace* ns, u32 semid, i32 member = -1) {
    usize removed = 0;
    {
        sync::IrqLockGuard guard(g_sem_undo_lock);
        for (auto& record : g_sem_undo) {
            if (!record.used) {
                continue;
            }
            if (record.ns != ns || record.semid != semid) {
                continue;
            }
            if (member >= 0 && static_cast<i32>(record.index) != member) {
                continue;
            }
            record = SemUndoRecord{};
            ++removed;
        }
    }
    for (usize i = 0; i < removed; ++i) {
        proc::ipc::put(ns);
    }
}

void release_sem_waiter(IpcNamespace& ns, u32 semid, SemBlockKind kind, usize index) {
    if (kind == SemBlockKind::MINIOS_PROC_SYSVIPC_SEM_BLOCK_NONE) {
        return;
    }
    sync::IrqLockGuard guard(ns.lock);
    auto* const set = find_sem_set_locked(ns, static_cast<i32>(semid));
    if (!set || index >= set->nsems) {
        return;
    }
    auto& count = kind == SemBlockKind::MINIOS_PROC_SYSVIPC_SEM_BLOCK_INCREASE ? set->increase_waiters[index]
                                                                               : set->zero_waiters[index];
    if (count) {
        --count;
    }
}

template<typename Pred>
void sleep_sem_until(IpcNamespace& ns, u64 deadline, Pred pred) {
    while (!pred()) {
        sched::WaitEntry entry{};
        sched::prepare_to_wait(ns.waiters, &entry);
        if (!pred()) {
            if (deadline == UINT64_MAX) {
                sched::schedule_sleep();
            } else {
                sched::schedule_sleep_until(deadline);
            }
        }
        sched::finish_wait(ns.waiters, &entry);
        if (deadline != UINT64_MAX && arch::timer::ticks() >= deadline) {
            return;
        }
    }
}

i64 semop_timeout_deadline(vaddr_t timeout_address, u64& deadline) {
    deadline = UINT64_MAX;
    if (!timeout_address) {
        return 0;
    }
    LinuxTimespec timeout{};
    if (!syscall::copy_from_user(&timeout, timeout_address, sizeof(timeout))) {
        return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
    }
    if (timeout.seconds < 0 || timeout.nanoseconds < 0) {
        return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
    }
    if (static_cast<u64>(timeout.nanoseconds) >= MINIOS_PROC_LINUX_SYSVIPC_NS_PER_SECOND) {
        return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
    }
    const auto seconds_ticks = static_cast<u64>(timeout.seconds) * MINIOS_PROC_LINUX_SYSVIPC_TIMER_HZ;
    const auto nanos_ticks = (static_cast<u64>(timeout.nanoseconds) + MINIOS_PROC_LINUX_SYSVIPC_NS_PER_TICK - 1) /
                             MINIOS_PROC_LINUX_SYSVIPC_NS_PER_TICK;
    const auto delay = seconds_ticks + nanos_ticks;
    const auto now = arch::timer::ticks();
    deadline = delay > UINT64_MAX - now ? UINT64_MAX : now + delay;
    if (deadline == UINT64_MAX) {
        deadline = UINT64_MAX - 1;
    }
    return 0;
}

void apply_sem_undo_locked(IpcSemSet& set, const SemUndoRecord& record) {
    auto updated = set.values[record.index] + record.adjustment;
    if (updated < 0) {
        updated = 0;
    }
    if (updated > MINIOS_PROC_IPC_SEM_VALUE_LIMIT) {
        updated = MINIOS_PROC_IPC_SEM_VALUE_LIMIT;
    }
    set.values[record.index] = updated;
    set.last_pid[record.index].assign(sched::current()->group_leader());
}

// Pin one namespace without taking its lock under g_sem_undo_lock. Recheck
// records under the normal lock order so a concurrent SETVAL/SETALL that
// wins the race cannot be overwritten by a detached stale adjustment.
bool apply_next_undo_set(sched::SemUndoContext& owner) {
    IpcNamespace* ns = nullptr;
    u32 id = 0;
    {
        sync::IrqLockGuard guard(g_sem_undo_lock);
        for (const auto& record : g_sem_undo) {
            if (record.used && record.owner == &owner) {
                ns = record.ns;
                id = record.semid;
                proc::ipc::get(ns);
                break;
            }
        }
    }
    if (!ns) {
        return false;
    }
    usize removed = 0;
    {
        sync::IrqLockGuard guard(ns->lock);
        auto* const set = find_sem_set_locked(*ns, static_cast<i32>(id));
        {
            sync::IrqLockGuard undo(g_sem_undo_lock);
            for (auto& record : g_sem_undo) {
                if (!belongs_to(record, &owner, *ns, id)) {
                    continue;
                }
                if (set && record.index < set->nsems) {
                    apply_sem_undo_locked(*set, record);
                }
                record = {};
                ++removed;
            }
        }
        if (set && removed) {
            set->otime = ipc_seconds();
            ns->waiters.wake_all();
        }
    }
    for (usize i = 0; i < removed; ++i) {
        proc::ipc::put(ns);
    }
    proc::ipc::put(ns);
    return true;
}

}  // namespace

i64 ipc_semget(sched::Task& task, i32 key, i32 count, i32 flags) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
    }
    if (count < 0 || static_cast<usize>(count) > MINIOS_PROC_IPC_SEM_COUNT_LIMIT) {
        return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
    }
    auto& process = *task.process;
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    const auto create = (flags & MINIOS_PROC_LINUX_SYSVIPC_CREATE_FLAG) != 0;
    const auto exclusive = (flags & MINIOS_PROC_LINUX_SYSVIPC_EXCL_FLAG) != 0;
    const auto mode = static_cast<u32>(flags) & MINIOS_PROC_LINUX_SYSVIPC_MODE_MASK;
    sync::IrqLockGuard guard(ns->lock);
    if (key != 0) {
        if (auto* const existing = find_sem_key_locked(*ns, key)) {
            if (create && exclusive) {
                return MINIOS_PROC_LINUX_SYSVIPC_EEXIST_CODE;
            }
            if (static_cast<u32>(count) > existing->nsems) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (!ipc_allowed_set(*ns, *existing, process, mode)) {
                return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
            }
            return static_cast<i64>(existing->id);
        }
        if (!create) {
            return MINIOS_PROC_LINUX_SYSVIPC_ENOENT_CODE;
        }
    }
    if (!count) {
        return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
    }
    auto* const created = create_sem_set_locked(*ns, key, static_cast<u32>(count), mode, process);
    if (!created) {
        return MINIOS_PROC_LINUX_SYSVIPC_ENOSPC_CODE;
    }
    return static_cast<i64>(created->id);
}

i64 ipc_semop(sched::Task& task, i32 semid, vaddr_t operations_address, usize count, vaddr_t timeout_address) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
    }
    if (!count) {
        return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
    }
    if (count > MINIOS_PROC_IPC_SEM_OP_LIMIT) {
        return MINIOS_PROC_LINUX_SYSVIPC_E2BIG_CODE;
    }
    LinuxSembuf operations[MINIOS_PROC_IPC_SEM_OP_LIMIT]{};
    const auto bytes = count * sizeof(LinuxSembuf);
    if (!syscall::copy_from_user(operations, operations_address, bytes)) {
        return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
    }
    auto permission = MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION;
    for (usize index = 0; index < count; ++index) {
        if (operations[index].sem_op != 0) {
            permission = MINIOS_PROC_LINUX_SYSVIPC_WRITE_PERMISSION;
            break;
        }
    }
    u64 deadline = UINT64_MAX;
    const auto timeout_error = semop_timeout_deadline(timeout_address, deadline);
    if (timeout_error) {
        return timeout_error;
    }
    auto& process = *task.process;
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    bool waited = false;
    for (;;) {
        SemBlockKind waiting_kind = SemBlockKind::MINIOS_PROC_SYSVIPC_SEM_BLOCK_NONE;
        usize waiting_sem = 0;
        u32 waiting_set_id = 0;
        {
            sync::IrqLockGuard guard(ns->lock);
            auto* const set = find_sem_set_locked(*ns, semid);
            if (!set) {
                return waited ? MINIOS_PROC_LINUX_SYSVIPC_EIDRM_CODE : MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (!ipc_allowed_set(*ns, *set, process, permission)) {
                return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
            }
            SemPlan plan{};
            const auto evaluation = evaluate_sem_operations(*ns, *set, process.sem_undo, operations, count, plan);
            if (evaluation.result == SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_READY) {
                if (plan.uses_undo && !process.sem_undo) {
                    return MINIOS_PROC_LINUX_SYSVIPC_ENOMEM_CODE;
                }
                if (!commit_sem_undo_locked(process.sem_undo, *ns, *set, plan)) {
                    return MINIOS_PROC_LINUX_SYSVIPC_ENOSPC_CODE;
                }
                for (usize member = 0; member < set->nsems; ++member) {
                    if (plan.touched[member]) {
                        set->values[member] = plan.values[member];
                        set->last_pid[member].assign(task.group_leader());
                    }
                }
                set->otime = ipc_seconds();
                ns->waiters.wake_all();
                return 0;
            }
            if (evaluation.result == SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_FLAGS) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (evaluation.result == SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_INVALID) {
                return MINIOS_PROC_LINUX_SYSVIPC_EFBIG_CODE;
            }
            if (evaluation.result == SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_RANGE) {
                return MINIOS_PROC_LINUX_SYSVIPC_ERANGE_CODE;
            }
            const auto blocked_flags = static_cast<i32>(operations[evaluation.operation_index].sem_flg);
            if ((blocked_flags & MINIOS_PROC_LINUX_SYSVIPC_NOWAIT_FLAG) != 0) {
                return MINIOS_PROC_LINUX_SYSVIPC_EAGAIN_CODE;
            }
            if (deadline != UINT64_MAX && arch::timer::ticks() >= deadline) {
                return MINIOS_PROC_LINUX_SYSVIPC_EAGAIN_CODE;
            }
            waiting_kind = evaluation.block;
            waiting_sem = evaluation.sem_index;
            waiting_set_id = set->id;
            if (waiting_kind == SemBlockKind::MINIOS_PROC_SYSVIPC_SEM_BLOCK_INCREASE) {
                ++set->increase_waiters[waiting_sem];
            } else {
                ++set->zero_waiters[waiting_sem];
            }
        }
        if (task.canceled()) {
            release_sem_waiter(*ns, waiting_set_id, waiting_kind, waiting_sem);
            return MINIOS_PROC_LINUX_SYSVIPC_EINTR_CODE;
        }
        i64 return_code = 0;
        sleep_sem_until(*ns, deadline, [&] {
            if (task.canceled()) {
                return true;
            }
            sync::IrqLockGuard guard(ns->lock);
            auto* const current = find_sem_set_locked(*ns, semid);
            if (!current) {
                return_code = MINIOS_PROC_LINUX_SYSVIPC_EIDRM_CODE;
                return true;
            }
            if (!ipc_allowed_set(*ns, *current, process, permission)) {
                return_code = MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
                return true;
            }
            SemPlan plan{};
            const auto ready = evaluate_sem_operations(*ns, *current, process.sem_undo, operations, count, plan);
            if (ready.result == SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_BLOCKED) {
                return false;
            }
            if (ready.result == SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_FLAGS) {
                return_code = MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
                return true;
            }
            if (ready.result == SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_INVALID) {
                return_code = MINIOS_PROC_LINUX_SYSVIPC_EFBIG_CODE;
                return true;
            }
            if (ready.result == SemEvaluationResult::MINIOS_PROC_SYSVIPC_SEM_RANGE) {
                return_code = MINIOS_PROC_LINUX_SYSVIPC_ERANGE_CODE;
                return true;
            }
            return true;
        });
        release_sem_waiter(*ns, waiting_set_id, waiting_kind, waiting_sem);
        if (return_code) {
            return return_code;
        }
        if (task.canceled()) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINTR_CODE;
        }
        waited = true;
    }
}

i64 ipc_semctl(sched::Task& task, i32 semid, i32 member, i32 command, u64 argument) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
    }
    auto& process = *task.process;
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    const auto normalized = command & ~MINIOS_PROC_LINUX_SYSVIPC_IPC_64_FLAG;
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_INFO_COMMAND ||
        normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_INFO_COMMAND) {
        LinuxSemInfo info{};
        i64 highest = 0;
        {
            sync::IrqLockGuard guard(ns->lock);
            const auto active_counts = normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_INFO_COMMAND;
            fill_sem_info(*ns, info, active_counts);
            highest = highest_sem_index_locked(*ns);
        }
        if (!argument) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(argument, &info, sizeof(info))) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        return highest;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_STAT_COMMAND ||
        normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_STAT_ANY_COMMAND) {
        LinuxSemIdDs status{};
        i64 result = 0;
        {
            sync::IrqLockGuard guard(ns->lock);
            if (semid < 0) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            auto* const set = sem_at_locked(*ns, static_cast<usize>(semid));
            const auto any = normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_STAT_ANY_COMMAND;
            if (!set) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (!any && !ipc_allowed_set(*ns, *set, process, MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION)) {
                return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
            }
            fill_sem_status(*set, status);
            result = static_cast<i64>(set->id);
        }
        if (!argument) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(argument, &status, sizeof(status))) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        return result;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_STAT_COMMAND) {
        LinuxSemIdDs status{};
        {
            sync::IrqLockGuard guard(ns->lock);
            auto* const set = find_sem_set_locked(*ns, semid);
            if (!set) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (!ipc_allowed_set(*ns, *set, process, MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION)) {
                return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
            }
            fill_sem_status(*set, status);
        }
        if (!argument) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        return syscall::copy_to_user(argument, &status, sizeof(status)) ? 0 : MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SET_COMMAND) {
        if (!argument) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        LinuxSemIdDs requested{};
        if (!syscall::copy_from_user(&requested, argument, sizeof(requested))) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        sync::IrqLockGuard guard(ns->lock);
        auto* const set = find_sem_set_locked(*ns, semid);
        if (!set) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        if (!ipc_is_owner_or_admin(*ns, set->uid, set->cuid, process)) {
            return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
        }
        set->uid = requested.sem_perm.uid;
        set->gid = requested.sem_perm.gid;
        set->mode = requested.sem_perm.mode & MINIOS_PROC_LINUX_SYSVIPC_MODE_MASK;
        set->ctime = ipc_seconds();
        ns->waiters.wake_all();
        return 0;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_RMID_COMMAND) {
        u32 removed_id = 0;
        bool removed = false;
        {
            sync::IrqLockGuard guard(ns->lock);
            auto* const set = find_sem_set_locked(*ns, semid);
            if (!set) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (!ipc_is_owner_or_admin(*ns, set->uid, set->cuid, process)) {
                return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
            }
            removed_id = set->id;
            removed = true;
            new (set) IpcSemSet{};
            ns->waiters.wake_all();
        }
        if (removed) {
            drop_sem_undo_for_set(ns, removed_id);
        }
        return 0;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_GETPID_COMMAND) {
        sync::IrqLockGuard guard(ns->lock);
        auto* const set = find_sem_set_locked(*ns, semid);
        if (!set) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        if (!ipc_allowed_set(*ns, *set, process, MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION)) {
            return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
        }
        if (member < 0 || static_cast<u32>(member) >= set->nsems) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        return static_cast<i64>(set->last_pid[member].visible(task.pid_ns));
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_GETVAL_COMMAND) {
        sync::IrqLockGuard guard(ns->lock);
        auto* const set = find_sem_set_locked(*ns, semid);
        if (!set) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        if (!ipc_allowed_set(*ns, *set, process, MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION)) {
            return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
        }
        if (member < 0 || static_cast<u32>(member) >= set->nsems) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        return set->values[member];
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_GETNCNT_COMMAND) {
        sync::IrqLockGuard guard(ns->lock);
        auto* const set = find_sem_set_locked(*ns, semid);
        if (!set) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        if (!ipc_allowed_set(*ns, *set, process, MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION)) {
            return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
        }
        if (member < 0 || static_cast<u32>(member) >= set->nsems) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        return static_cast<i64>(set->increase_waiters[member]);
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_GETZCNT_COMMAND) {
        sync::IrqLockGuard guard(ns->lock);
        auto* const set = find_sem_set_locked(*ns, semid);
        if (!set) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        if (!ipc_allowed_set(*ns, *set, process, MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION)) {
            return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
        }
        if (member < 0 || static_cast<u32>(member) >= set->nsems) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        return static_cast<i64>(set->zero_waiters[member]);
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_GETALL_COMMAND) {
        u16 values[MINIOS_PROC_IPC_SEM_COUNT_LIMIT]{};
        u32 count = 0;
        {
            sync::IrqLockGuard guard(ns->lock);
            auto* const set = find_sem_set_locked(*ns, semid);
            if (!set) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (!ipc_allowed_set(*ns, *set, process, MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION)) {
                return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
            }
            count = set->nsems;
            for (u32 i = 0; i < count; ++i) {
                values[i] = static_cast<u16>(set->values[i]);
            }
        }
        if (!argument) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(argument, values, count * sizeof(u16))) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        return 0;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_SETVAL_COMMAND) {
        sync::IrqLockGuard guard(ns->lock);
        auto* const set = find_sem_set_locked(*ns, semid);
        if (!set) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        if (!ipc_allowed_set(*ns, *set, process, MINIOS_PROC_LINUX_SYSVIPC_WRITE_PERMISSION)) {
            return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
        }
        if (member < 0 || static_cast<u32>(member) >= set->nsems) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        if (argument > static_cast<u64>(MINIOS_PROC_IPC_SEM_VALUE_LIMIT)) {
            return MINIOS_PROC_LINUX_SYSVIPC_ERANGE_CODE;
        }
        drop_sem_undo_for_set(ns, set->id, member);
        set->values[member] = static_cast<i32>(argument);
        set->last_pid[member].assign(task.group_leader());
        set->ctime = ipc_seconds();
        ns->waiters.wake_all();
        return 0;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SEM_SETALL_COMMAND) {
        u16 requested[MINIOS_PROC_IPC_SEM_COUNT_LIMIT]{};
        u32 count = 0;
        {
            sync::IrqLockGuard guard(ns->lock);
            auto* const set = find_sem_set_locked(*ns, semid);
            if (!set) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (!ipc_allowed_set(*ns, *set, process, MINIOS_PROC_LINUX_SYSVIPC_WRITE_PERMISSION)) {
                return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
            }
            count = set->nsems;
        }
        if (!argument) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        if (!syscall::copy_from_user(requested, argument, count * sizeof(u16))) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        for (u32 i = 0; i < count; ++i) {
            if (requested[i] > static_cast<u16>(MINIOS_PROC_IPC_SEM_VALUE_LIMIT)) {
                return MINIOS_PROC_LINUX_SYSVIPC_ERANGE_CODE;
            }
        }
        sync::IrqLockGuard guard(ns->lock);
        auto* const set = find_sem_set_locked(*ns, semid);
        if (!set || set->nsems != count) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        if (!ipc_allowed_set(*ns, *set, process, MINIOS_PROC_LINUX_SYSVIPC_WRITE_PERMISSION)) {
            return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
        }
        drop_sem_undo_for_set(ns, set->id);
        for (u32 i = 0; i < count; ++i) {
            set->values[i] = static_cast<i32>(requested[i]);
            set->last_pid[i].assign(task.group_leader());
        }
        set->ctime = ipc_seconds();
        ns->waiters.wake_all();
        return 0;
    }
    return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
}

i64 ipc_shmget(sched::Task& task, i32 key, usize size, i32 flags) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
    }
    auto& process = *task.process;
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    const auto create = (flags & MINIOS_PROC_LINUX_SYSVIPC_CREATE_FLAG) != 0 || key == 0;
    const auto exclusive = (flags & MINIOS_PROC_LINUX_SYSVIPC_EXCL_FLAG) != 0;
    const auto mode = static_cast<u32>(flags) & MINIOS_PROC_LINUX_SYSVIPC_MODE_MASK;
    reap_removed_shm(*ns);
    {
        sync::IrqLockGuard guard(ns->lock);
        if (key != 0) {
            if (auto* const existing = find_shm_key_locked(*ns, key)) {
                return existing_shm_id(*ns, *existing, process, size, mode, create && exclusive);
            }
            if (!create) {
                return MINIOS_PROC_LINUX_SYSVIPC_ENOENT_CODE;
            }
        }
        if (!size || size > MINIOS_PROC_IPC_SHM_MAX_BYTES) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        if (!free_shm_slot_locked(*ns)) {
            return MINIOS_PROC_LINUX_SYSVIPC_ENOSPC_CODE;
        }
    }
    auto* const file = fs::open_temporary();
    if (!file || !file->inode) {
        fs::close(file);
        return MINIOS_PROC_LINUX_SYSVIPC_ENOMEM_CODE;
    }
    const auto aligned = (size + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1) & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1);
    file->inode->size = aligned;
    file->inode->shm_segment = true;
    i64 result = 0;
    bool close_candidate = false;
    {
        sync::IrqLockGuard guard(ns->lock);
        if (key != 0) {
            if (auto* const existing = find_shm_key_locked(*ns, key)) {
                result = existing_shm_id(*ns, *existing, process, size, mode, create && exclusive);
                close_candidate = true;
            }
        }
        if (!close_candidate) {
            auto* const slot = free_shm_slot_locked(*ns);
            if (!slot) {
                result = MINIOS_PROC_LINUX_SYSVIPC_ENOSPC_CODE;
                close_candidate = true;
            } else {
                *slot = IpcShmSegment{};
                slot->used = true;
                slot->key = key;
                slot->id = ns->next_shm_id++;
                slot->uid = process.euid;
                slot->gid = process.egid;
                slot->cuid = process.euid;
                slot->cgid = process.egid;
                slot->mode = mode & MINIOS_PROC_LINUX_SYSVIPC_MODE_MASK;
                slot->size = size;
                slot->mapping_bytes = aligned;
                slot->ctime = ipc_seconds();
                slot->cpid.assign(task.group_leader());
                slot->file = file;
                result = static_cast<i64>(slot->id);
            }
        }
    }
    if (close_candidate) {
        fs::close(file);
    }
    return result;
}

i64 ipc_shmat(sched::Task& task, i32 shmid, vaddr_t address, i32 flags) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
    }
    const auto allowed_flags = MINIOS_PROC_LINUX_SYSVIPC_SHM_RDONLY_FLAG | MINIOS_PROC_LINUX_SYSVIPC_SHM_RND_FLAG;
    if (flags & ~allowed_flags) {
        return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
    }
    const auto readonly = (flags & MINIOS_PROC_LINUX_SYSVIPC_SHM_RDONLY_FLAG) != 0;
    const auto round_address = (flags & MINIOS_PROC_LINUX_SYSVIPC_SHM_RND_FLAG) != 0;
    auto& process = *task.process;
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    reap_removed_shm(*ns);
    fs::File* file = nullptr;
    usize length = 0;
    {
        sync::IrqLockGuard guard(ns->lock);
        auto* const segment = find_shm_segment_locked(*ns, shmid);
        if (!segment || !segment->file) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        const auto need =
            readonly ? MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION
                     : (MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION | MINIOS_PROC_LINUX_SYSVIPC_WRITE_PERMISSION);
        if (!ipc_allowed_segment(*ns, *segment, process, need)) {
            return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
        }
        file = segment->file;
        fs::file_get(file);
        length = static_cast<usize>(segment->mapping_bytes);
    }
    vaddr_t hint = address;
    if (address) {
        if (round_address) {
            hint = address & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1);
        } else if (address % mm::MINIOS_MM_PAGE_SIZE_BYTES) {
            fs::file_put(file);
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
    }
    const auto protection =
        readonly ? mm::MINIOS_MM_VMA_READ_MASK : (mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK);
    vaddr_t mapped = 0;
    if (hint) {
        if (mm::mm_range_overlaps(task.mm, hint, length)) {
            fs::file_put(file);
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        mapped = mm::mm_mmap_file(task.mm, file, 0, length, protection, true, hint, true, false);
    } else {
        mapped = mm::mm_mmap_file(task.mm, file, 0, length, protection, true);
    }
    fs::file_put(file);
    if (!mapped) {
        return MINIOS_PROC_LINUX_SYSVIPC_ENOMEM_CODE;
    }
    {
        sync::IrqLockGuard guard(ns->lock);
        auto* const segment = find_shm_segment_locked(*ns, shmid);
        if (segment && segment->file == file) {
            segment->atime = ipc_seconds();
            segment->lpid.assign(task.group_leader());
        }
    }
    return static_cast<i64>(mapped);
}

i64 ipc_shmdt(sched::Task& task, vaddr_t address) {
    if (!task.process || !task.mm) {
        return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
    }
    if (!address) {
        return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
    }
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    fs::Inode* inode = nullptr;
    if (!mm::mm_detach_shm_mapping(task.mm, address, inode)) {
        return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
    }
    {
        sync::IrqLockGuard guard(ns->lock);
        for (auto& segment : ns->shm_segments) {
            if (!segment.used || !segment.file) {
                continue;
            }
            if (segment.file->inode == inode) {
                segment.dtime = ipc_seconds();
                segment.lpid.assign(task.group_leader());
                break;
            }
        }
    }
    reap_removed_shm(*ns);
    fs::inode_put_ref(inode);
    return 0;
}

i64 ipc_shmctl(sched::Task& task, i32 shmid, i32 command, vaddr_t buffer) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
    }
    auto& process = *task.process;
    auto* const ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
    const auto normalized = command & ~MINIOS_PROC_LINUX_SYSVIPC_IPC_64_FLAG;
    reap_removed_shm(*ns);
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_INFO_COMMAND) {
        LinuxShmControlInfo info{};
        i64 highest = 0;
        {
            sync::IrqLockGuard guard(ns->lock);
            info.shmmax = MINIOS_PROC_IPC_SHM_MAX_BYTES;
            info.shmmin = 1;
            info.shmmni = MINIOS_PROC_IPC_SHM_SEGMENT_LIMIT;
            info.shmseg = MINIOS_PROC_IPC_SHM_SEGMENT_LIMIT;
            info.shmall = MINIOS_PROC_IPC_SHM_MAX_PAGES * MINIOS_PROC_IPC_SHM_SEGMENT_LIMIT;
            highest = highest_shm_index_locked(*ns);
        }
        if (!buffer) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(buffer, &info, sizeof(info))) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        return highest;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SHM_INFO_COMMAND) {
        LinuxShmInfo info{};
        i64 highest = 0;
        {
            sync::IrqLockGuard guard(ns->lock);
            fill_shm_info(*ns, info);
            highest = highest_shm_index_locked(*ns);
        }
        if (!buffer) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(buffer, &info, sizeof(info))) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        return highest;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SHM_STAT_COMMAND ||
        normalized == MINIOS_PROC_LINUX_SYSVIPC_SHM_STAT_ANY_COMMAND) {
        LinuxShmIdDs status{};
        i64 result = 0;
        {
            sync::IrqLockGuard guard(ns->lock);
            if (shmid < 0) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            auto* const segment = shm_at_locked(*ns, static_cast<usize>(shmid));
            const auto any = normalized == MINIOS_PROC_LINUX_SYSVIPC_SHM_STAT_ANY_COMMAND;
            if (!segment) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (!any && !ipc_allowed_segment(*ns, *segment, process, MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION)) {
                return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
            }
            fill_shm_status(*segment, shm_nattch(*segment), task.pid_ns, status);
            result = static_cast<i64>(segment->id);
        }
        if (!buffer) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        if (!syscall::copy_to_user(buffer, &status, sizeof(status))) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        return result;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SHM_LOCK_COMMAND ||
        normalized == MINIOS_PROC_LINUX_SYSVIPC_SHM_UNLOCK_COMMAND) {
        sync::IrqLockGuard guard(ns->lock);
        auto* const segment = find_shm_segment_locked(*ns, shmid);
        if (!segment) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        const auto allowed = proc::userns::capable(process, ns->user_ns, proc::userns::MINIOS_PROC_USERNS_CAP_IPC_LOCK);
        if (!allowed) {
            return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
        }
        segment->locked = normalized == MINIOS_PROC_LINUX_SYSVIPC_SHM_LOCK_COMMAND;
        return 0;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_STAT_COMMAND) {
        LinuxShmIdDs status{};
        {
            sync::IrqLockGuard guard(ns->lock);
            auto* const segment = find_shm_segment_locked(*ns, shmid);
            if (!segment) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (!ipc_allowed_segment(*ns, *segment, process, MINIOS_PROC_LINUX_SYSVIPC_READ_PERMISSION)) {
                return MINIOS_PROC_LINUX_SYSVIPC_EACCES_CODE;
            }
            const auto attach_count = shm_nattch(*segment);
            if (segment->removed && attach_count == 0) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            fill_shm_status(*segment, attach_count, task.pid_ns, status);
        }
        if (!buffer) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        return syscall::copy_to_user(buffer, &status, sizeof(status)) ? 0 : MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_SET_COMMAND) {
        if (!buffer) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        LinuxShmIdDs requested{};
        if (!syscall::copy_from_user(&requested, buffer, sizeof(requested))) {
            return MINIOS_PROC_LINUX_SYSVIPC_EFAULT_CODE;
        }
        sync::IrqLockGuard guard(ns->lock);
        auto* const segment = find_shm_segment_locked(*ns, shmid);
        if (!segment) {
            return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
        }
        if (!ipc_is_owner_or_admin(*ns, segment->uid, segment->cuid, process)) {
            return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
        }
        segment->uid = requested.shm_perm.uid;
        segment->gid = requested.shm_perm.gid;
        segment->mode = requested.shm_perm.mode & MINIOS_PROC_LINUX_SYSVIPC_MODE_MASK;
        segment->ctime = ipc_seconds();
        return 0;
    }
    if (normalized == MINIOS_PROC_LINUX_SYSVIPC_RMID_COMMAND) {
        fs::File* release_file = nullptr;
        {
            sync::IrqLockGuard guard(ns->lock);
            auto* const segment = find_shm_segment_locked(*ns, shmid);
            if (!segment) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            if (!ipc_is_owner_or_admin(*ns, segment->uid, segment->cuid, process)) {
                return MINIOS_PROC_LINUX_SYSVIPC_EPERM_CODE;
            }
            if (segment->removed) {
                return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
            }
            segment->removed = true;
            segment->key = 0;
            if (shm_nattch(*segment) == 0) {
                release_file = segment->file;
                *segment = IpcShmSegment{};
            }
        }
        if (release_file) {
            fs::close(release_file);
        }
        return 0;
    }
    return MINIOS_PROC_LINUX_SYSVIPC_EINVAL_CODE;
}

void apply_and_clear_sem_undo(sched::SemUndoContext* context) {
    while (apply_next_undo_set(*context)) {
        // The last live owner has already detached. No new records can arrive.
    }
}

void release_process_sysvipc(sched::Process* owner) {
    if (!owner || !owner->sem_undo) {
        return;
    }
    auto* const context = owner->sem_undo;
    if (sched::detach_sem_undo_context(context)) {
        apply_and_clear_sem_undo(context);
    }
}

i64 unshare_process_sysvipc(sched::Process* owner) {
    if (!owner || !owner->sem_undo) {
        return 0;
    }
    auto* const fresh = new sched::SemUndoContext();
    if (!fresh) {
        return MINIOS_PROC_LINUX_SYSVIPC_ENOMEM_CODE;
    }
    auto* const old = owner->sem_undo;
    owner->sem_undo = fresh;
    if (sched::detach_sem_undo_context(old)) {
        apply_and_clear_sem_undo(old);
    }
    sched::put_sem_undo_context(old);
    return 0;
}

}  // namespace proc::linux_abi::detail
