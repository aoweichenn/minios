#include <fs/vfs.hpp>
#include <proc/detail/linux_lock.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace proc::linux_abi::detail {
namespace {
constexpr usize MINIOS_PROC_LINUX_LOCK_TABLE_CAPACITY = 256;
constexpr u64 MINIOS_PROC_LINUX_LOCK_RANGE_INFINITY = ~0ULL;

struct RecordLock {
    fs::Inode* inode = nullptr;
    sched::Process* owner = nullptr;
    u64 start = 0;
    u64 end = 0;
    i32 pid = 0;
    i16 type = MINIOS_PROC_LINUX_LOCK_TYPE_UNLOCK;
    bool used = false;
};

RecordLock g_locks[MINIOS_PROC_LINUX_LOCK_TABLE_CAPACITY]{};
usize g_lock_count = 0;
sync::IrqSpinLock g_lock_table;
sched::WaitQueueHead g_lock_wait;
bool g_lock_wait_ready = false;

bool ranges_overlap(u64 first_start, u64 first_end, u64 second_start, u64 second_end) {
    return first_start < second_end && second_start < first_end;
}

bool matches_owner_lock(const RecordLock& lock, fs::Inode* inode, sched::Process* owner, u64 start, u64 end) {
    if (!lock.used) {
        return false;
    }
    if (lock.inode != inode || lock.owner != owner) {
        return false;
    }
    return ranges_overlap(lock.start, lock.end, start, end);
}

bool splits_range(const RecordLock& lock, u64 start, u64 end) {
    return lock.start < start && lock.end > end;
}

bool valid_lock_type(i16 type) {
    if (type == MINIOS_PROC_LINUX_LOCK_TYPE_READ || type == MINIOS_PROC_LINUX_LOCK_TYPE_WRITE) {
        return true;
    }
    return type == MINIOS_PROC_LINUX_LOCK_TYPE_UNLOCK;
}

bool conflicts(const RecordLock& lock, sched::Process* owner, i16 type, u64 start, u64 end) {
    if (!lock.used || lock.owner == owner) {
        return false;
    }
    if (!ranges_overlap(lock.start, lock.end, start, end)) {
        return false;
    }
    return type == MINIOS_PROC_LINUX_LOCK_TYPE_WRITE || lock.type == MINIOS_PROC_LINUX_LOCK_TYPE_WRITE;
}

RecordLock* find_conflict_locked(fs::Inode* inode, sched::Process* owner, i16 type, u64 start, u64 end) {
    for (usize i = 0; i < g_lock_count; ++i) {
        if (g_locks[i].inode != inode) {
            continue;
        }
        if (conflicts(g_locks[i], owner, type, start, end)) {
            return &g_locks[i];
        }
    }
    return nullptr;
}

void remove_lock_locked(usize index) {
    --g_lock_count;
    g_locks[index] = g_locks[g_lock_count];
    g_locks[g_lock_count] = {};
}

void compact_locks_locked() {
    usize out = 0;
    for (usize i = 0; i < g_lock_count; ++i) {
        if (!g_locks[i].used) {
            continue;
        }
        if (out != i) {
            g_locks[out] = g_locks[i];
        }
        ++out;
    }
    g_lock_count = out;
}

usize free_slots_locked() {
    return MINIOS_PROC_LINUX_LOCK_TABLE_CAPACITY - g_lock_count;
}

RecordLock* append_lock_locked(fs::Inode* inode, sched::Process* owner, i32 pid, i16 type, u64 start, u64 end) {
    if (g_lock_count >= MINIOS_PROC_LINUX_LOCK_TABLE_CAPACITY) {
        return nullptr;
    }
    auto& lock = g_locks[g_lock_count++];
    lock = {.inode = inode, .owner = owner, .start = start, .end = end, .pid = pid, .type = type, .used = true};
    fs::inode_get_ref(inode);
    return &lock;
}

// 调用者持有表锁。返回需要释放的 inode 引用次数；不改动用户数据。
usize replace_owner_locks_locked(fs::Inode* inode, sched::Process* owner, i32 pid, i16 type, u64 start, u64 end) {
    usize removed = 0;
    bool split = false;
    RecordLock right_part{};
    for (usize i = 0; i < g_lock_count;) {
        auto& old = g_locks[i];
        if (!matches_owner_lock(old, inode, owner, start, end)) {
            ++i;
            continue;
        }
        if (splits_range(old, start, end) && type != MINIOS_PROC_LINUX_LOCK_TYPE_UNLOCK) {
            split = true;
            right_part = {.inode = inode,
                          .owner = owner,
                          .start = end,
                          .end = old.end,
                          .pid = pid,
                          .type = old.type,
                          .used = true};
            old.end = start;
            ++i;
            continue;
        }
        if (old.start < start) {
            old.end = start;
            ++i;
            continue;
        }
        if (old.end > end) {
            old.start = end;
            ++i;
            continue;
        }
        remove_lock_locked(i);
        ++removed;
    }
    if (split) {
        (void)append_lock_locked(inode, owner, right_part.pid, right_part.type, right_part.start, right_part.end);
    }
    if (type != MINIOS_PROC_LINUX_LOCK_TYPE_UNLOCK) {
        (void)append_lock_locked(inode, owner, pid, type, start, end);
    }
    compact_locks_locked();
    return removed;
}

bool lock_needs_resources_locked(fs::Inode* inode, sched::Process* owner, i16 type, u64 start, u64 end, usize& slots,
                                 usize& removed) {
    usize split_count = 0;
    removed = 0;
    for (usize i = 0; i < g_lock_count; ++i) {
        const auto& old = g_locks[i];
        if (!matches_owner_lock(old, inode, owner, start, end)) {
            continue;
        }
        if (splits_range(old, start, end) && type != MINIOS_PROC_LINUX_LOCK_TYPE_UNLOCK) {
            ++split_count;
        } else if (old.start >= start && old.end <= end) {
            ++removed;
        }
    }
    slots = split_count + (type == MINIOS_PROC_LINUX_LOCK_TYPE_UNLOCK ? 0 : 1);
    return free_slots_locked() >= slots;
}

bool parse_lock_ranges(const fs::File& file, const FileLockData& data, u64& start, u64& end) {
    if (!valid_lock_type(data.type)) {
        return false;
    }
    i64 base = 0;
    if (data.whence == MINIOS_PROC_LINUX_LOCK_WHENCE_SET) {
        base = 0;
    } else if (data.whence == MINIOS_PROC_LINUX_LOCK_WHENCE_CURRENT) {
        base = static_cast<i64>(file.offset);
    } else if (data.whence == MINIOS_PROC_LINUX_LOCK_WHENCE_END) {
        base = static_cast<i64>(file.inode->size);
    } else {
        return false;
    }
    const auto raw = base + data.start;
    if (raw < 0) {
        return false;
    }
    if (data.length == 0) {
        start = static_cast<u64>(raw);
        end = MINIOS_PROC_LINUX_LOCK_RANGE_INFINITY;
        return true;
    }
    if (data.length > 0) {
        const auto finish = raw + data.length;
        if (finish < raw) {
            return false;
        }
        start = static_cast<u64>(raw);
        end = static_cast<u64>(finish);
        return true;
    }
    const auto finish = raw + data.length;
    if (finish < 0) {
        return false;
    }
    start = static_cast<u64>(finish);
    end = static_cast<u64>(raw);
    return true;
}

i64 set_lock_once(fs::File* file, sched::Process* owner, i32 pid, const FileLockData& data, bool& changed) {
    u64 start = 0;
    u64 end = 0;
    if (!parse_lock_ranges(*file, data, start, end)) {
        return MINIOS_PROC_LINUX_LOCK_EINVAL_CODE;
    }
    auto* const inode = file->inode;
    usize removed = 0;
    {
        sync::IrqLockGuard guard(g_lock_table);
        if (data.type != MINIOS_PROC_LINUX_LOCK_TYPE_UNLOCK) {
            if (find_conflict_locked(inode, owner, data.type, start, end) != nullptr) {
                return MINIOS_PROC_LINUX_LOCK_EAGAIN_CODE;
            }
        }
        usize slots = 0;
        usize estimate_removed = 0;
        if (!lock_needs_resources_locked(inode, owner, data.type, start, end, slots, estimate_removed)) {
            return MINIOS_PROC_LINUX_LOCK_ENOLCK_CODE;
        }
        removed = replace_owner_locks_locked(inode, owner, pid, data.type, start, end);
        changed = true;
    }
    for (usize i = 0; i < removed; ++i) {
        fs::inode_put_ref(inode);
    }
    return 0;
}

void wake_lock_waiters() {
    g_lock_wait.wake_all();
}
}  // namespace

void init_file_locks() {
    sync::IrqLockGuard guard(g_lock_table);
    if (g_lock_wait_ready) {
        return;
    }
    g_lock_wait.init("file_lock");
    g_lock_wait_ready = true;
}

usize snapshot_file_locks(FileLockSnapshot* out, usize capacity) {
    sync::IrqLockGuard guard(g_lock_table);
    usize copied = 0;
    for (usize i = 0; i < g_lock_count; ++i) {
        const auto& lock = g_locks[i];
        if (!lock.used) {
            continue;
        }
        if (out && copied < capacity) {
            out[copied] = {
                .inode_number = lock.inode ? lock.inode->ino : 0,
                .start = lock.start,
                .end = lock.end,
                .pid = lock.pid,
                .type = lock.type,
                .infinite = lock.end == MINIOS_PROC_LINUX_LOCK_RANGE_INFINITY,
            };
        }
        ++copied;
    }
    return copied;
}

i64 file_lock_control(fs::File* file, sched::Process* owner, i32 owner_pid, u64 command, FileLockData& data) {
    if (!file || !file->inode) {
        return MINIOS_PROC_LINUX_LOCK_EBADF_CODE;
    }
    if (!owner) {
        return MINIOS_PROC_LINUX_LOCK_EBADF_CODE;
    }
    if (command == MINIOS_PROC_LINUX_LOCK_GET_COMMAND) {
        if (data.type != MINIOS_PROC_LINUX_LOCK_TYPE_READ && data.type != MINIOS_PROC_LINUX_LOCK_TYPE_WRITE) {
            return MINIOS_PROC_LINUX_LOCK_EINVAL_CODE;
        }
        u64 start = 0;
        u64 end = 0;
        if (!parse_lock_ranges(*file, data, start, end)) {
            return MINIOS_PROC_LINUX_LOCK_EINVAL_CODE;
        }
        RecordLock* conflict = nullptr;
        {
            sync::IrqLockGuard guard(g_lock_table);
            conflict = find_conflict_locked(file->inode, owner, data.type, start, end);
            if (conflict) {
                data.type = conflict->type;
                data.whence = MINIOS_PROC_LINUX_LOCK_WHENCE_SET;
                data.start = static_cast<i64>(conflict->start);
                data.length = conflict->end == MINIOS_PROC_LINUX_LOCK_RANGE_INFINITY
                                  ? 0
                                  : static_cast<i64>(conflict->end - conflict->start);
                data.pid = conflict->pid;
                data.reserved = 0;
            } else {
                data.type = MINIOS_PROC_LINUX_LOCK_TYPE_UNLOCK;
                data.pid = 0;
                data.reserved = 0;
            }
        }
        return 0;
    }
    if (command != MINIOS_PROC_LINUX_LOCK_SET_COMMAND && command != MINIOS_PROC_LINUX_LOCK_SET_WAIT_COMMAND) {
        return MINIOS_PROC_LINUX_LOCK_EINVAL_CODE;
    }
    u64 start = 0;
    u64 end = 0;
    if (!parse_lock_ranges(*file, data, start, end)) {
        return MINIOS_PROC_LINUX_LOCK_EINVAL_CODE;
    }
    for (;;) {
        bool changed = false;
        const auto result = set_lock_once(file, owner, owner_pid, data, changed);
        if (result != MINIOS_PROC_LINUX_LOCK_EAGAIN_CODE) {
            if (changed) {
                wake_lock_waiters();
            }
            return result;
        }
        if (command == MINIOS_PROC_LINUX_LOCK_SET_COMMAND) {
            return result;
        }
        auto* const task = sched::current();
        if (task->canceled() || sched::pending_signals() != 0) {
            return MINIOS_PROC_LINUX_LOCK_EINTR_CODE;
        }
        sched::sleep_freezable_until(g_lock_wait, [&] {
            if (task->canceled() || sched::pending_signals() != 0) {
                return true;
            }
            sync::IrqLockGuard guard(g_lock_table);
            return find_conflict_locked(file->inode, owner, data.type, start, end) == nullptr;
        });
        if (task->canceled() || sched::pending_signals() != 0) {
            return MINIOS_PROC_LINUX_LOCK_EINTR_CODE;
        }
    }
}

void release_file_locks(sched::Process* owner, fs::Inode* inode) {
    if (!owner || !inode) {
        return;
    }
    usize removed = 0;
    {
        sync::IrqLockGuard guard(g_lock_table);
        for (usize i = 0; i < g_lock_count;) {
            const auto& lock = g_locks[i];
            if (lock.used && lock.owner == owner) {
                if (lock.inode != inode) {
                    ++i;
                    continue;
                }
                remove_lock_locked(i);
                ++removed;
                continue;
            }
            ++i;
        }
    }
    for (usize i = 0; i < removed; ++i) {
        fs::inode_put_ref(inode);
    }
    if (removed) {
        wake_lock_waiters();
    }
}

void release_process_locks(sched::Process* owner) {
    if (!owner) {
        return;
    }
    bool any = false;
    for (;;) {
        fs::Inode* inode = nullptr;
        {
            sync::IrqLockGuard guard(g_lock_table);
            for (usize i = 0; i < g_lock_count; ++i) {
                if (g_locks[i].used && g_locks[i].owner == owner) {
                    inode = g_locks[i].inode;
                    remove_lock_locked(i);
                    break;
                }
            }
        }
        if (!inode) {
            break;
        }
        any = true;
        fs::inode_put_ref(inode);
    }
    if (any) {
        wake_lock_waiters();
    }
}
}  // namespace proc::linux_abi::detail
