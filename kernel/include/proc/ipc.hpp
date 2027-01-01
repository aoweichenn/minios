#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>
#include <sched/process.hpp>
#include <sched/task.hpp>
#include <sync/spinlock.hpp>

namespace fs {
struct File;
}
namespace proc {
namespace userns {
struct UserNamespace;
}

constexpr u64 MINIOS_PROC_IPC_ROOT_NAMESPACE_ID = 4026531839ULL;
constexpr u64 MINIOS_PROC_IPC_NAMESPACE_FIRST_ID = 4026532000ULL;
constexpr usize MINIOS_PROC_IPC_MSG_QUEUE_LIMIT = 8;
constexpr usize MINIOS_PROC_IPC_MSG_COUNT_LIMIT = 8;
constexpr usize MINIOS_PROC_IPC_MSG_TEXT_BYTES = 256;
constexpr usize MINIOS_PROC_IPC_MSG_QUEUE_BYTES = 1024;
constexpr usize MINIOS_PROC_IPC_SEM_SET_LIMIT = 8;
constexpr usize MINIOS_PROC_IPC_SEM_COUNT_LIMIT = 8;
constexpr i32 MINIOS_PROC_IPC_SEM_VALUE_LIMIT = 32767;
constexpr usize MINIOS_PROC_IPC_SEM_OP_LIMIT = 32;
constexpr usize MINIOS_PROC_IPC_SHM_SEGMENT_LIMIT = 8;
constexpr usize MINIOS_PROC_IPC_SHM_MAX_PAGES = 64;
constexpr u64 MINIOS_PROC_IPC_SHM_MAX_BYTES = MINIOS_PROC_IPC_SHM_MAX_PAGES * 4096ULL;

struct IpcMessage {
    i64 type = 0;
    usize length = 0;
    u8 text[MINIOS_PROC_IPC_MSG_TEXT_BYTES]{};
};

struct IpcMessageQueue {
    bool used = false;
    i32 key = 0;
    u32 id = 0;
    u32 uid = 0;
    u32 gid = 0;
    u32 cuid = 0;
    u32 cgid = 0;
    u32 mode = 0;
    u64 stime = 0;
    u64 rtime = 0;
    u64 ctime = 0;
    u64 cbytes = 0;
    u64 qbytes = MINIOS_PROC_IPC_MSG_QUEUE_BYTES;
    sched::JobId lspid{};
    sched::JobId lrpid{};
    usize count = 0;
    IpcMessage messages[MINIOS_PROC_IPC_MSG_COUNT_LIMIT]{};
};

struct IpcSemSet {
    bool used = false;
    i32 key = 0;
    u32 id = 0;
    u32 uid = 0;
    u32 gid = 0;
    u32 cuid = 0;
    u32 cgid = 0;
    u32 mode = 0;
    u64 otime = 0;
    u64 ctime = 0;
    sched::JobId last_pid[MINIOS_PROC_IPC_SEM_COUNT_LIMIT]{};
    u32 nsems = 0;
    i32 values[MINIOS_PROC_IPC_SEM_COUNT_LIMIT]{};
    u32 increase_waiters[MINIOS_PROC_IPC_SEM_COUNT_LIMIT]{};
    u32 zero_waiters[MINIOS_PROC_IPC_SEM_COUNT_LIMIT]{};
};

struct IpcShmSegment {
    bool used = false;
    bool removed = false;
    i32 key = 0;
    u32 id = 0;
    u32 uid = 0;
    u32 gid = 0;
    u32 cuid = 0;
    u32 cgid = 0;
    u32 mode = 0;
    u64 size = 0;
    u64 mapping_bytes = 0;
    u64 atime = 0;
    u64 dtime = 0;
    u64 ctime = 0;
    sched::JobId cpid{};
    sched::JobId lpid{};
    bool locked = false;
    u32 pending_attaches = 0;  // Pins the slot while shmat drops the namespace lock.
    fs::File* file = nullptr;

    // Borrow the segment under its IPC namespace lock. The status flags
    // are shared by shmctl and procfs and do not change permission checks.
    [[nodiscard]] u32 status_mode() const {
        constexpr u32 MINIOS_PROC_IPC_SHM_DEST_MODE = 01000;
        constexpr u32 MINIOS_PROC_IPC_SHM_LOCKED_MODE = 02000;
        return this->mode | (this->removed ? MINIOS_PROC_IPC_SHM_DEST_MODE : 0) |
               (this->locked ? MINIOS_PROC_IPC_SHM_LOCKED_MODE : 0);
    }
    // No allocation. Counts shared VMAs in the address space registry.
    [[nodiscard]] usize attachment_count() const;
    // No allocation or I/O. Scans the segment's bounded tmpfs offsets.
    [[nodiscard]] usize resident_pages() const;
};

struct IpcNamespace {
    IpcNamespace() { this->waiters.init("ipc"); }

    lib::Atomic<u32> refs{1};
    char name[32]{};
    u64 id = 0;
    u32 next_msg_id = 0;
    u32 next_sem_id = 0;
    u32 next_shm_id = 0;
    userns::UserNamespace* user_ns = nullptr;
    sync::IrqSpinLock lock{};
    sched::WaitQueueHead waiters;
    IpcMessageQueue queues[MINIOS_PROC_IPC_MSG_QUEUE_LIMIT]{};
    IpcSemSet sem_sets[MINIOS_PROC_IPC_SEM_SET_LIMIT]{};
    IpcShmSegment shm_segments[MINIOS_PROC_IPC_SHM_SEGMENT_LIMIT]{};
};

// Bound the contiguous allocation, including all per-member PID projections.
constexpr usize MINIOS_PROC_IPC_NAMESPACE_MAX_BYTES = 65536;
static_assert(sizeof(IpcNamespace) <= MINIOS_PROC_IPC_NAMESPACE_MAX_BYTES);

namespace ipc {

void init();
IpcNamespace* root();
IpcNamespace* clone(IpcNamespace* source, userns::UserNamespace* owner);
void get(IpcNamespace* ns);
void put(IpcNamespace* ns);
u64 namespace_id(const IpcNamespace* ns);

}  // namespace ipc
}  // namespace proc
