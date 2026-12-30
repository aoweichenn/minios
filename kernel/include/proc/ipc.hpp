#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>
#include <sched/task.hpp>
#include <sync/spinlock.hpp>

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
    u32 lspid = 0;
    u32 lrpid = 0;
    usize count = 0;
    IpcMessage messages[MINIOS_PROC_IPC_MSG_COUNT_LIMIT]{};
};

struct IpcNamespace {
    IpcNamespace() { this->waiters.init("ipc"); }

    lib::Atomic<u32> refs{1};
    char name[32]{};
    u64 id = 0;
    u32 next_msg_id = 0;
    userns::UserNamespace* user_ns = nullptr;
    sync::IrqSpinLock lock{};
    sched::WaitQueueHead waiters;
    IpcMessageQueue queues[MINIOS_PROC_IPC_MSG_QUEUE_LIMIT]{};
};

namespace ipc {

void init();
IpcNamespace* root();
IpcNamespace* clone(IpcNamespace* source, userns::UserNamespace* owner);
void get(IpcNamespace* ns);
void put(IpcNamespace* ns);
u64 namespace_id(const IpcNamespace* ns);

}  // namespace ipc
}  // namespace proc
