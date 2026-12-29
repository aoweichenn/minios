#pragma once

#include <arch/config.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>
#include <sched/sched.hpp>

namespace io {

// 链式请求因前序失败被取消时，完成项的 res 返回此值。
constexpr i64 MINIOS_IO_URING_CANCELED_ERROR = sched::MINIOS_SCHED_IO_CANCELED_ERROR;

// io_uring opcodes (analogous to Linux include/uapi/linux/io_uring.h)
constexpr u8 MINIOS_IO_URING_NOP_OP = 0;
constexpr u8 MINIOS_IO_URING_READ_OP = 1;
constexpr u8 MINIOS_IO_URING_WRITE_OP = 2;
constexpr u8 MINIOS_IO_URING_FSYNC_OP = 3;
constexpr u8 MINIOS_IO_URING_READ_FIXED_OP = 4;   // Pre-registered fixed buffer read
constexpr u8 MINIOS_IO_URING_WRITE_FIXED_OP = 5;  // Pre-registered fixed buffer write

constexpr usize MINIOS_IO_URING_FIXED_BUFFER_LIMIT = 16384;

// 后台请求共享的字节数组。创建分配失败时为空，复制只增引用，最后一次析构释放。
// covers 也允许子区间。内容访问由提交和收割顺序同步，执行期间提交者不能修改内容。
class BufferRef {
public:
    BufferRef() = default;
    explicit BufferRef(usize bytes);
    BufferRef(const BufferRef& other);
    BufferRef& operator=(BufferRef other);
    ~BufferRef();
    u8* data() const;
    bool covers(const void* address, usize bytes) const;

private:
    struct Storage;
    Storage* storage_ = nullptr;
};

struct FixedBuffer {
    void* base = nullptr;
    usize len = 0;
    BufferRef owner{};
};

// SQE flags
constexpr u8 MINIOS_IO_URING_LINK_MASK = 1U << 0;  // Link this SQE to the next SQE in a serial chain

// Setup flags
constexpr u32 MINIOS_IO_URING_SQPOLL_MASK = 1U << 0;  // Spawn kernel SQPOLL thread (0-syscall I/O!)

// 默认规模由课程选定，提交深度上限和完成队列比例参照 Linux 6.12。
constexpr u32 MINIOS_IO_URING_DEFAULT_ENTRIES = 256;
constexpr u32 MINIOS_IO_URING_ENTRY_LIMIT = 32768;
constexpr u32 MINIOS_IO_URING_COMPLETION_RATIO = 2;

constexpr u64 MINIOS_IO_URING_CURRENT_OFFSET = UINT64_MAX;
// 持有描述符及所附数据区的共享引用。替换 O(n) 且失败保持原表，查找 O(1)。
// 仅由注册接口在队列静止时替换。返回的借用指针在下次成功替换前有效。
class RegisteredBuffers {
public:
    RegisteredBuffers() = default;
    RegisteredBuffers(const RegisteredBuffers&) = delete;
    RegisteredBuffers& operator=(const RegisteredBuffers&) = delete;
    ~RegisteredBuffers() { delete[] this->entries_; }
    [[nodiscard]] const FixedBuffer* lookup(usize index) const {
        if (index >= this->size_) {
            return nullptr;
        }
        return &this->entries_[index];
    }

private:
    friend bool uring_register_buffers(struct IoUring*, const FixedBuffer*, usize);
    [[nodiscard]] bool replace(const FixedBuffer* buffers, usize count, bool background);
    FixedBuffer* entries_ = nullptr;
    usize size_ = 0;
};
struct Sqe {
    u8 opcode = MINIOS_IO_URING_NOP_OP;
    u8 flags = 0;
    fs::File* file = nullptr;
    void* buf = nullptr;
    usize len = 0;
    u64 offset = 0;
    u64 user_data = 0;
    u16 buf_index = 0;  // Index into the registered buffer table for *_FIXED ops
    BufferRef owner{};
};

struct Cqe {
    u64 user_data = 0;
    i64 res = 0;
    u32 flags = 0;
};

struct PendingRequest {
    Sqe request;
    bool canceled = false;
};

// 每个环可有多个提交者和收割者。只在领取请求和发布结果时持锁，执行阶段允许阻塞。
struct IoUring {
    sync::IrqSpinLock lock;
    u32 sq_head = 0;
    u32 sq_tail = 0;
    u32 cq_head = 0;
    u32 cq_tail = 0;
    sched::Task* executor = nullptr;
    bool interruptible = false;

    IoUring() = default;
    IoUring(const IoUring&) = delete;
    IoUring& operator=(const IoUring&) = delete;
    ~IoUring();

    PendingRequest* sqes = nullptr;
    Cqe* cqes = nullptr;
    u32 sq_entries = 0;
    u32 cq_entries = 0;
    bool cancel_chain = false;  // 完成队列满时，保留跨批次的链接取消状态。
    RegisteredBuffers buffers;

    bool sqpoll_enabled = false;
    lib::Atomic<bool> sqpoll_stop{false};
    u32 sqpoll_pid = 0;

    // 批量提交连续占槽，全部成功或完全失败。持锁 O(count)，不分配。
    // LINK 只能连接同一批的下一项。单项提交携带 LINK 或批末带 LINK 时拒绝整个批次。
    bool submit_batch(const Sqe* requests, u32 count);
    bool submit_sqe(const Sqe& sqe);
    // 每个完成项只交给一个调用者。空队列返回 false，不修改 out。
    bool peek_cqe(Cqe& out);
    u32 cq_ready();
};

// 深度在 1 到 32768 之间，向上取整到二次幂。分配失败返回空指针。
// 所有调用者退出后由创建者调用 uring_destroy，关闭时取消阻塞中的流请求。
IoUring* uring_setup(u32 flags = 0, u32 entries = MINIOS_IO_URING_DEFAULT_ENTRIES);
// 与提交和收割互斥。存在待执行、在途或未收割请求时返回 false，不更换旧表。
// SQPOLL 必须传入覆盖整个区间的 owner。同步模式允许借用，须保留到最后一次使用。
bool uring_register_buffers(IoUring* ring, const FixedBuffer* bufs, usize count);
// 提交成功即持有文件引用。SQPOLL 只接受有所有者的数据，普通同步请求可借用至执行结束。
// SQPOLL 等待当前可收割数达标，其他消费者取走结果导致数量不足时提前返回 0。
// 同步模式返回实际处理数。完成队列满时保留未处理提交，由调用方收割后重试。
u32 uring_enter(IoUring* ring, u32 min_complete = 0);
// O(深度) 查找第一个同标识的未完成请求。排队中必取消，流等待可中断。
// 已经传输的字节按实际数量完成。普通文件 I/O 开始后或标识不存在时返回 false。
[[nodiscard]] bool uring_cancel(IoUring* ring, u64 user_data);
void uring_destroy(IoUring* ring);

}  // namespace io
