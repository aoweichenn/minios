#pragma once

#include <arch/config.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace io {

// 链式请求因前序失败被取消时，完成项的 res 返回此值。
constexpr i64 MINIOS_IO_URING_CANCELED_ERROR = -125;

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

// Shared lock-free SPSC Submission & Completion Rings (cache-line separated
// head/tail)
struct IoUring {
    alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) lib::Atomic<u32> sq_head{0};
    alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) lib::Atomic<u32> sq_tail{0};
    alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) lib::Atomic<u32> cq_head{0};
    alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) lib::Atomic<u32> cq_tail{0};

    IoUring() = default;
    IoUring(const IoUring&) = delete;
    IoUring& operator=(const IoUring&) = delete;
    ~IoUring();

    Sqe* sqes = nullptr;
    Cqe* cqes = nullptr;
    u32 sq_entries = 0;
    u32 cq_entries = 0;
    bool cancel_chain = false;  // 完成队列满时，保留跨批次的链接取消状态。
    RegisteredBuffers buffers;

    bool sqpoll_enabled = false;
    lib::Atomic<bool> sqpoll_stop{false};
    u32 sqpoll_pid = 0;

    // Producer side (user/caller): push an SQE into SQ ring with Release
    // ordering
    bool submit_sqe(const Sqe& sqe);

    // Consumer side (user/caller): pop a completed CQE from CQ ring with
    // Acquire ordering
    bool peek_cqe(Cqe& out);
    u32 cq_ready() const;
};

// 深度在 1 到 32768 之间，向上取整到二次幂。分配失败返回空指针。
// 仅支持单生产者和单消费者。调用方停止提交后通过 uring_destroy 释放。
IoUring* uring_setup(u32 flags = 0, u32 entries = MINIOS_IO_URING_DEFAULT_ENTRIES);
// 仅允许唯一提交者调用。存在待执行、在途或未收割请求时返回 false，不更换旧表。
// SQPOLL 必须传入覆盖整个区间的 owner。同步模式允许借用，须保留到最后一次使用。
bool uring_register_buffers(IoUring* ring, const FixedBuffer* bufs, usize count);
// 提交成功即持有文件引用。SQPOLL 只接受有所有者的数据，普通同步请求可借用至执行结束。
// SQPOLL 模式由唯一提交者等待，要求的完成数超过未收割的提交数时直接返回 0。
// 同步模式返回实际处理数。完成队列满时保留未处理提交，由调用方收割后重试。
u32 uring_enter(IoUring* ring, u32 min_complete = 0);
void uring_destroy(IoUring* ring);

}  // namespace io
