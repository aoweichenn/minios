#pragma once

#include <arch/config.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace io {

// io_uring opcodes (analogous to Linux include/uapi/linux/io_uring.h)
constexpr u8 MINIOS_IO_URING_NOP_OP = 0;
constexpr u8 MINIOS_IO_URING_READ_OP = 1;
constexpr u8 MINIOS_IO_URING_WRITE_OP = 2;
constexpr u8 MINIOS_IO_URING_FSYNC_OP = 3;
constexpr u8 MINIOS_IO_URING_READ_FIXED_OP = 4;   // Pre-registered fixed buffer read
constexpr u8 MINIOS_IO_URING_WRITE_FIXED_OP = 5;  // Pre-registered fixed buffer write

constexpr usize MINIOS_IO_URING_FIXED_BUFFER_LIMIT = 16384;

struct FixedBuffer {
    void* base = nullptr;
    usize len = 0;
};

// SQE flags
constexpr u8 MINIOS_IO_URING_LINK_MASK = 1U << 0;  // Link this SQE to the next SQE in a serial chain

// Setup flags
constexpr u32 MINIOS_IO_URING_SQPOLL_MASK = 1U << 0;  // Spawn kernel SQPOLL thread (0-syscall I/O!)

// 默认规模由课程选定，提交深度上限和完成队列比例参照 Linux 6.12。
constexpr u32 MINIOS_IO_URING_DEFAULT_ENTRIES = 256;
constexpr u32 MINIOS_IO_URING_ENTRY_LIMIT = 32768;
constexpr u32 MINIOS_IO_URING_COMPLETION_RATIO = 2;

struct Sqe {
    u8 opcode = MINIOS_IO_URING_NOP_OP;
    u8 flags = 0;
    fs::File* file = nullptr;
    void* buf = nullptr;
    usize len = 0;
    u64 offset = 0;
    u64 user_data = 0;
    u16 buf_index = 0;  // Index into registered fixed_bufs[] for *_FIXED ops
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
    FixedBuffer* fixed_bufs = nullptr;
    usize num_fixed_bufs = 0;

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
// 仅在没有请求执行时替换描述符。缓冲区由调用者持有，至少存活到请求完成。
bool uring_register_buffers(IoUring* ring, const FixedBuffer* bufs, usize count);
// 同步模式返回实际处理数。完成队列满时保留未处理提交，由调用方收割后重试。
u32 uring_enter(IoUring* ring, u32 min_complete = 0);
void uring_destroy(IoUring* ring);

// Phase 9 io_uring verification suite (batch + IOSQE_IO_LINK + SQPOLL 0-syscall
// async I/O)
void run_phase9_uring_tests();

}  // namespace io
