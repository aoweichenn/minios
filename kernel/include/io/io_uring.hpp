#pragma once

#include <arch/config.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace io {

// io_uring opcodes (analogous to Linux include/uapi/linux/io_uring.h)
constexpr u8 kIoringOpNop = 0;
constexpr u8 kIoringOpRead = 1;
constexpr u8 kIoringOpWrite = 2;
constexpr u8 kIoringOpFsync = 3;
constexpr u8 kIoringOpReadFixed = 4;   // Pre-registered fixed buffer read
constexpr u8 kIoringOpWriteFixed = 5;  // Pre-registered fixed buffer write

constexpr usize kMaxFixedBuffers = 8;

struct FixedBuffer {
    void* base = nullptr;
    usize len = 0;
};

// SQE flags
constexpr u8 kIosqeIoLink = 1U << 0;  // Link this SQE to the next SQE in a serial chain

// Setup flags
constexpr u32 kIoringSetupSqpoll = 1U << 0;  // Spawn kernel SQPOLL thread (0-syscall I/O!)

constexpr usize kRingEntries = 32;  // Power of two for fast masking
constexpr usize kRingMask = kRingEntries - 1;

struct Sqe {
    u8 opcode = kIoringOpNop;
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
    alignas(arch::kCacheLineSize) lib::Atomic<u32> sq_head{0};
    alignas(arch::kCacheLineSize) lib::Atomic<u32> sq_tail{0};
    alignas(arch::kCacheLineSize) lib::Atomic<u32> cq_head{0};
    alignas(arch::kCacheLineSize) lib::Atomic<u32> cq_tail{0};

    Sqe sqes[kRingEntries]{};
    Cqe cqes[kRingEntries]{};
    FixedBuffer fixed_bufs[kMaxFixedBuffers]{};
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

IoUring* uring_setup(u32 flags = 0);
bool uring_register_buffers(IoUring* ring, const FixedBuffer* bufs, usize count);
u32 uring_enter(IoUring* ring, u32 min_complete = 0);
void uring_destroy(IoUring* ring);

// Phase 9 io_uring verification suite (batch + IOSQE_IO_LINK + SQPOLL 0-syscall
// async I/O)
void run_phase9_uring_tests();

}  // namespace io
