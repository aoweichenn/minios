#include <fs/pipe.hpp>
#include <io/io_uring.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <sched/sched.hpp>

namespace io {

namespace {

void push_cqe(IoUring* ring, u64 user_data, i64 res, u32 flags = 0) {
    u32 tail = ring->cq_tail.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    ring->cqes[tail & (ring->cq_entries - 1)] = Cqe{user_data, res, flags};
    ring->cq_tail.store(tail + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

i64 execute_sqe(IoUring* ring, const Sqe& sqe) {
    switch (sqe.opcode) {
        case MINIOS_IO_URING_NOP_OP: {
            return 0;
        }
        case MINIOS_IO_URING_READ_OP: {
            if (!sqe.file) {
                return -1;
            }
            if (sqe.offset != MINIOS_IO_URING_CURRENT_OFFSET) {
                sqe.file->offset = sqe.offset;
            }
            return static_cast<i64>(fs::read(sqe.file, sqe.buf, sqe.len));
        }
        case MINIOS_IO_URING_WRITE_OP: {
            if (!sqe.file) {
                return -1;
            }
            if (sqe.offset != MINIOS_IO_URING_CURRENT_OFFSET) {
                sqe.file->offset = sqe.offset;
            }
            return static_cast<i64>(fs::write(sqe.file, sqe.buf, sqe.len));
        }
        case MINIOS_IO_URING_READ_FIXED_OP: {
            [[fallthrough]];
        }
        case MINIOS_IO_URING_WRITE_FIXED_OP: {
            if (!sqe.file) {
                return -1;
            }
            const auto* buffer = ring->buffers.lookup(sqe.buf_index);
            if (!buffer) {
                return -1;
            }
            const auto bytes = sqe.len < buffer->len ? sqe.len : buffer->len;
            if (sqe.offset != MINIOS_IO_URING_CURRENT_OFFSET) {
                sqe.file->offset = sqe.offset;
            }
            if (sqe.opcode == MINIOS_IO_URING_READ_FIXED_OP) {
                return fs::read(sqe.file, buffer->base, bytes);
            }
            return fs::write(sqe.file, buffer->base, bytes);
        }
        case MINIOS_IO_URING_FSYNC_OP: {
            if (!sqe.file) {
                return -1;
            }
            return fs::fsync(sqe.file) ? 0 : -1;
        }
        default: {
            return -1;
        }
    }
}

u32 process_sq(IoUring* ring) {
    u32 processed = 0;
    auto& cancel_chain = ring->cancel_chain;

    for (;;) {
        u32 head = ring->sq_head.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        u32 tail = ring->sq_tail.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        // 单一执行者先确认 CQ 有空间，满时不消耗 SQE，也不阻塞同一线程收割。
        const auto pending = ring->cq_tail.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER) -
                             ring->cq_head.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (head == tail || pending >= ring->cq_entries) {
            break;
        }

        Sqe sqe = ring->sqes[head & (ring->sq_entries - 1)];

        i64 res = cancel_chain ? MINIOS_IO_URING_CANCELED_ERROR : execute_sqe(ring, sqe);
        push_cqe(ring, sqe.user_data, res);
        // 完成项先发布，之后才归还 SQ 槽。注册线程看到 SQ 为空时，执行者已不再借用原表。
        ring->sq_head.store(head + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        ++processed;

        if (sqe.flags & MINIOS_IO_URING_LINK_MASK) {
            if (res < 0) {
                cancel_chain = true;
            }
        } else {
            cancel_chain = false;
        }
    }
    return processed;
}

void sqpoll_worker(void* arg) {
    auto* ring = static_cast<IoUring*>(arg);
    while (!ring->sqpoll_stop.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        if (process_sq(ring) == 0) {
            sched::yield();
        }
    }
    sched::exit_current(0);
}

}  // namespace

bool IoUring::submit_sqe(const Sqe& sqe) {
    u32 tail = this->sq_tail.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    u32 head = this->sq_head.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (tail - head >= this->sq_entries) {
        return false;  // SQ full
    }
    this->sqes[tail & (this->sq_entries - 1)] = sqe;
    this->sq_tail.store(tail + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return true;
}

bool IoUring::peek_cqe(Cqe& out) {
    u32 head = this->cq_head.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    u32 tail = this->cq_tail.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (head == tail) {
        return false;
    }
    out = this->cqes[head & (this->cq_entries - 1)];
    this->cq_head.store(head + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return true;
}

u32 IoUring::cq_ready() const {
    return this->cq_tail.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) -
           this->cq_head.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

IoUring::~IoUring() {
    delete[] this->sqes;
    delete[] this->cqes;
}

IoUring* uring_setup(u32 flags, u32 entries) {
    if (entries == 0 || entries > MINIOS_IO_URING_ENTRY_LIMIT) {
        return nullptr;
    }
    u32 depth = 1;
    while (depth < entries) {
        depth <<= 1;
    }
    auto* ring = new IoUring();
    if (!ring) {
        return nullptr;
    }
    ring->sq_entries = depth;
    ring->cq_entries = depth * MINIOS_IO_URING_COMPLETION_RATIO;
    ring->sqes = new Sqe[ring->sq_entries];
    ring->cqes = new Cqe[ring->cq_entries];
    if (!ring->sqes || !ring->cqes) {
        delete ring;
        return nullptr;
    }
    if (flags & MINIOS_IO_URING_SQPOLL_MASK) {
        ring->sqpoll_enabled = true;
        ring->sqpoll_stop.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        sched::Task* t = sched::kthread_create("iou-sqpoll", sqpoll_worker, ring);
        if (!t) {
            delete ring;
            return nullptr;
        }
        ring->sqpoll_pid = t->visible_pid();
    }
    return ring;
}

bool RegisteredBuffers::replace(const FixedBuffer* bufs, usize count) {
    if (!bufs) {
        return false;
    }
    if (count == 0 || count > MINIOS_IO_URING_FIXED_BUFFER_LIMIT) {
        return false;
    }
    for (usize i = 0; i < count; ++i) {
        if (!bufs[i].base || bufs[i].len == 0) {
            return false;
        }
    }
    auto* const copy = new FixedBuffer[count];
    if (!copy) {
        return false;
    }
    memcpy(copy, bufs, count * sizeof(FixedBuffer));
    delete[] this->entries_;
    this->entries_ = copy;
    this->size_ = count;
    return true;
}
bool uring_register_buffers(IoUring* ring, const FixedBuffer* bufs, usize count) {
    if (!ring) {
        return false;
    }
    const auto completed = ring->sq_head.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    const auto submitted = ring->sq_tail.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (completed != submitted) {
        return false;
    }
    if (ring->cq_ready() != 0) {
        return false;
    }
    return ring->buffers.replace(bufs, count);
}

u32 uring_enter(IoUring* ring, u32 min_complete) {
    if (!ring || min_complete > ring->cq_entries) {
        return 0;
    }
    if (!ring->sqpoll_enabled) {
        return process_sq(ring);
    }
    // SPSC: each submitted SQE produces exactly one CQE, including errors.
    // Unsigned subtraction includes in-flight requests across counter wrap.
    const auto outstanding = ring->sq_tail.load() - ring->cq_head.load();
    if (min_complete > outstanding) {
        return 0;
    }
    while (ring->cq_ready() < min_complete) {
        sched::yield();
    }
    return 0;
}

void uring_destroy(IoUring* ring) {
    if (!ring) {
        return;
    }
    if (ring->sqpoll_enabled) {
        ring->sqpoll_stop.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        sched::wait_pid(ring->sqpoll_pid);
    }
    delete ring;
}

// ---------------------------------------------------------------------------
// Phase 9 io_uring Self-Tests
// ---------------------------------------------------------------------------

}  // namespace io
