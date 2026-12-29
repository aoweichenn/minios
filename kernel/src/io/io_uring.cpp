#include <fs/pipe.hpp>
#include <io/io_uring.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <sched/sched.hpp>

namespace io {
struct BufferRef::Storage {
    lib::Atomic<u32> refs{1};
    u8* data = nullptr;
    usize size = 0;
    ~Storage() { delete[] this->data; }
};

BufferRef::BufferRef(usize bytes) {
    if (!bytes || bytes > static_cast<usize>(INTPTR_MAX)) {
        return;
    }
    auto* const storage = new Storage();
    if (!storage) {
        return;
    }
    storage->data = new u8[bytes]{};
    if (!storage->data) {
        delete storage;
        return;
    }
    storage->size = bytes;
    this->storage_ = storage;
}
BufferRef::BufferRef(const BufferRef& other) : storage_(other.storage_) {
    if (this->storage_) {
        this->storage_->refs.fetch_add(1);
    }
}
BufferRef& BufferRef::operator=(BufferRef other) {
    auto* const old = this->storage_;
    this->storage_ = other.storage_;
    other.storage_ = old;
    return *this;
}
BufferRef::~BufferRef() {
    if (!this->storage_) {
        return;
    }
    const auto previous = this->storage_->refs.fetch_sub(1);
    if (previous == 1) {
        delete this->storage_;
    }
}

u8* BufferRef::data() const {
    return this->storage_ ? this->storage_->data : nullptr;
}

bool BufferRef::covers(const void* address, usize bytes) const {
    if (!this->storage_ || bytes > this->storage_->size) {
        return false;
    }
    const auto start = reinterpret_cast<usize>(this->storage_->data);
    const auto at = reinterpret_cast<usize>(address);
    if (at < start) {
        return false;
    }
    return at - start <= this->storage_->size - bytes;
}

namespace {

void push_cqe(IoUring* ring, u64 user_data, i64 res, u32 flags = 0) {
    u32 tail = ring->cq_tail.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    ring->cqes[tail & (ring->cq_entries - 1)] = Cqe{user_data, res, flags};
    ring->cq_tail.store(tail + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

i64 transfer(const Sqe& sqe, void* buffer, usize bytes) {
    const auto reading = sqe.opcode == MINIOS_IO_URING_READ_OP || sqe.opcode == MINIOS_IO_URING_READ_FIXED_OP;
    if (reading) {
        return fs::read(sqe.file, buffer, bytes);
    }
    return fs::write(sqe.file, buffer, bytes);
}

i64 execute_sqe(IoUring* ring, const Sqe& sqe) {
    if (sqe.opcode == MINIOS_IO_URING_NOP_OP) {
        return 0;
    }
    if (!sqe.file) {
        return -1;
    }
    if (sqe.opcode == MINIOS_IO_URING_FSYNC_OP) {
        const auto synced = fs::fsync(sqe.file);
        return synced ? 0 : -1;
    }

    auto* data = sqe.buf;
    auto bytes = sqe.len;
    if (sqe.opcode == MINIOS_IO_URING_READ_FIXED_OP || sqe.opcode == MINIOS_IO_URING_WRITE_FIXED_OP) {
        const auto* buffer = ring->buffers.lookup(sqe.buf_index);
        if (!buffer) {
            return -1;
        }
        data = buffer->base;
        if (bytes > buffer->len) {
            bytes = buffer->len;
        }
    } else if (sqe.opcode != MINIOS_IO_URING_READ_OP && sqe.opcode != MINIOS_IO_URING_WRITE_OP) {
        return -1;
    }
    if (bytes && !data) {
        return -1;
    }
    if (sqe.file->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        // 管道可能睡眠，不能持有位置锁。
        if (sqe.offset != MINIOS_IO_URING_CURRENT_OFFSET) {
            return -1;
        }
        return transfer(sqe, data, bytes);
    }
    sync::IrqLockGuard position(sqe.file->position_lock);
    if (sqe.offset == MINIOS_IO_URING_CURRENT_OFFSET) {
        return transfer(sqe, data, bytes);
    }
    const auto saved = sqe.file->offset;
    sqe.file->offset = sqe.offset;
    const auto result = transfer(sqe, data, bytes);
    sqe.file->offset = saved;
    return result;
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

        auto& sqe = ring->sqes[head & (ring->sq_entries - 1)];

        auto res = MINIOS_IO_URING_CANCELED_ERROR;
        if (!cancel_chain) {
            res = execute_sqe(ring, sqe);
        }
        const auto flags = sqe.flags;
        fs::file_put(sqe.file);
        sqe.owner = BufferRef{};
        push_cqe(ring, sqe.user_data, res);
        // 完成项先发布，之后才归还 SQ 槽。注册线程看到 SQ 为空时，执行者已不再借用原表。
        ring->sq_head.store(head + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        ++processed;

        if (flags & MINIOS_IO_URING_LINK_MASK) {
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
    const auto ordinary = sqe.opcode == MINIOS_IO_URING_READ_OP || sqe.opcode == MINIOS_IO_URING_WRITE_OP;
    if (ordinary && sqe.len) {
        const auto needs_owner = this->sqpoll_enabled || sqe.owner.data();
        if (needs_owner && !sqe.owner.covers(sqe.buf, sqe.len)) {
            return false;
        }
    }
    fs::file_get(sqe.file);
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
    const auto tail = this->sq_tail.load();
    for (auto at = this->sq_head.load(); at != tail; ++at) {
        fs::file_put(this->sqes[at & (this->sq_entries - 1)].file);
    }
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

bool RegisteredBuffers::replace(const FixedBuffer* bufs, usize count, bool background) {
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
        const auto needs_owner = background || bufs[i].owner.data();
        if (needs_owner && !bufs[i].owner.covers(bufs[i].base, bufs[i].len)) {
            return false;
        }
    }
    auto* const copy = new FixedBuffer[count];
    if (!copy) {
        return false;
    }
    for (usize i = 0; i < count; ++i) {
        copy[i] = bufs[i];
    }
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
    return ring->buffers.replace(bufs, count, ring->sqpoll_enabled);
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
