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
    ring->cqes[ring->cq_tail & (ring->cq_entries - 1)] = Cqe{user_data, res, flags};
    ++ring->cq_tail;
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
    if (!sqe.file || !sqe.file->inode) {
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

PendingRequest& pending(IoUring& ring, u32 index) {
    return ring.sqes[index & (ring.sq_entries - 1)];
}

bool claim(IoUring& ring, Sqe*& request, bool& canceled) {
    sync::IrqLockGuard guard(ring.lock);
    if (ring.executor || ring.sqpoll_stop.load()) {
        return false;
    }
    if (ring.sq_head == ring.sq_tail || ring.cq_tail - ring.cq_head >= ring.cq_entries) {
        return false;
    }
    auto& slot = pending(ring, ring.sq_head);
    request = &slot.request;
    canceled = ring.cancel_chain || slot.canceled;
    ring.executor = sched::current();
    if (!canceled && request->file) {
        const auto* const inode = request->file->inode;
        ring.interruptible = inode && inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    }
    return true;
}

void complete(IoUring& ring, Sqe& request, i64 result) {
    {
        sync::IrqLockGuard guard(ring.lock);
        ring.interruptible = false;
        ring.executor->io_canceled.store(false);
    }
    fs::file_put(request.file);
    request.owner = BufferRef{};
    sync::IrqLockGuard guard(ring.lock);
    ring.cancel_chain = (request.flags & MINIOS_IO_URING_LINK_MASK) && result < 0;
    push_cqe(&ring, request.user_data, result);
    ++ring.sq_head;
    ring.executor = nullptr;
}

u32 process_sq(IoUring* ring) {
    u32 processed = 0;
    // 每轮最多运行一个环的容量，持续提交时仍给同步调用者返回的机会。
    while (processed < ring->sq_entries) {
        Sqe* request = nullptr;
        bool canceled = false;
        const auto claimed = claim(*ring, request, canceled);
        if (!claimed) {
            break;
        }
        auto result = MINIOS_IO_URING_CANCELED_ERROR;
        if (!canceled) {
            result = execute_sqe(ring, *request);
        }
        complete(*ring, *request, result);
        ++processed;
    }
    return processed;
}

bool interrupt_locked(IoUring& ring) {
    if (!ring.interruptible) {
        return false;
    }
    ring.executor->io_canceled.store(true);
    sched::wake_up_task(ring.executor);
    return true;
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

static bool valid_request(const Sqe& sqe, bool background) {
    const auto ordinary = sqe.opcode == MINIOS_IO_URING_READ_OP || sqe.opcode == MINIOS_IO_URING_WRITE_OP;
    if (ordinary && sqe.len) {
        const auto needs_owner = background || sqe.owner.data();
        if (needs_owner && !sqe.owner.covers(sqe.buf, sqe.len)) {
            return false;
        }
    }
    return true;
}

bool IoUring::submit_batch(const Sqe* requests, u32 count) {
    if (!requests || !count) {
        return false;
    }
    sync::IrqLockGuard guard(this->lock);
    if (count > this->sq_entries - (this->sq_tail - this->sq_head)) {
        return false;
    }
    // 末项后面可能是别的生产者，不能将链接关系传递给尚未提交的请求。
    if (requests[count - 1].flags & MINIOS_IO_URING_LINK_MASK) {
        return false;
    }
    for (u32 i = 0; i < count; ++i) {
        if (!valid_request(requests[i], this->sqpoll_enabled)) {
            return false;
        }
    }
    for (u32 i = 0; i < count; ++i) {
        fs::file_get(requests[i].file);
        pending(*this, this->sq_tail) = {requests[i], false};
        ++this->sq_tail;
    }
    return true;
}

bool IoUring::submit_sqe(const Sqe& sqe) {
    return this->submit_batch(&sqe, 1);
}

bool IoUring::peek_cqe(Cqe& out) {
    sync::IrqLockGuard guard(this->lock);
    if (this->cq_head == this->cq_tail) {
        return false;
    }
    out = this->cqes[this->cq_head & (this->cq_entries - 1)];
    ++this->cq_head;
    return true;
}

u32 IoUring::cq_ready() {
    sync::IrqLockGuard guard(this->lock);
    return this->cq_tail - this->cq_head;
}

IoUring::~IoUring() {
    for (auto at = this->sq_head; at != this->sq_tail; ++at) {
        fs::file_put(pending(*this, at).request.file);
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
    ring->sqes = new PendingRequest[ring->sq_entries];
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
    sync::IrqLockGuard guard(ring->lock);
    if (ring->sq_head != ring->sq_tail || ring->cq_head != ring->cq_tail) {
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
    while (min_complete) {
        {
            sync::IrqLockGuard guard(ring->lock);
            const auto outstanding = ring->sq_tail - ring->cq_head;
            if (min_complete > outstanding || ring->cq_tail - ring->cq_head >= min_complete) {
                break;
            }
        }
        sched::yield();
    }
    return 0;
}

bool uring_cancel(IoUring* ring, u64 user_data) {
    if (!ring) {
        return false;
    }
    sync::IrqLockGuard guard(ring->lock);
    for (auto at = ring->sq_head; at != ring->sq_tail; ++at) {
        auto& slot = pending(*ring, at);
        if (slot.request.user_data != user_data) {
            continue;
        }
        if (at == ring->sq_head && ring->executor) {
            return interrupt_locked(*ring);
        }
        slot.canceled = true;
        return true;
    }
    return false;
}

void uring_destroy(IoUring* ring) {
    if (!ring) {
        return;
    }
    if (ring->sqpoll_enabled) {
        {
            sync::IrqLockGuard guard(ring->lock);
            ring->sqpoll_stop.store(true);
            interrupt_locked(*ring);
        }
        const auto reaped = sched::wait_pid(ring->sqpoll_pid);
        KASSERT(!reaped, "SQPOLL creator must join worker before freeing queue");
    }
    delete ring;
}

// ---------------------------------------------------------------------------
// Phase 9 io_uring Self-Tests
// ---------------------------------------------------------------------------

}  // namespace io
