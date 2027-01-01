#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <fs/detail/watch_queue.hpp>
#include <fs/pipe.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace fs {

namespace {

// 保持 4 KiB 的原子写入上限，与 16 页的管道总容量分别计算。
constexpr usize MINIOS_FS_PIPE_PAGE_ORDER = 4;
constexpr usize MINIOS_FS_PIPE_BUFFER_BYTES = mm::MINIOS_MM_PAGE_SIZE_BYTES << MINIOS_FS_PIPE_PAGE_ORDER;
constexpr isize MINIOS_FS_PIPE_RETRY_ERROR = -11;
constexpr isize MINIOS_FS_PIPE_FAULT_ERROR = -14;
constexpr isize MINIOS_FS_PIPE_WATCH_SHORT_ERROR = -105;
constexpr isize MINIOS_FS_PIPE_WATCH_WRITE_ERROR = -18;
constexpr i64 MINIOS_FS_PIPE_WATCH_IOCTL_ERROR = -25;
constexpr i64 MINIOS_FS_PIPE_WATCH_INVALID_ERROR = -22;
constexpr i64 MINIOS_FS_PIPE_WATCH_BUSY_ERROR = -16;
constexpr u64 MINIOS_FS_PIPE_WATCH_SIZE_REQUEST = 0x5760;
constexpr u64 MINIOS_FS_PIPE_WATCH_FILTER_REQUEST = 0x5761;
static_assert(MINIOS_FS_PIPE_ATOMIC_BYTES <= MINIOS_FS_PIPE_BUFFER_BYTES);

#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
sync::IrqSpinLock g_sample_lock;
PipeSample g_sample;
#endif

struct PipeBuf {
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    PipeSample sample;
#endif
    sync::IrqSpinLock lock;
    u8* data = nullptr;
    WatchQueue* watch = nullptr;
    usize head = 0;
    usize tail = 0;
    usize count = 0;
    // 端点的最后一个引用在唤醒结束后释放，不能只按已关闭的读写端数决定析构。
    lib::Atomic<u32> endpoints{2};
    u32 readers = 1;
    u32 writers = 1;
    sched::WaitQueueHead poll_wq;
    PipeBuf() = default;
    PipeBuf(const PipeBuf&) = delete;
    PipeBuf& operator=(const PipeBuf&) = delete;
    [[nodiscard]] bool readable() const { return this->watch ? this->watch->buffer.readable() : this->count != 0; }
    ~PipeBuf() {
        if (this->watch) {
            detail::detach_watches(*this->watch);
            delete this->watch;
        }
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
        {
            sync::IrqLockGuard guard(g_sample_lock);
            const auto total = g_sample.total_writes + this->sample.writes;
            if (this->sample.bytes > g_sample.bytes) {
                g_sample = this->sample;
                g_sample.wakeups = this->poll_wq.wakeups;
            }
            g_sample.total_writes = total;
        }
#endif
        if (this->data) {
            mm::buddy::free_pages(arch::physical_address(this->data), MINIOS_FS_PIPE_PAGE_ORDER);
        }
    }
};

struct PipeEnd {
    PipeBuf* pipe;
    bool is_write;
};

template<typename Ready>
bool wait_for_pipe(PipeBuf& pipe, bool nonblocking, Ready ready) {
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    bool recorded = false;
#endif
    return sched::wait_for_io(pipe.poll_wq, [&]() {
        if (nonblocking) {
            return true;
        }
        sync::IrqLockGuard guard(pipe.lock);
        const auto available = ready();
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
        if (!available && !recorded) {
            ++pipe.sample.blocked;
            recorded = true;
        }
#endif
        return available;
    });
}
}  // namespace

#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
PipeSample take_pipe_sample() {
    sync::IrqLockGuard guard(g_sample_lock);
    const auto sample = g_sample;
    g_sample = {};
    return sample;
}
#endif

namespace {
isize read_notifications(detail::WatchBuffer& queue, void* buffer, usize length, vaddr_t address, PipeSink publish) {
    usize copied = 0;
    while (queue.readable()) {
        const auto record = queue.front();
        const auto bytes = record.size();
        if (bytes > length - copied) {
            return copied ? static_cast<isize>(copied) : MINIOS_FS_PIPE_WATCH_SHORT_ERROR;
        }
        if (publish) {
            if (!publish(address + copied, &record, bytes)) {
                return copied ? static_cast<isize>(copied) : MINIOS_FS_PIPE_FAULT_ERROR;
            }
        } else {
            memcpy(static_cast<u8*>(buffer) + copied, &record, bytes);
        }
        copied += bytes;
        queue.consume();
    }
    return static_cast<isize>(copied);
}

isize receive(File* f, void* buf, usize len, vaddr_t address, PipeSink publish, bool nowait = false) {
    auto* end = static_cast<PipeEnd*>(f->priv);
    if (!end || end->is_write) {
        return -1;
    }
    PipeBuf* p = end->pipe;

    if (len == 0) {
        return 0;
    }
    const auto nonblocking = nowait || (f->flags & MINIOS_FS_PIPE_NONBLOCK_MASK) != 0;
    auto* dst = static_cast<u8*>(buf);
    usize got = 0;
    for (;;) {
        const auto ready = wait_for_pipe(*p, nonblocking, [&]() { return p->readable() || p->writers == 0; });
        if (!ready) {
            return sched::MINIOS_SCHED_IO_CANCELED_ERROR;
        }

        sync::IrqLockGuard g(p->lock);
        // 另一个读者可能已取走数据，只有写者全部退出才是真正的 EOF。
        if (!p->readable() && p->writers) {
            if (nonblocking) {
                return MINIOS_FS_PIPE_RETRY_ERROR;
            }
            continue;
        }
        if (p->watch) {
            return read_notifications(p->watch->buffer, buf, len, address, publish);
        }
        got = len < p->count ? len : p->count;
        const auto tail_bytes = MINIOS_FS_PIPE_BUFFER_BYTES - p->head;
        const auto first = got < tail_bytes ? got : tail_bytes;
        if (publish) {
            // 单次只提交连续的前缀。回绕部分留给下次调用，避免复制第二段失败时丢数据。
            got = first;
            const auto copied = publish(address, p->data + p->head, got);
            if (!copied) {
                return MINIOS_FS_PIPE_FAULT_ERROR;
            }
        } else {
            memcpy(dst, p->data + p->head, first);
            if (got > first) {
                memcpy(dst + first, p->data, got - first);
            }
        }
        p->head = (p->head + got) % MINIOS_FS_PIPE_BUFFER_BYTES;
        p->count -= got;
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
        if (got) {
            ++p->sample.reads;
            p->sample.end = arch::read_time();
        }
#endif
        break;
    }
    if (got > 0) {
        p->poll_wq.wake_all(MINIOS_FS_POLL_OUT_MASK);
    }
    return static_cast<isize>(got);
}

isize pipe_read(File* file, void* buf, usize len) {
    return receive(file, buf, len, 0, nullptr);
}

isize send_pipe(File* f, const void* buf, usize len, bool nowait) {
    auto* end = static_cast<PipeEnd*>(f->priv);
    if (!end || !end->is_write) {
        return -1;
    }
    PipeBuf* p = end->pipe;
    if (p->watch) {
        return MINIOS_FS_PIPE_WATCH_WRITE_ERROR;
    }

    const auto* src = static_cast<const u8*>(buf);
    const auto nonblocking = nowait || (f->flags & MINIOS_FS_PIPE_NONBLOCK_MASK) != 0;
    const auto required = len <= MINIOS_FS_PIPE_ATOMIC_BYTES ? len : 1;
    usize written = 0;
    while (written < len) {
        const auto ready = wait_for_pipe(*p, nonblocking, [&]() {
            return MINIOS_FS_PIPE_BUFFER_BYTES - p->count >= required || p->readers == 0;
        });
        if (!ready) {
            return written ? static_cast<isize>(written) : sched::MINIOS_SCHED_IO_CANCELED_ERROR;
        }

        bool broken = false;
        usize chunk = 0;
        {
            sync::IrqLockGuard g(p->lock);
            if (p->readers == 0) {
                broken = true;
            } else if (MINIOS_FS_PIPE_BUFFER_BYTES - p->count >= required) {
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
                if (!p->sample.writes) {
                    p->sample.begin = arch::read_time();
                }
#endif
                while (written + chunk < len && p->count < MINIOS_FS_PIPE_BUFFER_BYTES) {
                    p->data[p->tail] = src[written + chunk];
                    p->tail = (p->tail + 1) % MINIOS_FS_PIPE_BUFFER_BYTES;
                    ++p->count;
                    ++chunk;
                }
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
                ++p->sample.writes;
                p->sample.bytes += chunk;
                if (p->count > p->sample.peak) {
                    p->sample.peak = p->count;
                }
#endif
            }
        }
        if (broken) {
            return written > 0 ? static_cast<isize>(written) : -1;
        }
        if (!chunk && nonblocking) {
            return written ? static_cast<isize>(written) : MINIOS_FS_PIPE_RETRY_ERROR;
        }
        if (chunk > 0) {
            written += chunk;
            p->poll_wq.wake_all(MINIOS_FS_POLL_IN_MASK);
        }
    }
    return static_cast<isize>(written);
}

isize pipe_write(File* f, const void* buf, usize len) {
    return send_pipe(f, buf, len, false);
}

u32 pipe_poll(File* f, sched::WaitQueueHead** out_wq) {
    auto* end = static_cast<PipeEnd*>(f->priv);
    if (!end) {
        return MINIOS_FS_POLL_ERR_MASK;
    }
    PipeBuf* p = end->pipe;
    if (out_wq) {
        *out_wq = &p->poll_wq;
    }

    u32 revents = 0;
    sync::IrqLockGuard g(p->lock);
    if (!end->is_write) {
        if (p->readable()) {
            revents |= MINIOS_FS_POLL_IN_MASK;
        }
        if (p->writers == 0) {
            revents |= (MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_HUP_MASK);
        }
    } else {
        if (!p->watch && p->count < MINIOS_FS_PIPE_BUFFER_BYTES) {
            revents |= MINIOS_FS_POLL_OUT_MASK;
        }
        if (p->readers == 0) {
            revents |= MINIOS_FS_POLL_ERR_MASK;
        }
    }
    return revents;
}

void pipe_close(File* f) {
    auto* end = static_cast<PipeEnd*>(f->priv);
    if (!end) {
        return;
    }
    f->priv = nullptr;
    PipeBuf* p = end->pipe;
    bool is_write = end->is_write;
    delete end;

    bool should_free = false;
    {
        sync::IrqLockGuard g(p->lock);
        if (is_write && p->writers > 0) {
            --p->writers;
        }
        if (!is_write && p->readers > 0) {
            --p->readers;
        }
        should_free = (p->readers == 0 && p->writers == 0);
    }

    if (!should_free) {
        p->poll_wq.wake_all(is_write ? (MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_HUP_MASK) : MINIOS_FS_POLL_ERR_MASK);
    }
    const auto previous = p->endpoints.fetch_sub(1);
    if (previous == 1) {
        delete p;
    }
}

i64 pipe_ioctl(File* file, u64 request, u64 argument) {
    auto* const queue = pipe_watch_queue(*file);
    if (!queue) {
        return MINIOS_FS_PIPE_WATCH_IOCTL_ERROR;
    }
    if (request == MINIOS_FS_PIPE_WATCH_SIZE_REQUEST) {
        sync::IrqLockGuard guard(queue->lock);
        if (queue->buffer.capacity()) {
            return MINIOS_FS_PIPE_WATCH_BUSY_ERROR;
        }
        return queue->buffer.resize(argument) ? 0 : MINIOS_FS_PIPE_WATCH_INVALID_ERROR;
    }
    if (request != MINIOS_FS_PIPE_WATCH_FILTER_REQUEST) {
        return MINIOS_FS_PIPE_WATCH_IOCTL_ERROR;
    }
    detail::WatchFilter filter{};
    if (argument) {
        constexpr usize MINIOS_FS_PIPE_WATCH_FILTER_HEADER_BYTES = __builtin_offsetof(detail::WatchFilter, rules);
        if (!proc::syscall::copy_from_user(&filter, argument, MINIOS_FS_PIPE_WATCH_FILTER_HEADER_BYTES)) {
            return MINIOS_FS_PIPE_FAULT_ERROR;
        }
        if (!filter.count || filter.count > detail::MINIOS_FS_WATCH_FILTER_LIMIT) {
            return MINIOS_FS_PIPE_WATCH_INVALID_ERROR;
        }
        const auto bytes = filter.count * sizeof(detail::WatchRule);
        if (!proc::syscall::copy_from_user(filter.rules, argument + MINIOS_FS_PIPE_WATCH_FILTER_HEADER_BYTES, bytes)) {
            return MINIOS_FS_PIPE_FAULT_ERROR;
        }
    }
    sync::IrqLockGuard guard(queue->lock);
    return queue->buffer.set_filter(filter) ? 0 : MINIOS_FS_PIPE_WATCH_INVALID_ERROR;
}

const FileOps MINIOS_FS_PIPE_FILE_OPS = {
    .read = pipe_read,
    .write = pipe_write,
    .poll = pipe_poll,
    .sync = nullptr,
    .close = pipe_close,
    .ioctl = pipe_ioctl,
};

File* attach_end(PipeBuf* pipe, bool is_write) {
    auto* end = new PipeEnd{pipe, is_write};
    if (!end) {
        return nullptr;
    }
    auto* file = create_anon_file(InodeType::MINIOS_FS_INODE_PIPE_TYPE, &MINIOS_FS_PIPE_FILE_OPS, end);
    if (!file) {
        delete end;
    }
    return file;
}
}  // namespace

isize read_pipe(File& file, usize len, vaddr_t address, PipeSink publish, bool nowait) {
    if (file.fops != &MINIOS_FS_PIPE_FILE_OPS || !publish) {
        return -1;
    }
    return receive(&file, nullptr, len, address, publish, nowait);
}

isize write_pipe_nowait(File& file, const void* data, usize len) {
    if (file.fops != &MINIOS_FS_PIPE_FILE_OPS) {
        return -1;
    }
    return send_pipe(&file, data, len, true);
}

WatchQueue* pipe_watch_queue(const File& file) {
    if (file.fops != &MINIOS_FS_PIPE_FILE_OPS || !file.priv) {
        return nullptr;
    }
    return static_cast<const PipeEnd*>(file.priv)->pipe->watch;
}

bool create_pipe(File*& out_read, File*& out_write, bool nonblocking, bool notifications) {
    if (&out_read == &out_write) {
        return false;
    }
    lib::ScopedOwner<PipeBuf> buffer(new PipeBuf());
    if (!buffer) {
        return false;
    }
    buffer->poll_wq.init("pipe");
    if (notifications) {
        buffer->watch = new WatchQueue{buffer->lock, buffer->poll_wq};
        if (!buffer->watch) {
            return false;
        }
    } else {
        const auto pa = mm::buddy::alloc_kernel_pages(MINIOS_FS_PIPE_PAGE_ORDER, true);
        if (!pa) {
            return false;
        }
        buffer->data = arch::direct_ptr<u8>(pa);
    }
    auto* reader = attach_end(buffer.get(), false);
    if (!reader) {
        return false;
    }
    // reader 已接管缓冲区。写端创建失败时，没有任何写者，最后一个读者负责释放。
    auto* pipe = buffer.release();
    auto* writer = attach_end(pipe, true);
    if (!writer) {
        pipe->writers = 0;
        pipe->endpoints.store(1);
        file_put(reader);
        return false;
    }
    const auto flags = nonblocking ? MINIOS_FS_PIPE_NONBLOCK_MASK : 0;
    reader->flags = MINIOS_FS_OPEN_RDONLY_MODE | flags;
    writer->flags = MINIOS_FS_OPEN_WRONLY_MODE | flags;
    out_read = reader;
    out_write = writer;
    return true;
}

}  // namespace fs
