#include <arch/address.hpp>
#include <fs/pipe.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace fs {

namespace {

// 保持 4 KiB 的原子写入上限，与 16 页的管道总容量分别计算。
constexpr usize MINIOS_FS_PIPE_PAGE_ORDER = 4;
constexpr usize MINIOS_FS_PIPE_BUFFER_BYTES = mm::MINIOS_MM_PAGE_SIZE_BYTES << MINIOS_FS_PIPE_PAGE_ORDER;
constexpr usize MINIOS_FS_PIPE_ATOMIC_BYTES = 4096;
static_assert(MINIOS_FS_PIPE_ATOMIC_BYTES <= MINIOS_FS_PIPE_BUFFER_BYTES);

struct PipeBuf {
    sync::IrqSpinLock lock;
    u8* data = nullptr;
    usize head = 0;
    usize tail = 0;
    usize count = 0;
    u32 readers = 1;
    u32 writers = 1;
    sched::WaitQueueHead poll_wq;
};

struct PipeEnd {
    PipeBuf* pipe;
    bool is_write;
};

void pipe_release_buf(PipeBuf* p) {
    if (p->readers == 0 && p->writers == 0) {
        if (p->data) {
            mm::buddy::free_pages(arch::physical_address(p->data), MINIOS_FS_PIPE_PAGE_ORDER);
        }
        delete p;
    }
}

isize pipe_read(File* f, void* buf, usize len) {
    auto* end = static_cast<PipeEnd*>(f->priv);
    if (!end || end->is_write) {
        return -1;
    }
    PipeBuf* p = end->pipe;

    if (len == 0) {
        return 0;
    }
    sched::sleep_until(p->poll_wq, [&]() {
        sync::IrqLockGuard g(p->lock);
        return p->count > 0 || p->writers == 0;
    });

    auto* dst = static_cast<u8*>(buf);
    usize got = 0;
    {
        sync::IrqLockGuard g(p->lock);
        while (got < len && p->count > 0) {
            dst[got++] = p->data[p->head];
            p->head = (p->head + 1) % MINIOS_FS_PIPE_BUFFER_BYTES;
            --p->count;
        }
    }
    if (got > 0) {
        p->poll_wq.wake_all(MINIOS_FS_POLL_OUT_MASK);
    }
    return static_cast<isize>(got);
}

isize pipe_write(File* f, const void* buf, usize len) {
    auto* end = static_cast<PipeEnd*>(f->priv);
    if (!end || !end->is_write) {
        return -1;
    }
    PipeBuf* p = end->pipe;

    const auto* src = static_cast<const u8*>(buf);
    const auto required = len <= MINIOS_FS_PIPE_ATOMIC_BYTES ? len : 1;
    usize written = 0;
    while (written < len) {
        sched::sleep_until(p->poll_wq, [&]() {
            sync::IrqLockGuard g(p->lock);
            return MINIOS_FS_PIPE_BUFFER_BYTES - p->count >= required || p->readers == 0;
        });

        bool broken = false;
        usize chunk = 0;
        {
            sync::IrqLockGuard g(p->lock);
            if (p->readers == 0) {
                broken = true;
            } else if (MINIOS_FS_PIPE_BUFFER_BYTES - p->count >= required) {
                while (written + chunk < len && p->count < MINIOS_FS_PIPE_BUFFER_BYTES) {
                    p->data[p->tail] = src[written + chunk];
                    p->tail = (p->tail + 1) % MINIOS_FS_PIPE_BUFFER_BYTES;
                    ++p->count;
                    ++chunk;
                }
            }
        }
        if (broken) {
            return written > 0 ? static_cast<isize>(written) : -1;
        }
        if (chunk > 0) {
            written += chunk;
            p->poll_wq.wake_all(MINIOS_FS_POLL_IN_MASK);
        }
    }
    return static_cast<isize>(written);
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
        if (p->count > 0) {
            revents |= MINIOS_FS_POLL_IN_MASK;
        }
        if (p->writers == 0) {
            revents |= (MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_HUP_MASK);
        }
    } else {
        if (p->count < MINIOS_FS_PIPE_BUFFER_BYTES) {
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

    if (should_free) {
        pipe_release_buf(p);
    } else {
        p->poll_wq.wake_all(is_write ? (MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_HUP_MASK) : MINIOS_FS_POLL_ERR_MASK);
    }
}

const FileOps MINIOS_FS_PIPE_FILE_OPS = {
    .read = pipe_read,
    .write = pipe_write,
    .poll = pipe_poll,
    .sync = nullptr,
    .close = pipe_close,
};

}  // namespace

bool create_pipe(File*& out_read, File*& out_write) {
    paddr_t pa = mm::buddy::alloc_pages(MINIOS_FS_PIPE_PAGE_ORDER, true);
    if (pa == 0) {
        return false;
    }

    auto* pb = new PipeBuf();
    pb->data = arch::direct_ptr<u8>(pa);
    pb->poll_wq.init();

    auto* re = new PipeEnd{pb, false};
    auto* we = new PipeEnd{pb, true};

    out_read = create_anon_file(InodeType::MINIOS_FS_INODE_PIPE_TYPE, &MINIOS_FS_PIPE_FILE_OPS, re);
    out_write = create_anon_file(InodeType::MINIOS_FS_INODE_PIPE_TYPE, &MINIOS_FS_PIPE_FILE_OPS, we);
    return true;
}

}  // namespace fs
