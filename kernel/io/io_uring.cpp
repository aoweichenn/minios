#include <io/io_uring.hpp>

#include <fs/pipe.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <sched/sched.hpp>

namespace io {

namespace {

constexpr i64 ECANCELED = -125;

void push_cqe(IoUring *ring, u64 user_data, i64 res, u32 flags = 0) {
    u32 tail = ring->cq_tail.load(lib::MemoryOrder::Relaxed);
    while (tail - ring->cq_head.load(lib::MemoryOrder::Acquire) >=
           RING_ENTRIES) {
        sched::yield();
    }
    ring->cqes[tail & RING_MASK] = Cqe{user_data, res, flags};
    ring->cq_tail.store(tail + 1, lib::MemoryOrder::Release);
}

i64 execute_sqe(IoUring *ring, const Sqe &sqe) {
    switch (sqe.opcode) {
    case IORING_OP_NOP:
        return 0;
    case IORING_OP_READ:
        if (!sqe.file)
            return -1;
        if (sqe.offset != ~0ULL)
            sqe.file->offset = sqe.offset;
        return static_cast<i64>(fs::read(sqe.file, sqe.buf, sqe.len));
    case IORING_OP_WRITE:
        if (!sqe.file)
            return -1;
        if (sqe.offset != ~0ULL)
            sqe.file->offset = sqe.offset;
        return static_cast<i64>(fs::write(sqe.file, sqe.buf, sqe.len));
    case IORING_OP_READ_FIXED: {
        if (!sqe.file || sqe.buf_index >= ring->num_fixed_bufs)
            return -1;
        FixedBuffer &fb = ring->fixed_bufs[sqe.buf_index];
        usize n = sqe.len < fb.len ? sqe.len : fb.len;
        if (sqe.offset != ~0ULL)
            sqe.file->offset = sqe.offset;
        return static_cast<i64>(fs::read(sqe.file, fb.base, n));
    }
    case IORING_OP_WRITE_FIXED: {
        if (!sqe.file || sqe.buf_index >= ring->num_fixed_bufs)
            return -1;
        FixedBuffer &fb = ring->fixed_bufs[sqe.buf_index];
        usize n = sqe.len < fb.len ? sqe.len : fb.len;
        if (sqe.offset != ~0ULL)
            sqe.file->offset = sqe.offset;
        return static_cast<i64>(fs::write(sqe.file, fb.base, n));
    }
    case IORING_OP_FSYNC:
        if (!sqe.file)
            return -1;
        return fs::fsync(sqe.file) ? 0 : -1;
    default:
        return -1;
    }
}

u32 process_sq(IoUring *ring) {
    u32 processed = 0;
    bool cancel_chain = false;

    for (;;) {
        u32 head = ring->sq_head.load(lib::MemoryOrder::Relaxed);
        u32 tail = ring->sq_tail.load(lib::MemoryOrder::Acquire);
        if (head == tail) {
            break;
        }

        Sqe sqe = ring->sqes[head & RING_MASK];
        ring->sq_head.store(head + 1, lib::MemoryOrder::Release);

        i64 res = cancel_chain ? ECANCELED : execute_sqe(ring, sqe);
        push_cqe(ring, sqe.user_data, res);
        ++processed;

        if (sqe.flags & IOSQE_IO_LINK) {
            if (res < 0)
                cancel_chain = true;
        } else {
            cancel_chain = false;
        }
    }
    return processed;
}

void sqpoll_worker(void *arg) {
    auto *ring = static_cast<IoUring *>(arg);
    while (!ring->sqpoll_stop.load(lib::MemoryOrder::Acquire)) {
        if (process_sq(ring) == 0) {
            sched::yield();
        }
    }
    sched::exit_current(0);
}

} // namespace

bool IoUring::submit_sqe(const Sqe &sqe) {
    u32 tail = sq_tail.load(lib::MemoryOrder::Relaxed);
    u32 head = sq_head.load(lib::MemoryOrder::Acquire);
    if (tail - head >= RING_ENTRIES) {
        return false; // SQ full
    }
    sqes[tail & RING_MASK] = sqe;
    sq_tail.store(tail + 1, lib::MemoryOrder::Release);
    return true;
}

bool IoUring::peek_cqe(Cqe &out) {
    u32 head = cq_head.load(lib::MemoryOrder::Relaxed);
    u32 tail = cq_tail.load(lib::MemoryOrder::Acquire);
    if (head == tail) {
        return false;
    }
    out = cqes[head & RING_MASK];
    cq_head.store(head + 1, lib::MemoryOrder::Release);
    return true;
}

u32 IoUring::cq_ready() const {
    return cq_tail.load(lib::MemoryOrder::Acquire) -
           cq_head.load(lib::MemoryOrder::Relaxed);
}

IoUring *uring_setup(u32 flags) {
    auto *ring = new IoUring();
    if (!ring)
        return nullptr;
    if (flags & IORING_SETUP_SQPOLL) {
        ring->sqpoll_enabled = true;
        ring->sqpoll_stop.store(false, lib::MemoryOrder::Release);
        sched::Task *t =
            sched::kthread_create("iou-sqpoll", sqpoll_worker, ring);
        ring->sqpoll_pid = t->pid;
    }
    return ring;
}

bool uring_register_buffers(IoUring *ring, const FixedBuffer *bufs,
                            usize count) {
    if (!ring || !bufs || count == 0 || count > MAX_FIXED_BUFFERS)
        return false;
    for (usize i = 0; i < count; ++i) {
        if (!bufs[i].base || bufs[i].len == 0)
            return false;
        ring->fixed_bufs[i] = bufs[i];
    }
    ring->num_fixed_bufs = count;
    return true;
}

u32 uring_enter(IoUring *ring, u32 min_complete) {
    if (!ring)
        return 0;
    u32 done = 0;
    if (!ring->sqpoll_enabled) {
        done = process_sq(ring);
    }
    while (ring->cq_ready() < min_complete) {
        sched::yield();
    }
    return done;
}

void uring_destroy(IoUring *ring) {
    if (!ring)
        return;
    if (ring->sqpoll_enabled) {
        ring->sqpoll_stop.store(true, lib::MemoryOrder::Release);
        sched::wait_pid(ring->sqpoll_pid);
    }
    delete ring;
}

// ---------------------------------------------------------------------------
// Phase 9 io_uring Self-Tests
// ---------------------------------------------------------------------------

void run_phase9_uring_tests() {
    kprintf("\n------------------------------------------------------------\n");
    kprintf("[phase9] Running io_uring (SQ/CQ + IO_LINK + SQPOLL) Tests\n");
    kprintf("------------------------------------------------------------\n");

    // --- Test 1: Batched SQ/CQ + IOSQE_IO_LINK (NOP -> Write -> Read -> Fail
    // -> Cancelled) ---
    {
        IoUring *ring = uring_setup(0);
        fs::File *f = fs::open("/tmp/uring_test.txt",
                               fs::O_RDWR | fs::O_CREAT | fs::O_TRUNC);
        KASSERT(f != nullptr, "open uring_test.txt failed");

        const char *payload = "hello-io-uring-batch!";
        char rbuf[64]{};

        // Submit 3 linked requests in one single batch!
        KASSERT(ring->submit_sqe(Sqe{IORING_OP_NOP, IOSQE_IO_LINK, nullptr,
                                     nullptr, 0, 0, 1}),
                "");
        KASSERT(ring->submit_sqe(Sqe{IORING_OP_WRITE, IOSQE_IO_LINK, f,
                                     const_cast<char *>(payload),
                                     strlen(payload), 0, 2}),
                "");
        KASSERT(ring->submit_sqe(
                    Sqe{IORING_OP_READ, 0, f, rbuf, strlen(payload), 0, 3}),
                "");

        // Also test linked cancellation: invalid file write -> linked NOP must
        // get ECANCELED!
        KASSERT(ring->submit_sqe(Sqe{IORING_OP_WRITE, IOSQE_IO_LINK, nullptr,
                                     rbuf, 4, 0, 4}),
                "");
        KASSERT(
            ring->submit_sqe(Sqe{IORING_OP_NOP, 0, nullptr, nullptr, 0, 0, 5}),
            "");

        u32 n = uring_enter(ring, 5);
        KASSERT(n == 5, "uring_enter should process 5 SQEs");

        Cqe c{};
        KASSERT(ring->peek_cqe(c) && c.user_data == 1 && c.res == 0,
                "CQE #1 NOP failed");
        KASSERT(ring->peek_cqe(c) && c.user_data == 2 &&
                    c.res == static_cast<i64>(strlen(payload)),
                "CQE #2 WRITE failed");
        KASSERT(ring->peek_cqe(c) && c.user_data == 3 &&
                    c.res == static_cast<i64>(strlen(payload)),
                "CQE #3 READ failed");
        KASSERT(strcmp(rbuf, payload) == 0,
                "io_uring linked read/write data mismatch");
        KASSERT(ring->peek_cqe(c) && c.user_data == 4 && c.res < 0,
                "CQE #4 expected failure");
        KASSERT(ring->peek_cqe(c) && c.user_data == 5 && c.res == ECANCELED,
                "CQE #5 expected ECANCELED");

        fs::close(f);
        uring_destroy(ring);
        kprintf(
            "[phase9] io_uring lock-free SQ/CQ batch & IOSQE_IO_LINK: PASS\n");
    }

    // --- Test 2: IORING_SETUP_SQPOLL (Zero-Syscall Asynchronous I/O via kernel
    // polling thread) ---
    {
        IoUring *ring = uring_setup(IORING_SETUP_SQPOLL);
        fs::File *pr = nullptr;
        fs::File *pw = nullptr;
        KASSERT(fs::create_pipe(pr, pw), "uring pipe failed");

        const char *msg = "sqpoll-zero-syscall!";
        char out[64]{};

        // Push directly into shared SQ ring — NEVER call uring_enter()!
        KASSERT(ring->submit_sqe(Sqe{IORING_OP_WRITE, IOSQE_IO_LINK, pw,
                                     const_cast<char *>(msg), strlen(msg),
                                     ~0ULL, 100}),
                "");
        KASSERT(ring->submit_sqe(
                    Sqe{IORING_OP_READ, 0, pr, out, strlen(msg), ~0ULL, 101}),
                "");

        // Reap CQEs directly from lock-free CQ ring once SQPOLL thread
        // completes them!
        while (ring->cq_ready() < 2) {
            sched::yield();
        }

        Cqe c1{}, c2{};
        KASSERT(ring->peek_cqe(c1) && c1.user_data == 100 &&
                    c1.res == static_cast<i64>(strlen(msg)),
                "SQPOLL CQE #1 mismatch");
        KASSERT(ring->peek_cqe(c2) && c2.user_data == 101 &&
                    c2.res == static_cast<i64>(strlen(msg)),
                "SQPOLL CQE #2 mismatch");
        KASSERT(strcmp(out, msg) == 0, "SQPOLL async pipe payload mismatch");

        fs::close(pr);
        fs::close(pw);
        uring_destroy(ring);
        kprintf("[phase9] io_uring SQPOLL zero-syscall async I/O: PASS\n");
    }

    // --- Test 3 (Topic D2): IORING_REGISTER_BUFFERS (Fixed Buffers) ---
    {
        IoUring *ring = uring_setup(0);
        fs::File *f = fs::open("/tmp/uring_fixed.txt",
                               fs::O_RDWR | fs::O_CREAT | fs::O_TRUNC);
        KASSERT(f != nullptr, "open uring_fixed.txt failed");

        char wfixed[64] = "io-uring-fixed-buffer-zero-lookup!";
        char rfixed[64]{};
        FixedBuffer fbufs[2] = {
            {wfixed, strlen(wfixed)},
            {rfixed, sizeof(rfixed)},
        };
        KASSERT(uring_register_buffers(ring, fbufs, 2),
                "uring_register_buffers failed");

        Sqe wsqe{IORING_OP_WRITE_FIXED,
                 IOSQE_IO_LINK,
                 f,
                 nullptr,
                 strlen(wfixed),
                 0,
                 200,
                 0};
        Sqe rsqe{IORING_OP_READ_FIXED, 0, f,   nullptr,
                 strlen(wfixed),       0, 201, 1};
        KASSERT(ring->submit_sqe(wsqe) && ring->submit_sqe(rsqe),
                "submit fixed SQEs failed");
        KASSERT(uring_enter(ring, 2) == 2, "uring_enter fixed failed");

        Cqe c1{}, c2{};
        KASSERT(ring->peek_cqe(c1) && c1.user_data == 200 &&
                    c1.res == static_cast<i64>(strlen(wfixed)),
                "FIXED WRITE CQE failed");
        KASSERT(ring->peek_cqe(c2) && c2.user_data == 201 &&
                    c2.res == static_cast<i64>(strlen(wfixed)),
                "FIXED READ CQE failed");
        KASSERT(strcmp(rfixed, wfixed) == 0,
                "io_uring fixed buffer content mismatch");

        fs::close(f);
        fs::unlink("/tmp/uring_fixed.txt");
        uring_destroy(ring);
        kprintf(
            "[topic-d] D2 io_uring IORING_REGISTER_BUFFERS (Fixed Buffers): "
            "PASS\n");
    }
}

} // namespace io
