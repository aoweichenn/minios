#include <fs/pipe.hpp>
#include <io/io_uring.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <sched/sched.hpp>

namespace io {

namespace {

constexpr i64 MINIOS_IO_URING_CANCELED_ERROR = -125;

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
            if (sqe.offset != ~0ULL) {
                sqe.file->offset = sqe.offset;
            }
            return static_cast<i64>(fs::read(sqe.file, sqe.buf, sqe.len));
        }
        case MINIOS_IO_URING_WRITE_OP: {
            if (!sqe.file) {
                return -1;
            }
            if (sqe.offset != ~0ULL) {
                sqe.file->offset = sqe.offset;
            }
            return static_cast<i64>(fs::write(sqe.file, sqe.buf, sqe.len));
        }
        case MINIOS_IO_URING_READ_FIXED_OP: {
            if (!sqe.file || sqe.buf_index >= ring->num_fixed_bufs) {
                return -1;
            }
            FixedBuffer& fb = ring->fixed_bufs[sqe.buf_index];
            usize n = sqe.len < fb.len ? sqe.len : fb.len;
            if (sqe.offset != ~0ULL) {
                sqe.file->offset = sqe.offset;
            }
            return static_cast<i64>(fs::read(sqe.file, fb.base, n));
        }
        case MINIOS_IO_URING_WRITE_FIXED_OP: {
            if (!sqe.file || sqe.buf_index >= ring->num_fixed_bufs) {
                return -1;
            }
            FixedBuffer& fb = ring->fixed_bufs[sqe.buf_index];
            usize n = sqe.len < fb.len ? sqe.len : fb.len;
            if (sqe.offset != ~0ULL) {
                sqe.file->offset = sqe.offset;
            }
            return static_cast<i64>(fs::write(sqe.file, fb.base, n));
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
        ring->sq_head.store(head + 1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

        i64 res = cancel_chain ? MINIOS_IO_URING_CANCELED_ERROR : execute_sqe(ring, sqe);
        push_cqe(ring, sqe.user_data, res);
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
    delete[] this->fixed_bufs;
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
        ring->sqpoll_pid = t->pid;
    }
    return ring;
}

bool uring_register_buffers(IoUring* ring, const FixedBuffer* bufs, usize count) {
    if (!ring || !bufs) {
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
    delete[] ring->fixed_bufs;
    ring->fixed_bufs = copy;
    ring->num_fixed_bufs = count;
    return true;
}

u32 uring_enter(IoUring* ring, u32 min_complete) {
    if (!ring || min_complete > ring->cq_entries) {
        return 0;
    }
    if (!ring->sqpoll_enabled) {
        return process_sq(ring);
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

static void test_ring_limits() {
    constexpr u32 MINIOS_IO_URING_TEST_DEPTH = 32768;
    KASSERT(!uring_setup(0, 0) && !uring_setup(0, MINIOS_IO_URING_TEST_DEPTH + 1), "非法队列深度");
    auto* ring = uring_setup(0, MINIOS_IO_URING_TEST_DEPTH - 1);
    KASSERT(ring && ring->sq_entries == MINIOS_IO_URING_TEST_DEPTH, "队列深度向上取整失败");
    constexpr u32 MINIOS_IO_URING_EXPECTED_COMPLETIONS = MINIOS_IO_URING_TEST_DEPTH * 2;
    Sqe request{};
    for (u32 i = 0; i < MINIOS_IO_URING_EXPECTED_COMPLETIONS; ++i) {
        request.user_data = i;
        KASSERT(ring->submit_sqe(request), "提交队列提前满");
        if ((i + 1) % MINIOS_IO_URING_TEST_DEPTH == 0) {
            KASSERT(!ring->submit_sqe(request), "覆盖了未处理的提交");
            KASSERT(uring_enter(ring) == MINIOS_IO_URING_TEST_DEPTH, "未完整处理提交");
        }
    }
    request.user_data = MINIOS_IO_URING_EXPECTED_COMPLETIONS;
    KASSERT(ring->submit_sqe(request) && uring_enter(ring) == 0, "完成队列满时没有背压");
    Cqe result{};
    for (u32 i = 0; i < MINIOS_IO_URING_EXPECTED_COMPLETIONS; ++i) {
        KASSERT(ring->peek_cqe(result) && result.user_data == i, "丢失或乱序的完成项");
    }
    KASSERT(uring_enter(ring) == 1 && ring->peek_cqe(result), "队列释放后没有恢复");
    KASSERT(result.user_data == MINIOS_IO_URING_EXPECTED_COMPLETIONS && !ring->cq_ready(), "回绕错误");
    constexpr usize MINIOS_IO_URING_TEST_BUFFERS = 16384;
    auto* buffers = new FixedBuffer[MINIOS_IO_URING_TEST_BUFFERS];
    KASSERT(buffers, "分配注册测试表失败");
    u8 byte = 0;
    for (usize i = 0; i < MINIOS_IO_URING_TEST_BUFFERS; ++i) {
        buffers[i] = FixedBuffer{&byte, 1};
    }
    KASSERT(uring_register_buffers(ring, buffers, MINIOS_IO_URING_TEST_BUFFERS), "固定缓冲区提前耗尽");
    KASSERT(!uring_register_buffers(ring, buffers, MINIOS_IO_URING_TEST_BUFFERS + 1), "越界注册");
    buffers[0].len = 0;
    KASSERT(!uring_register_buffers(ring, buffers, MINIOS_IO_URING_TEST_BUFFERS) && ring->fixed_bufs[0].len == 1,
            "注册失败破坏原表");
    delete[] buffers;
    lib::kprintf("[limits] fixed buffers 16384: PASS\n");
    uring_destroy(ring);
    lib::kprintf("[limits] SQ 32768 CQ 65536 + backpressure: PASS\n");
}

void run_phase9_uring_tests() {
    test_ring_limits();
    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf("[phase9] Running io_uring (SQ/CQ + IO_LINK + SQPOLL) Tests\n");
    lib::kprintf("------------------------------------------------------------\n");

    // --- Test 1: Batched SQ/CQ + IOSQE_IO_LINK (NOP -> Write -> Read -> Fail
    // -> Cancelled) ---
    {
        IoUring* ring = uring_setup(0);
        fs::File* f = fs::open("/tmp/uring_test.txt", fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                                          fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(f != nullptr, "open uring_test.txt failed");

        const char* payload = "hello-io-uring-batch!";
        char rbuf[64]{};

        // Submit 3 linked requests in one single batch!
        KASSERT(ring->submit_sqe(Sqe{MINIOS_IO_URING_NOP_OP, MINIOS_IO_URING_LINK_MASK, nullptr, nullptr, 0, 0, 1}),
                "");
        KASSERT(ring->submit_sqe(Sqe{MINIOS_IO_URING_WRITE_OP, MINIOS_IO_URING_LINK_MASK, f, const_cast<char*>(payload),
                                     strlen(payload), 0, 2}),
                "");
        KASSERT(ring->submit_sqe(Sqe{MINIOS_IO_URING_READ_OP, 0, f, rbuf, strlen(payload), 0, 3}), "");

        // Also test linked cancellation: invalid file write -> linked NOP must
        // get ECANCELED!
        KASSERT(ring->submit_sqe(Sqe{MINIOS_IO_URING_WRITE_OP, MINIOS_IO_URING_LINK_MASK, nullptr, rbuf, 4, 0, 4}), "");
        KASSERT(ring->submit_sqe(Sqe{MINIOS_IO_URING_NOP_OP, 0, nullptr, nullptr, 0, 0, 5}), "");

        u32 n = uring_enter(ring, 5);
        KASSERT(n == 5, "uring_enter should process 5 SQEs");

        Cqe c{};
        KASSERT(ring->peek_cqe(c) && c.user_data == 1 && c.res == 0, "CQE #1 NOP failed");
        KASSERT(ring->peek_cqe(c) && c.user_data == 2 && c.res == static_cast<i64>(strlen(payload)),
                "CQE #2 WRITE failed");
        KASSERT(ring->peek_cqe(c) && c.user_data == 3 && c.res == static_cast<i64>(strlen(payload)),
                "CQE #3 READ failed");
        KASSERT(strcmp(rbuf, payload) == 0, "io_uring linked read/write data mismatch");
        KASSERT(ring->peek_cqe(c) && c.user_data == 4 && c.res < 0, "CQE #4 expected failure");
        KASSERT(ring->peek_cqe(c) && c.user_data == 5 && c.res == MINIOS_IO_URING_CANCELED_ERROR,
                "CQE #5 expected ECANCELED");

        fs::close(f);
        uring_destroy(ring);
        lib::kprintf("[phase9] io_uring lock-free SQ/CQ batch & IOSQE_IO_LINK: PASS\n");
    }

    // --- Test 2: IORING_SETUP_SQPOLL (Zero-Syscall Asynchronous I/O via kernel
    // polling thread) ---
    {
        IoUring* ring = uring_setup(MINIOS_IO_URING_SQPOLL_MASK);
        fs::File* pr = nullptr;
        fs::File* pw = nullptr;
        KASSERT(fs::create_pipe(pr, pw), "uring pipe failed");

        const char* msg = "sqpoll-zero-syscall!";
        char out[64]{};

        // Push directly into shared SQ ring — NEVER call uring_enter()!
        KASSERT(ring->submit_sqe(Sqe{MINIOS_IO_URING_WRITE_OP, MINIOS_IO_URING_LINK_MASK, pw, const_cast<char*>(msg),
                                     strlen(msg), ~0ULL, 100}),
                "");
        KASSERT(ring->submit_sqe(Sqe{MINIOS_IO_URING_READ_OP, 0, pr, out, strlen(msg), ~0ULL, 101}), "");

        // Reap CQEs directly from lock-free CQ ring once SQPOLL thread
        // completes them!
        while (ring->cq_ready() < 2) {
            sched::yield();
        }

        Cqe c1{}, c2{};
        KASSERT(ring->peek_cqe(c1) && c1.user_data == 100 && c1.res == static_cast<i64>(strlen(msg)),
                "SQPOLL CQE #1 mismatch");
        KASSERT(ring->peek_cqe(c2) && c2.user_data == 101 && c2.res == static_cast<i64>(strlen(msg)),
                "SQPOLL CQE #2 mismatch");
        KASSERT(strcmp(out, msg) == 0, "SQPOLL async pipe payload mismatch");

        fs::close(pr);
        fs::close(pw);
        uring_destroy(ring);
        lib::kprintf("[phase9] io_uring SQPOLL zero-syscall async I/O: PASS\n");
    }

    // --- Test 3 (Topic D2): IORING_REGISTER_BUFFERS (Fixed Buffers) ---
    {
        IoUring* ring = uring_setup(0);
        fs::File* f = fs::open("/tmp/uring_fixed.txt", fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                                           fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(f != nullptr, "open uring_fixed.txt failed");

        char wfixed[64] = "io-uring-fixed-buffer-zero-lookup!";
        char rfixed[64]{};
        FixedBuffer fbufs[2] = {
            {wfixed, strlen(wfixed)},
            {rfixed, sizeof(rfixed)},
        };
        KASSERT(uring_register_buffers(ring, fbufs, 2), "uring_register_buffers failed");

        Sqe wsqe{MINIOS_IO_URING_WRITE_FIXED_OP, MINIOS_IO_URING_LINK_MASK, f, nullptr, strlen(wfixed), 0, 200, 0};
        Sqe rsqe{MINIOS_IO_URING_READ_FIXED_OP, 0, f, nullptr, strlen(wfixed), 0, 201, 1};
        KASSERT(ring->submit_sqe(wsqe) && ring->submit_sqe(rsqe), "submit fixed SQEs failed");
        KASSERT(uring_enter(ring, 2) == 2, "uring_enter fixed failed");

        Cqe c1{}, c2{};
        KASSERT(ring->peek_cqe(c1) && c1.user_data == 200 && c1.res == static_cast<i64>(strlen(wfixed)),
                "FIXED WRITE CQE failed");
        KASSERT(ring->peek_cqe(c2) && c2.user_data == 201 && c2.res == static_cast<i64>(strlen(wfixed)),
                "FIXED READ CQE failed");
        KASSERT(strcmp(rfixed, wfixed) == 0, "io_uring fixed buffer content mismatch");

        fs::close(f);
        fs::unlink("/tmp/uring_fixed.txt");
        uring_destroy(ring);
        lib::kprintf(
            "[topic-d] D2 io_uring IORING_REGISTER_BUFFERS (Fixed Buffers): "
            "PASS\n");
    }
}

}  // namespace io
