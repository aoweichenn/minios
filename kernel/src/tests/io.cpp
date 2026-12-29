#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <io/io_uring.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <sched/sched.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::io;

static void test_ring_limits() {
    constexpr u32 MINIOS_IO_URING_TEST_DEPTH = 32768;
    const auto* zero = uring_setup(0, 0);
    KASSERT(!zero, "不可创建零深度队列");
    const auto* oversized = uring_setup(0, MINIOS_IO_URING_TEST_DEPTH + 1);
    KASSERT(!oversized, "不可创建超限队列");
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
    KASSERT(ring->submit_sqe(request), "完成队列满时没有背压");
    KASSERT(uring_enter(ring) == 0, "完成队列满时没有背压");
    Cqe result{};
    for (u32 i = 0; i < MINIOS_IO_URING_EXPECTED_COMPLETIONS; ++i) {
        KASSERT(ring->peek_cqe(result), "丢失或乱序的完成项");
        KASSERT(result.user_data == i, "丢失或乱序的完成项");
    }
    KASSERT(uring_enter(ring) == 1, "队列释放后没有恢复");
    KASSERT(ring->peek_cqe(result), "队列释放后没有恢复");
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
    KASSERT(!uring_register_buffers(ring, buffers, MINIOS_IO_URING_TEST_BUFFERS), "注册失败破坏原表");
    const auto* original = ring->buffers.lookup(0);
    KASSERT(original && original->len == 1, "注册失败破坏原表");
    delete[] buffers;
    lib::kprintf("[limits] fixed buffers 16384: PASS\n");
    uring_destroy(ring);
    lib::kprintf("[limits] SQ 32768 CQ 65536 + backpressure: PASS\n");
}

void check_io() {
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

        KASSERT(f->refcount.load() == 3, "pending requests must pin the file");
        f->offset = 7;
        u32 n = uring_enter(ring, 5);
        KASSERT(f->refcount.load() == 1 && f->offset == 7, "positioned I/O changed file position");

        KASSERT(n == 5, "uring_enter should process 5 SQEs");

        Cqe c{};
        KASSERT(ring->peek_cqe(c), "CQE #1 NOP failed");
        KASSERT(c.user_data == 1, "CQE #1 NOP failed");
        KASSERT(c.res == 0, "CQE #1 NOP failed");
        KASSERT(ring->peek_cqe(c), "CQE #2 WRITE failed");
        KASSERT(c.user_data == 2, "CQE #2 WRITE failed");
        KASSERT(c.res == static_cast<i64>(strlen(payload)), "CQE #2 WRITE failed");
        KASSERT(ring->peek_cqe(c), "CQE #3 READ failed");
        KASSERT(c.user_data == 3, "CQE #3 READ failed");
        KASSERT(c.res == static_cast<i64>(strlen(payload)), "CQE #3 READ failed");
        KASSERT(strcmp(rbuf, payload) == 0, "io_uring linked read/write data mismatch");
        KASSERT(ring->peek_cqe(c), "CQE #4 expected failure");
        KASSERT(c.user_data == 4, "CQE #4 expected failure");
        KASSERT(c.res < 0, "CQE #4 expected failure");
        KASSERT(ring->peek_cqe(c), "CQE #5 expected ECANCELED");
        KASSERT(c.user_data == 5, "CQE #5 expected ECANCELED");
        KASSERT(c.res == MINIOS_IO_URING_CANCELED_ERROR, "CQE #5 expected ECANCELED");

        const auto queued = ring->submit_sqe(Sqe{MINIOS_IO_URING_FSYNC_OP, 0, f});
        KASSERT(queued && f->refcount.load() == 2, "queued file pin");
        uring_destroy(ring);
        KASSERT(f->refcount.load() == 1, "destroy retained pending file");
        fs::close(f);
        lib::kprintf("[phase9] io_uring lock-free SQ/CQ batch & IOSQE_IO_LINK: PASS\n");
    }

    // --- Test 2: IORING_SETUP_SQPOLL (Zero-Syscall Asynchronous I/O via kernel
    // polling thread) ---
    {
#ifdef MINIOS_MM_RECLAIM_TEST_ENABLED
        sched::fail_next_kthread_stack();
        auto* const rejected = uring_setup(MINIOS_IO_URING_SQPOLL_MASK);
        KASSERT(!rejected, "SQPOLL setup survived a failed worker allocation");
#endif
        IoUring* ring = uring_setup(MINIOS_IO_URING_SQPOLL_MASK);
        KASSERT(ring, "setup SQPOLL");
        const auto empty = uring_enter(ring, 1);
        KASSERT(empty == 0, "empty SQPOLL wait should return");
        fs::File* pr = nullptr;
        fs::File* pw = nullptr;
        KASSERT(fs::create_pipe(pr, pw), "uring pipe failed");

        const char* msg = "sqpoll-zero-syscall!";
        BufferRef out(64);
        KASSERT(out.data(), "SQPOLL output allocation");
        const auto borrowed = ring->submit_sqe(Sqe{MINIOS_IO_URING_READ_OP, 0, pr, out.data(), strlen(msg)});
        KASSERT(!borrowed, "background worker accepted borrowed buffer");
        {
            BufferRef input(strlen(msg));
            KASSERT(input.data(), "SQPOLL input allocation");
            memcpy(input.data(), msg, strlen(msg));
            const auto sent =
                ring->submit_sqe(Sqe{MINIOS_IO_URING_WRITE_OP, MINIOS_IO_URING_LINK_MASK, pw, input.data(), strlen(msg),
                                     MINIOS_IO_URING_CURRENT_OFFSET, 100, 0, input});
            KASSERT(sent, "submit owned write");
        }
        const auto queued = ring->submit_sqe(
            Sqe{MINIOS_IO_URING_READ_OP, 0, pr, out.data(), strlen(msg), MINIOS_IO_URING_CURRENT_OFFSET, 101, 0, out});
        KASSERT(queued, "submit owned read");
        fs::close(pr);
        fs::close(pw);

        // Reap CQEs directly from lock-free CQ ring once SQPOLL thread
        // completes them!
        while (ring->cq_ready() < 2) {
            sched::yield();
        }

        Cqe c1{}, c2{};
        KASSERT(ring->peek_cqe(c1), "SQPOLL CQE #1 mismatch");
        KASSERT(c1.user_data == 100, "SQPOLL CQE #1 mismatch");
        KASSERT(c1.res == static_cast<i64>(strlen(msg)), "SQPOLL CQE #1 mismatch");
        KASSERT(ring->peek_cqe(c2), "SQPOLL CQE #2 mismatch");
        KASSERT(c2.user_data == 101, "SQPOLL CQE #2 mismatch");
        KASSERT(c2.res == static_cast<i64>(strlen(msg)), "SQPOLL CQE #2 mismatch");
        KASSERT(memcmp(out.data(), msg, strlen(msg)) == 0, "SQPOLL async pipe payload mismatch");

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
        KASSERT(ring->submit_sqe(wsqe), "submit fixed SQEs failed");
        KASSERT(ring->submit_sqe(rsqe), "submit fixed SQEs failed");
        const auto replaced = uring_register_buffers(ring, fbufs, 1);
        KASSERT(!replaced, "未执行的请求仍然借用原注册表");
        KASSERT(uring_enter(ring, 2) == 2, "uring_enter fixed failed");
        const auto premature = uring_register_buffers(ring, fbufs, 1);
        KASSERT(!premature, "未收割的完成项仍然占用注册表");

        Cqe c1{}, c2{};
        KASSERT(ring->peek_cqe(c1), "FIXED WRITE CQE failed");
        KASSERT(c1.user_data == 200, "FIXED WRITE CQE failed");
        KASSERT(c1.res == static_cast<i64>(strlen(wfixed)), "FIXED WRITE CQE failed");
        KASSERT(ring->peek_cqe(c2), "FIXED READ CQE failed");
        KASSERT(c2.user_data == 201, "FIXED READ CQE failed");
        KASSERT(c2.res == static_cast<i64>(strlen(wfixed)), "FIXED READ CQE failed");
        KASSERT(strcmp(rfixed, wfixed) == 0, "io_uring fixed buffer content mismatch");
        const auto ready = uring_register_buffers(ring, fbufs, 1);
        KASSERT(ready, "收割后应该允许替换注册表");
        const auto submitted = ring->submit_sqe(rsqe);
        KASSERT(submitted, "无法提交非法索引测试");
        const auto processed = uring_enter(ring, 1);
        KASSERT(processed == 1, "非法索引应产生一个完成项");
        const auto completed = ring->peek_cqe(c2);
        KASSERT(completed && c2.res < 0, "旧的缓冲区索引仍可使用");

        fs::close(f);
        fs::unlink("/tmp/uring_fixed.txt");
        uring_destroy(ring);
        lib::kprintf(
            "[topic-d] D2 io_uring IORING_REGISTER_BUFFERS (Fixed Buffers): "
            "PASS\n");
    }
}
}  // namespace tests
