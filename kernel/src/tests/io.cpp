#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <io/io_uring.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/vma.hpp>
#include <net/net.hpp>
#include <proc/container.hpp>
#include <proc/syscall.hpp>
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

namespace {
constexpr u32 MINIOS_TEST_RING_PARTICIPANT_COUNT = 3;
constexpr u32 MINIOS_TEST_RING_BATCH_SIZE = 64;
constexpr u32 MINIOS_TEST_RING_REQUEST_COUNT = MINIOS_TEST_RING_PARTICIPANT_COUNT * MINIOS_TEST_RING_BATCH_SIZE;

struct ParallelOperations {
    IoUring* ring;
    lib::Atomic<u32> next{0};
    lib::Atomic<u32> seen[MINIOS_TEST_RING_REQUEST_COUNT]{};
};

void produce(void* context) {
    auto& test = *static_cast<ParallelOperations*>(context);
    for (u32 i = 0; i < MINIOS_TEST_RING_BATCH_SIZE; ++i) {
        Sqe request{};
        request.user_data = test.next.fetch_add(1);
        for (;;) {
            const auto queued = test.ring->submit_sqe(request);
            if (queued) {
                break;
            }
            sched::yield();
        }
    }
}

void consume(void* context) {
    auto& test = *static_cast<ParallelOperations*>(context);
    for (u32 i = 0; i < MINIOS_TEST_RING_BATCH_SIZE; ++i) {
        Cqe result{};
        for (;;) {
            uring_enter(test.ring);
            const auto got = test.ring->peek_cqe(result);
            if (got) {
                break;
            }
            sched::yield();
        }
        KASSERT(result.user_data < MINIOS_TEST_RING_REQUEST_COUNT && !result.res, "invalid completion");
        const auto previous = test.seen[result.user_data].fetch_add(1);
        KASSERT(!previous, "duplicate completion");
    }
}

void test_parallel_ring(u32 flags) {
    ParallelOperations test{uring_setup(flags, 8)};
    KASSERT(test.ring, "parallel ring");
    u32 ids[MINIOS_TEST_RING_PARTICIPANT_COUNT * 2]{};
    for (u32 i = 0; i < MINIOS_TEST_RING_PARTICIPANT_COUNT; ++i) {
        auto* const producer = sched::kthread_create("producer", produce, &test);
        auto* const consumer = sched::kthread_create("consumer", consume, &test);
        KASSERT(producer && consumer, "ring participants");
        ids[i * 2] = producer->pid;
        ids[i * 2 + 1] = consumer->pid;
    }
    for (const auto pid : ids) {
        const auto status = sched::wait_pid(pid);
        KASSERT(!status, "ring worker failed");
    }
    for (const auto& count : test.seen) {
        KASSERT(count.load() == 1, "missing completion");
    }
    uring_destroy(test.ring);
}
void wait_for_blocked_io(IoUring& ring) {
    for (;;) {
        {
            sync::IrqLockGuard guard(ring.lock);
            if (ring.executor) {
                sync::IrqLockGuard state(ring.executor->state_lock);
                if (ring.executor->state == sched::TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE) {
                    return;
                }
            }
        }
        sched::yield();
    }
}

struct DelayedRead {
    fs::FdTable table;
    mm::MmStruct* space = nullptr;
    vaddr_t address = 0;
    isize result = 0;
};

void delayed_reader(void* arg) {
    auto& test = *static_cast<DelayedRead*>(arg);
    // 此测试线程独占地址空间，退出后由 wait_pid 销毁。父任务只在读端阻塞时操作映射。
    sched::current()->mm = test.space;
    auto* const retained = test.table.acquire(0);
    KASSERT(retained, "fd reference");
    const auto prepared = proc::syscall::prepare_user_write(test.address, 1);
    KASSERT(prepared, "pipe target preflight");
    test.result = fs::read_pipe(*retained, 1, test.address, proc::syscall::copy_to_present_user);
    fs::file_put(retained);
}

void test_pipe_reuse() {
    DelayedRead test{};
    test.space = mm::mm_create();
    KASSERT(test.space, "pipe target space");
    test.address = mm::mm_mmap_anon(test.space, 0, 1, mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK);
    KASSERT(test.address, "pipe target mapping");
    fs::File* reader = nullptr;
    fs::File* writer = nullptr;
    const auto created = fs::create_pipe(reader, writer);
    KASSERT(created, "pipe endpoints");
    fs::file_get(reader);
    const auto fd = test.table.alloc_fd(reader);
    KASSERT(fd == 0, "pipe fd number");
    auto* const worker = sched::kthread_create("pipe-read", delayed_reader, &test);
    KASSERT(worker, "pipe read worker");
    for (;;) {
        {
            sync::IrqLockGuard guard(worker->state_lock);
            if (worker->state == sched::TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE) {
                break;
            }
        }
        sched::yield();
    }
    const auto closed = test.table.close(fd);
    const auto reused = test.table.alloc_fd(writer);
    KASSERT(closed && reused == fd, "pipe fd reuse");
    const auto removed = mm::mm_munmap(test.space, test.address, mm::MINIOS_MM_PAGE_SIZE_BYTES);
    KASSERT(removed, "revoke pending read target");
    const auto sent = fs::write(writer, "z", 1);
    KASSERT(sent == 1, "wake original read");
    const auto code = sched::wait_pid(worker->pid);
    KASSERT(!code && test.result == -14, "revoked destination did not report EFAULT");
    char remaining{};
    const auto fetched = fs::read(reader, &remaining, 1);
    KASSERT(fetched == 1 && remaining == 'z', "failed copy consumed pipe data");
    fs::file_put(reader);
    lib::kprintf("[phase9] pipe blocked read + fd reuse + munmap rollback: PASS\n");
}

bool reject_pair(vaddr_t, const void*, usize) {
    return false;
}

void test_pair_rollback() {
    fs::FdTable table;
    fs::File* reader = nullptr;
    fs::File* writer = nullptr;
    const auto created = fs::create_pipe(reader, writer);
    KASSERT(created, "pipe rollback");
    sched::current()->heap_fault.remaining = 1;
    const auto failed = table.install_pair(*reader, *writer, true, 0, reject_pair);
    KASSERT(failed == static_cast<i32>(fs::FileError::MINIOS_FS_ERROR_MEMORY_CODE), "pair growth failure");
    const auto rejected = table.install_pair(*reader, *writer, true, 0, reject_pair);
    KASSERT(rejected == -14, "pair publish error");
    const auto first = table.alloc_fd(reader);
    const auto second = table.alloc_fd(writer);
    KASSERT(first == 0 && second == 1, "partial pair published");
    KASSERT(reader->refcount.load() == 1 && writer->refcount.load() == 1, "pair leaked references");
    constexpr i32 MINIOS_TEST_PIPE_EXPAND_FD = 128;
    constexpr i32 MINIOS_TEST_PIPE_MEMORY_ERROR = static_cast<i32>(fs::FileError::MINIOS_FS_ERROR_MEMORY_CODE);
    sched::current()->heap_fault.remaining = 1;
    const auto duplicate = table.dup2(first, MINIOS_TEST_PIPE_EXPAND_FD);
    KASSERT(duplicate == MINIOS_TEST_PIPE_MEMORY_ERROR, "dup2 lost allocation error");
    sched::current()->heap_fault.remaining = 1;
    const auto slot = table.alloc_fd_from(reader, MINIOS_TEST_PIPE_EXPAND_FD);
    KASSERT(slot == MINIOS_TEST_PIPE_MEMORY_ERROR, "F_DUPFD lost allocation error");
    KASSERT(table.get(first) == reader && table.get(second) == writer, "fd growth lost original pair");
}

void test_allocation_failures() {
    proc::Cgroup group{};
    proc::container::AllocationScope owner(&group);
    auto& task = *sched::current();
    // 一个缓冲对象，每端各有 PipeEnd、Inode、File 三个对象。
    constexpr u32 MINIOS_TEST_PIPE_OBJECT_COUNT = 7;
    fs::File* reader = nullptr;
    fs::File* writer = nullptr;
    for (u32 n = 1; n <= MINIOS_TEST_PIPE_OBJECT_COUNT; ++n) {
        task.heap_fault.remaining = n;
        const auto created = fs::create_pipe(reader, writer);
        KASSERT(!created, "unexpected pipe success");
        KASSERT(!reader && !writer, "partial endpoints");
        KASSERT(!group.kernel_bytes, "pipe object leak");
    }
    // 临时文件的 File、Inode、私有数据和队列的环、SQ、CQ 各分配三次。
    for (u32 n = 1; n <= 3; ++n) {
        task.heap_fault.remaining = n;
        const auto* const temp = fs::open_temporary();
        KASSERT(!temp && !group.kernel_bytes, "partial temporary file");
        task.heap_fault.remaining = n;
        const auto* const ring = uring_setup(0, 8);
        KASSERT(!ring && !group.kernel_bytes, "partial ring");
    }
    task.page_fault.remaining = 1;
    const auto created = fs::create_pipe(reader, writer);
    KASSERT(!created, "pipe pages bypassed kernel accounting");
    KASSERT(!group.kernel_bytes && group.refs.load() == 1, "leaked charges");
    lib::kprintf("[phase9] allocation failures + kernel charge rollback: PASS\n");
}

void cancel_sleeping_request(IoUring& ring, fs::File* file, u8 op) {
    BufferRef data(1);
    const Sqe request{op, 0, file, data.data(), 1, MINIOS_IO_URING_CURRENT_OFFSET, 4, 0, data};
    const auto accepted = ring.submit_sqe(request);
    KASSERT(accepted, "queue blocking transfer");
    wait_for_blocked_io(ring);
    const auto interrupted = uring_cancel(&ring, request.user_data);
    KASSERT(interrupted, "cancel sleeping executor");
    uring_enter(&ring, 1);
    Cqe completion{};
    const auto got = ring.peek_cqe(completion);
    KASSERT(got && completion.res == MINIOS_IO_URING_CANCELED_ERROR, "blocked cancellation");
    KASSERT(completion.user_data == request.user_data, "completion identity");
}

// 链只能连接到同批次的下一项。即使 CQ 满把一条链拆到两轮执行，链内取消仍要传递。
void test_link_boundary() {
    constexpr u32 MINIOS_TEST_RING_CHAIN_DEPTH = 2;
    auto* const ring = uring_setup(0, MINIOS_TEST_RING_CHAIN_DEPTH);
    KASSERT(ring, "chain boundary ring");
    const Sqe linked{.flags = MINIOS_IO_URING_LINK_MASK, .user_data = 1};
    const Sqe plain{.user_data = 2};
    const auto dangling = ring->submit_sqe(linked);
    KASSERT(!dangling, "dangling LINK can cancel another submitter");
    const Sqe invalid[]{plain, linked};
    const auto accepted = ring->submit_batch(invalid, 2);
    KASSERT(!accepted && !ring->sq_tail, "partial batch accepted");
    for (u32 i = 1; i < ring->cq_entries; ++i) {
        const auto sent = ring->submit_sqe(plain);
        KASSERT(sent, "prefill chain CQ");
        const auto executed = uring_enter(ring);
        KASSERT(executed == 1, "prefill completion");
    }
    const Sqe chain[]{linked, plain};
    const auto queued = ring->submit_batch(chain, 2);
    KASSERT(queued, "complete chain rejected");
    const auto canceled = uring_cancel(ring, linked.user_data);
    KASSERT(canceled, "cancel chain head");
    const auto partial = uring_enter(ring);
    KASSERT(partial == 1, "expected CQ backpressure");
    Cqe completion{};
    for (u32 i = 0; i < ring->cq_entries; ++i) {
        const auto received = ring->peek_cqe(completion);
        KASSERT(received, "missing prefilled CQE");
    }
    KASSERT(completion.res == MINIOS_IO_URING_CANCELED_ERROR, "head not canceled");
    const auto independent = ring->submit_sqe(plain);
    KASSERT(independent, "submit next operation");
    const auto done = uring_enter(ring);
    KASSERT(done == 2, "resume chain");
    const auto tail = ring->peek_cqe(completion);
    KASSERT(tail && completion.res == MINIOS_IO_URING_CANCELED_ERROR, "lost chain cancellation");
    const auto next = ring->peek_cqe(completion);
    KASSERT(next && completion.res == 0, "cancellation escaped chain");
    uring_destroy(ring);
}

void test_ring_cancel() {
    auto* const ring = uring_setup(MINIOS_IO_URING_SQPOLL_MASK, 4);
    fs::File* reader = nullptr;
    fs::File* writer = nullptr;
    const auto opened = fs::create_pipe(reader, writer);
    KASSERT(opened && ring, "cancel pipe");
    BufferRef data(1);
    const Sqe blocked{MINIOS_IO_URING_READ_OP, 0, reader, data.data(), 1, MINIOS_IO_URING_CURRENT_OFFSET, 1, 0, data};
    Sqe requests[]{blocked, {.flags = MINIOS_IO_URING_LINK_MASK, .user_data = 2}, {.user_data = 3}};
    const auto queued = ring->submit_batch(requests, 3);
    KASSERT(queued, "queue cancel sequence");
    wait_for_blocked_io(*ring);
    const auto later = uring_cancel(ring, 2);
    const auto active = uring_cancel(ring, 1);
    KASSERT(later && active, "cancel pending and active");
    uring_enter(ring, 3);
    for (u64 id = 1; id <= 3; ++id) {
        Cqe result{};
        const auto got = ring->peek_cqe(result);
        KASSERT(got && result.user_data == id, "cancel completion order");
        KASSERT(result.res == MINIOS_IO_URING_CANCELED_ERROR, "cancel completion code");
    }
    const auto missing = uring_cancel(ring, 1);
    KASSERT(!missing, "canceled completed request");
    auto* const datagram = net::sock_create(net::MINIOS_NET_SOCKET_DGRAM_TYPE);
    KASSERT(datagram, "UDP cancellation fixture");
    cancel_sleeping_request(*ring, datagram, MINIOS_IO_URING_READ_OP);
    net::sock_close(datagram);
    constexpr usize MINIOS_TEST_PIPE_CAPACITY_BYTES = 65536;
    BufferRef contents(MINIOS_TEST_PIPE_CAPACITY_BYTES);
    KASSERT(contents.data(), "pipe buffer fixture");
    const auto filled = fs::write(writer, contents.data(), MINIOS_TEST_PIPE_CAPACITY_BYTES);
    KASSERT(filled == MINIOS_TEST_PIPE_CAPACITY_BYTES, "fill pipe");
    cancel_sleeping_request(*ring, writer, MINIOS_IO_URING_WRITE_OP);
    const auto drained = fs::read(reader, contents.data(), MINIOS_TEST_PIPE_CAPACITY_BYTES);
    KASSERT(drained == filled, "canceled write changed pipe");
    const auto again = ring->submit_sqe(blocked);
    KASSERT(again, "resubmit after cancellation");
    wait_for_blocked_io(*ring);
    uring_destroy(ring);
    KASSERT(reader->refcount.load() == 1, "destroy leaked blocked file");
    fs::close(reader);
    fs::close(writer);
}
}  // namespace

void check_io() {
    test_pipe_reuse();
    test_pair_rollback();
    test_allocation_failures();
    test_parallel_ring(0);
    test_parallel_ring(MINIOS_IO_URING_SQPOLL_MASK);
    test_link_boundary();
    test_ring_cancel();
    lib::kprintf("[phase9] io_uring MPMC + blocked cancel + destroy: PASS\n");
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

        // 一次提交两条完整的链，后一条的无效写入应取消紧随其后的 NOP。
        const Sqe requests[]{
            {.flags = MINIOS_IO_URING_LINK_MASK, .user_data = 1},
            {MINIOS_IO_URING_WRITE_OP, MINIOS_IO_URING_LINK_MASK, f, const_cast<char*>(payload), strlen(payload), 0, 2},
            {MINIOS_IO_URING_READ_OP, 0, f, rbuf, strlen(payload), 0, 3},
            {MINIOS_IO_URING_WRITE_OP, MINIOS_IO_URING_LINK_MASK, nullptr, rbuf, 4, 0, 4},
            {.user_data = 5},
        };
        const auto submitted = ring->submit_batch(requests, 5);
        KASSERT(submitted, "submit linked batches");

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
        lib::kprintf("[phase9] io_uring SQ/CQ batch & IOSQE_IO_LINK: PASS\n");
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
            const Sqe requests[]{
                {MINIOS_IO_URING_WRITE_OP, MINIOS_IO_URING_LINK_MASK, pw, input.data(), strlen(msg),
                 MINIOS_IO_URING_CURRENT_OFFSET, 100, 0, input},
                {MINIOS_IO_URING_READ_OP, 0, pr, out.data(), strlen(msg), MINIOS_IO_URING_CURRENT_OFFSET, 101, 0, out},
            };
            const auto sent = ring->submit_batch(requests, 2);
            KASSERT(sent, "submit owned transfers");
        }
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

        const Sqe requests[]{
            {MINIOS_IO_URING_WRITE_FIXED_OP, MINIOS_IO_URING_LINK_MASK, f, nullptr, strlen(wfixed), 0, 200, 0},
            {MINIOS_IO_URING_READ_FIXED_OP, 0, f, nullptr, strlen(wfixed), 0, 201, 1},
        };
        const auto submitted = ring->submit_batch(requests, 2);
        KASSERT(submitted, "submit fixed transfers");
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
        const auto resubmitted = ring->submit_sqe(requests[1]);
        KASSERT(resubmitted, "无法提交非法索引测试");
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
