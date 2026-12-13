#include "bpf/minibpf.hpp"
#include "shell/shell.hpp"
namespace book {
using namespace io;
constexpr u8 link = IOSQE_IO_LINK;

IoUring* make_ring(bool poll = false) {
    auto* r = uring_setup(poll ? IORING_SETUP_SQPOLL : 0);
    KASSERT(r, "ring");
    return r;
}

fs::File* file(const char* path) {
    auto* f = fs::open(path, fs::O_RDWR | fs::O_CREAT | fs::O_TRUNC);
    KASSERT(f, "file");
    return f;
}

Sqe nop(u64 id, u8 flags = 0) {
    return {IORING_OP_NOP, flags, nullptr, nullptr, 0, 0, id};
}

void post(IoUring* r, Sqe s) {
    KASSERT(r->submit_sqe(s), "submit");
}

i64 reap(IoUring* r, u64 id) {
    Cqe c{};
    KASSERT(r->peek_cqe(c) && c.user_data == id && !c.flags, "completion");
    return c.res;
}

void state(const char* label, IoUring* r) {
    kprintf("[book] %s sq=%u/%u cq=%u/%u\n", label,
            r->sq_head.load(), r->sq_tail.load(), r->cq_head.load(), r->cq_tail.load());
}
}  // namespace book
