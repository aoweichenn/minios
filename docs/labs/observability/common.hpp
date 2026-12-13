#include <bpf/minibpf.hpp>
#include <mm/buddy.hpp>
namespace io {
[[maybe_unused]] static fs::File *source() {
    auto *f = fs::open("/tmp/proof", fs::O_RDWR | fs::O_CREAT | fs::O_TRUNC);
    KASSERT(f && fs::write(f, "ABCDEFGHIJKLMN", 14) == 14, "proof");
    f->offset = 0;
    return f;
}
[[maybe_unused]] static void send(IoUring *r, fs::File *f, u64 tag,
                                  u16 index = 0, usize len = 5, u64 offset = 2,
                                  u8 flags = 0, u8 op = IORING_OP_READ_FIXED,
                                  void *buf = nullptr) {
    KASSERT(r->submit_sqe(Sqe{op, flags, f, buf, len, offset, tag, index}),
            "submit");
}
[[maybe_unused]] static i64 take(IoUring *r, u64 tag) {
    Cqe c{};
    KASSERT(r->peek_cqe(c) && c.user_data == tag, "completion");
    return c.res;
}
[[maybe_unused]] static void
attach(u64 bucket, bpf::TracePoint tp = bpf::TracePoint::VfsRead) {
    bpf::Insn ops[] = {{bpf::MOV_IMM, 0, 0, 0, bucket},
                       {bpf::MAP_INC, 0, 0, 0, 0},
                       {bpf::EXIT, 0, 0, 0, 0}};
    KASSERT(bpf::attach_tracepoint(tp, ops, 3), "attach");
}
[[maybe_unused]] static u64
hits(bpf::TracePoint tp = bpf::TracePoint::VfsRead) {
    return bpf::tracepoint_hits(tp);
}
} // namespace io
