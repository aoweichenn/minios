namespace io {
static void probe() {
    auto *r = uring_setup();
    auto start = reinterpret_cast<u64>(r);
    kprintf("[obs] sqe=%lu cqe=%lu fixed=%lu ring=%lu insn=%lu\n", sizeof(Sqe),
            sizeof(Cqe), sizeof(FixedBuffer), sizeof(IoUring),
            sizeof(bpf::Insn));
    kprintf("[obs] sq=%lu cq=%lu buffers=%lu count=%lu\n",
            reinterpret_cast<u64>(&r->sqes) - start,
            reinterpret_cast<u64>(&r->cqes) - start,
            reinterpret_cast<u64>(&r->fixed_bufs) - start,
            reinterpret_cast<u64>(&r->num_fixed_bufs) - start);
    uring_destroy(r);
}
} // namespace io
