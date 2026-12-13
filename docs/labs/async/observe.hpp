namespace book {
using namespace bpf;

constexpr Insn histogram[] = {
    {MOV_REG, 0, 1, 0, 0}, {RSH_IMM, 0, 0, 0, 4}, {AND_IMM, 0, 0, 0, 3},
    {MAP_INC, 0, 0, 0, 0}, {EXIT, 0, 0, 0, 0}
};
constexpr Insn clamp[] = {
    {MOV_IMM, 0, 0, 0, 3}, {JGT_IMM, 1, 0, 2, 47},
    {MOV_REG, 0, 1, 0, 0}, {RSH_IMM, 0, 0, 0, 4},
    {MAP_INC, 0, 0, 0, 0}, {EXIT, 0, 0, 0, 0}
};

void buckets(const char* label) {
    kprintf("[book] %s %lu/%lu/%lu/%lu\n", label, map_get(0), map_get(1), map_get(2), map_get(3));
}

void hist() {
    KASSERT(verify(histogram, 5).ok && verify(clamp, 6).ok, "verify");
    u64 samples[] = {0, 15, 16, 31, 32, 47, 48, 63, 64, 80, 127, 128};
    for (u32 pass = 0; pass < 2; ++pass) {
        map_clear();
        for (auto x : samples) {
            u64 result = pass ? exec(clamp, 6, x) : exec(histogram, 5, x);
            KASSERT(result == (pass && x > 47 ? 3 : ((x >> 4) & 3)), "bucket");
        }
        buckets(pass ? "clamp" : "mask");
    }
}

void verify_only() {
    Insn p[] = {{MOV_IMM, 0, 0, 0, 3}, {JGT_IMM, 1, 0, 1, 8},
                {MOV_REG, 0, 1, 0, 0}, {EXIT, 0, 0, 0, 0}};
    for (i16 off = -1; off <= 2; ++off) {
        p[1].off = off;
        auto v = verify(p, 4);
        kprintf("[book] verify off=%d ok=%u %s\n", int(off), unsigned(v.ok), v.reason);
    }
    p[1].off = 1;
    p[2].src = 5;
    kprintf("[book] verify src=5 %s\n", verify(p, 4).reason);
    kprintf("[book] verify len=3 %s\n", verify(p, 3).reason);
}

// A must-analysis for exactly the instruction subset used in this diamond.
// Structural checks are delegated to verify(). No rejected program is run.
void meet() {
    constexpr Insn prog[] = {{JGT_IMM, 1, 0, 3, 47}, {MOV_REG, 2, 1, 0, 0},
        {MOV_REG, 0, 2, 0, 0}, {JMP, 0, 0, 1, 0}, {MOV_IMM, 0, 0, 0, 48},
        {RSH_IMM, 0, 0, 0, 4}, {MAP_INC, 0, 0, 0, 0}, {EXIT, 0, 0, 0, 0}};
    KASSERT(verify(prog, 8).ok, "diamond");
    u32 in[8]{2};
    bool seen[8]{true};
    auto edge = [&](usize to, u32 mask) {
        KASSERT(to < 8, "target");
        in[to] = seen[to] ? (in[to] & mask) : mask;
        seen[to] = true;
    };
    for (usize i = 0; i < 8; ++i) {
        if (!seen[i]) continue;
        auto ins = prog[i];
        u32 out = in[i];
        switch (ins.op) {
            case MOV_REG:
                KASSERT(out & (1u << ins.src), "src");
                out |= 1u << ins.dst;
                break;
            case MOV_IMM: out |= 1u << ins.dst; break;
            case RSH_IMM:
            case MAP_INC:
            case JGT_IMM: KASSERT(out & (1u << ins.dst), "read"); break;
            case JMP: break;
            case EXIT: KASSERT(out & 1u, "R0"); break;
            default: KASSERT(false, "unsupported");
        }
        kprintf("[book] meet pc=%lu in=%u out=%u\n", i, in[i], out);
        if (ins.op == JGT_IMM || ins.op == JMP) edge(i + 1 + ins.off, out);
        if (ins.op != JMP && ins.op != EXIT) edge(i + 1, out);
    }
    map_clear();
    for (u64 x = 0; x < 256; ++x) {
        KASSERT(exec(prog, 8, x) == (x > 47 ? 3 : x / 16), "all bytes");
    }
    buckets("diamond");
}

void stream() {
    auto* r = make_ring();
    auto* f = file("/tmp/stream");
    char msg[97]{};
    KASSERT(fs::write(f, msg, 97) == 97, "seed");
    static char out[6][64];
    u64 starts[] = {0, 32, 64, 81, 96, 97};
    for (u32 i = 0; i < 6; ++i) post(r, {IORING_OP_READ, 0, f, out[i], 64, starts[i], i});
    post(r, {IORING_OP_READ, 0, nullptr, out[0], 64, 0, 6});
    KASSERT(verify(clamp, 6).ok, "verify");
    map_clear();
    KASSERT(uring_enter(r) == 7, "batch");
    u32 eof = 0, errors = 0;
    for (u32 i = 0; i < 7; ++i) {
        i64 n = reap(r, i);
        if (n < 0) ++errors;
        else if (!n) ++eof;
        else exec(clamp, 6, static_cast<u64>(n));
        kprintf("[book] stream id=%u res=%ld\n", i, n);
    }
    kprintf("[book] stream eof=%u errors=%u\n", eof, errors);
    buckets("bytes");
    KASSERT(shell::exec_line("bpf"), "shell");
    fs::close(f);
    uring_destroy(r);
}

void dispatch() {
    const char* path = "/tmp/words";
    bool a = shell::exec_line("write\t/tmp/words  red blue");
    auto* f = fs::open(path, fs::O_RDONLY);
    char buf[16]{};
    KASSERT(f && fs::read(f, buf, 15) == 3, "text");
    fs::close(f);
    bool b = shell::exec_line("cat");
    bool c = shell::exec_line("missing");
    bool d = shell::exec_line("poweroff");
    kprintf("[book] dispatch text=%s keep=%u/%u/%u/%u\n", buf, unsigned(a), unsigned(b),
            unsigned(c), unsigned(d));
}
}  // namespace book
