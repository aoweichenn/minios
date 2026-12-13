// Freestanding RV64 /init for the book's own one-CPU Linux QEMU guest.
// Minimal UAPI subset. No libc and no host file-system access.
typedef unsigned long U;
typedef unsigned int D;
typedef unsigned char B;
typedef long S;

static S call(U id, U x, U y, U z, U r, U s, U t) {
    register U a0 asm("a0") = x, a1 asm("a1") = y, a2 asm("a2") = z,
                  a3 asm("a3") = r;
    register U a4 asm("a4") = s, a5 asm("a5") = t, a7 asm("a7") = id;
    asm volatile("ecall"
                 : "+r"(a0)
                 : "r"(a1), "r"(a2), "r"(a3), "r"(a4), "r"(a5), "r"(a7)
                 : "memory");
    return (S)a0;
}

static void out(const char *s) {
    U n = 0;
    while (s[n])
        ++n;
    call(64, 1, (U)s, n, 0, 0, 0);
}

static void number(const char *label, S v) {
    char tmp[24];
    char *p = tmp + sizeof(tmp);
    *--p = 0;
    U n = v < 0 ? 0 - (U)v : (U)v;
    do {
        *--p = '0' + n % 10;
        n /= 10;
    } while (n);
    if (v < 0)
        *--p = '-';
    out(label);
    out(p);
}

static __attribute__((noreturn)) void shutdown(void) {
    call(142, 0xfee1dead, 0x28121969, 0x4321fedc, 0, 0, 0);
    for (;;)
        asm volatile("nop");
}

static S expect(const char *stage, S result) {
    if (result < 0) {
        out("[fixed] failed ");
        number(stage, result);
        out("\n");
        shutdown();
    }
    return result;
}

struct SQ {
    D head, tail, mask, entries, flags, dropped, array, pad;
    U user;
};
struct CQ {
    D head, tail, mask, entries, overflow, cqes, flags, pad;
    U user;
};
struct Params {
    D sq, cq, flags, cpu, idle, features, wq, pad[3];
    struct SQ s;
    struct CQ c;
};
struct Sqe {
    B op, flags;
    unsigned short priority;
    int fd;
    U off, addr;
    D len, op_flags;
    U tag;
    unsigned short index;
    B zero[22];
};
struct Cqe {
    U tag;
    int result;
    D flags;
};
struct Vec {
    B *base;
    U len;
};
_Static_assert(sizeof(struct Params) == 120 && sizeof(struct Sqe) == 64 &&
                   sizeof(struct Cqe) == 16,
               "ABI");
static struct Params p;

static B *mapping(U length, S fd, U offset) {
    return (B *)expect(
        "mmap=", call(222, 0, length, 3, fd == -1 ? 0x22 : 1, fd, offset));
}

static D acquire(B *base, D off) {
    return __atomic_load_n((D *)(base + off), __ATOMIC_ACQUIRE);
}

static void release(B *base, D off, D n) {
    __atomic_store_n((D *)(base + off), n, __ATOMIC_RELEASE);
}

// Only the diagnostic script observes this call's argument, in a0.
#define STOP(label, address)                                                   \
    do {                                                                       \
        register U base_arg asm("a0") = (U)(address);                          \
        asm volatile(".globl " #label "\n" #label ":\n nop" ::"r"(base_arg)    \
                     : "memory");                                              \
    } while (0)

__attribute__((section(".text.entry"), noreturn)) void _start(void) {
    S file = expect("openat=", call(56, -100, (U) "/proof", 0, 0, 0, 0));
    S ring = expect("setup=", call(425, 4, (U)&p, 0, 0, 0, 0));
    number("[fixed] sq=", p.sq);
    number(" cq=", p.cq);
    number(" shared=", p.features & 1);
    number(" array=", p.s.array);
    number(" cqes=", p.c.cqes);
    out("\n");
    if (p.sq < 3 || !p.cq)
        expect("capacity=", -1);
    U n = p.s.array + p.sq * 4;
    U m = p.c.cqes + p.cq * 16;
    B *sq = mapping((p.features & 1) && m > n ? m : n, ring, 0);
    B *cq = (p.features & 1) ? sq : mapping(m, ring, 0x8000000);
    struct Sqe *entries = (struct Sqe *)mapping(p.sq * 64, ring, 0x10000000);
    B *page = mapping(4096, -1, 0);
    struct Vec vec = {page, 4096};
    STOP(before_register, page);
    expect("register=", call(427, ring, 0, (U)&vec, 1, 0, 0));
    STOP(after_register, page);
    struct Sqe *e = &entries[2];
    e->op = 4; // IORING_OP_READ_FIXED
    e->fd = file;
    e->off = 2;
    e->addr = (U)(page + 3);
    e->len = 5;
    e->tag = 701;
    e->index = 0;
    *(D *)(sq + p.s.array) = 2;
    release(sq, p.s.tail, 1);
    S sent = expect("enter=", call(426, ring, 1, 1, 1, 0, 0));
    D ready = acquire(cq, p.c.tail);
    if (sent != 1 || ready != 1)
        expect("progress=", -1);
    struct Cqe done = *(struct Cqe *)(cq + p.c.cqes);
    release(cq, p.c.head, 1);
    STOP(after_io, page);
    number("[fixed] submitted=", sent);
    number(" completions=", ready);
    number(" tag=", done.tag);
    number(" res=", done.result);
    out("\n");
    if (done.result != 5 || done.tag != 701 || page[2] || page[8])
        expect("shape=", -1);
    for (U i = 0; i < 5; ++i)
        if (page[3 + i] != 'C' + i)
            expect("payload=", -1);
    expect("unregister=", call(427, ring, 1, 0, 0, 0, 0));
    STOP(after_unregister, page);
    out("[fixed] subrange=");
    out((char *)page + 3);
    out(" guards=0/0 unregistered\n");
    call(57, ring, 0, 0, 0, 0, 0);
    call(57, file, 0, 0, 0, 0, 0);
    shutdown();
}
