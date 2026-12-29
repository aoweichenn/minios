#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/kasan.hpp>
#include <mm/slub.hpp>
#include <sync/spinlock.hpp>

namespace mm::kasan {

namespace {

constexpr u32 MINIOS_MM_KASAN_ALLOCATED_MAGIC = 0x4B415341U;    // "KASA"
constexpr u32 MINIOS_MM_KASAN_QUARANTINED_MAGIC = 0x4B415351U;  // "KASQ"
constexpr u32 MINIOS_MM_KASAN_RELEASED_MAGIC = 0xDEAD4B41U;

struct alignas(16) KasanHeader {
    u32 magic;
    u32 req_size;
    u64 total_alloc_size;
};

static_assert(sizeof(KasanHeader) == 16, "KasanHeader must be 16 bytes");

sync::IrqSpinLock g_kasan_lock;
KasanHeader* g_quarantine[MINIOS_MM_KASAN_QUARANTINE_LIMIT]{};
usize g_q_head = 0;
usize g_q_tail = 0;
usize g_q_count = 0;

bool g_panic_on_error = true;
u64 g_allocs = 0;
u64 g_frees = 0;
u64 g_checks_passed = 0;
u64 g_oob_caught = 0;
u64 g_uaf_caught = 0;
u64 g_double_free_caught = 0;

inline u8* front_rz(KasanHeader* hdr) {
    return reinterpret_cast<u8*>(hdr) + sizeof(KasanHeader);
}

inline u8* payload_ptr(KasanHeader* hdr) {
    return front_rz(hdr) + MINIOS_MM_KASAN_REDZONE_BYTES;
}

inline u8* rear_rz(KasanHeader* hdr) {
    return payload_ptr(hdr) + hdr->req_size;
}

inline KasanHeader* ptr_to_header(const void* ptr) {
    const auto* p = static_cast<const u8*>(ptr);
    return reinterpret_cast<KasanHeader*>(const_cast<u8*>(p - MINIOS_MM_KASAN_REDZONE_BYTES - sizeof(KasanHeader)));
}

void report_violation_locked(ViolationKind kind, const void* payload, usize req_size, usize bad_offset) {
    const char* label = "UNKNOWN";
    switch (kind) {
        case ViolationKind::MINIOS_MM_KASAN_FRONT_OOB_KIND: {
            ++g_oob_caught;
            label = "HEAP-BUFFER-UNDERFLOW (front redzone 0xCC corrupted)";
            break;
        }
        case ViolationKind::MINIOS_MM_KASAN_REAR_OOB_KIND: {
            ++g_oob_caught;
            label = "HEAP-BUFFER-OVERFLOW (rear redzone 0xBB corrupted)";
            break;
        }
        case ViolationKind::MINIOS_MM_KASAN_USE_AFTER_FREE_KIND: {
            ++g_uaf_caught;
            label = "USE-AFTER-FREE (quarantine poison 0x6B modified)";
            break;
        }
        case ViolationKind::MINIOS_MM_KASAN_DOUBLE_FREE_KIND: {
            ++g_double_free_caught;
            label = "DOUBLE-FREE (object already freed/quarantined)";
            break;
        }
        default: {
            break;
        }
    }

    if (g_panic_on_error) {
        KPANIC("[KASAN] BUG: %s at ptr=%p (size=%lu, off=%lu)", label, payload, static_cast<u64>(req_size),
               static_cast<u64>(bad_offset));
    }
}

ViolationKind verify_redzones_locked(KasanHeader* hdr, usize& bad_off) {
    const u8* frz = front_rz(hdr);
    for (usize i = 0; i < MINIOS_MM_KASAN_REDZONE_BYTES; ++i) {
        if (frz[i] != MINIOS_MM_KASAN_FRONT_POISON) {
            bad_off = i;
            return ViolationKind::MINIOS_MM_KASAN_FRONT_OOB_KIND;
        }
    }
    const u8* rrz = rear_rz(hdr);
    for (usize i = 0; i < MINIOS_MM_KASAN_REDZONE_BYTES; ++i) {
        if (rrz[i] != MINIOS_MM_KASAN_REAR_POISON) {
            bad_off = i;
            return ViolationKind::MINIOS_MM_KASAN_REAR_OOB_KIND;
        }
    }
    return ViolationKind::MINIOS_MM_KASAN_NONE_KIND;
}

bool verify_quarantine_entry_locked(KasanHeader* hdr) {
    const u8* pl = payload_ptr(hdr);
    for (usize i = 0; i < hdr->req_size; ++i) {
        if (pl[i] != MINIOS_MM_KASAN_QUARANTINE_POISON) {
            report_violation_locked(ViolationKind::MINIOS_MM_KASAN_USE_AFTER_FREE_KIND, pl, hdr->req_size, i);
            return false;
        }
    }
    ++g_checks_passed;
    return true;
}

KasanHeader* pop_oldest_quarantine_locked() {
    if (g_q_count == 0) {
        return nullptr;
    }
    KasanHeader* old = g_quarantine[g_q_head];
    g_quarantine[g_q_head] = nullptr;
    g_q_head = (g_q_head + 1) % MINIOS_MM_KASAN_QUARANTINE_LIMIT;
    --g_q_count;
    verify_quarantine_entry_locked(old);
    old->magic = MINIOS_MM_KASAN_RELEASED_MAGIC;
    return old;
}

}  // namespace

void init() {
    sync::IrqLockGuard g(g_kasan_lock);
    for (usize i = 0; i < MINIOS_MM_KASAN_QUARANTINE_LIMIT; ++i) {
        g_quarantine[i] = nullptr;
    }
    g_q_head = 0;
    g_q_tail = 0;
    g_q_count = 0;
    g_panic_on_error = true;
    lib::kprintf(
        "[mm] Mini-KASAN ready: front/rear 16B redzones (0xCC/0xBB) + "
        "%lu-slot FIFO quarantine\n",
        static_cast<u64>(MINIOS_MM_KASAN_QUARANTINE_LIMIT));
}

void set_panic_on_error(bool panic_on_err) {
    sync::IrqLockGuard g(g_kasan_lock);
    g_panic_on_error = panic_on_err;
}

void* alloc(usize size) {
    if (size == 0) {
        size = 1;
    }
    constexpr usize MINIOS_MM_KASAN_METADATA_BYTES = sizeof(KasanHeader) + 2 * MINIOS_MM_KASAN_REDZONE_BYTES;
    if (size > UINT32_MAX || size > SIZE_MAX - MINIOS_MM_KASAN_METADATA_BYTES) {
        return nullptr;
    }
    const auto total = MINIOS_MM_KASAN_METADATA_BYTES + size;
    void* raw = slub::kmalloc(total);
    if (!raw) {
        return nullptr;
    }

    auto* hdr = static_cast<KasanHeader*>(raw);
    hdr->magic = MINIOS_MM_KASAN_ALLOCATED_MAGIC;
    hdr->req_size = static_cast<u32>(size);
    hdr->total_alloc_size = total;

    memset(front_rz(hdr), MINIOS_MM_KASAN_FRONT_POISON, MINIOS_MM_KASAN_REDZONE_BYTES);
    memset(payload_ptr(hdr), 0, size);
    memset(rear_rz(hdr), MINIOS_MM_KASAN_REAR_POISON, MINIOS_MM_KASAN_REDZONE_BYTES);

    {
        sync::IrqLockGuard g(g_kasan_lock);
        ++g_allocs;
    }
    return payload_ptr(hdr);
}

ViolationKind check_object(const void* ptr) {
    if (!ptr) {
        return ViolationKind::MINIOS_MM_KASAN_NONE_KIND;
    }
    KasanHeader* hdr = ptr_to_header(ptr);

    sync::IrqLockGuard g(g_kasan_lock);
    if (hdr->magic != MINIOS_MM_KASAN_ALLOCATED_MAGIC) {
        report_violation_locked(ViolationKind::MINIOS_MM_KASAN_DOUBLE_FREE_KIND, ptr, hdr->req_size, 0);
        return ViolationKind::MINIOS_MM_KASAN_DOUBLE_FREE_KIND;
    }
    usize bad_off = 0;
    ViolationKind v = verify_redzones_locked(hdr, bad_off);
    if (v != ViolationKind::MINIOS_MM_KASAN_NONE_KIND) {
        report_violation_locked(v, ptr, hdr->req_size, bad_off);
        return v;
    }
    ++g_checks_passed;
    return ViolationKind::MINIOS_MM_KASAN_NONE_KIND;
}

ViolationKind free(void* ptr) {
    if (!ptr) {
        return ViolationKind::MINIOS_MM_KASAN_NONE_KIND;
    }
    KasanHeader* hdr = ptr_to_header(ptr);
    KasanHeader* evicted = nullptr;
    ViolationKind violation = ViolationKind::MINIOS_MM_KASAN_NONE_KIND;

    {
        sync::IrqLockGuard g(g_kasan_lock);

        // 1. Double-Free check
        if (hdr->magic != MINIOS_MM_KASAN_ALLOCATED_MAGIC) {
            report_violation_locked(ViolationKind::MINIOS_MM_KASAN_DOUBLE_FREE_KIND, ptr, hdr->req_size, 0);
            return ViolationKind::MINIOS_MM_KASAN_DOUBLE_FREE_KIND;
        }

        // 2. Front / Rear Redzone OOB check
        usize bad_off = 0;
        violation = verify_redzones_locked(hdr, bad_off);
        if (violation != ViolationKind::MINIOS_MM_KASAN_NONE_KIND) {
            report_violation_locked(violation, ptr, hdr->req_size, bad_off);
        } else {
            ++g_checks_passed;
        }

        // 3. Poison payload & place into FIFO Quarantine (delayed reuse ->
        // catches UAF!)
        hdr->magic = MINIOS_MM_KASAN_QUARANTINED_MAGIC;
        memset(payload_ptr(hdr), MINIOS_MM_KASAN_QUARANTINE_POISON, hdr->req_size);
        ++g_frees;

        if (g_q_count >= MINIOS_MM_KASAN_QUARANTINE_LIMIT) {
            evicted = pop_oldest_quarantine_locked();
        }
        g_quarantine[g_q_tail] = hdr;
        g_q_tail = (g_q_tail + 1) % MINIOS_MM_KASAN_QUARANTINE_LIMIT;
        ++g_q_count;
    }

    if (evicted != nullptr) {
        slub::kfree(evicted);
    }
    return violation;
}

usize check_quarantine() {
    usize faults = 0;
    sync::IrqLockGuard g(g_kasan_lock);
    for (usize i = 0; i < g_q_count; ++i) {
        usize idx = (g_q_head + i) % MINIOS_MM_KASAN_QUARANTINE_LIMIT;
        if (g_quarantine[idx] && !verify_quarantine_entry_locked(g_quarantine[idx])) {
            ++faults;
        }
    }
    return faults;
}

void flush_quarantine() {
    for (;;) {
        KasanHeader* old = nullptr;
        {
            sync::IrqLockGuard g(g_kasan_lock);
            old = pop_oldest_quarantine_locked();
        }
        if (!old) {
            break;
        }
        slub::kfree(old);
    }
}

KasanStats stats() {
    sync::IrqLockGuard g(g_kasan_lock);
    return KasanStats{
        .allocs = g_allocs,
        .frees = g_frees,
        .quarantined = g_q_count,
        .checks_passed = g_checks_passed,
        .oob_caught = g_oob_caught,
        .uaf_caught = g_uaf_caught,
        .double_free_caught = g_double_free_caught,
    };
}

}  // namespace mm::kasan
