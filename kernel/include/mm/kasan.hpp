#pragma once

#include <lib/types.hpp>

namespace mm::kasan {

// Mini-KASAN Redzone & Poison Patterns (inspired by Linux KASAN / SLUB Debug)
constexpr u8 kRedzoneFront = 0xCC;      // 16-byte front redzone before payload
constexpr u8 kRedzoneRear = 0xBB;       // 16-byte rear redzone after payload
constexpr u8 kPoisonQuarantine = 0x6B;  // Payload poison while in FIFO quarantine
constexpr usize kRedzoneSize = 16;
constexpr usize kQuarantineCapacity = 64;

enum class ViolationKind : u8 {
    None = 0,
    FrontOob = 1,
    RearOob = 2,
    UseAfterFree = 3,
    DoubleFree = 4,
};

struct KasanStats {
    u64 allocs;
    u64 frees;
    u64 quarantined;
    u64 checks_passed;
    u64 oob_caught;
    u64 uaf_caught;
    u64 double_free_caught;
};

// Initialize Mini-KASAN quarantine ring
void init();

// Configure whether violations panic immediately (true in production) or record
// silently for controlled fault-injection self-tests (false).
void set_panic_on_error(bool panic_on_err);

// KASAN-instrumented kernel heap allocation:
//   [Header (16B)] [Front Redzone 0xCC (16B)] [User Payload (size B)] [Rear
//   Redzone 0xBB (16B)]
void* alloc(usize size);

// Verify front & rear redzones of a live KASAN-allocated object
ViolationKind check_object(const void* ptr);

// KASAN-instrumented free:
//   1. Detects Double-Free via header magic state
//   2. Verifies Front/Rear redzones (detects Heap Buffer Underflow/Overflow)
//   3. Poisons payload with 0x6B and pushes object into 64-slot FIFO Quarantine
//      instead of immediate reuse (detects UAF upon eviction/scan!)
ViolationKind free(void* ptr);

// Audit all objects currently in Quarantine for post-free writes (UAF)
usize check_quarantine();

// Drain Quarantine ring (auditing every object for UAF before returning to
// SLUB)
void flush_quarantine();

KasanStats stats();

}  // namespace mm::kasan
