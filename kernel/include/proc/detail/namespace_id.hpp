#pragma once

#include <lib/atomic.hpp>

namespace proc::nsfs {
// One sequence for every namespace type. Boot-time root IDs are reserved
// below it. The number conveys identity only; callers publish the initialized
// object separately. O(1), atomic, no allocation or external lock.
[[nodiscard]] inline u64 allocate_id() {
    constexpr u64 MINIOS_PROC_NSFS_FIRST_DYNAMIC_ID = 4026532000ULL;
    static constinit lib::Atomic<u64> next{MINIOS_PROC_NSFS_FIRST_DYNAMIC_ID};
    return next.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}
}  // namespace proc::nsfs
