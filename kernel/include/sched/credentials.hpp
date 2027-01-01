#pragma once

#include <lib/types.hpp>

namespace proc::userns {
struct UserNamespace;
}

namespace sched {
constexpr u32 MINIOS_PROC_CRED_GROUP_LIMIT = 64;
constexpr u64 MINIOS_SCHED_CAPABILITY_FULL_MASK = (1ULL << 41) - 1;

// Only the owning thread writes these fields. Readers of another task
// must pin it under the registry and take its credential lock. Each live
// task holds a reference to user_ns; a borrowed snapshot does not.
struct Credentials {
    u32 uid = 0;
    u32 euid = 0;
    u32 suid = 0;
    u32 fsuid = 0;
    u32 gid = 0;
    u32 egid = 0;
    u32 sgid = 0;
    u32 fsgid = 0;
    u32 groups[MINIOS_PROC_CRED_GROUP_LIMIT]{};
    u32 group_count = 0;
    u64 cap_inheritable = 0;
    u64 cap_permitted = MINIOS_SCHED_CAPABILITY_FULL_MASK;
    u64 cap_effective = MINIOS_SCHED_CAPABILITY_FULL_MASK;
    u64 cap_bounding = MINIOS_SCHED_CAPABILITY_FULL_MASK;
    u64 cap_ambient = 0;
    u64 securebits = 0;
    proc::userns::UserNamespace* user_ns = nullptr;

    // Transfer one owned namespace reference into an unpublished or locked
    // task. The caller releases the old reference. O(1), no allocation.
    void enter_namespace(proc::userns::UserNamespace* target) {
        this->user_ns = target;
        this->securebits = 0;
        this->cap_inheritable = 0;
        this->cap_permitted = MINIOS_SCHED_CAPABILITY_FULL_MASK;
        this->cap_effective = MINIOS_SCHED_CAPABILITY_FULL_MASK;
        this->cap_ambient = 0;
        this->cap_bounding = MINIOS_SCHED_CAPABILITY_FULL_MASK;
    }
};
}  // namespace sched
