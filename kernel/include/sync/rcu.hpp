#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sync::rcu {

// Simplified Epoch/Quiescent-State RCU (Read-Copy-Update).
// Readers take zero locks and perform zero cross-core atomic writes;
// Writers publish new pointers with release semantics and wait for a grace
// period
// (`synchronize_rcu`) before reclaiming old objects.

void init();

// Enter / exit an RCU read-side critical section (nestable, lock-free!)
void read_lock();
void read_unlock();

// Report that the current CPU is in a quiescent state (outside any read-side
// section)
void note_quiescent_state();

// Block until all pre-existing RCU readers on every online CPU have exited
// their critical sections
void synchronize();

// Publish a pointer to RCU readers with Release memory ordering
template<typename T>
inline void assign_pointer(lib::Atomic<T*>& slot, T* ptr) {
    slot.store(ptr, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

// Safely dereference an RCU-protected pointer inside an RCU read-side critical
// section
template<typename T>
inline T* dereference(const lib::Atomic<T*>& slot) {
    return slot.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
}

// RAII guard for RCU read-side critical sections
class ReadGuard {
public:
    ReadGuard() { read_lock(); }
    ~ReadGuard() { read_unlock(); }
    ReadGuard(const ReadGuard&) = delete;
    ReadGuard& operator=(const ReadGuard&) = delete;
};

}  // namespace sync::rcu
