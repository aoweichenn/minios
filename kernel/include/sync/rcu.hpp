#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sync::rcu {

// 每核读区序号在首次启动时初始化，读者只写本核，无需分配。
void init();

// Enter / exit an RCU read-side critical section (nestable, lock-free!)
void read_lock();
void read_unlock();

// 必须在读区外、发布新指针后调用。同步等待所有可能持有旧指针的在线核退出。
// 读区内不得睡眠、切换任务或等待写者持有的锁。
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
