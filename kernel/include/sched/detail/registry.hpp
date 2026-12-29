#pragma once
#include <sched/process.hpp>
namespace sched::detail {
// 仅在调度器内部短时持有。禁止在表锁内分配、等待或访问用户内存。
class Registry {
public:
    Registry();
    lib::ListHead& tasks() const;

private:
    sync::IrqLockGuard guard_;
};
void notify_parent_locked(Process& child, bool exiting);
void notify_change_locked(Process& process);
void reap_child(Task* task);
}  // namespace sched::detail
