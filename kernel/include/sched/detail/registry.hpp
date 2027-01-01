#pragma once
#include <sched/process.hpp>
namespace sched::detail {
// 仅在调度器内部短时持有。禁止在表锁内分配、等待或访问用户内存。
class Registry {
public:
    Registry();
    lib::ListHead& tasks() const;
    lib::ListHead& ptrace_zombies() const;

private:
    sync::IrqLockGuard guard_;
};
// 末线程切出后且摘除父子关系前调用。脱离作业组，检查因本次退出成为孤儿的停止作业。
void leave_session_locked(Process& process);
void notify_parent_locked(Process& child, bool exiting);
// The task still has its process and PID namespace. Registry held.
void notify_tracer_exit_locked(Task& task);
void notify_change_locked(Process& process);
void reap_child(Task* task);
}  // namespace sched::detail
