#pragma once
#include <lib/types.hpp>

namespace sched {
struct Process;
struct Task;
}  // namespace sched

namespace proc::linux_abi::detail {

// RV64 Linux nanosleep/clock_nanosleep/clock_settime，返回 0 或负 errno。
[[nodiscard]] i64 nanosleep_call(sched::Task& task, u64 request, u64 remaining);
[[nodiscard]] i64 clock_settime_call(sched::Task& task, u64 clock_id, u64 request);
[[nodiscard]] i64 clock_nanosleep_call(sched::Task& task, u64 clock_id, u64 flags, u64 request, u64 remaining);

// POSIX 每进程定时器；timer_id 返回用户空间 32 位整数，signal 定时器使用 SI_TIMER。
[[nodiscard]] i64 timer_create_call(sched::Task& task, u64 clock_id, u64 event, u64 timer_id);
[[nodiscard]] i64 timer_settime_call(sched::Task& task, u64 timer_id, u64 flags, u64 new_value, u64 old_value);
[[nodiscard]] i64 timer_gettime_call(sched::Task& task, u64 timer_id, u64 current_value);
[[nodiscard]] i64 timer_getoverrun_call(sched::Task& task, u64 timer_id);
[[nodiscard]] i64 timer_delete_call(sched::Task& task, u64 timer_id);

// timerfd 匿名文件。
[[nodiscard]] i64 timerfd_create_call(sched::Task& task, u64 clock_id, u64 flags);
[[nodiscard]] i64 timerfd_settime_call(sched::Task& task, u64 number, u64 flags, u64 new_value, u64 old_value);
[[nodiscard]] i64 timerfd_gettime_call(sched::Task& task, u64 number, u64 current_value);

// 每 100 Hz 定时器节拍扫描到期定时器并唤醒/投递信号；进程退出时回收其 POSIX 定时器。
void timer_tick();
void release_process_timers(sched::Process* process);

}  // namespace proc::linux_abi::detail
