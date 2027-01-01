#pragma once

namespace tests {
// 启动核在对应子系统初始化后按课程顺序执行一次。失败会中止实验。
void check_smp();
void check_scheduler();
void check_process();
void check_filesystems();
[[noreturn]] void check_cold_mount();
[[noreturn]] void check_sqlite_fault_mount();
[[noreturn]] void check_sqlite_stress();
void check_network();
void check_forwarding();
void check_events();
void check_bpf();
void check_io();
void check_shell();
void check_user_exec();
void check_snapshots();
void check_containers();
void check_linux_abi();
}  // namespace tests
