#include <syscall_user.hpp>

// 启动本程序前，容器内核线程已使用 PID 1 和 2。
extern "C" [[noreturn]] void _start() {
    constexpr int64_t MINIOS_USER_CONTAINER_PARENT_PID = 3;
    constexpr int64_t MINIOS_USER_CONTAINER_CHILD_PID = 4;
    if (user::getpid() != MINIOS_USER_CONTAINER_PARENT_PID) {
        user::exit(1);
    }
    const auto child = user::fork();
    if (child == 0) {
        user::UserStat info{};
        const auto outside = user::stat("/../../proc/meminfo", &info);
        const auto root = user::stat("/", &info);
        if (outside == 0 || root != 0) {
            user::exit(2);
        }
        user::exit(user::getpid() == MINIOS_USER_CONTAINER_CHILD_PID ? 0 : 3);
    }
    if (child != MINIOS_USER_CONTAINER_CHILD_PID) {
        user::exit(4);
    }
    const auto code = user::wait(child);
    user::exit(code == 0 ? 0 : 5);
}
