#pragma once
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
#include <fs/vfs.hpp>

namespace net::detail {
// 启动探针只借用已监听的文件，不持有套接字内部指针。队列满与分配失败分别报告。
enum class EnqueueResult : u8 {
    MINIOS_NET_TEST_CHILD_ACCEPTED,
    MINIOS_NET_TEST_QUEUE_FULL,
    MINIOS_NET_TEST_OUT_OF_MEMORY,
};
[[nodiscard]] i32 listen_limit(fs::File& file);
[[nodiscard]] EnqueueResult simulate_connection(fs::File& file);
}  // namespace net::detail
#endif
